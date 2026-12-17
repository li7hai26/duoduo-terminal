package tunnel

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

const (
	maxWSReadLimit = 16 * 1024 * 1024 // 16 MiB
	maxDataChunk   = 32 * 1024        // 32 KiB per FrameData
	streamBufCap   = 256              // buffered frames per stream
)

var (
	ErrSessionClosed = errors.New("tunnel: session closed")
	ErrStreamClosed  = errors.New("tunnel: stream closed")
)

type openResult struct {
	err error
}

// MuxSession multiplexes multiple net.Conn streams over a single WebSocket connection.
type MuxSession struct {
	conn   *websocket.Conn
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	writeMu sync.Mutex

	nextID atomic.Uint32

	streamsMu sync.RWMutex
	streams   map[uint32]*StreamConn

	pendingMu sync.Mutex
	pending   map[uint32]chan openResult

	onOpen func(streamID uint32, network, addr string) (net.Conn, error)

	metaMu sync.RWMutex
	meta   AgentMeta
	onMeta func(AgentMeta)

	latencyMs atomic.Int64
	closeOnce sync.Once
}

// NewMuxSession creates a new multiplexed session over conn and starts the read loop.
// If onOpen is non-nil (typically on the agent side), incoming FrameOpen requests
// are handled by dialing the target via onOpen and pumping data bidirectionally.
func NewMuxSession(ctx context.Context, conn *websocket.Conn, onOpen func(streamID uint32, network, addr string) (net.Conn, error)) *MuxSession {
	conn.SetReadLimit(maxWSReadLimit)
	sctx, cancel := context.WithCancel(ctx)
	s := &MuxSession{
		conn:    conn,
		ctx:     sctx,
		cancel:  cancel,
		done:    make(chan struct{}),
		streams: make(map[uint32]*StreamConn),
		pending: make(map[uint32]chan openResult),
		onOpen:  onOpen,
	}
	go s.readLoop()
	return s
}

// SetOnMeta registers an optional callback invoked when FrameMeta is received.
func (s *MuxSession) SetOnMeta(fn func(AgentMeta)) {
	s.metaMu.Lock()
	s.onMeta = fn
	s.metaMu.Unlock()
}

// Meta returns the latest AgentMeta received from the peer.
func (s *MuxSession) Meta() AgentMeta {
	s.metaMu.RLock()
	defer s.metaMu.RUnlock()
	return s.meta
}

// SendMeta sends AgentMeta to the peer via FrameMeta.
func (s *MuxSession) SendMeta(meta AgentMeta) error {
	payload, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	return s.writeFrame(Frame{
		Type:    FrameMeta,
		Payload: payload,
	})
}

// Ping sends a FramePing with the current UnixNano timestamp.
// When FramePong is received, LatencyMs() is updated.
func (s *MuxSession) Ping(ctx context.Context) error {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(time.Now().UnixNano()))
	return s.writeFrameCtx(ctx, Frame{
		Type:    FramePing,
		Payload: buf[:],
	})
}

// LatencyMs returns the most recently measured round-trip latency in milliseconds.
func (s *MuxSession) LatencyMs() int64 {
	return s.latencyMs.Load()
}

// ActiveStreams returns the number of currently open multiplexed streams.
func (s *MuxSession) ActiveStreams() int {
	s.streamsMu.RLock()
	defer s.streamsMu.RUnlock()
	return len(s.streams)
}

// Done returns a channel that is closed when the session terminates.
func (s *MuxSession) Done() <-chan struct{} {
	return s.done
}

// Close closes the underlying WebSocket and tears down all active streams.
func (s *MuxSession) Close() error {
	var closeErr error
	s.closeOnce.Do(func() {
		s.cancel()
		closeErr = s.conn.Close(websocket.StatusNormalClosure, "session closed")

		s.pendingMu.Lock()
		for id, ch := range s.pending {
			select {
			case ch <- openResult{err: ErrSessionClosed}:
			default:
			}
			delete(s.pending, id)
		}
		s.pendingMu.Unlock()

		s.streamsMu.Lock()
		streams := make([]*StreamConn, 0, len(s.streams))
		for id, st := range s.streams {
			streams = append(streams, st)
			delete(s.streams, id)
		}
		s.streamsMu.Unlock()

		for _, st := range streams {
			st.remoteClose()
		}
	})
	return closeErr
}

// OpenStream opens a new multiplexed stream to (network, addr) on the remote side.
func (s *MuxSession) OpenStream(ctx context.Context, network, addr string) (net.Conn, error) {
	select {
	case <-s.done:
		return nil, ErrSessionClosed
	default:
	}

	if network == "" {
		network = "tcp"
	}

	streamID := s.nextID.Add(1)
	stream := newStreamConn(s, streamID, network, addr)

	resCh := make(chan openResult, 1)

	s.streamsMu.Lock()
	select {
	case <-s.done:
		s.streamsMu.Unlock()
		return nil, ErrSessionClosed
	default:
	}
	s.streams[streamID] = stream
	s.streamsMu.Unlock()

	s.pendingMu.Lock()
	s.pending[streamID] = resCh
	s.pendingMu.Unlock()

	payload, err := json.Marshal(OpenRequest{
		Network: network,
		Address: addr,
	})
	if err != nil {
		s.removePending(streamID)
		s.removeStream(streamID)
		return nil, err
	}

	if err := s.writeFrameCtx(ctx, Frame{
		Type:     FrameOpen,
		StreamID: streamID,
		Payload:  payload,
	}); err != nil {
		s.removePending(streamID)
		s.removeStream(streamID)
		return nil, err
	}

	select {
	case res := <-resCh:
		if res.err != nil {
			s.removeStream(streamID)
			stream.remoteClose()
			return nil, res.err
		}
		return stream, nil
	case <-ctx.Done():
		s.removePending(streamID)
		_ = stream.Close()
		return nil, ctx.Err()
	case <-s.done:
		s.removePending(streamID)
		s.removeStream(streamID)
		stream.remoteClose()
		return nil, ErrSessionClosed
	}
}

func (s *MuxSession) removePending(streamID uint32) {
	s.pendingMu.Lock()
	delete(s.pending, streamID)
	s.pendingMu.Unlock()
}

func (s *MuxSession) removeStream(streamID uint32) {
	s.streamsMu.Lock()
	delete(s.streams, streamID)
	s.streamsMu.Unlock()
}

func (s *MuxSession) writeFrame(f Frame) error {
	return s.writeFrameCtx(s.ctx, f)
}

func (s *MuxSession) writeFrameCtx(ctx context.Context, f Frame) error {
	raw := EncodeFrame(f)
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	select {
	case <-s.done:
		return ErrSessionClosed
	default:
	}

	return s.conn.Write(ctx, websocket.MessageBinary, raw)
}

func (s *MuxSession) readLoop() {
	defer func() {
		close(s.done)
		_ = s.Close()
	}()

	for {
		msgType, data, err := s.conn.Read(s.ctx)
		if err != nil {
			return
		}
		if msgType != websocket.MessageBinary {
			continue
		}
		frame, err := DecodeFrame(data)
		if err != nil {
			continue
		}
		s.handleFrame(frame)
	}
}

func (s *MuxSession) handleFrame(f Frame) {
	switch f.Type {
	case FrameOpen:
		if s.onOpen == nil {
			_ = s.writeFrame(Frame{
				Type:     FrameOpenErr,
				StreamID: f.StreamID,
				Payload:  []byte("remote open not supported"),
			})
			return
		}
		var req OpenRequest
		if err := json.Unmarshal(f.Payload, &req); err != nil {
			_ = s.writeFrame(Frame{
				Type:     FrameOpenErr,
				StreamID: f.StreamID,
				Payload:  []byte("invalid open request: " + err.Error()),
			})
			return
		}
		if req.Network == "" {
			req.Network = "tcp"
		}
		go s.handleIncomingOpen(f.StreamID, req.Network, req.Address)

	case FrameOpenOK:
		s.pendingMu.Lock()
		ch, ok := s.pending[f.StreamID]
		if ok {
			delete(s.pending, f.StreamID)
		}
		s.pendingMu.Unlock()
		if ok {
			ch <- openResult{}
		}

	case FrameOpenErr:
		s.pendingMu.Lock()
		ch, ok := s.pending[f.StreamID]
		if ok {
			delete(s.pending, f.StreamID)
		}
		s.pendingMu.Unlock()
		if ok {
			msg := string(f.Payload)
			if msg == "" {
				msg = "remote open failed"
			}
			ch <- openResult{err: errors.New(msg)}
		}

	case FrameData:
		s.streamsMu.RLock()
		stream := s.streams[f.StreamID]
		s.streamsMu.RUnlock()
		if stream != nil {
			stream.enqueue(f.Payload)
		}

	case FrameClose:
		s.streamsMu.Lock()
		stream := s.streams[f.StreamID]
		delete(s.streams, f.StreamID)
		s.streamsMu.Unlock()
		if stream != nil {
			stream.remoteClose()
		}

	case FramePing:
		_ = s.writeFrame(Frame{
			Type:    FramePong,
			Payload: f.Payload,
		})

	case FramePong:
		if len(f.Payload) == 8 {
			sent := int64(binary.BigEndian.Uint64(f.Payload))
			rtt := time.Since(time.Unix(0, sent)).Milliseconds()
			if rtt < 0 {
				rtt = 0
			}
			s.latencyMs.Store(rtt)
		}

	case FrameMeta:
		var meta AgentMeta
		if err := json.Unmarshal(f.Payload, &meta); err == nil {
			s.metaMu.Lock()
			s.meta = meta
			cb := s.onMeta
			s.metaMu.Unlock()
			if cb != nil {
				cb(meta)
			}
		}
	}
}

func (s *MuxSession) handleIncomingOpen(streamID uint32, network, addr string) {
	targetConn, err := s.onOpen(streamID, network, addr)
	if err != nil {
		_ = s.writeFrame(Frame{
			Type:     FrameOpenErr,
			StreamID: streamID,
			Payload:  []byte(err.Error()),
		})
		return
	}

	stream := newStreamConn(s, streamID, network, addr)
	s.streamsMu.Lock()
	select {
	case <-s.done:
		s.streamsMu.Unlock()
		_ = targetConn.Close()
		return
	default:
	}
	s.streams[streamID] = stream
	s.streamsMu.Unlock()

	if err := s.writeFrame(Frame{
		Type:     FrameOpenOK,
		StreamID: streamID,
	}); err != nil {
		s.removeStream(streamID)
		stream.remoteClose()
		_ = targetConn.Close()
		return
	}

	// Pump bidirectionally between targetConn and stream.
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		_, _ = io.Copy(targetConn, stream)
		if tc, ok := targetConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		} else {
			_ = targetConn.Close()
		}
	}()

	go func() {
		defer wg.Done()
		_, _ = io.Copy(stream, targetConn)
		_ = stream.Close()
	}()

	wg.Wait()
	_ = targetConn.Close()
	_ = stream.Close()
}

// StreamConn implements net.Conn over a multiplexed MuxSession stream.
type StreamConn struct {
	session    *MuxSession
	id         uint32
	localAddr  net.Addr
	remoteAddr net.Addr

	readCh  chan []byte
	readBuf []byte
	readMu  sync.Mutex

	eofCh       chan struct{}
	eofOnce     sync.Once
	localClosed chan struct{}
	closeOnce   sync.Once

	deadlineMu    sync.Mutex
	readDeadline  time.Time
	writeDeadline time.Time
	readNotify    chan struct{}
}

type streamAddr struct {
	network string
	addr    string
}

func (a streamAddr) Network() string { return a.network }
func (a streamAddr) String() string  { return a.addr }

func newStreamConn(session *MuxSession, id uint32, network, addr string) *StreamConn {
	return &StreamConn{
		session:     session,
		id:          id,
		localAddr:   streamAddr{network: network, addr: fmt.Sprintf("tunnel-stream-%d", id)},
		remoteAddr:  streamAddr{network: network, addr: addr},
		readCh:      make(chan []byte, streamBufCap),
		eofCh:       make(chan struct{}),
		localClosed: make(chan struct{}),
		readNotify:  make(chan struct{}),
	}
}

func (c *StreamConn) enqueue(data []byte) {
	if len(data) == 0 {
		return
	}
	select {
	case c.readCh <- data:
	case <-c.localClosed:
	case <-c.eofCh:
	case <-c.session.done:
	}
}

func (c *StreamConn) remoteClose() {
	c.eofOnce.Do(func() {
		close(c.eofCh)
	})
}

func (c *StreamConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if len(c.readBuf) > 0 {
		n := copy(p, c.readBuf)
		c.readBuf = c.readBuf[n:]
		return n, nil
	}

	// Drain any already buffered chunk before checking EOF.
	select {
	case data := <-c.readCh:
		n := copy(p, data)
		if n < len(data) {
			c.readBuf = data[n:]
		}
		return n, nil
	default:
	}

	for {
		c.deadlineMu.Lock()
		dl := c.readDeadline
		notify := c.readNotify
		c.deadlineMu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !dl.IsZero() {
			wait := time.Until(dl)
			if wait <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(wait)
			timerCh = timer.C
		}

		select {
		case data := <-c.readCh:
			if timer != nil {
				timer.Stop()
			}
			n := copy(p, data)
			if n < len(data) {
				c.readBuf = data[n:]
			}
			return n, nil

		case <-c.eofCh:
			if timer != nil {
				timer.Stop()
			}
			// Final drain in case data arrived just before eofCh closed.
			select {
			case data := <-c.readCh:
				n := copy(p, data)
				if n < len(data) {
					c.readBuf = data[n:]
				}
				return n, nil
			default:
				return 0, io.EOF
			}

		case <-c.localClosed:
			if timer != nil {
				timer.Stop()
			}
			return 0, net.ErrClosed

		case <-c.session.done:
			if timer != nil {
				timer.Stop()
			}
			return 0, io.EOF

		case <-timerCh:
			return 0, os.ErrDeadlineExceeded

		case <-notify:
			if timer != nil {
				timer.Stop()
			}
			// Deadline changed; loop to re-evaluate.
		}
	}
}

func (c *StreamConn) Write(p []byte) (int, error) {
	select {
	case <-c.localClosed:
		return 0, net.ErrClosed
	case <-c.eofCh:
		return 0, io.ErrClosedPipe
	case <-c.session.done:
		return 0, ErrSessionClosed
	default:
	}

	c.deadlineMu.Lock()
	dl := c.writeDeadline
	c.deadlineMu.Unlock()

	ctx := c.session.ctx
	var cancel context.CancelFunc
	if !dl.IsZero() {
		if time.Until(dl) <= 0 {
			return 0, os.ErrDeadlineExceeded
		}
		ctx, cancel = context.WithDeadline(c.session.ctx, dl)
		defer cancel()
	}

	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxDataChunk {
			chunk = p[:maxDataChunk]
		}
		if err := c.session.writeFrameCtx(ctx, Frame{
			Type:     FrameData,
			StreamID: c.id,
			Payload:  chunk,
		}); err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				return total, os.ErrDeadlineExceeded
			}
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (c *StreamConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.localClosed)
		c.session.removeStream(c.id)
		_ = c.session.writeFrame(Frame{
			Type:     FrameClose,
			StreamID: c.id,
		})
	})
	return nil
}

func (c *StreamConn) LocalAddr() net.Addr  { return c.localAddr }
func (c *StreamConn) RemoteAddr() net.Addr { return c.remoteAddr }

func (c *StreamConn) SetDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.readDeadline = t
	c.writeDeadline = t
	close(c.readNotify)
	c.readNotify = make(chan struct{})
	c.deadlineMu.Unlock()
	return nil
}

func (c *StreamConn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.readDeadline = t
	close(c.readNotify)
	c.readNotify = make(chan struct{})
	c.deadlineMu.Unlock()
	return nil
}

func (c *StreamConn) SetWriteDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.writeDeadline = t
	c.deadlineMu.Unlock()
	return nil
}

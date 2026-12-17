package tunnel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"duoduo-terminal/internal/model"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mockGatewayStore struct {
	mu       sync.Mutex
	gateways map[string]*model.SecurityGateway // token -> gw
	statuses map[string]string                 // id -> status
	metas    map[string]AgentMeta              // id -> last meta
}

func newMockGatewayStore() *mockGatewayStore {
	return &mockGatewayStore{
		gateways: make(map[string]*model.SecurityGateway),
		statuses: make(map[string]string),
		metas:    make(map[string]AgentMeta),
	}
}

func (m *mockGatewayStore) add(gw *model.SecurityGateway) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.gateways[gw.Token] = gw
}

func (m *mockGatewayStore) GetSecurityGatewayByToken(token string) (*model.SecurityGateway, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	gw, ok := m.gateways[token]
	if !ok {
		return nil, errors.New("not found")
	}
	return gw, nil
}

func (m *mockGatewayStore) UpdateSecurityGatewayStatus(id, status, remoteIP, hostname, osName, arch, version string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.statuses[id] = status
	m.metas[id] = AgentMeta{
		Version:  version,
		Hostname: hostname,
		OS:       osName,
		Arch:     arch,
	}
	return nil
}

func (m *mockGatewayStore) status(id string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.statuses[id]
}

func TestProtocolEncodeDecode(t *testing.T) {
	orig := Frame{
		Type:     FrameData,
		StreamID: 42,
		Payload:  []byte("hello-duoduo-tunnel"),
	}
	encoded := EncodeFrame(orig)
	require.Len(t, encoded, HeaderSize+len(orig.Payload))

	decoded, err := DecodeFrame(encoded)
	require.NoError(t, err)
	assert.Equal(t, orig, decoded)

	// Empty payload frame
	empty := Frame{Type: FrameOpenOK, StreamID: 7}
	decEmpty, err := DecodeFrame(EncodeFrame(empty))
	require.NoError(t, err)
	assert.Equal(t, FrameOpenOK, decEmpty.Type)
	assert.Equal(t, uint32(7), decEmpty.StreamID)
	assert.Empty(t, decEmpty.Payload)

	// Error cases
	_, err = DecodeFrame([]byte{1, 2, 3})
	assert.ErrorIs(t, err, ErrFrameTooShort)

	badLen := EncodeFrame(orig)
	_, err = DecodeFrame(badLen[:len(badLen)-2])
	assert.ErrorIs(t, err, ErrFrameLength)
}

func startTCPEchoServer(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	return ln.Addr().String(), func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func TestGatewayHubAndMuxIntegration(t *testing.T) {
	echoAddr, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	store := newMockGatewayStore()
	store.add(&model.SecurityGateway{
		ID:    "gw-1",
		Name:  "Private-DC-Agent",
		Token: "secret-token-123",
	})

	hub := NewGatewayHub(store)
	srv := httptest.NewServer(http.HandlerFunc(hub.HandleAgentConnect))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")

	// 1. Unauthorized connection must be rejected.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_, resp, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"X-Gateway-Token": {"wrong-token"}},
	})
	assert.Error(t, err)
	if resp != nil {
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	}

	// 2. Connect valid agent.
	agentCtx, agentCancel := context.WithCancel(context.Background())
	defer agentCancel()

	wsConn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"X-Gateway-Token": {"secret-token-123"}},
	})
	require.NoError(t, err)

	agentSession := NewMuxSession(agentCtx, wsConn, func(streamID uint32, network, addr string) (net.Conn, error) {
		return net.DialTimeout(network, addr, 5*time.Second)
	})
	defer agentSession.Close()

	err = agentSession.SendMeta(AgentMeta{
		Version:  "1.0.0",
		Hostname: "internal-node-01",
		OS:       "linux",
		Arch:     "amd64",
	})
	require.NoError(t, err)

	// Wait for hub to register online state and receive metadata.
	require.Eventually(t, func() bool {
		info := hub.GetRuntimeInfo("gw-1")
		return info.Online && info.Hostname == "internal-node-01" && store.status("gw-1") == "online"
	}, 3*time.Second, 20*time.Millisecond)

	assert.Equal(t, 1, hub.OnlineCount())
	info := hub.GetRuntimeInfo("gw-1")
	assert.Equal(t, "1.0.0", info.Version)
	assert.Equal(t, "linux", info.OS)
	assert.Equal(t, "amd64", info.Arch)
	assert.GreaterOrEqual(t, info.LatencyMs, int64(0))

	// 3. Bidirectional echo test (including payload larger than maxDataChunk to exercise chunking).
	conn, err := hub.DialViaAgent(ctx, "gw-1", "tcp", echoAddr)
	require.NoError(t, err)

	payload := bytes.Repeat([]byte("0123456789abcdef"), 4096) // 64 KiB
	go func() {
		n, werr := conn.Write(payload)
		assert.NoError(t, werr)
		assert.Equal(t, len(payload), n)
	}()

	got := make([]byte, len(payload))
	_, err = io.ReadFull(conn, got)
	require.NoError(t, err)
	assert.Equal(t, payload, got)
	require.NoError(t, conn.Close())

	// 4. Concurrent streams test.
	const numStreams = 10
	var wg sync.WaitGroup
	wg.Add(numStreams)
	for i := 0; i < numStreams; i++ {
		go func(idx int) {
			defer wg.Done()
			c, derr := hub.DialViaAgent(ctx, "gw-1", "tcp", echoAddr)
			if !assert.NoError(t, derr) {
				return
			}
			defer c.Close()

			msg := []byte(fmt.Sprintf("concurrent-stream-%d-payload", idx))
			_, werr := c.Write(msg)
			if !assert.NoError(t, werr) {
				return
			}
			buf := make([]byte, len(msg))
			_, rerr := io.ReadFull(c, buf)
			if !assert.NoError(t, rerr) {
				return
			}
			assert.Equal(t, msg, buf)
		}(i)
	}
	wg.Wait()

	// 5. Dialing an unreachable target returns FrameOpenErr.
	_, err = hub.DialViaAgent(ctx, "gw-1", "tcp", "127.0.0.1:1")
	assert.Error(t, err)

	// 6. Clean disconnect updates hub & store to offline.
	require.NoError(t, agentSession.Close())
	require.Eventually(t, func() bool {
		return hub.OnlineCount() == 0 && !hub.GetRuntimeInfo("gw-1").Online && store.status("gw-1") == "offline"
	}, 3*time.Second, 20*time.Millisecond)

	// Dialing offline gateway fails.
	_, err = hub.DialViaAgent(ctx, "gw-1", "tcp", echoAddr)
	assert.Error(t, err)
}

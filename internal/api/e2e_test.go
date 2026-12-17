package api_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"duoduo-terminal/internal/api"
	"duoduo-terminal/internal/audit"
	"duoduo-terminal/internal/auth"
	"duoduo-terminal/internal/config"
	"duoduo-terminal/internal/crypto"
	"duoduo-terminal/internal/gateway"
	"duoduo-terminal/internal/model"
	"duoduo-terminal/internal/store"
	"duoduo-terminal/internal/tunnel"
)

// --- Full-Stack E2E Test Environment ---

type e2eEnv struct {
	cfg      *config.Config
	store    *store.Store
	hub      *tunnel.GatewayHub
	sessions *audit.SessionManager
	server   *httptest.Server
	client   *http.Client
}

func newE2EEnv(t *testing.T, guacdAddr string) *e2eEnv {
	t.Helper()

	tmpDir := t.TempDir()
	cfg := &config.Config{
		ListenAddr: ":0",
		DataDir:    tmpDir,
		DBPath:     ":memory:",
		RecordDir:  filepath.Join(tmpDir, "recordings"),
		JWTSecret:  "e2e-jwt-secret-0123456789abcdef0123456789abcdef",
		EncryptKey: "e2e-enc-key-0123456789abcdef0123456789abcdef",
		GuacdAddr:  guacdAddr,
		AdminUser:  "admin",
		AdminPass:  "admin123",
	}

	st, err := store.New(cfg.DBPath)
	require.NoError(t, err)
	if sqlDB, serr := st.DB.DB(); serr == nil {
		sqlDB.SetMaxOpenConns(1)
	}
	require.NoError(t, st.EnsureAdmin(cfg.AdminUser, cfg.AdminPass))

	cipher := crypto.NewCipher(cfg.EncryptKey)
	authSvc := auth.NewService(cfg.JWTSecret, time.Hour)
	hub := tunnel.NewGatewayHub(st)
	router := gateway.NewRouter(hub, cipher)
	sessions := audit.NewSessionManager()

	srv := api.NewServer(cfg, st, cipher, authSvc, hub, router, sessions)
	ts := httptest.NewServer(srv.Handler())

	t.Cleanup(func() {
		for _, s := range sessions.List() {
			sessions.Kick(s.SessionID)
		}
		deadline := time.Now().Add(2 * time.Second)
		for sessions.Count() > 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		ts.CloseClientConnections()
		ts.Close()
		_ = st.Close()
	})

	return &e2eEnv{
		cfg:      cfg,
		store:    st,
		hub:      hub,
		sessions: sessions,
		server:   ts,
		client:   &http.Client{Timeout: 15 * time.Second},
	}
}

func (e *e2eEnv) wsURL(path string) string {
	return "ws" + strings.TrimPrefix(e.server.URL, "http") + path
}

func (e *e2eEnv) doJSON(t *testing.T, method, path, token string, body any) (int, []byte) {
	t.Helper()
	var reqBody io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		require.NoError(t, err)
		reqBody = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, e.server.URL+path, reqBody)
	require.NoError(t, err)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := e.client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, data
}

func (e *e2eEnv) doRaw(t *testing.T, method, path, token string) (int, http.Header, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, e.server.URL+path, nil)
	require.NoError(t, err)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := e.client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, resp.Header, data
}

func (e *e2eEnv) login(t *testing.T, username, password string) (string, model.User) {
	t.Helper()
	code, data := e.doJSON(t, http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"username": username,
		"password": password,
	})
	require.Equal(t, http.StatusOK, code, "login failed: %s", string(data))

	var resp struct {
		Token string     `json:"token"`
		User  model.User `json:"user"`
	}
	require.NoError(t, json.Unmarshal(data, &resp))
	require.NotEmpty(t, resp.Token)
	return resp.Token, resp.User
}

func (e *e2eEnv) connectReverseAgent(t *testing.T, gwID, gwToken string) (*tunnel.MuxSession, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	wsConn, _, err := websocket.Dial(ctx, e.wsURL("/api/v1/agent/connect?token="+gwToken), nil)
	require.NoError(t, err)

	agentSess := tunnel.NewMuxSession(ctx, wsConn, func(streamID uint32, network, addr string) (net.Conn, error) {
		return net.DialTimeout(network, addr, 5*time.Second)
	})
	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			cancel()
			_ = agentSess.Close()
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				if !e.hub.GetRuntimeInfo(gwID).Online {
					if gw, gerr := e.store.GetSecurityGateway(gwID); gerr != nil || gw.Status == "offline" {
						return
					}
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
	t.Cleanup(cleanup)
	return agentSess, cleanup
}

// --- Test Double 1: Mock SSH Server (Password Auth + direct-tcpip + Interactive PTY Shell) ---

type directTCPIPReq struct {
	DestAddr   string
	DestPort   uint32
	OriginAddr string
	OriginPort uint32
}

func startMockSSHServer(t *testing.T, expectedUser, expectedPass string) (host string, port int, stop func()) {
	t.Helper()

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := ssh.NewSignerFromKey(priv)
	require.NoError(t, err)

	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == expectedUser && string(pass) == expectedPass {
				return nil, nil
			}
			return nil, errors.New("invalid credentials")
		},
	}
	cfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	var (
		mu      sync.Mutex
		conns   = make(map[net.Conn]struct{})
		wg      sync.WaitGroup
		stopped atomic.Bool
	)

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			rawConn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			if stopped.Load() {
				_ = rawConn.Close()
				return
			}
			mu.Lock()
			conns[rawConn] = struct{}{}
			mu.Unlock()

			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer func() {
					mu.Lock()
					delete(conns, c)
					mu.Unlock()
					_ = c.Close()
				}()
				handleMockSSHConn(c, cfg)
			}(rawConn)
		}
	}()

	stopFn := func() {
		if !stopped.CompareAndSwap(false, true) {
			return
		}
		_ = ln.Close()
		mu.Lock()
		for c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
	}
	t.Cleanup(stopFn)

	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port, stopFn
}

func handleMockSSHConn(rawConn net.Conn, cfg *ssh.ServerConfig) {
	sconn, chans, reqs, err := ssh.NewServerConn(rawConn, cfg)
	if err != nil {
		return
	}
	defer sconn.Close()

	go ssh.DiscardRequests(reqs)

	for newChan := range chans {
		switch newChan.ChannelType() {
		case "direct-tcpip":
			handleMockDirectTCPIP(newChan)
		case "session":
			handleMockSSHSession(newChan)
		default:
			_ = newChan.Reject(ssh.UnknownChannelType, "unsupported channel type")
		}
	}
}

func handleMockDirectTCPIP(newChan ssh.NewChannel) {
	var payload directTCPIPReq
	if err := ssh.Unmarshal(newChan.ExtraData(), &payload); err != nil {
		_ = newChan.Reject(ssh.Prohibited, "invalid direct-tcpip payload")
		return
	}
	target := net.JoinHostPort(payload.DestAddr, strconv.Itoa(int(payload.DestPort)))
	destConn, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		_ = newChan.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	ch, chReqs, err := newChan.Accept()
	if err != nil {
		_ = destConn.Close()
		return
	}
	go ssh.DiscardRequests(chReqs)
	go func() {
		defer ch.Close()
		defer destConn.Close()
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = io.Copy(destConn, ch)
			if tc, ok := destConn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}()
		go func() {
			defer wg.Done()
			_, _ = io.Copy(ch, destConn)
			_ = ch.CloseWrite()
		}()
		wg.Wait()
	}()
}

func handleMockSSHSession(newChan ssh.NewChannel) {
	ch, reqs, err := newChan.Accept()
	if err != nil {
		return
	}

	go func() {
		var shellStarted bool
		for req := range reqs {
			switch req.Type {
			case "pty-req", "window-change":
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
			case "shell":
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
				if !shellStarted {
					shellStarted = true
					go runMockInteractiveShell(ch)
				}
			default:
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
			}
		}
	}()
}

func runMockInteractiveShell(ch ssh.Channel) {
	defer ch.Close()

	_, _ = io.WriteString(ch, "$ ")
	buf := make([]byte, 1)
	var line []byte

	for {
		n, err := ch.Read(buf)
		if n > 0 {
			b := buf[0]
			switch b {
			case '\r', '\n':
				_, _ = io.WriteString(ch, "\r\n")
				cmd := strings.TrimSpace(string(line))
				line = line[:0]
				if cmd == "exit" {
					_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
					return
				} else if cmd == "whoami" {
					_, _ = io.WriteString(ch, "testuser\r\n")
				} else if strings.HasPrefix(cmd, "echo ") {
					_, _ = io.WriteString(ch, strings.TrimPrefix(cmd, "echo ")+"\r\n")
				}
				_, _ = io.WriteString(ch, "$ ")
			case 0x7f, 0x08:
				if len(line) > 0 {
					line = line[:len(line)-1]
				}
			default:
				if b >= 0x20 {
					line = append(line, b)
					_, _ = ch.Write([]byte{b})
				}
			}
		}
		if err != nil {
			return
		}
	}
}

// --- Test Double 2: Mock VNC RFB 3.8 Server ---

func startMockVNCServer(t *testing.T) (host string, port int, stop func()) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	var (
		mu      sync.Mutex
		conns   = make(map[net.Conn]struct{})
		wg      sync.WaitGroup
		stopped atomic.Bool
	)

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			if stopped.Load() {
				_ = c.Close()
				return
			}
			mu.Lock()
			conns[c] = struct{}{}
			mu.Unlock()

			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer func() {
					mu.Lock()
					delete(conns, conn)
					mu.Unlock()
					_ = conn.Close()
				}()
				handleMockVNCConn(conn)
			}(c)
		}
	}()

	stopFn := func() {
		if !stopped.CompareAndSwap(false, true) {
			return
		}
		_ = ln.Close()
		mu.Lock()
		for c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
	}
	t.Cleanup(stopFn)

	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port, stopFn
}

func handleMockVNCConn(conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	// 1. Server ProtocolVersion
	if _, err := io.WriteString(conn, "RFB 003.008\n"); err != nil {
		return
	}
	// 2. Client ProtocolVersion
	clientVer := make([]byte, 12)
	if _, err := io.ReadFull(conn, clientVer); err != nil {
		return
	}
	if string(clientVer) != "RFB 003.008\n" {
		return
	}
	// 3. Security types: 1 type -> None (1)
	if _, err := conn.Write([]byte{1, 1}); err != nil {
		return
	}
	// 4. Client chosen security type
	secChoice := make([]byte, 1)
	if _, err := io.ReadFull(conn, secChoice); err != nil {
		return
	}
	if secChoice[0] != 1 {
		return
	}
	// 5. SecurityResult: OK (0)
	if _, err := conn.Write([]byte{0, 0, 0, 0}); err != nil {
		return
	}
	// 6. ClientInit (1 byte shared flag)
	clientInit := make([]byte, 1)
	if _, err := io.ReadFull(conn, clientInit); err != nil {
		return
	}
	// 7. ServerInit: width=64, height=64, 16-byte pixel format, name="MockVNC"
	name := "MockVNC"
	var out bytes.Buffer
	_ = binary.Write(&out, binary.BigEndian, uint16(64))
	_ = binary.Write(&out, binary.BigEndian, uint16(64))
	// 16-byte RFB pixel format (32bpp, depth 24, true-color)
	out.Write([]byte{32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0})
	_ = binary.Write(&out, binary.BigEndian, uint32(len(name)))
	out.WriteString(name)

	if _, err := conn.Write(out.Bytes()); err != nil {
		return
	}

	// Keep connection alive until client disconnects
	_ = conn.SetDeadline(time.Time{})
	_, _ = io.Copy(io.Discard, conn)
}

// --- Test Double 3: Mock Guacamole guacd Server & Mock RDP Target ---

func encodeTestGuac(elements ...string) string {
	var b strings.Builder
	for i, elem := range elements {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Itoa(utf8.RuneCountInString(elem)))
		b.WriteByte('.')
		b.WriteString(elem)
	}
	b.WriteByte(';')
	return b.String()
}

func readTestGuac(br *bufio.Reader) (string, []string, error) {
	var raw strings.Builder
	var elements []string
	for {
		lenStr, err := br.ReadString('.')
		if err != nil {
			return "", nil, err
		}
		raw.WriteString(lenStr)
		runeCount, err := strconv.Atoi(strings.TrimSuffix(lenStr, "."))
		if err != nil || runeCount < 0 {
			return "", nil, fmt.Errorf("invalid guacamole element length: %q", lenStr)
		}
		var elemBuf strings.Builder
		for i := 0; i < runeCount; i++ {
			r, _, rerr := br.ReadRune()
			if rerr != nil {
				return "", nil, rerr
			}
			elemBuf.WriteRune(r)
		}
		elem := elemBuf.String()
		raw.WriteString(elem)
		elements = append(elements, elem)

		delim, err := br.ReadByte()
		if err != nil {
			return "", nil, err
		}
		raw.WriteByte(delim)
		if delim == ';' {
			return raw.String(), elements, nil
		}
		if delim != ',' {
			return "", nil, fmt.Errorf("unexpected delimiter: %q", delim)
		}
	}
}

func startMockRDPTarget(t *testing.T) (host string, port int, accepted *atomic.Int32, stop func()) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	var (
		count   atomic.Int32
		wg      sync.WaitGroup
		stopped atomic.Bool
	)

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			if stopped.Load() {
				_ = c.Close()
				return
			}
			count.Add(1)
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.WriteString(conn, "RDP-OK")
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	stopFn := func() {
		if !stopped.CompareAndSwap(false, true) {
			return
		}
		_ = ln.Close()
		wg.Wait()
	}
	t.Cleanup(stopFn)

	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port, &count, stopFn
}

func startMockGuacdServer(t *testing.T) (addr string, lastConnectTarget func() string, stop func()) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	var (
		mu          sync.Mutex
		conns       = make(map[net.Conn]struct{})
		lastTarget  string
		wg          sync.WaitGroup
		stopped     atomic.Bool
	)

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			if stopped.Load() {
				_ = c.Close()
				return
			}
			mu.Lock()
			conns[c] = struct{}{}
			mu.Unlock()

			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer func() {
					mu.Lock()
					delete(conns, conn)
					mu.Unlock()
					_ = conn.Close()
				}()

				br := bufio.NewReader(conn)
				// 1. Read `select,rdp`
				_, selElems, rerr := readTestGuac(br)
				if rerr != nil || len(selElems) < 2 || selElems[0] != "select" || selElems[1] != "rdp" {
					return
				}

				// 2. Send `args,hostname,port,username,password`
				if _, werr := io.WriteString(conn, encodeTestGuac("args", "hostname", "port", "username", "password")); werr != nil {
					return
				}

				// 3. Read size/audio/video/image/connect
				var connectElems []string
				for {
					_, elems, ierr := readTestGuac(br)
					if ierr != nil || len(elems) == 0 {
						return
					}
					if elems[0] == "connect" {
						connectElems = elems
						break
					}
				}
				if len(connectElems) < 5 {
					_, _ = io.WriteString(conn, encodeTestGuac("error", "invalid connect args", "519"))
					return
				}

				target := net.JoinHostPort(connectElems[1], connectElems[2])
				mu.Lock()
				lastTarget = target
				mu.Unlock()

				// Verify the forwarded host:port is actually reachable and passes traffic through the gateway!
				probeConn, derr := net.DialTimeout("tcp", target, 5*time.Second)
				if derr != nil {
					_, _ = io.WriteString(conn, encodeTestGuac("error", "target unreachable: "+derr.Error(), "519"))
					return
				}
				_ = probeConn.SetReadDeadline(time.Now().Add(3 * time.Second))
				banner := make([]byte, 6)
				_, berr := io.ReadFull(probeConn, banner)
				_ = probeConn.Close()
				if berr != nil || string(banner) != "RDP-OK" {
					_, _ = io.WriteString(conn, encodeTestGuac("error", "target banner failed", "519"))
					return
				}

				// 4. Send ready, size, sync
				if _, werr := io.WriteString(conn, encodeTestGuac("ready", "test")); werr != nil {
					return
				}
				if _, werr := io.WriteString(conn, encodeTestGuac("size", "0", "800", "600")); werr != nil {
					return
				}
				if _, werr := io.WriteString(conn, encodeTestGuac("sync", "1000")); werr != nil {
					return
				}

				// 5. Read client instructions (e.g. sync) until disconnect
				for {
					if _, _, cerr := readTestGuac(br); cerr != nil {
						return
					}
				}
			}(c)
		}
	}()

	stopFn := func() {
		if !stopped.CompareAndSwap(false, true) {
			return
		}
		_ = ln.Close()
		mu.Lock()
		for c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
	}
	t.Cleanup(stopFn)

	getLastTarget := func() string {
		mu.Lock()
		defer mu.Unlock()
		return lastTarget
	}

	return ln.Addr().String(), getLastTarget, stopFn
}

// --- WebSocket Helpers ---

type wsSSHServerMsg struct {
	Type      string `json:"type"`
	SessionID string `json:"session_id,omitempty"`
	Status    string `json:"status,omitempty"`
	Gateway   string `json:"gateway,omitempty"`
	Data      string `json:"data,omitempty"`
	Message   string `json:"message,omitempty"`
}

func dialSSHWS(t *testing.T, ctx context.Context, wsURL string) (*websocket.Conn, string) {
	t.Helper()
	conn, _, err := websocket.Dial(ctx, wsURL, nil)
	require.NoError(t, err)

	var sessionID string
	for {
		_, payload, rerr := conn.Read(ctx)
		require.NoError(t, rerr)
		var msg wsSSHServerMsg
		require.NoError(t, json.Unmarshal(payload, &msg))
		if msg.Type == "error" {
			t.Fatalf("ssh ws returned error: %s", msg.Message)
		}
		if msg.SessionID != "" {
			sessionID = msg.SessionID
		}
		if msg.Type == "status" && msg.Status == "connected" {
			require.NotEmpty(t, sessionID)
			return conn, sessionID
		}
	}
}

func sendSSHInput(t *testing.T, ctx context.Context, conn *websocket.Conn, data string) {
	t.Helper()
	b, err := json.Marshal(map[string]string{
		"type": "input",
		"data": data,
	})
	require.NoError(t, err)
	require.NoError(t, conn.Write(ctx, websocket.MessageText, b))
}

func readSSHOutputUntil(t *testing.T, ctx context.Context, conn *websocket.Conn, substr string) string {
	t.Helper()
	var acc strings.Builder
	for {
		_, payload, err := conn.Read(ctx)
		require.NoError(t, err, "accumulated output before error: %q", acc.String())
		var msg wsSSHServerMsg
		if err := json.Unmarshal(payload, &msg); err != nil {
			continue
		}
		if msg.Type == "error" {
			t.Fatalf("ssh ws error: %s", msg.Message)
		}
		if msg.Type == "output" {
			acc.WriteString(msg.Data)
			if strings.Contains(acc.String(), substr) {
				return acc.String()
			}
		}
	}
}

// wsBinaryReader wraps a binary WebSocket connection as an io.Reader for stream protocols like RFB.
type wsBinaryReader struct {
	ctx  context.Context
	conn *websocket.Conn
	buf  []byte
}

func (r *wsBinaryReader) Read(p []byte) (int, error) {
	if len(r.buf) == 0 {
		_, data, err := r.conn.Read(r.ctx)
		if err != nil {
			return 0, err
		}
		r.buf = data
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

// --- E2E Tests ---

func TestE2E_AuthUsersCredentialsAndDashboard(t *testing.T) {
	env := newE2EEnv(t, "")

	// 1. Health check
	code, data := env.doJSON(t, http.MethodGet, "/api/v1/health", "", nil)
	require.Equal(t, http.StatusOK, code)
	var health map[string]any
	require.NoError(t, json.Unmarshal(data, &health))
	assert.Equal(t, "ok", health["status"])

	// 2. Embedded UI GET /
	code, headers, htmlBytes := env.doRaw(t, http.MethodGet, "/", "")
	require.Equal(t, http.StatusOK, code)
	assert.Contains(t, headers.Get("Content-Type"), "text/html")
	assert.Contains(t, string(htmlBytes), "Duoduo Terminal")

	// 3. Failed login -> 401
	code, _ = env.doJSON(t, http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"username": "admin",
		"password": "wrong-password",
	})
	assert.Equal(t, http.StatusUnauthorized, code)

	// 4. Admin login -> JWT + /api/v1/auth/me
	adminToken, adminUser := env.login(t, "admin", "admin123")
	assert.Equal(t, "admin", adminUser.Username)
	assert.Equal(t, model.RoleAdmin, adminUser.Role)

	code, meData := env.doJSON(t, http.MethodGet, "/api/v1/auth/me", adminToken, nil)
	require.Equal(t, http.StatusOK, code)
	var me model.User
	require.NoError(t, json.Unmarshal(meData, &me))
	assert.Equal(t, adminUser.ID, me.ID)
	assert.Equal(t, "admin", me.Username)

	// 5. Verify failed login is recorded in /api/v1/audit/login-logs
	code, logsData := env.doJSON(t, http.MethodGet, "/api/v1/audit/login-logs", adminToken, nil)
	require.Equal(t, http.StatusOK, code)
	var loginLogs []model.LoginLog
	require.NoError(t, json.Unmarshal(logsData, &loginLogs))
	var foundFailed, foundSuccess bool
	for _, lg := range loginLogs {
		if lg.Username == "admin" && !lg.Success {
			foundFailed = true
		}
		if lg.Username == "admin" && lg.Success {
			foundSuccess = true
		}
	}
	assert.True(t, foundFailed, "expected failed login to be recorded in login-logs")
	assert.True(t, foundSuccess, "expected successful login to be recorded in login-logs")

	// 6. Dashboard stats
	code, statsData := env.doJSON(t, http.MethodGet, "/api/v1/dashboard/stats", adminToken, nil)
	require.Equal(t, http.StatusOK, code)
	var stats store.DashboardStats
	require.NoError(t, json.Unmarshal(statsData, &stats))
	assert.Equal(t, int64(0), stats.TotalAssets)

	// 7. Create auditor user, verify auditor gets 403 on POST /api/v1/users
	code, audData := env.doJSON(t, http.MethodPost, "/api/v1/users", adminToken, map[string]any{
		"username":     "auditor1",
		"password":     "auditor123",
		"display_name": "Audit User",
		"role":         model.RoleAuditor,
	})
	require.Equal(t, http.StatusCreated, code, string(audData))

	audToken, audUser := env.login(t, "auditor1", "auditor123")
	assert.Equal(t, model.RoleAuditor, audUser.Role)

	code, _ = env.doJSON(t, http.MethodPost, "/api/v1/users", audToken, map[string]any{
		"username": "forbidden_user",
		"password": "password123",
		"role":     model.RoleOperator,
	})
	assert.Equal(t, http.StatusForbidden, code)

	// 8. Create Credential, list, delete
	code, credData := env.doJSON(t, http.MethodPost, "/api/v1/credentials", adminToken, map[string]any{
		"name":        "Prod Root",
		"description": "Shared SSH credential",
		"auth_type":   model.AuthTypePassword,
		"username":    "root",
		"secret":      "super-secret-pass",
	})
	require.Equal(t, http.StatusCreated, code, string(credData))
	var createdCred model.Credential
	require.NoError(t, json.Unmarshal(credData, &createdCred))
	require.NotEmpty(t, createdCred.ID)

	code, listCredData := env.doJSON(t, http.MethodGet, "/api/v1/credentials", adminToken, nil)
	require.Equal(t, http.StatusOK, code)
	var creds []model.Credential
	require.NoError(t, json.Unmarshal(listCredData, &creds))
	require.Len(t, creds, 1)
	assert.Equal(t, createdCred.ID, creds[0].ID)
	assert.True(t, creds[0].HasSecret)

	code, _ = env.doJSON(t, http.MethodDelete, "/api/v1/credentials/"+createdCred.ID, adminToken, nil)
	require.Equal(t, http.StatusOK, code)

	code, listCredData = env.doJSON(t, http.MethodGet, "/api/v1/credentials", adminToken, nil)
	require.Equal(t, http.StatusOK, code)
	creds = nil
	require.NoError(t, json.Unmarshal(listCredData, &creds))
	assert.Empty(t, creds)
}

func TestE2E_DirectSSH_AuditCast_CommandExtraction_And_Kick(t *testing.T) {
	env := newE2EEnv(t, "")
	adminToken, _ := env.login(t, "admin", "admin123")

	sshHost, sshPort, _ := startMockSSHServer(t, "testuser", "sshpass123")

	// 1. Create direct SSH asset
	code, assetData := env.doJSON(t, http.MethodPost, "/api/v1/assets", adminToken, map[string]any{
		"name":         "Direct-SSH-Node",
		"protocol":     model.ProtocolSSH,
		"host":         sshHost,
		"port":         sshPort,
		"username":     "testuser",
		"auth_type":    model.AuthTypePassword,
		"secret":       "sshpass123",
		"gateway_type": model.GatewayTypeDirect,
	})
	require.Equal(t, http.StatusCreated, code, string(assetData))
	var asset model.Asset
	require.NoError(t, json.Unmarshal(assetData, &asset))
	require.NotEmpty(t, asset.ID)

	// 2. Test connectivity via POST /api/v1/assets/{id}/test
	code, testData := env.doJSON(t, http.MethodPost, "/api/v1/assets/"+asset.ID+"/test", adminToken, nil)
	require.Equal(t, http.StatusOK, code)
	var testResp struct {
		OK        bool   `json:"ok"`
		LatencyMs int64  `json:"latency_ms"`
		Error     string `json:"error"`
	}
	require.NoError(t, json.Unmarshal(testData, &testResp))
	require.True(t, testResp.OK, "asset test failed: %s", testResp.Error)

	// 3. Connect via WebSocket
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	wsConn, sessionID := dialSSHWS(t, ctx, env.wsURL("/api/v1/ws/ssh/"+asset.ID+"?token="+adminToken))
	defer wsConn.Close(websocket.StatusNormalClosure, "")

	// Wait for initial prompt, then run `echo hello_duoduo`
	_ = readSSHOutputUntil(t, ctx, wsConn, "$ ")
	sendSSHInput(t, ctx, wsConn, "echo hello_duoduo\r")
	out := readSSHOutputUntil(t, ctx, wsConn, "hello_duoduo")
	assert.Contains(t, out, "hello_duoduo")

	// 4. Verify active session appears in GET /api/v1/sessions?status=active
	code, activeData := env.doJSON(t, http.MethodGet, "/api/v1/sessions?status=active", adminToken, nil)
	require.Equal(t, http.StatusOK, code)
	var activeSessions []model.Session
	require.NoError(t, json.Unmarshal(activeData, &activeSessions))
	var foundActive bool
	for _, s := range activeSessions {
		if s.ID == sessionID && s.Status == model.SessionStatusActive {
			foundActive = true
			break
		}
	}
	assert.True(t, foundActive, "expected active session %s in list", sessionID)

	// 5. Kick the active session and verify WebSocket closes promptly
	code, kickData := env.doJSON(t, http.MethodPost, "/api/v1/sessions/"+sessionID+"/kick", adminToken, nil)
	require.Equal(t, http.StatusOK, code, string(kickData))
	var kickResp struct {
		Kicked    bool   `json:"kicked"`
		SessionID string `json:"session_id"`
	}
	require.NoError(t, json.Unmarshal(kickData, &kickResp))
	assert.True(t, kickResp.Kicked)

	readErrCh := make(chan error, 1)
	go func() {
		readCtx, rCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer rCancel()
		for {
			if _, _, rerr := wsConn.Read(readCtx); rerr != nil {
				readErrCh <- rerr
				return
			}
		}
	}()
	select {
	case err := <-readErrCh:
		assert.Error(t, err, "expected websocket to close after kick")
	case <-time.After(5 * time.Second):
		t.Fatal("websocket did not close promptly after kick")
	}

	// 6. Verify session status becomes `kicked`
	require.Eventually(t, func() bool {
		c, b := env.doJSON(t, http.MethodGet, "/api/v1/sessions?status=kicked", adminToken, nil)
		if c != http.StatusOK {
			return false
		}
		var list []model.Session
		if err := json.Unmarshal(b, &list); err != nil {
			return false
		}
		for _, s := range list {
			if s.ID == sessionID && s.Status == model.SessionStatusKicked {
				return true
			}
		}
		return false
	}, 5*time.Second, 50*time.Millisecond, "session %s did not transition to kicked", sessionID)

	// 7. Fetch Asciinema v2 recording and verify header + output event
	code, _, recBytes := env.doRaw(t, http.MethodGet, "/api/v1/sessions/"+sessionID+"/recording", adminToken)
	require.Equal(t, http.StatusOK, code, string(recBytes))
	lines := strings.Split(strings.TrimSpace(string(recBytes)), "\n")
	require.GreaterOrEqual(t, len(lines), 2, "expected asciinema header + at least one event")

	var hdr struct {
		Version   int    `json:"version"`
		Width     int    `json:"width"`
		Height    int    `json:"height"`
		Timestamp int64  `json:"timestamp"`
		Title     string `json:"title"`
	}
	require.NoError(t, json.Unmarshal([]byte(lines[0]), &hdr))
	assert.Equal(t, 2, hdr.Version)
	assert.Greater(t, hdr.Width, 0)
	assert.Greater(t, hdr.Height, 0)

	var combinedOut strings.Builder
	for _, line := range lines[1:] {
		var ev []any
		require.NoError(t, json.Unmarshal([]byte(line), &ev))
		require.Len(t, ev, 3)
		if evType, ok := ev[1].(string); ok && evType == "o" {
			if text, ok := ev[2].(string); ok {
				combinedOut.WriteString(text)
			}
		}
	}
	assert.Contains(t, combinedOut.String(), "hello_duoduo")

	// 8. Fetch command audit and verify `echo hello_duoduo` is recorded
	code, cmdData := env.doJSON(t, http.MethodGet, "/api/v1/audit/commands?session_id="+sessionID, adminToken, nil)
	require.Equal(t, http.StatusOK, code)
	var cmds []model.AuditCommand
	require.NoError(t, json.Unmarshal(cmdData, &cmds))
	var foundCmd bool
	for _, c := range cmds {
		if c.Command == "echo hello_duoduo" {
			foundCmd = true
			break
		}
	}
	assert.True(t, foundCmd, "expected command 'echo hello_duoduo' in audit commands: %+v", cmds)
}

func TestE2E_MultiLayerSSHGateway_And_ReverseSecurityGateway(t *testing.T) {
	env := newE2EEnv(t, "")
	adminToken, _ := env.login(t, "admin", "admin123")

	jump1Host, jump1Port, _ := startMockSSHServer(t, "jump1", "pass1")
	jump2Host, jump2Port, _ := startMockSSHServer(t, "jump2", "pass2")
	targetHost, targetPort, _ := startMockSSHServer(t, "targetuser", "targetpass")

	// --- Part A: 2-hop SSH Gateway ---
	code, gwData := env.doJSON(t, http.MethodPost, "/api/v1/ssh-gateways", adminToken, map[string]any{
		"name":        "TwoHop-Bastion",
		"description": "Jump1 -> Jump2",
		"hops": []map[string]any{
			{
				"name":      "Jump-1",
				"host":      jump1Host,
				"port":      jump1Port,
				"auth_type": model.AuthTypePassword,
				"username":  "jump1",
				"secret":    "pass1",
			},
			{
				"name":      "Jump-2",
				"host":      jump2Host,
				"port":      jump2Port,
				"auth_type": model.AuthTypePassword,
				"username":  "jump2",
				"secret":    "pass2",
			},
		},
	})
	require.Equal(t, http.StatusCreated, code, string(gwData))
	var sshGW model.SSHGateway
	require.NoError(t, json.Unmarshal(gwData, &sshGW))
	require.NotEmpty(t, sshGW.ID)

	// Test 2-hop SSH Gateway
	code, testGWData := env.doJSON(t, http.MethodPost, "/api/v1/ssh-gateways/"+sshGW.ID+"/test", adminToken, nil)
	require.Equal(t, http.StatusOK, code, string(testGWData))
	var testGWResp struct {
		OK   bool `json:"ok"`
		Hops []struct {
			Index     int    `json:"index"`
			Name      string `json:"name"`
			Success   bool   `json:"success"`
			LatencyMs int64  `json:"latency_ms"`
			Error     string `json:"error"`
		} `json:"hops"`
		Error string `json:"error"`
	}
	require.NoError(t, json.Unmarshal(testGWData, &testGWResp))
	require.True(t, testGWResp.OK, "ssh gateway test failed: %s", testGWResp.Error)
	require.Len(t, testGWResp.Hops, 2)
	assert.True(t, testGWResp.Hops[0].Success)
	assert.GreaterOrEqual(t, testGWResp.Hops[0].LatencyMs, int64(0))
	assert.True(t, testGWResp.Hops[1].Success)
	assert.GreaterOrEqual(t, testGWResp.Hops[1].LatencyMs, int64(0))

	// Create SSH asset bound to 2-hop SSH Gateway
	code, asset1Data := env.doJSON(t, http.MethodPost, "/api/v1/assets", adminToken, map[string]any{
		"name":           "MultiHop-Target",
		"protocol":       model.ProtocolSSH,
		"host":           targetHost,
		"port":           targetPort,
		"username":       "targetuser",
		"auth_type":      model.AuthTypePassword,
		"secret":         "targetpass",
		"gateway_type":   model.GatewayTypeSSH,
		"ssh_gateway_id": sshGW.ID,
	})
	require.Equal(t, http.StatusCreated, code, string(asset1Data))
	var multiHopAsset model.Asset
	require.NoError(t, json.Unmarshal(asset1Data, &multiHopAsset))

	// Connect via WebSocket, run `whoami`, verify `testuser`
	ctx1, cancel1 := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel1()
	ws1, _ := dialSSHWS(t, ctx1, env.wsURL("/api/v1/ws/ssh/"+multiHopAsset.ID+"?token="+adminToken))
	_ = readSSHOutputUntil(t, ctx1, ws1, "$ ")
	sendSSHInput(t, ctx1, ws1, "whoami\r")
	out1 := readSSHOutputUntil(t, ctx1, ws1, "testuser")
	assert.Contains(t, out1, "testuser")
	sendSSHInput(t, ctx1, ws1, "exit\r")
	_ = ws1.Close(websocket.StatusNormalClosure, "done")

	// --- Part B: Reverse Security Gateway ---
	code, secGWData := env.doJSON(t, http.MethodPost, "/api/v1/security-gateways", adminToken, map[string]any{
		"name":        "VPC-Reverse-Gateway",
		"description": "Private VPC agent",
	})
	require.Equal(t, http.StatusCreated, code, string(secGWData))
	var secGW model.SecurityGateway
	require.NoError(t, json.Unmarshal(secGWData, &secGW))
	require.NotEmpty(t, secGW.ID)
	require.NotEmpty(t, secGW.Token)

	// Connect real tunnel.MuxSession agent
	_, stopAgent := env.connectReverseAgent(t, secGW.ID, secGW.Token)
	defer stopAgent()

	// Verify gateway shows online in GET /api/v1/security-gateways
	require.Eventually(t, func() bool {
		c, b := env.doJSON(t, http.MethodGet, "/api/v1/security-gateways", adminToken, nil)
		if c != http.StatusOK {
			return false
		}
		var gws []model.SecurityGateway
		if err := json.Unmarshal(b, &gws); err != nil {
			return false
		}
		for _, g := range gws {
			if g.ID == secGW.ID && g.Status == "online" {
				return true
			}
		}
		return false
	}, 5*time.Second, 50*time.Millisecond, "security gateway did not come online")

	// Create SSH asset bound to Security Gateway
	code, asset2Data := env.doJSON(t, http.MethodPost, "/api/v1/assets", adminToken, map[string]any{
		"name":                "ReverseGW-Target",
		"protocol":            model.ProtocolSSH,
		"host":                targetHost,
		"port":                targetPort,
		"username":            "targetuser",
		"auth_type":           model.AuthTypePassword,
		"secret":              "targetpass",
		"gateway_type":        model.GatewayTypeSecurity,
		"security_gateway_id": secGW.ID,
	})
	require.Equal(t, http.StatusCreated, code, string(asset2Data))
	var secGWAsset model.Asset
	require.NoError(t, json.Unmarshal(asset2Data, &secGWAsset))

	// Connect via WebSocket, run `echo via_reverse_gw`, verify output
	ctx2, cancel2 := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel2()
	ws2, _ := dialSSHWS(t, ctx2, env.wsURL("/api/v1/ws/ssh/"+secGWAsset.ID+"?token="+adminToken))
	_ = readSSHOutputUntil(t, ctx2, ws2, "$ ")
	sendSSHInput(t, ctx2, ws2, "echo via_reverse_gw\r")
	out2 := readSSHOutputUntil(t, ctx2, ws2, "via_reverse_gw")
	assert.Contains(t, out2, "via_reverse_gw")
	sendSSHInput(t, ctx2, ws2, "exit\r")
	_ = ws2.Close(websocket.StatusNormalClosure, "done")
}

func TestE2E_VNC_And_RDP_Over_SecurityGateway(t *testing.T) {
	vncHost, vncPort, stopVNC := startMockVNCServer(t)
	defer stopVNC()
	rdpHost, rdpPort, rdpAccepted, stopRDP := startMockRDPTarget(t)
	defer stopRDP()
	guacdAddr, lastGuacdTarget, stopGuacd := startMockGuacdServer(t)
	defer stopGuacd()

	env := newE2EEnv(t, guacdAddr)
	adminToken, _ := env.login(t, "admin", "admin123")

	// Create and connect Security Gateway
	code, secGWData := env.doJSON(t, http.MethodPost, "/api/v1/security-gateways", adminToken, map[string]any{
		"name":        "Desktop-VPC-Gateway",
		"description": "Gateway for VNC & RDP",
	})
	require.Equal(t, http.StatusCreated, code, string(secGWData))
	var secGW model.SecurityGateway
	require.NoError(t, json.Unmarshal(secGWData, &secGW))

	_, stopAgent := env.connectReverseAgent(t, secGW.ID, secGW.Token)
	defer stopAgent()

	require.Eventually(t, func() bool {
		c, b := env.doJSON(t, http.MethodGet, "/api/v1/security-gateways", adminToken, nil)
		if c != http.StatusOK {
			return false
		}
		var gws []model.SecurityGateway
		if err := json.Unmarshal(b, &gws); err != nil {
			return false
		}
		for _, g := range gws {
			if g.ID == secGW.ID && g.Status == "online" {
				return true
			}
		}
		return false
	}, 5*time.Second, 50*time.Millisecond)

	// --- Part A: VNC over Security Gateway ---
	code, vncAssetData := env.doJSON(t, http.MethodPost, "/api/v1/assets", adminToken, map[string]any{
		"name":                "Internal-VNC-Desktop",
		"protocol":            model.ProtocolVNC,
		"host":                vncHost,
		"port":                vncPort,
		"gateway_type":        model.GatewayTypeSecurity,
		"security_gateway_id": secGW.ID,
	})
	require.Equal(t, http.StatusCreated, code, string(vncAssetData))
	var vncAsset model.Asset
	require.NoError(t, json.Unmarshal(vncAssetData, &vncAsset))

	vncCtx, vncCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer vncCancel()
	vncWS, _, err := websocket.Dial(vncCtx, env.wsURL("/api/v1/ws/vnc/"+vncAsset.ID+"?token="+adminToken), &websocket.DialOptions{
		Subprotocols: []string{"binary"},
	})
	require.NoError(t, err)

	rd := &wsBinaryReader{ctx: vncCtx, conn: vncWS}

	// RFB 3.8 Handshake
	srvVer := make([]byte, 12)
	_, err = io.ReadFull(rd, srvVer)
	require.NoError(t, err)
	assert.Equal(t, "RFB 003.008\n", string(srvVer))

	require.NoError(t, vncWS.Write(vncCtx, websocket.MessageBinary, []byte("RFB 003.008\n")))

	secTypes := make([]byte, 2)
	_, err = io.ReadFull(rd, secTypes)
	require.NoError(t, err)
	assert.Equal(t, []byte{1, 1}, secTypes)

	require.NoError(t, vncWS.Write(vncCtx, websocket.MessageBinary, []byte{1}))

	secRes := make([]byte, 4)
	_, err = io.ReadFull(rd, secRes)
	require.NoError(t, err)
	assert.Equal(t, []byte{0, 0, 0, 0}, secRes)

	// ClientInit (shared=1)
	require.NoError(t, vncWS.Write(vncCtx, websocket.MessageBinary, []byte{1}))

	// ServerInit: 2 (w) + 2 (h) + 16 (pixel format) + 4 (nameLen) + name
	initHeader := make([]byte, 24)
	_, err = io.ReadFull(rd, initHeader)
	require.NoError(t, err)
	fbWidth := binary.BigEndian.Uint16(initHeader[0:2])
	fbHeight := binary.BigEndian.Uint16(initHeader[2:4])
	nameLen := binary.BigEndian.Uint32(initHeader[20:24])
	assert.Equal(t, uint16(64), fbWidth)
	assert.Equal(t, uint16(64), fbHeight)
	require.Equal(t, uint32(len("MockVNC")), nameLen)

	nameBuf := make([]byte, nameLen)
	_, err = io.ReadFull(rd, nameBuf)
	require.NoError(t, err)
	assert.Equal(t, "MockVNC", string(nameBuf))

	_ = vncWS.Close(websocket.StatusNormalClosure, "vnc test done")

	// Verify VNC session appears in /api/v1/sessions
	require.Eventually(t, func() bool {
		c, b := env.doJSON(t, http.MethodGet, "/api/v1/sessions?protocol=vnc", adminToken, nil)
		if c != http.StatusOK {
			return false
		}
		var list []model.Session
		if err := json.Unmarshal(b, &list); err != nil {
			return false
		}
		for _, s := range list {
			if s.AssetID == vncAsset.ID && s.Status == model.SessionStatusClosed {
				return true
			}
		}
		return false
	}, 5*time.Second, 50*time.Millisecond, "VNC session did not finish cleanly")

	// --- Part B: RDP over Security Gateway via Mock guacd ---
	code, rdpAssetData := env.doJSON(t, http.MethodPost, "/api/v1/assets", adminToken, map[string]any{
		"name":                "Internal-Win-RDP",
		"protocol":            model.ProtocolRDP,
		"host":                rdpHost,
		"port":                rdpPort,
		"username":            "Administrator",
		"auth_type":           model.AuthTypePassword,
		"secret":              "WinPass!23",
		"gateway_type":        model.GatewayTypeSecurity,
		"security_gateway_id": secGW.ID,
		"extra_config": map[string]any{
			"domain":          "CORP",
			"width":           1280,
			"height":          800,
			"color_depth":     32,
			"console_session": true,
		},
	})
	require.Equal(t, http.StatusCreated, code, string(rdpAssetData))
	var rdpAsset model.Asset
	require.NoError(t, json.Unmarshal(rdpAssetData, &rdpAsset))

	rdpCtx, rdpCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer rdpCancel()
	rdpWS, _, err := websocket.Dial(rdpCtx, env.wsURL("/api/v1/ws/rdp/"+rdpAsset.ID+"?token="+adminToken), &websocket.DialOptions{
		Subprotocols: []string{"guacamole"},
	})
	require.NoError(t, err)

	var gotReady, gotSize, gotSync bool
	for !(gotReady && gotSize && gotSync) {
		_, payload, rerr := rdpWS.Read(rdpCtx)
		require.NoError(t, rerr)
		inst := string(payload)
		if strings.HasPrefix(inst, "5.error,") {
			t.Fatalf("rdp ws received guacamole error: %s", inst)
		}
		if inst == "5.ready,4.test;" {
			gotReady = true
		}
		if inst == "4.size,1.0,3.800,3.600;" {
			gotSize = true
		}
		if inst == "4.sync,4.1000;" {
			gotSync = true
		}
	}
	assert.True(t, gotReady)
	assert.True(t, gotSize)
	assert.True(t, gotSync)

	// Send client sync and close cleanly
	require.NoError(t, rdpWS.Write(rdpCtx, websocket.MessageText, []byte("4.sync,4.1000;")))
	_ = rdpWS.Close(websocket.StatusNormalClosure, "rdp test done")

	// Verify guacd connected via the local ephemeral forwarder and reached the RDP target through the Security Gateway
	assert.True(t, strings.HasPrefix(lastGuacdTarget(), "127.0.0.1:"), "expected guacd to connect via local forwarder, got %q", lastGuacdTarget())
	assert.GreaterOrEqual(t, rdpAccepted.Load(), int32(1), "expected RDP target behind Security Gateway to receive connection")

	// Wait for RDP session to finish and fetch its .guac recording
	var rdpSessionID string
	require.Eventually(t, func() bool {
		c, b := env.doJSON(t, http.MethodGet, "/api/v1/sessions?protocol=rdp", adminToken, nil)
		if c != http.StatusOK {
			return false
		}
		var list []model.Session
		if err := json.Unmarshal(b, &list); err != nil {
			return false
		}
		for _, s := range list {
			if s.AssetID == rdpAsset.ID && s.Status == model.SessionStatusClosed {
				rdpSessionID = s.ID
				return true
			}
		}
		return false
	}, 5*time.Second, 50*time.Millisecond, "RDP session did not finish cleanly")

	code, _, guacRec := env.doRaw(t, http.MethodGet, "/api/v1/sessions/"+rdpSessionID+"/recording", adminToken)
	require.Equal(t, http.StatusOK, code, string(guacRec))
	guacStr := string(guacRec)
	assert.Contains(t, guacStr, "5.ready,4.test;")
	assert.Contains(t, guacStr, "4.size,1.0,3.800,3.600;")
	assert.Contains(t, guacStr, "4.sync,4.1000;")

	// Verify .rdp file download
	code, rdpHeaders, rdpFile := env.doRaw(t, http.MethodGet, "/api/v1/assets/"+rdpAsset.ID+"/rdp-file", adminToken)
	require.Equal(t, http.StatusOK, code)
	assert.Contains(t, rdpHeaders.Get("Content-Disposition"), ".rdp")
	assert.Contains(t, string(rdpFile), fmt.Sprintf("full address:s:%s:%d", rdpHost, rdpPort))
	assert.Contains(t, string(rdpFile), "username:s:CORP\\Administrator")
}

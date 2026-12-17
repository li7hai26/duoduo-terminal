package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"duoduo-terminal/internal/tunnel"

	"github.com/coder/websocket"
)

const agentVersion = "1.0.0"

func main() {
	defaultServer := os.Getenv("DUODUO_SERVER")
	defaultToken := os.Getenv("DUODUO_TOKEN")

	serverFlag := flag.String("server", defaultServer, "duoduo-server URL (e.g. http://127.0.0.1:8088 or ws://127.0.0.1:8088) [env: DUODUO_SERVER]")
	tokenFlag := flag.String("token", defaultToken, "security gateway authentication token [env: DUODUO_TOKEN]")
	dialTimeout := flag.Duration("dial-timeout", 15*time.Second, "timeout when dialing internal target services")
	flag.Parse()

	serverURL := strings.TrimSpace(*serverFlag)
	token := strings.TrimSpace(*tokenFlag)

	if serverURL == "" {
		fmt.Fprintln(os.Stderr, "error: --server or DUODUO_SERVER is required")
		flag.Usage()
		os.Exit(1)
	}
	if token == "" {
		fmt.Fprintln(os.Stderr, "error: --token or DUODUO_TOKEN is required")
		flag.Usage()
		os.Exit(1)
	}

	wsURL, err := normalizeWSURL(serverURL)
	if err != nil {
		log.Fatalf("invalid server URL %q: %v", serverURL, err)
	}

	hostname, _ := os.Hostname()
	meta := tunnel.AgentMeta{
		Version:  agentVersion,
		Hostname: hostname,
		OS:       runtime.GOOS,
		Arch:     runtime.GOARCH,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	log.Printf("duoduo-agent v%s starting (host=%s %s/%s, server=%s)",
		meta.Version, meta.Hostname, meta.OS, meta.Arch, wsURL)

	backoff := time.Second
	const maxBackoff = 30 * time.Second

	for {
		if ctx.Err() != nil {
			log.Println("duoduo-agent shutting down")
			return
		}

		connectedAt := time.Now()
		err := runOnce(ctx, wsURL, token, meta, *dialTimeout)
		if ctx.Err() != nil {
			log.Println("duoduo-agent stopped cleanly")
			return
		}

		// Reset backoff if the session stayed connected for at least 10 seconds.
		if time.Since(connectedAt) >= 10*time.Second {
			backoff = time.Second
		}

		log.Printf("connection ended: %v; reconnecting in %s...", err, backoff)

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			log.Println("duoduo-agent stopped cleanly")
			return
		case <-timer.C:
		}

		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

func runOnce(ctx context.Context, wsURL, token string, meta tunnel.AgentMeta, dialTimeout time.Duration) error {
	dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	wsConn, _, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{
			"X-Gateway-Token": []string{token},
		},
	})
	cancel()
	if err != nil {
		return fmt.Errorf("websocket dial: %w", err)
	}

	dialer := &net.Dialer{Timeout: dialTimeout}
	session := tunnel.NewMuxSession(ctx, wsConn, func(streamID uint32, network, addr string) (net.Conn, error) {
		dctx, dcancel := context.WithTimeout(ctx, dialTimeout)
		defer dcancel()
		if network == "" {
			network = "tcp"
		}
		log.Printf("[stream %d] dialing %s://%s", streamID, network, addr)
		conn, err := dialer.DialContext(dctx, network, addr)
		if err != nil {
			log.Printf("[stream %d] dial %s://%s failed: %v", streamID, network, addr, err)
			return nil, err
		}
		return conn, nil
	})
	defer session.Close()

	if err := session.SendMeta(meta); err != nil {
		return fmt.Errorf("send agent metadata: %w", err)
	}

	log.Printf("connected to %s", wsURL)

	select {
	case <-session.Done():
		return fmt.Errorf("server closed connection")
	case <-ctx.Done():
		_ = session.Close()
		return ctx.Err()
	}
}

func normalizeWSURL(raw string) (string, error) {
	if !strings.Contains(raw, "://") {
		raw = "ws://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	case "ws", "wss":
	default:
		return "", fmt.Errorf("unsupported scheme %q", u.Scheme)
	}

	const endpoint = "/api/v1/agent/connect"
	if !strings.HasSuffix(u.Path, endpoint) {
		u.Path = strings.TrimRight(u.Path, "/") + endpoint
	}
	return u.String(), nil
}

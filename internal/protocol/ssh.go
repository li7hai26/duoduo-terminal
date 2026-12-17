package protocol

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"
	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"duoduo-terminal/internal/audit"
	"duoduo-terminal/internal/config"
	"duoduo-terminal/internal/crypto"
	"duoduo-terminal/internal/gateway"
	"duoduo-terminal/internal/model"
	"duoduo-terminal/internal/store"
)

// HandlerDeps holds shared dependencies for all protocol proxy handlers.
type HandlerDeps struct {
	Config   *config.Config
	Store    *store.Store
	Cipher   *crypto.Cipher
	Router   *gateway.Router
	Sessions *audit.SessionManager
}

type sshClientMessage struct {
	Type string `json:"type"`
	Data string `json:"data,omitempty"`
	Cols int    `json:"cols,omitempty"`
	Rows int    `json:"rows,omitempty"`
}

type sshServerMessage struct {
	Type      string `json:"type"`
	SessionID string `json:"session_id,omitempty"`
	Status    string `json:"status,omitempty"`
	Gateway   string `json:"gateway,omitempty"`
	Data      string `json:"data,omitempty"`
	Message   string `json:"message,omitempty"`
}

type wsSafeWriter struct {
	mu   sync.Mutex
	conn *websocket.Conn
}

func (w *wsSafeWriter) writeJSON(ctx context.Context, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	writeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return w.conn.Write(writeCtx, websocket.MessageText, b)
}

func parseIntParam(r *http.Request, key string, def, minVal, maxVal int) int {
	raw := r.URL.Query().Get(key)
	if raw == "" {
		return def
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	if v < minVal {
		return minVal
	}
	if v > maxVal {
		return maxVal
	}
	return v
}

// HandleSSHWebSocket upgrades the HTTP connection to a WebSocket and bridges
// an interactive SSH PTY session over the configured gateway route, with full
// Asciinema v2 recording and command extraction.
func HandleSSHWebSocket(
	w http.ResponseWriter,
	r *http.Request,
	deps *HandlerDeps,
	asset *model.Asset,
	userID, username, clientIP string,
) {
	wsConn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true,
	})
	if err != nil {
		return
	}
	wsConn.SetReadLimit(1 << 20) // 1 MiB
	defer wsConn.Close(websocket.StatusNormalClosure, "session closed")

	cols := parseIntParam(r, "cols", 120, 20, 500)
	rows := parseIntParam(r, "rows", 36, 5, 200)

	sessionID := uuid.NewString()
	port := asset.Port
	if port <= 0 {
		port = 22
	}
	targetAddr := fmt.Sprintf("%s:%d", asset.Host, port)
	recPath := filepath.Join(deps.Config.RecordDir, sessionID+".cast")

	sess := &model.Session{
		ID:              sessionID,
		AssetID:         asset.ID,
		AssetName:       asset.Name,
		AssetAddr:       targetAddr,
		Protocol:        model.ProtocolSSH,
		UserID:          userID,
		Username:        username,
		ClientIP:        clientIP,
		GatewayType:     asset.GatewayType,
		Status:          model.SessionStatusActive,
		StartedAt:       time.Now(),
		RecordingPath:   recPath,
		RecordingFormat: "cast",
	}
	_ = deps.Store.CreateSession(sess)

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	var kicked atomic.Bool
	var bytesIn atomic.Int64
	var bytesOut atomic.Int64

	kickCancel := func() {
		kicked.Store(true)
		cancel()
	}

	deps.Sessions.Register(&audit.ActiveSession{
		SessionID: sessionID,
		AssetID:   asset.ID,
		AssetName: asset.Name,
		Protocol:  model.ProtocolSSH,
		Username:  username,
		StartedAt: sess.StartedAt,
		Cancel:    kickCancel,
	})
	defer deps.Sessions.Unregister(sessionID)

	finalStatus := model.SessionStatusClosed
	finalErr := ""
	defer func() {
		if kicked.Load() {
			finalStatus = model.SessionStatusKicked
			if finalErr == "" {
				finalErr = "session terminated by administrator"
			}
		}
		_ = deps.Store.FinishSession(sessionID, finalStatus, finalErr, bytesIn.Load(), bytesOut.Load())
	}()

	writer := &wsSafeWriter{conn: wsConn}
	sendErr := func(msg string) {
		_ = writer.writeJSON(context.Background(), sshServerMessage{
			Type:    "error",
			Message: msg,
		})
	}

	_ = writer.writeJSON(ctx, sshServerMessage{
		Type:      "status",
		SessionID: sessionID,
		Status:    "connecting",
	})

	// 1. Dial target via unified gateway router
	dialCtx, dialCancel := context.WithTimeout(ctx, 25*time.Second)
	rawConn, cleanup, gwName, err := deps.Router.Dial(dialCtx, asset, deps.Store)
	dialCancel()
	if err != nil {
		finalStatus = model.SessionStatusFailed
		finalErr = fmt.Sprintf("dial failed: %v", err)
		sendErr(finalErr)
		return
	}
	defer func() {
		if cleanup != nil {
			cleanup()
		}
	}()

	if gwName != "" {
		sess.GatewayName = gwName
		_ = deps.Store.UpdateSession(sess)
	}

	// 2. Resolve SSH authentication
	sshUser, authType, secret, passphrase, err := deps.Router.ResolveAssetAuth(asset, deps.Store)
	if err != nil {
		finalStatus = model.SessionStatusFailed
		finalErr = fmt.Sprintf("resolve auth failed: %v", err)
		sendErr(finalErr)
		return
	}
	sshCfg, err := gateway.BuildSSHClientConfig(sshUser, authType, secret, passphrase, 15*time.Second)
	if err != nil {
		finalStatus = model.SessionStatusFailed
		finalErr = fmt.Sprintf("ssh config failed: %v", err)
		sendErr(finalErr)
		return
	}

	sshConn, chans, reqs, err := ssh.NewClientConn(rawConn, targetAddr, sshCfg)
	if err != nil {
		finalStatus = model.SessionStatusFailed
		finalErr = fmt.Sprintf("ssh handshake failed: %v", err)
		sendErr(finalErr)
		return
	}
	sshClient := ssh.NewClient(sshConn, chans, reqs)
	defer sshClient.Close()

	// Ensure cancellation closes the underlying SSH connection immediately (e.g. on Kick)
	go func() {
		<-ctx.Done()
		_ = sshClient.Close()
		_ = rawConn.Close()
	}()

	sshSess, err := sshClient.NewSession()
	if err != nil {
		finalStatus = model.SessionStatusFailed
		finalErr = fmt.Sprintf("open ssh session failed: %v", err)
		sendErr(finalErr)
		return
	}
	defer sshSess.Close()

	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
	if err := sshSess.RequestPty("xterm-256color", rows, cols, modes); err != nil {
		finalStatus = model.SessionStatusFailed
		finalErr = fmt.Sprintf("request pty failed: %v", err)
		sendErr(finalErr)
		return
	}

	stdin, err := sshSess.StdinPipe()
	if err != nil {
		finalStatus = model.SessionStatusFailed
		finalErr = fmt.Sprintf("stdin pipe failed: %v", err)
		sendErr(finalErr)
		return
	}
	stdout, err := sshSess.StdoutPipe()
	if err != nil {
		finalStatus = model.SessionStatusFailed
		finalErr = fmt.Sprintf("stdout pipe failed: %v", err)
		sendErr(finalErr)
		return
	}
	stderr, err := sshSess.StderrPipe()
	if err != nil {
		finalStatus = model.SessionStatusFailed
		finalErr = fmt.Sprintf("stderr pipe failed: %v", err)
		sendErr(finalErr)
		return
	}

	if err := sshSess.Shell(); err != nil {
		finalStatus = model.SessionStatusFailed
		finalErr = fmt.Sprintf("start shell failed: %v", err)
		sendErr(finalErr)
		return
	}

	// 3. Initialize session recorder and command extractor
	recorder, recErr := audit.NewCastRecorder(recPath, cols, rows, fmt.Sprintf("%s (%s)", asset.Name, targetAddr))
	if recErr == nil && recorder != nil {
		defer recorder.Close()
	}

	cmdExtractor := audit.NewCommandExtractor(func(cmd string) {
		_ = deps.Store.CreateAuditCommand(&model.AuditCommand{
			ID:         uuid.NewString(),
			SessionID:  sessionID,
			AssetID:    asset.ID,
			AssetName:  asset.Name,
			UserID:     userID,
			Username:   username,
			Command:    cmd,
			ExecutedAt: time.Now(),
		})
	})

	_ = writer.writeJSON(ctx, sshServerMessage{
		Type:      "status",
		SessionID: sessionID,
		Status:    "connected",
		Gateway:   gwName,
	})

	// 4. Stream PTY stdout & stderr -> WebSocket + CastRecorder
	var outWg sync.WaitGroup
	streamOutput := func(rd io.Reader) {
		defer outWg.Done()
		buf := make([]byte, 16*1024)
		var pending []byte
		for {
			n, rerr := rd.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				bytesOut.Add(int64(n))
				if recorder != nil {
					recorder.WriteOutput(chunk)
				}

				data := append(pending, chunk...)
				pending = nil

				// Hold back trailing incomplete multi-byte UTF-8 rune (at most 3 bytes)
				validEnd := len(data)
				for i := 1; i <= 3 && i <= len(data); i++ {
					if utf8.RuneStart(data[len(data)-i]) {
						r, _ := utf8.DecodeRune(data[len(data)-i:])
						if r == utf8.RuneError && !utf8.FullRune(data[len(data)-i:]) {
							validEnd = len(data) - i
							pending = append([]byte(nil), data[validEnd:]...)
						}
						break
					}
				}

				if validEnd > 0 {
					if werr := writer.writeJSON(ctx, sshServerMessage{
						Type: "output",
						Data: string(data[:validEnd]),
					}); werr != nil {
						cancel()
						return
					}
				}
			}
			if rerr != nil {
				if len(pending) > 0 {
					_ = writer.writeJSON(ctx, sshServerMessage{
						Type: "output",
						Data: string(pending),
					})
				}
				return
			}
		}
	}

	outWg.Add(2)
	go streamOutput(stdout)
	go streamOutput(stderr)

	go func() {
		_ = sshSess.Wait()
		cancel()
	}()

	// 5. Read WebSocket frames -> SSH stdin / resize / ping
	for {
		msgType, payload, rerr := wsConn.Read(ctx)
		if rerr != nil {
			break
		}
		if msgType == websocket.MessageBinary {
			if len(payload) > 0 {
				bytesIn.Add(int64(len(payload)))
				cmdExtractor.Feed(payload)
				if _, werr := stdin.Write(payload); werr != nil {
					break
				}
			}
			continue
		}

		var msg sshClientMessage
		if err := json.Unmarshal(payload, &msg); err != nil {
			// Fallback: treat raw text as terminal input
			if len(payload) > 0 {
				bytesIn.Add(int64(len(payload)))
				cmdExtractor.Feed(payload)
				if _, werr := stdin.Write(payload); werr != nil {
					break
				}
			}
			continue
		}

		switch msg.Type {
		case "input":
			if len(msg.Data) > 0 {
				b := []byte(msg.Data)
				bytesIn.Add(int64(len(b)))
				cmdExtractor.Feed(b)
				if _, werr := stdin.Write(b); werr != nil {
					cancel()
					break
				}
			}
		case "resize":
			if msg.Cols > 0 && msg.Rows > 0 {
				_ = sshSess.WindowChange(msg.Rows, msg.Cols)
				if recorder != nil {
					recorder.Resize(msg.Cols, msg.Rows)
				}
			}
		case "ping":
			_ = writer.writeJSON(ctx, sshServerMessage{Type: "pong"})
		}
	}

	cancel()
	_ = stdin.Close()
	outWg.Wait()
}

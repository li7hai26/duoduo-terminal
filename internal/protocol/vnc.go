package protocol

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"

	"duoduo-terminal/internal/audit"
	"duoduo-terminal/internal/model"
)

// HandleVNCWebSocket upgrades the HTTP connection to a binary WebSocket and
// proxies raw RFB (VNC) traffic to the target asset over the configured gateway route.
func HandleVNCWebSocket(
	w http.ResponseWriter,
	r *http.Request,
	deps *HandlerDeps,
	asset *model.Asset,
	userID, username, clientIP string,
) {
	wsConn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		Subprotocols:       []string{"binary"},
		InsecureSkipVerify: true,
	})
	if err != nil {
		return
	}
	wsConn.SetReadLimit(16 << 20) // 16 MiB for large framebuffer updates
	defer wsConn.Close(websocket.StatusNormalClosure, "vnc session closed")

	sessionID := uuid.NewString()
	port := asset.Port
	if port <= 0 {
		port = 5900
	}
	targetAddr := fmt.Sprintf("%s:%d", asset.Host, port)

	sess := &model.Session{
		ID:              sessionID,
		AssetID:         asset.ID,
		AssetName:       asset.Name,
		AssetAddr:       targetAddr,
		Protocol:        model.ProtocolVNC,
		UserID:          userID,
		Username:        username,
		ClientIP:        clientIP,
		GatewayType:     asset.GatewayType,
		Status:          model.SessionStatusActive,
		StartedAt:       time.Now(),
		RecordingFormat: "rfb",
	}
	_ = deps.Store.CreateSession(sess)

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	var kicked atomic.Bool
	var bytesIn atomic.Int64
	var bytesOut atomic.Int64

	deps.Sessions.Register(&audit.ActiveSession{
		SessionID: sessionID,
		AssetID:   asset.ID,
		AssetName: asset.Name,
		Protocol:  model.ProtocolVNC,
		Username:  username,
		StartedAt: sess.StartedAt,
		Cancel: func() {
			kicked.Store(true)
			cancel()
		},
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

	dialCtx, dialCancel := context.WithTimeout(ctx, 25*time.Second)
	rawConn, cleanup, gwName, err := deps.Router.Dial(dialCtx, asset, deps.Store)
	dialCancel()
	if err != nil {
		finalStatus = model.SessionStatusFailed
		finalErr = fmt.Sprintf("vnc dial failed: %v", err)
		_ = wsConn.Close(websocket.StatusInternalError, finalErr)
		return
	}
	defer func() {
		_ = rawConn.Close()
		if cleanup != nil {
			cleanup()
		}
	}()

	if gwName != "" {
		sess.GatewayName = gwName
		_ = deps.Store.UpdateSession(sess)
	}

	// Close TCP connection immediately if session context is cancelled (e.g. Kick)
	go func() {
		<-ctx.Done()
		_ = rawConn.Close()
	}()

	var wg sync.WaitGroup
	wg.Add(2)

	// Target VNC TCP -> Browser WebSocket (binary frames)
	go func() {
		defer wg.Done()
		defer cancel()
		buf := make([]byte, 32*1024)
		for {
			n, rerr := rawConn.Read(buf)
			if n > 0 {
				bytesOut.Add(int64(n))
				writeCtx, wCancel := context.WithTimeout(ctx, 15*time.Second)
				werr := wsConn.Write(writeCtx, websocket.MessageBinary, buf[:n])
				wCancel()
				if werr != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	// Browser WebSocket -> Target VNC TCP
	go func() {
		defer wg.Done()
		defer cancel()
		for {
			_, data, rerr := wsConn.Read(ctx)
			if rerr != nil {
				return
			}
			if len(data) > 0 {
				bytesIn.Add(int64(len(data)))
				if _, werr := rawConn.Write(data); werr != nil {
					return
				}
			}
		}
	}()

	wg.Wait()
}

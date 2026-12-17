package protocol

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"
	"github.com/google/uuid"

	"duoduo-terminal/internal/audit"
	"duoduo-terminal/internal/model"
)

// encodeGuacInstruction formats elements into the Guacamole wire protocol:
//
//	<rune_len>.<elem>,<rune_len>.<elem>;
func encodeGuacInstruction(elements ...string) string {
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

// readGuacInstruction reads a single complete Guacamole instruction from br,
// returning both the exact raw instruction string and its parsed elements.
func readGuacInstruction(br *bufio.Reader) (string, []string, error) {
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
			return "", nil, fmt.Errorf("unexpected guacamole delimiter: %q", delim)
		}
	}
}

// HandleRDPWebSocket bridges a browser Guacamole client over WebSocket to `guacd`.
// When the asset is behind an SSH Gateway or Reverse Security Gateway, it spins up
// an ephemeral localhost TCP forwarder routed through `deps.Router.Dial` so `guacd`
// can transparently reach private/NAT RDP targets.
func HandleRDPWebSocket(
	w http.ResponseWriter,
	r *http.Request,
	deps *HandlerDeps,
	asset *model.Asset,
	userID, username, clientIP string,
) {
	wsConn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		Subprotocols:       []string{"guacamole"},
		InsecureSkipVerify: true,
	})
	if err != nil {
		return
	}
	wsConn.SetReadLimit(16 << 20)
	defer wsConn.Close(websocket.StatusNormalClosure, "rdp session closed")

	sessionID := uuid.NewString()
	port := asset.Port
	if port <= 0 {
		port = 3389
	}
	targetAddr := fmt.Sprintf("%s:%d", asset.Host, port)
	recPath := filepath.Join(deps.Config.RecordDir, sessionID+".guac")

	sess := &model.Session{
		ID:              sessionID,
		AssetID:         asset.ID,
		AssetName:       asset.Name,
		AssetAddr:       targetAddr,
		Protocol:        model.ProtocolRDP,
		UserID:          userID,
		Username:        username,
		ClientIP:        clientIP,
		GatewayType:     asset.GatewayType,
		Status:          model.SessionStatusActive,
		StartedAt:       time.Now(),
		RecordingPath:   recPath,
		RecordingFormat: "guac",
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
		Protocol:  model.ProtocolRDP,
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

	sendGuacErr := func(msg, code string) {
		inst := encodeGuacInstruction("error", msg, code)
		wCtx, wCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer wCancel()
		_ = wsConn.Write(wCtx, websocket.MessageText, []byte(inst))
	}

	extra := asset.ParseExtraConfig()
	defWidth := extra.Width
	if defWidth <= 0 {
		defWidth = 1280
	}
	defHeight := extra.Height
	if defHeight <= 0 {
		defHeight = 800
	}
	width := parseIntParam(r, "width", defWidth, 320, 4096)
	height := parseIntParam(r, "height", defHeight, 240, 2160)
	dpi := parseIntParam(r, "dpi", 96, 72, 300)

	rdpUser, _, rdpPass, _, err := deps.Router.ResolveAssetAuth(asset, deps.Store)
	if err != nil {
		finalStatus = model.SessionStatusFailed
		finalErr = fmt.Sprintf("resolve rdp auth failed: %v", err)
		sendGuacErr(finalErr, "519")
		return
	}

	// Smart Gateway Tunneling: if asset uses SSH Gateway or Security Gateway,
	// bridge guacd -> ephemeral local TCP listener -> deps.Router.Dial -> RDP target.
	connectHost := asset.Host
	connectPort := port
	var localListener net.Listener
	if asset.GatewayType != "" && asset.GatewayType != model.GatewayTypeDirect {
		ln, lerr := net.Listen("tcp", "127.0.0.1:0")
		if lerr != nil {
			finalStatus = model.SessionStatusFailed
			finalErr = fmt.Sprintf("local rdp tunnel listen failed: %v", lerr)
			sendGuacErr(finalErr, "519")
			return
		}
		localListener = ln
		defer localListener.Close()

		tcpAddr := ln.Addr().(*net.TCPAddr)
		connectHost = "127.0.0.1"
		connectPort = tcpAddr.Port

		go func() {
			for {
				localConn, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				go func(lc net.Conn) {
					defer lc.Close()
					dCtx, dCancel := context.WithTimeout(ctx, 25*time.Second)
					remoteConn, cleanup, gwName, derr := deps.Router.Dial(dCtx, asset, deps.Store)
					dCancel()
					if derr != nil {
						return
					}
					defer func() {
						_ = remoteConn.Close()
						if cleanup != nil {
							cleanup()
						}
					}()
					if gwName != "" {
						sess.GatewayName = gwName
						_ = deps.Store.UpdateSession(sess)
					}

					var bridgeWg sync.WaitGroup
					bridgeWg.Add(2)
					go func() {
						defer bridgeWg.Done()
						_, _ = io.Copy(remoteConn, lc)
						_ = remoteConn.Close()
					}()
					go func() {
						defer bridgeWg.Done()
						_, _ = io.Copy(lc, remoteConn)
						_ = lc.Close()
					}()
					bridgeWg.Wait()
				}(localConn)
			}
		}()
	}

	guacdAddr := deps.Config.GuacdAddr
	if guacdAddr == "" {
		guacdAddr = "127.0.0.1:4822"
	}

	guacdConn, err := net.DialTimeout("tcp", guacdAddr, 5*time.Second)
	if err != nil {
		finalStatus = model.SessionStatusFailed
		finalErr = fmt.Sprintf("guacd unavailable at %s: %v", guacdAddr, err)
		sendGuacErr("guacd unavailable (start guacd or download .rdp)", "519")
		return
	}
	defer guacdConn.Close()

	go func() {
		<-ctx.Done()
		_ = guacdConn.Close()
		if localListener != nil {
			_ = localListener.Close()
		}
	}()

	br := bufio.NewReaderSize(guacdConn, 64*1024)

	// Guacamole handshake step 1: select rdp
	if _, err := io.WriteString(guacdConn, encodeGuacInstruction("select", "rdp")); err != nil {
		finalStatus = model.SessionStatusFailed
		finalErr = fmt.Sprintf("guacd select failed: %v", err)
		sendGuacErr(finalErr, "519")
		return
	}

	// Step 2: read `args` instruction from guacd
	_ = guacdConn.SetReadDeadline(time.Now().Add(15 * time.Second))
	_, argsElems, err := readGuacInstruction(br)
	if err != nil || len(argsElems) == 0 || argsElems[0] != "args" {
		finalStatus = model.SessionStatusFailed
		if err != nil {
			finalErr = fmt.Sprintf("guacd handshake args error: %v", err)
		} else {
			finalErr = fmt.Sprintf("unexpected guacd instruction: %v", argsElems)
		}
		sendGuacErr(finalErr, "519")
		return
	}

	// Step 3: send client capabilities (size, audio, video, image)
	security := extra.Security
	if security == "" {
		security = "any"
	}
	ignoreCert := "true"
	if !extra.IgnoreCert && extra.Security != "" && extra.Security != "any" {
		ignoreCert = "false"
	}

	paramMap := map[string]string{
		"hostname":              connectHost,
		"port":                  strconv.Itoa(connectPort),
		"username":              rdpUser,
		"password":              rdpPass,
		"domain":                extra.Domain,
		"security":              security,
		"ignore-cert":           ignoreCert,
		"width":                 strconv.Itoa(width),
		"height":                strconv.Itoa(height),
		"dpi":                   strconv.Itoa(dpi),
		"resize-method":         "display-update",
		"enable-wallpaper":      "true",
		"enable-font-smoothing": "true",
		"disable-audio":         "true",
	}
	if extra.ColorDepth > 0 {
		paramMap["color-depth"] = strconv.Itoa(extra.ColorDepth)
	}
	if extra.ConsoleSession {
		paramMap["console"] = "true"
	}

	connectArgs := make([]string, 0, len(argsElems))
	connectArgs = append(connectArgs, "connect")
	for _, argName := range argsElems[1:] {
		if strings.HasPrefix(argName, "VERSION_") {
			connectArgs = append(connectArgs, argName)
			continue
		}
		connectArgs = append(connectArgs, paramMap[argName])
	}

	handshake := strings.Builder{}
	handshake.WriteString(encodeGuacInstruction("size", strconv.Itoa(width), strconv.Itoa(height), strconv.Itoa(dpi)))
	handshake.WriteString(encodeGuacInstruction("audio"))
	handshake.WriteString(encodeGuacInstruction("video"))
	handshake.WriteString(encodeGuacInstruction("image", "image/png", "image/jpeg", "image/webp"))
	handshake.WriteString(encodeGuacInstruction(connectArgs...))

	if _, err := io.WriteString(guacdConn, handshake.String()); err != nil {
		finalStatus = model.SessionStatusFailed
		finalErr = fmt.Sprintf("guacd connect write failed: %v", err)
		sendGuacErr(finalErr, "519")
		return
	}

	// Step 4: read `ready` instruction from guacd
	readyRaw, readyElems, err := readGuacInstruction(br)
	_ = guacdConn.SetReadDeadline(time.Time{})
	if err != nil {
		finalStatus = model.SessionStatusFailed
		finalErr = fmt.Sprintf("guacd ready error: %v", err)
		sendGuacErr(finalErr, "519")
		return
	}
	if len(readyElems) > 0 && readyElems[0] == "error" {
		finalStatus = model.SessionStatusFailed
		if len(readyElems) > 1 {
			finalErr = readyElems[1]
		} else {
			finalErr = "guacd returned error"
		}
		wCtx, wCancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = wsConn.Write(wCtx, websocket.MessageText, []byte(readyRaw))
		wCancel()
		return
	}
	if len(readyElems) == 0 || readyElems[0] != "ready" {
		finalStatus = model.SessionStatusFailed
		finalErr = fmt.Sprintf("expected guacd ready, got: %v", readyElems)
		sendGuacErr(finalErr, "519")
		return
	}

	recorder, recErr := audit.NewGuacRecorder(recPath)
	if recErr == nil && recorder != nil {
		defer recorder.Close()
		recorder.WriteInstruction(readyRaw)
	}

	// Forward `ready` to browser client
	if err := wsConn.Write(ctx, websocket.MessageText, []byte(readyRaw)); err != nil {
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// guacd -> Browser WebSocket + GuacRecorder
	go func() {
		defer wg.Done()
		defer cancel()
		for {
			rawInst, _, rerr := readGuacInstruction(br)
			if rerr != nil {
				if !errors.Is(rerr, io.EOF) && ctx.Err() == nil {
					finalErr = rerr.Error()
				}
				return
			}
			bytesOut.Add(int64(len(rawInst)))
			if recorder != nil {
				recorder.WriteInstruction(rawInst)
			}
			wCtx, wCancel := context.WithTimeout(ctx, 15*time.Second)
			werr := wsConn.Write(wCtx, websocket.MessageText, []byte(rawInst))
			wCancel()
			if werr != nil {
				return
			}
		}
	}()

	// Browser WebSocket -> guacd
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
				if _, werr := guacdConn.Write(data); werr != nil {
					return
				}
			}
		}
	}()

	wg.Wait()
}

// GenerateRDPFile generates standard Microsoft Remote Desktop (.rdp) file content
// so users can launch native RDP clients as an alternative to browser rendering.
func GenerateRDPFile(asset *model.Asset) string {
	extra := asset.ParseExtraConfig()
	port := asset.Port
	if port <= 0 {
		port = 3389
	}
	width := extra.Width
	if width <= 0 {
		width = 1440
	}
	height := extra.Height
	if height <= 0 {
		height = 900
	}
	bpp := extra.ColorDepth
	if bpp <= 0 {
		bpp = 32
	}
	adminSession := 0
	if extra.ConsoleSession {
		adminSession = 1
	}

	var b strings.Builder
	fmt.Fprintf(&b, "full address:s:%s:%d\r\n", asset.Host, port)
	if asset.Username != "" {
		if extra.Domain != "" {
			fmt.Fprintf(&b, "username:s:%s\\%s\r\n", extra.Domain, asset.Username)
		} else {
			fmt.Fprintf(&b, "username:s:%s\r\n", asset.Username)
		}
	}
	b.WriteString("prompt for credentials:i:1\r\n")
	fmt.Fprintf(&b, "administrative session:i:%d\r\n", adminSession)
	fmt.Fprintf(&b, "desktopwidth:i:%d\r\n", width)
	fmt.Fprintf(&b, "desktopheight:i:%d\r\n", height)
	fmt.Fprintf(&b, "session bpp:i:%d\r\n", bpp)
	b.WriteString("authentication level:i:2\r\n")
	b.WriteString("enablecredsspsupport:i:1\r\n")
	b.WriteString("redirectclipboard:i:1\r\n")
	b.WriteString("compression:i:1\r\n")
	return b.String()
}

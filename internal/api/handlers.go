package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"
	"gorm.io/gorm"

	"duoduo-terminal/internal/auth"
	"duoduo-terminal/internal/gateway"
	"duoduo-terminal/internal/model"
	"duoduo-terminal/internal/protocol"
)

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"version": "1.0.0",
		"time":    time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleAgentConnect(w http.ResponseWriter, r *http.Request) {
	s.hub.HandleAgentConnect(w, r)
}

// --- Auth ---

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.Username) == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "username and password are required")
		return
	}

	req.Username = strings.TrimSpace(req.Username)
	ip := clientIP(r)
	userAgent := r.UserAgent()
	if len(userAgent) > 250 {
		userAgent = userAgent[:250]
	}

	recordLog := func(success bool, reason string) {
		_ = s.store.CreateLoginLog(&model.LoginLog{
			ID:        uuid.NewString(),
			Username:  req.Username,
			ClientIP:  ip,
			UserAgent: userAgent,
			Success:   success,
			Reason:    reason,
			CreatedAt: time.Now(),
		})
	}

	user, err := s.store.GetUserByUsername(req.Username)
	if err != nil {
		recordLog(false, "user not found")
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	if !user.Enabled {
		recordLog(false, "account disabled")
		writeError(w, http.StatusForbidden, "account is disabled")
		return
	}
	if !auth.CheckPassword(user.PasswordHash, req.Password) {
		recordLog(false, "invalid password")
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}

	token, err := s.authSvc.GenerateToken(user)
	if err != nil {
		recordLog(false, "token generation failed")
		writeError(w, http.StatusInternalServerError, "failed to issue token")
		return
	}

	_ = s.store.UpdateUserLastLogin(user.ID)
	now := time.Now()
	user.LastLoginAt = &now
	recordLog(true, "ok")

	writeJSON(w, http.StatusOK, map[string]any{
		"token": token,
		"user":  user,
	})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	userID := auth.UserIDFromContext(r.Context())
	user, err := s.store.GetUserByID(userID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "user not found")
		return
	}
	writeJSON(w, http.StatusOK, user)
}

type changePasswordRequest struct {
	OldPassword string `json:"old_password"`
	NewPassword string `json:"new_password"`
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	var req changePasswordRequest
	if err := decodeJSON(r, &req); err != nil || req.OldPassword == "" || len(req.NewPassword) < 6 {
		writeError(w, http.StatusBadRequest, "old_password and new_password (min 6 chars) are required")
		return
	}

	userID := auth.UserIDFromContext(r.Context())
	user, err := s.store.GetUserByID(userID)
	if err != nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	if !auth.CheckPassword(user.PasswordHash, req.OldPassword) {
		writeError(w, http.StatusBadRequest, "current password is incorrect")
		return
	}

	hash, err := auth.HashPassword(req.NewPassword)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to hash password")
		return
	}
	user.PasswordHash = hash
	if err := s.store.UpdateUser(user); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update password")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": "password updated"})
}

// --- Dashboard ---

func (s *Server) handleDashboardStats(w http.ResponseWriter, r *http.Request) {
	stats, err := s.store.GetDashboardStats()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	stats.OnlineSecurityGateways = int64(s.hub.OnlineCount())
	stats.ActiveSessions = int64(s.sessions.Count())
	writeJSON(w, http.StatusOK, stats)
}

// --- Assets ---

type assetUpsertRequest struct {
	Name              string                 `json:"name"`
	Protocol          string                 `json:"protocol"`
	Host              string                 `json:"host"`
	Port              int                    `json:"port"`
	Username          string                 `json:"username"`
	AuthType          string                 `json:"auth_type"`
	Secret            string                 `json:"secret"`
	Passphrase        string                 `json:"passphrase"`
	CredentialID      string                 `json:"credential_id"`
	GatewayType       string                 `json:"gateway_type"`
	SSHGatewayID      string                 `json:"ssh_gateway_id"`
	SecurityGatewayID string                 `json:"security_gateway_id"`
	Tags              string                 `json:"tags"`
	Description       string                 `json:"description"`
	ExtraConfig       model.AssetExtraConfig `json:"extra_config"`
}

func defaultPortForProtocol(proto string) int {
	switch proto {
	case model.ProtocolVNC:
		return 5900
	case model.ProtocolRDP:
		return 3389
	default:
		return 22
	}
}

func (s *Server) handleListAssets(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	proto := strings.TrimSpace(q.Get("protocol"))
	keyword := strings.TrimSpace(q.Get("keyword"))
	assets, err := s.store.ListAssets(proto, keyword)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, assets)
}

func (s *Server) handleGetAsset(w http.ResponseWriter, r *http.Request) {
	asset, err := s.store.GetAsset(r.PathValue("id"))
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			writeError(w, http.StatusNotFound, "asset not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, asset)
}

func (s *Server) handleCreateAsset(w http.ResponseWriter, r *http.Request) {
	var req assetUpsertRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.Name) == "" || strings.TrimSpace(req.Protocol) == "" || strings.TrimSpace(req.Host) == "" {
		writeError(w, http.StatusBadRequest, "name, protocol, and host are required")
		return
	}

	proto := strings.ToLower(strings.TrimSpace(req.Protocol))
	if proto != model.ProtocolSSH && proto != model.ProtocolVNC && proto != model.ProtocolRDP {
		writeError(w, http.StatusBadRequest, "protocol must be ssh, vnc, or rdp")
		return
	}
	port := req.Port
	if port <= 0 {
		port = defaultPortForProtocol(proto)
	}
	gwType := req.GatewayType
	if gwType == "" {
		gwType = model.GatewayTypeDirect
	}
	authType := req.AuthType
	if authType == "" {
		authType = model.AuthTypePassword
	}

	secretEnc, err := s.cipher.Encrypt(req.Secret)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "encrypt secret failed")
		return
	}
	passEnc, err := s.cipher.Encrypt(req.Passphrase)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "encrypt passphrase failed")
		return
	}

	asset := &model.Asset{
		ID:                uuid.NewString(),
		Name:              strings.TrimSpace(req.Name),
		Protocol:          proto,
		Host:              strings.TrimSpace(req.Host),
		Port:              port,
		Username:          strings.TrimSpace(req.Username),
		AuthType:          authType,
		SecretEnc:         secretEnc,
		PassphraseEnc:     passEnc,
		CredentialID:      strings.TrimSpace(req.CredentialID),
		GatewayType:       gwType,
		SSHGatewayID:      strings.TrimSpace(req.SSHGatewayID),
		SecurityGatewayID: strings.TrimSpace(req.SecurityGatewayID),
		Tags:              strings.TrimSpace(req.Tags),
		Description:       strings.TrimSpace(req.Description),
		ExtraConfig:       req.ExtraConfig,
	}
	asset.MarshalExtraConfig(req.ExtraConfig)

	if err := s.store.CreateAsset(asset); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, asset)
}

func (s *Server) handleUpdateAsset(w http.ResponseWriter, r *http.Request) {
	existing, err := s.store.GetAsset(r.PathValue("id"))
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			writeError(w, http.StatusNotFound, "asset not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	var req assetUpsertRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.Name) == "" || strings.TrimSpace(req.Protocol) == "" || strings.TrimSpace(req.Host) == "" {
		writeError(w, http.StatusBadRequest, "name, protocol, and host are required")
		return
	}

	proto := strings.ToLower(strings.TrimSpace(req.Protocol))
	if proto != model.ProtocolSSH && proto != model.ProtocolVNC && proto != model.ProtocolRDP {
		writeError(w, http.StatusBadRequest, "protocol must be ssh, vnc, or rdp")
		return
	}
	port := req.Port
	if port <= 0 {
		port = defaultPortForProtocol(proto)
	}

	existing.Name = strings.TrimSpace(req.Name)
	existing.Protocol = proto
	existing.Host = strings.TrimSpace(req.Host)
	existing.Port = port
	existing.Username = strings.TrimSpace(req.Username)
	if req.AuthType != "" {
		existing.AuthType = req.AuthType
	}
	if req.Secret != "" {
		enc, eerr := s.cipher.Encrypt(req.Secret)
		if eerr != nil {
			writeError(w, http.StatusInternalServerError, "encrypt secret failed")
			return
		}
		existing.SecretEnc = enc
	}
	if req.Passphrase != "" {
		enc, eerr := s.cipher.Encrypt(req.Passphrase)
		if eerr != nil {
			writeError(w, http.StatusInternalServerError, "encrypt passphrase failed")
			return
		}
		existing.PassphraseEnc = enc
	}
	existing.CredentialID = strings.TrimSpace(req.CredentialID)
	if req.GatewayType != "" {
		existing.GatewayType = req.GatewayType
	}
	existing.SSHGatewayID = strings.TrimSpace(req.SSHGatewayID)
	existing.SecurityGatewayID = strings.TrimSpace(req.SecurityGatewayID)
	existing.Tags = strings.TrimSpace(req.Tags)
	existing.Description = strings.TrimSpace(req.Description)
	existing.ExtraConfig = req.ExtraConfig
	existing.MarshalExtraConfig(req.ExtraConfig)

	if err := s.store.UpdateAsset(existing); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, existing)
}

func (s *Server) handleDeleteAsset(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeleteAsset(r.PathValue("id")); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handleTestAsset(w http.ResponseWriter, r *http.Request) {
	asset, err := s.store.GetAsset(r.PathValue("id"))
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			writeError(w, http.StatusNotFound, "asset not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	start := time.Now()
	conn, cleanup, gwName, err := s.router.Dial(ctx, asset, s.store)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         false,
			"latency_ms": time.Since(start).Milliseconds(),
			"gateway":    gwName,
			"error":      err.Error(),
		})
		return
	}
	defer func() {
		_ = conn.Close()
		if cleanup != nil {
			cleanup()
		}
	}()

	// For SSH assets, also verify full SSH authentication handshake
	if asset.Protocol == model.ProtocolSSH {
		sshUser, authType, secret, passphrase, rerr := s.router.ResolveAssetAuth(asset, s.store)
		if rerr != nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":         false,
				"latency_ms": time.Since(start).Milliseconds(),
				"gateway":    gwName,
				"error":      fmt.Sprintf("auth resolve error: %v", rerr),
			})
			return
		}
		sshCfg, cerr := gateway.BuildSSHClientConfig(sshUser, authType, secret, passphrase, 10*time.Second)
		if cerr != nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":         false,
				"latency_ms": time.Since(start).Milliseconds(),
				"gateway":    gwName,
				"error":      fmt.Sprintf("ssh config error: %v", cerr),
			})
			return
		}
		port := asset.Port
		if port <= 0 {
			port = 22
		}
		sc, chans, reqs, serr := ssh.NewClientConn(conn, fmt.Sprintf("%s:%d", asset.Host, port), sshCfg)
		if serr != nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":         false,
				"latency_ms": time.Since(start).Milliseconds(),
				"gateway":    gwName,
				"error":      fmt.Sprintf("ssh auth failed: %v", serr),
			})
			return
		}
		client := ssh.NewClient(sc, chans, reqs)
		_ = client.Close()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"latency_ms": time.Since(start).Milliseconds(),
		"gateway":    gwName,
		"message":    fmt.Sprintf("Connected to %s:%d (%s)", asset.Host, asset.Port, asset.Protocol),
	})
}

func (s *Server) handleAssetRDPFile(w http.ResponseWriter, r *http.Request) {
	asset, err := s.store.GetAsset(r.PathValue("id"))
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			writeError(w, http.StatusNotFound, "asset not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	safeName := sanitizeFilename(asset.Name)
	if safeName == "" {
		safeName = asset.Host
	}
	content := protocol.GenerateRDPFile(asset)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.rdp"`, safeName))
	w.Header().Set("Content-Type", "application/x-rdp; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(content))
}

// --- Credentials ---

type credentialUpsertRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	AuthType    string `json:"auth_type"`
	Username    string `json:"username"`
	Secret      string `json:"secret"`
	Passphrase  string `json:"passphrase"`
}

func (s *Server) handleListCredentials(w http.ResponseWriter, r *http.Request) {
	creds, err := s.store.ListCredentials()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, creds)
}

func (s *Server) handleCreateCredential(w http.ResponseWriter, r *http.Request) {
	var req credentialUpsertRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}

	authType := req.AuthType
	if authType == "" {
		authType = model.AuthTypePassword
	}
	secretEnc, err := s.cipher.Encrypt(req.Secret)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "encrypt secret failed")
		return
	}
	passEnc, err := s.cipher.Encrypt(req.Passphrase)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "encrypt passphrase failed")
		return
	}

	cred := &model.Credential{
		ID:            uuid.NewString(),
		Name:          strings.TrimSpace(req.Name),
		Description:   strings.TrimSpace(req.Description),
		AuthType:      authType,
		Username:      strings.TrimSpace(req.Username),
		SecretEnc:     secretEnc,
		PassphraseEnc: passEnc,
	}
	if err := s.store.CreateCredential(cred); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, cred)
}

func (s *Server) handleUpdateCredential(w http.ResponseWriter, r *http.Request) {
	existing, err := s.store.GetCredential(r.PathValue("id"))
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			writeError(w, http.StatusNotFound, "credential not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	var req credentialUpsertRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}

	existing.Name = strings.TrimSpace(req.Name)
	existing.Description = strings.TrimSpace(req.Description)
	if req.AuthType != "" {
		existing.AuthType = req.AuthType
	}
	existing.Username = strings.TrimSpace(req.Username)
	if req.Secret != "" {
		enc, eerr := s.cipher.Encrypt(req.Secret)
		if eerr != nil {
			writeError(w, http.StatusInternalServerError, "encrypt secret failed")
			return
		}
		existing.SecretEnc = enc
	}
	if req.Passphrase != "" {
		enc, eerr := s.cipher.Encrypt(req.Passphrase)
		if eerr != nil {
			writeError(w, http.StatusInternalServerError, "encrypt passphrase failed")
			return
		}
		existing.PassphraseEnc = enc
	}

	if err := s.store.UpdateCredential(existing); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, existing)
}

func (s *Server) handleDeleteCredential(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeleteCredential(r.PathValue("id")); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

// --- SSH Gateways ---

type sshGatewayUpsertRequest struct {
	Name              string         `json:"name"`
	Description       string         `json:"description"`
	SecurityGatewayID string         `json:"security_gateway_id"`
	Hops              []model.SSHHop `json:"hops"`
}

func sanitizeSSHGatewayForResponse(gw *model.SSHGateway) {
	for i := range gw.Hops {
		gw.Hops[i].HasSecret = gw.Hops[i].HasSecret || gw.Hops[i].SecretEnc != ""
		gw.Hops[i].SecretEnc = ""
		gw.Hops[i].PassphraseEnc = ""
		gw.Hops[i].Secret = ""
		gw.Hops[i].Passphrase = ""
	}
}

func (s *Server) handleListSSHGateways(w http.ResponseWriter, r *http.Request) {
	gws, err := s.store.ListSSHGateways()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for i := range gws {
		sanitizeSSHGatewayForResponse(&gws[i])
	}
	writeJSON(w, http.StatusOK, gws)
}

func (s *Server) handleGetSSHGateway(w http.ResponseWriter, r *http.Request) {
	gw, err := s.store.GetSSHGateway(r.PathValue("id"))
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			writeError(w, http.StatusNotFound, "ssh gateway not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sanitizeSSHGatewayForResponse(gw)
	writeJSON(w, http.StatusOK, gw)
}

func (s *Server) handleCreateSSHGateway(w http.ResponseWriter, r *http.Request) {
	var req sshGatewayUpsertRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	if len(req.Hops) == 0 {
		writeError(w, http.StatusBadRequest, "at least one hop is required")
		return
	}

	hops := make([]model.SSHHop, len(req.Hops))
	for i, h := range req.Hops {
		if h.Port <= 0 {
			h.Port = 22
		}
		if h.AuthType == "" {
			h.AuthType = model.AuthTypePassword
		}
		secretEnc, err := s.cipher.Encrypt(h.Secret)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "encrypt hop secret failed")
			return
		}
		passEnc, err := s.cipher.Encrypt(h.Passphrase)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "encrypt hop passphrase failed")
			return
		}
		hops[i] = model.SSHHop{
			Name:          strings.TrimSpace(h.Name),
			Host:          strings.TrimSpace(h.Host),
			Port:          h.Port,
			AuthType:      h.AuthType,
			Username:      strings.TrimSpace(h.Username),
			SecretEnc:     secretEnc,
			PassphraseEnc: passEnc,
			HasSecret:     secretEnc != "",
		}
	}

	gw := &model.SSHGateway{
		ID:                uuid.NewString(),
		Name:              strings.TrimSpace(req.Name),
		Description:       strings.TrimSpace(req.Description),
		SecurityGatewayID: strings.TrimSpace(req.SecurityGatewayID),
		Hops:              hops,
	}
	if err := gw.MarshalHops(hops); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.store.CreateSSHGateway(gw); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sanitizeSSHGatewayForResponse(gw)
	writeJSON(w, http.StatusCreated, gw)
}

func (s *Server) handleUpdateSSHGateway(w http.ResponseWriter, r *http.Request) {
	existing, err := s.store.GetSSHGateway(r.PathValue("id"))
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			writeError(w, http.StatusNotFound, "ssh gateway not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	var req sshGatewayUpsertRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	if len(req.Hops) == 0 {
		writeError(w, http.StatusBadRequest, "at least one hop is required")
		return
	}

	oldHops, _ := existing.ParseHops()
	hops := make([]model.SSHHop, len(req.Hops))
	for i, h := range req.Hops {
		if h.Port <= 0 {
			h.Port = 22
		}
		if h.AuthType == "" {
			h.AuthType = model.AuthTypePassword
		}

		var secretEnc, passEnc string
		if i < len(oldHops) {
			secretEnc = oldHops[i].SecretEnc
			passEnc = oldHops[i].PassphraseEnc
		}
		if h.Secret != "" {
			enc, eerr := s.cipher.Encrypt(h.Secret)
			if eerr != nil {
				writeError(w, http.StatusInternalServerError, "encrypt hop secret failed")
				return
			}
			secretEnc = enc
		}
		if h.Passphrase != "" {
			enc, eerr := s.cipher.Encrypt(h.Passphrase)
			if eerr != nil {
				writeError(w, http.StatusInternalServerError, "encrypt hop passphrase failed")
				return
			}
			passEnc = enc
		}

		hops[i] = model.SSHHop{
			Name:          strings.TrimSpace(h.Name),
			Host:          strings.TrimSpace(h.Host),
			Port:          h.Port,
			AuthType:      h.AuthType,
			Username:      strings.TrimSpace(h.Username),
			SecretEnc:     secretEnc,
			PassphraseEnc: passEnc,
			HasSecret:     secretEnc != "",
		}
	}

	existing.Name = strings.TrimSpace(req.Name)
	existing.Description = strings.TrimSpace(req.Description)
	existing.SecurityGatewayID = strings.TrimSpace(req.SecurityGatewayID)
	existing.Hops = hops
	if err := existing.MarshalHops(hops); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if err := s.store.UpdateSSHGateway(existing); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sanitizeSSHGatewayForResponse(existing)
	writeJSON(w, http.StatusOK, existing)
}

func (s *Server) handleDeleteSSHGateway(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeleteSSHGateway(r.PathValue("id")); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handleTestSSHGateway(w http.ResponseWriter, r *http.Request) {
	gw, err := s.store.GetSSHGateway(r.PathValue("id"))
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			writeError(w, http.StatusNotFound, "ssh gateway not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	results, testErr := s.router.TestSSHGateway(ctx, gw, s.store)
	ok := testErr == nil
	resp := map[string]any{
		"ok":   ok,
		"hops": results,
	}
	if testErr != nil {
		resp["error"] = testErr.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

// --- Security Gateways (Reverse Agent) ---

type securityGatewayUpsertRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

func generateGatewayToken() string {
	buf := make([]byte, 24)
	_, _ = rand.Read(buf)
	return "ddgw_" + hex.EncodeToString(buf)
}

func (s *Server) enrichSecurityGateway(gw *model.SecurityGateway) {
	info := s.hub.GetRuntimeInfo(gw.ID)
	if info.Online {
		gw.Status = "online"
		gw.LatencyMs = info.LatencyMs
		gw.ActiveTunnels = info.ActiveTunnels
		if info.RemoteIP != "" {
			gw.RemoteIP = info.RemoteIP
		}
		if info.Hostname != "" {
			gw.Hostname = info.Hostname
		}
		if info.OS != "" {
			gw.OS = info.OS
		}
		if info.Arch != "" {
			gw.Arch = info.Arch
		}
		if info.Version != "" {
			gw.AgentVersion = info.Version
		}
	} else {
		gw.Status = "offline"
		gw.LatencyMs = 0
		gw.ActiveTunnels = 0
	}
}

func (s *Server) handleListSecurityGateways(w http.ResponseWriter, r *http.Request) {
	gws, err := s.store.ListSecurityGateways()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for i := range gws {
		s.enrichSecurityGateway(&gws[i])
	}
	writeJSON(w, http.StatusOK, gws)
}

func (s *Server) handleCreateSecurityGateway(w http.ResponseWriter, r *http.Request) {
	var req securityGatewayUpsertRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}

	gw := &model.SecurityGateway{
		ID:          uuid.NewString(),
		Name:        strings.TrimSpace(req.Name),
		Description: strings.TrimSpace(req.Description),
		Token:       generateGatewayToken(),
		Status:      "offline",
	}
	if err := s.store.CreateSecurityGateway(gw); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, gw)
}

func (s *Server) handleUpdateSecurityGateway(w http.ResponseWriter, r *http.Request) {
	existing, err := s.store.GetSecurityGateway(r.PathValue("id"))
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			writeError(w, http.StatusNotFound, "security gateway not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	var req securityGatewayUpsertRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}

	existing.Name = strings.TrimSpace(req.Name)
	existing.Description = strings.TrimSpace(req.Description)
	if err := s.store.UpdateSecurityGateway(existing); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.enrichSecurityGateway(existing)
	writeJSON(w, http.StatusOK, existing)
}

func (s *Server) handleDeleteSecurityGateway(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeleteSecurityGateway(r.PathValue("id")); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handleRegenerateSecurityGatewayToken(w http.ResponseWriter, r *http.Request) {
	existing, err := s.store.GetSecurityGateway(r.PathValue("id"))
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			writeError(w, http.StatusNotFound, "security gateway not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	existing.Token = generateGatewayToken()
	if err := s.store.UpdateSecurityGateway(existing); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.enrichSecurityGateway(existing)
	writeJSON(w, http.StatusOK, existing)
}

// --- WebSocket Protocol Proxies ---

func (s *Server) handleWSSSH(w http.ResponseWriter, r *http.Request) {
	asset, err := s.store.GetAsset(r.PathValue("assetId"))
	if err != nil {
		writeError(w, http.StatusNotFound, "asset not found")
		return
	}
	protocol.HandleSSHWebSocket(
		w, r, s.protocolDeps(), asset,
		auth.UserIDFromContext(r.Context()), auth.UsernameFromContext(r.Context()), clientIP(r),
	)
}

func (s *Server) handleWSVNC(w http.ResponseWriter, r *http.Request) {
	asset, err := s.store.GetAsset(r.PathValue("assetId"))
	if err != nil {
		writeError(w, http.StatusNotFound, "asset not found")
		return
	}
	protocol.HandleVNCWebSocket(
		w, r, s.protocolDeps(), asset,
		auth.UserIDFromContext(r.Context()), auth.UsernameFromContext(r.Context()), clientIP(r),
	)
}

func (s *Server) handleWSRDP(w http.ResponseWriter, r *http.Request) {
	asset, err := s.store.GetAsset(r.PathValue("assetId"))
	if err != nil {
		writeError(w, http.StatusNotFound, "asset not found")
		return
	}
	protocol.HandleRDPWebSocket(
		w, r, s.protocolDeps(), asset,
		auth.UserIDFromContext(r.Context()), auth.UsernameFromContext(r.Context()), clientIP(r),
	)
}

// --- SFTP File Manager ---

func (s *Server) handleSFTPList(w http.ResponseWriter, r *http.Request) {
	asset, err := s.store.GetAsset(r.PathValue("assetId"))
	if err != nil {
		writeError(w, http.StatusNotFound, "asset not found")
		return
	}
	dirPath := r.URL.Query().Get("path")
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	entries, err := protocol.ListDir(ctx, s.protocolDeps(), asset, dirPath)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	currentDir := dirPath
	if len(entries) > 0 {
		currentDir = path.Dir(entries[0].Path)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"path":    currentDir,
		"entries": entries,
	})
}

func (s *Server) handleSFTPDownload(w http.ResponseWriter, r *http.Request) {
	asset, err := s.store.GetAsset(r.PathValue("assetId"))
	if err != nil {
		writeError(w, http.StatusNotFound, "asset not found")
		return
	}
	filePath := strings.TrimSpace(r.URL.Query().Get("path"))
	if filePath == "" {
		writeError(w, http.StatusBadRequest, "path query parameter is required")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()

	data, err := protocol.DownloadFile(ctx, s.protocolDeps(), asset, filePath)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}

	filename := sanitizeFilename(path.Base(filePath))
	if filename == "" {
		filename = "download"
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleSFTPUpload(w http.ResponseWriter, r *http.Request) {
	asset, err := s.store.GetAsset(r.PathValue("assetId"))
	if err != nil {
		writeError(w, http.StatusNotFound, "asset not found")
		return
	}

	targetPath := strings.TrimSpace(r.URL.Query().Get("path"))
	var content []byte

	if perr := r.ParseMultipartForm(32 << 20); perr == nil {
		if f, fileHeader, ferr := r.FormFile("file"); ferr == nil && f != nil {
			defer f.Close()
			content, err = io.ReadAll(io.LimitReader(f, 100<<20)) // 100 MiB cap
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			if targetPath == "" {
				dir := strings.TrimSpace(r.FormValue("dir"))
				if dir == "" {
					dir = strings.TrimSpace(r.URL.Query().Get("dir"))
				}
				if p := strings.TrimSpace(r.FormValue("path")); p != "" {
					targetPath = p
				} else if dir != "" {
					targetPath = path.Join(dir, path.Base(fileHeader.Filename))
				} else {
					targetPath = path.Base(fileHeader.Filename)
				}
			}
		} else {
			writeError(w, http.StatusBadRequest, ferr.Error())
			return
		}
	} else {
		content, err = io.ReadAll(io.LimitReader(r.Body, 100<<20))
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	if targetPath == "" {
		writeError(w, http.StatusBadRequest, "destination path is required")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()

	if err := protocol.UploadFile(ctx, s.protocolDeps(), asset, targetPath, content); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"uploaded": true,
		"path":     targetPath,
		"size":     len(content),
	})
}

type sftpPathRequest struct {
	Path string `json:"path"`
}

func (s *Server) handleSFTPMkdir(w http.ResponseWriter, r *http.Request) {
	asset, err := s.store.GetAsset(r.PathValue("assetId"))
	if err != nil {
		writeError(w, http.StatusNotFound, "asset not found")
		return
	}
	var req sftpPathRequest
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.Path) == "" {
		writeError(w, http.StatusBadRequest, "path is required")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	if err := protocol.Mkdir(ctx, s.protocolDeps(), asset, req.Path); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"created": true, "path": req.Path})
}

func (s *Server) handleSFTPRemove(w http.ResponseWriter, r *http.Request) {
	asset, err := s.store.GetAsset(r.PathValue("assetId"))
	if err != nil {
		writeError(w, http.StatusNotFound, "asset not found")
		return
	}
	targetPath := strings.TrimSpace(r.URL.Query().Get("path"))
	if targetPath == "" {
		var req sftpPathRequest
		if err := decodeJSON(r, &req); err == nil {
			targetPath = strings.TrimSpace(req.Path)
		}
	}
	if targetPath == "" {
		writeError(w, http.StatusBadRequest, "path is required")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	if err := protocol.Remove(ctx, s.protocolDeps(), asset, targetPath); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"removed": true, "path": targetPath})
}

// --- Sessions & Audit ---

func parseLimit(r *http.Request, def int) int {
	raw := r.URL.Query().Get("limit")
	if raw == "" {
		return def
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v <= 0 {
		return def
	}
	if v > 1000 {
		return 1000
	}
	return v
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	status := strings.TrimSpace(q.Get("status"))
	proto := strings.TrimSpace(q.Get("protocol"))
	username := strings.TrimSpace(q.Get("username"))
	limit := parseLimit(r, 200)

	sessions, err := s.store.ListSessions(status, proto, username, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sessions)
}

func (s *Server) handleKickSession(w http.ResponseWriter, r *http.Request) {
	sessionID := r.PathValue("id")
	kicked := s.sessions.Kick(sessionID)
	if !kicked {
		// If the session is no longer in memory (e.g. after server restart) but still marked active in DB, close it.
		sess, err := s.store.GetSession(sessionID)
		if err != nil {
			writeError(w, http.StatusNotFound, "session not found")
			return
		}
		if sess.Status == model.SessionStatusActive {
			_ = s.store.FinishSession(sessionID, model.SessionStatusKicked, "terminated by administrator", sess.BytesIn, sess.BytesOut)
			kicked = true
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"kicked": kicked, "session_id": sessionID})
}

func (s *Server) handleSessionRecording(w http.ResponseWriter, r *http.Request) {
	sess, err := s.store.GetSession(r.PathValue("id"))
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			writeError(w, http.StatusNotFound, "session not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if sess.RecordingPath == "" {
		writeError(w, http.StatusNotFound, "no recording available for this session")
		return
	}
	data, err := os.ReadFile(sess.RecordingPath)
	if err != nil {
		writeError(w, http.StatusNotFound, "recording file not found")
		return
	}

	contentType := "text/plain; charset=utf-8"
	if sess.RecordingFormat == "cast" {
		contentType = "application/x-asciicast; charset=utf-8"
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleListAuditCommands(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	sessionID := strings.TrimSpace(q.Get("session_id"))
	username := strings.TrimSpace(q.Get("username"))
	keyword := strings.TrimSpace(q.Get("keyword"))
	limit := parseLimit(r, 300)

	cmds, err := s.store.ListAuditCommands(sessionID, username, keyword, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, cmds)
}

func (s *Server) handleListLoginLogs(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimSpace(r.URL.Query().Get("username"))
	limit := parseLimit(r, 200)

	logs, err := s.store.ListLoginLogs(username, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, logs)
}

// --- Users (Admin only) ---

type createUserRequest struct {
	Username    string `json:"username"`
	Password    string `json:"password"`
	DisplayName string `json:"display_name"`
	Role        string `json:"role"`
	Enabled     *bool  `json:"enabled"`
}

type updateUserRequest struct {
	DisplayName string `json:"display_name"`
	Password    string `json:"password"`
	Role        string `json:"role"`
	Enabled     *bool  `json:"enabled"`
}

func isValidRole(role string) bool {
	return role == model.RoleAdmin || role == model.RoleOperator || role == model.RoleAuditor
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.store.ListUsers()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, users)
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req createUserRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.Username) == "" || len(req.Password) < 6 {
		writeError(w, http.StatusBadRequest, "username and password (min 6 chars) are required")
		return
	}

	role := strings.TrimSpace(req.Role)
	if role == "" {
		role = model.RoleOperator
	}
	if !isValidRole(role) {
		writeError(w, http.StatusBadRequest, "role must be admin, operator, or auditor")
		return
	}

	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to hash password")
		return
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	user := &model.User{
		ID:           uuid.NewString(),
		Username:     strings.TrimSpace(req.Username),
		PasswordHash: hash,
		DisplayName:  strings.TrimSpace(req.DisplayName),
		Role:         role,
		Enabled:      enabled,
	}
	if err := s.store.CreateUser(user); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, user)
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	existing, err := s.store.GetUserByID(r.PathValue("id"))
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			writeError(w, http.StatusNotFound, "user not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	var req updateUserRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if req.DisplayName != "" {
		existing.DisplayName = strings.TrimSpace(req.DisplayName)
	}
	if req.Role != "" {
		if !isValidRole(req.Role) {
			writeError(w, http.StatusBadRequest, "role must be admin, operator, or auditor")
			return
		}
		existing.Role = req.Role
	}
	if req.Enabled != nil {
		existing.Enabled = *req.Enabled
	}
	if req.Password != "" {
		if len(req.Password) < 6 {
			writeError(w, http.StatusBadRequest, "password must be at least 6 characters")
			return
		}
		hash, herr := auth.HashPassword(req.Password)
		if herr != nil {
			writeError(w, http.StatusInternalServerError, "failed to hash password")
			return
		}
		existing.PasswordHash = hash
	}

	if err := s.store.UpdateUser(existing); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, existing)
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	targetID := r.PathValue("id")
	if targetID == auth.UserIDFromContext(r.Context()) {
		writeError(w, http.StatusBadRequest, "cannot delete your own account")
		return
	}
	if err := s.store.DeleteUser(targetID); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func sanitizeFilename(name string) string {
	name = strings.TrimSpace(name)
	var b strings.Builder
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else if r == ' ' {
			b.WriteByte('_')
		}
	}
	return b.String()
}

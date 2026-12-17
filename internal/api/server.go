package api

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"runtime/debug"
	"strings"
	"time"

	"duoduo-terminal/internal/audit"
	"duoduo-terminal/internal/auth"
	"duoduo-terminal/internal/config"
	"duoduo-terminal/internal/crypto"
	"duoduo-terminal/internal/gateway"
	"duoduo-terminal/internal/model"
	"duoduo-terminal/internal/protocol"
	"duoduo-terminal/internal/store"
	"duoduo-terminal/internal/tunnel"
	"duoduo-terminal/web"
)

// Server wires the REST API, WebSocket protocol proxies, reverse gateway agent endpoint,
// and embedded SPA static assets on top of Go's standard net/http ServeMux.
type Server struct {
	cfg      *config.Config
	store    *store.Store
	cipher   *crypto.Cipher
	authSvc  *auth.Service
	hub      *tunnel.GatewayHub
	router   *gateway.Router
	sessions *audit.SessionManager
	mux      *http.ServeMux
	handler  http.Handler
}

// NewServer constructs and configures the HTTP/WebSocket API server.
func NewServer(
	cfg *config.Config,
	st *store.Store,
	cipher *crypto.Cipher,
	authSvc *auth.Service,
	hub *tunnel.GatewayHub,
	router *gateway.Router,
	sessions *audit.SessionManager,
) *Server {
	mux := http.NewServeMux()
	s := &Server{
		cfg:      cfg,
		store:    st,
		cipher:   cipher,
		authSvc:  authSvc,
		hub:      hub,
		router:   router,
		sessions: sessions,
		mux:      mux,
	}

	s.registerRoutes()
	// Neither middleware wraps http.ResponseWriter so http.Hijacker remains intact for WebSockets.
	s.handler = recoverMiddleware(corsAndSecurityHeaders(mux))
	return s
}

// Handler returns the http.Handler for use with custom http.Server instances.
func (s *Server) Handler() http.Handler {
	return s.handler
}

// Run starts listening on addr (or cfg.ListenAddr if addr is empty).
func (s *Server) Run(addr string) error {
	if addr == "" {
		addr = s.cfg.ListenAddr
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.handler,
		ReadHeaderTimeout: 15 * time.Second,
	}
	return srv.ListenAndServe()
}

func (s *Server) protocolDeps() *protocol.HandlerDeps {
	return &protocol.HandlerDeps{
		Config:   s.cfg,
		Store:    s.store,
		Cipher:   s.cipher,
		Router:   s.router,
		Sessions: s.sessions,
	}
}

func recoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("panic recovered: %v\n%s", rec, debug.Stack())
				writeError(w, http.StatusInternalServerError, "internal server error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func corsAndSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
		} else {
			w.Header().Set("Access-Control-Allow-Origin", "*")
		}
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Gateway-Token")
		w.Header().Set("Access-Control-Expose-Headers", "Content-Disposition")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func decodeJSON(r *http.Request, dst any) error {
	if r.Body == nil {
		return errors.New("request body is empty")
	}
	return json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(dst)
}

func clientIP(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		if idx := strings.IndexByte(xff, ','); idx >= 0 {
			xff = xff[:idx]
		}
		if ip := strings.TrimSpace(xff); ip != "" {
			return ip
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		return xri
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func (s *Server) registerRoutes() {
	// Middleware helpers
	authed := func(h http.HandlerFunc) http.Handler {
		return s.authSvc.AuthMiddleware(h)
	}
	canOperate := auth.RequireRole(model.RoleAdmin, model.RoleOperator)
	adminOnly := auth.RequireRole(model.RoleAdmin)
	authedRole := func(mw func(http.Handler) http.Handler, h http.HandlerFunc) http.Handler {
		return s.authSvc.AuthMiddleware(mw(h))
	}

	// Public endpoints
	s.mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	s.mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	s.mux.HandleFunc("GET /api/v1/agent/connect", s.handleAgentConnect)
	s.mux.HandleFunc("GET /api/v1/agent/install.sh", s.handleAgentInstallScript)
	s.mux.HandleFunc("GET /api/v1/agent/download/{os}/{arch}", s.handleAgentDownload)

	// Agent artifacts metadata (for Web UI deploy modal)
	s.mux.Handle("GET /api/v1/agent/artifacts", authed(s.handleAgentArtifacts))

	// Auth profile
	s.mux.Handle("GET /api/v1/auth/me", authed(s.handleMe))
	s.mux.Handle("POST /api/v1/auth/change-password", authed(s.handleChangePassword))

	// Dashboard
	s.mux.Handle("GET /api/v1/dashboard/stats", authed(s.handleDashboardStats))

	// Assets
	s.mux.Handle("GET /api/v1/assets", authed(s.handleListAssets))
	s.mux.Handle("GET /api/v1/assets/{id}", authed(s.handleGetAsset))
	s.mux.Handle("POST /api/v1/assets", authedRole(canOperate, s.handleCreateAsset))
	s.mux.Handle("PUT /api/v1/assets/{id}", authedRole(canOperate, s.handleUpdateAsset))
	s.mux.Handle("DELETE /api/v1/assets/{id}", authedRole(canOperate, s.handleDeleteAsset))
	s.mux.Handle("POST /api/v1/assets/{id}/test", authed(s.handleTestAsset))
	s.mux.Handle("GET /api/v1/assets/{id}/rdp-file", authed(s.handleAssetRDPFile))

	// Credentials
	s.mux.Handle("GET /api/v1/credentials", authed(s.handleListCredentials))
	s.mux.Handle("POST /api/v1/credentials", authedRole(canOperate, s.handleCreateCredential))
	s.mux.Handle("PUT /api/v1/credentials/{id}", authedRole(canOperate, s.handleUpdateCredential))
	s.mux.Handle("DELETE /api/v1/credentials/{id}", authedRole(canOperate, s.handleDeleteCredential))

	// SSH Gateways (Forward Multi-hop)
	s.mux.Handle("GET /api/v1/ssh-gateways", authed(s.handleListSSHGateways))
	s.mux.Handle("GET /api/v1/ssh-gateways/{id}", authed(s.handleGetSSHGateway))
	s.mux.Handle("POST /api/v1/ssh-gateways", authedRole(canOperate, s.handleCreateSSHGateway))
	s.mux.Handle("PUT /api/v1/ssh-gateways/{id}", authedRole(canOperate, s.handleUpdateSSHGateway))
	s.mux.Handle("DELETE /api/v1/ssh-gateways/{id}", authedRole(canOperate, s.handleDeleteSSHGateway))
	s.mux.Handle("POST /api/v1/ssh-gateways/{id}/test", authed(s.handleTestSSHGateway))

	// Security Gateways (Reverse Agent)
	s.mux.Handle("GET /api/v1/security-gateways", authed(s.handleListSecurityGateways))
	s.mux.Handle("POST /api/v1/security-gateways", authedRole(canOperate, s.handleCreateSecurityGateway))
	s.mux.Handle("PUT /api/v1/security-gateways/{id}", authedRole(canOperate, s.handleUpdateSecurityGateway))
	s.mux.Handle("DELETE /api/v1/security-gateways/{id}", authedRole(canOperate, s.handleDeleteSecurityGateway))
	s.mux.Handle("POST /api/v1/security-gateways/{id}/regenerate-token", authedRole(canOperate, s.handleRegenerateSecurityGatewayToken))

	// Protocol WebSockets (AuthMiddleware accepts ?token= query param)
	s.mux.Handle("GET /api/v1/ws/ssh/{assetId}", authedRole(canOperate, s.handleWSSSH))
	s.mux.Handle("GET /api/v1/ws/vnc/{assetId}", authedRole(canOperate, s.handleWSVNC))
	s.mux.Handle("GET /api/v1/ws/rdp/{assetId}", authedRole(canOperate, s.handleWSRDP))

	// SFTP File Manager
	s.mux.Handle("GET /api/v1/sftp/{assetId}/list", authedRole(canOperate, s.handleSFTPList))
	s.mux.Handle("GET /api/v1/sftp/{assetId}/download", authedRole(canOperate, s.handleSFTPDownload))
	s.mux.Handle("POST /api/v1/sftp/{assetId}/upload", authedRole(canOperate, s.handleSFTPUpload))
	s.mux.Handle("POST /api/v1/sftp/{assetId}/mkdir", authedRole(canOperate, s.handleSFTPMkdir))
	s.mux.Handle("DELETE /api/v1/sftp/{assetId}/remove", authedRole(canOperate, s.handleSFTPRemove))

	// Sessions & Recordings
	s.mux.Handle("GET /api/v1/sessions", authed(s.handleListSessions))
	s.mux.Handle("POST /api/v1/sessions/{id}/kick", authedRole(canOperate, s.handleKickSession))
	s.mux.Handle("GET /api/v1/sessions/{id}/recording", authed(s.handleSessionRecording))

	// Audit Logs
	s.mux.Handle("GET /api/v1/audit/commands", authed(s.handleListAuditCommands))
	s.mux.Handle("GET /api/v1/audit/login-logs", authed(s.handleListLoginLogs))

	// Users (Admin only)
	s.mux.Handle("GET /api/v1/users", authedRole(adminOnly, s.handleListUsers))
	s.mux.Handle("POST /api/v1/users", authedRole(adminOnly, s.handleCreateUser))
	s.mux.Handle("PUT /api/v1/users/{id}", authedRole(adminOnly, s.handleUpdateUser))
	s.mux.Handle("DELETE /api/v1/users/{id}", authedRole(adminOnly, s.handleDeleteUser))

	// Embedded SPA static files and unknown /api/ 404 fallback
	s.registerStaticRoutes()
}

func (s *Server) registerStaticRoutes() {
	staticSub, err := fs.Sub(web.StaticFS, "static")
	if err != nil {
		s.mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
			writeError(w, http.StatusNotFound, "endpoint not found")
		})
		return
	}
	fileServer := http.FileServer(http.FS(staticSub))

	serveIndex := func(w http.ResponseWriter, r *http.Request) {
		data, rerr := fs.ReadFile(staticSub, "index.html")
		if rerr != nil {
			http.Error(w, "index.html not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	}

	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		reqPath := r.URL.Path
		if strings.HasPrefix(reqPath, "/api/") {
			writeError(w, http.StatusNotFound, "endpoint not found")
			return
		}
		if reqPath == "/" {
			serveIndex(w, r)
			return
		}

		cleanPath := strings.TrimPrefix(reqPath, "/")
		if cleanPath != "" {
			if f, ferr := staticSub.Open(cleanPath); ferr == nil {
				info, serr := f.Stat()
				_ = f.Close()
				if serr == nil && !info.IsDir() {
					fileServer.ServeHTTP(w, r)
					return
				}
			}
		}

		// SPA fallback
		serveIndex(w, r)
	})
}

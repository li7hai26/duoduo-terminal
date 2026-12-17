package tunnel

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"duoduo-terminal/internal/model"

	"github.com/coder/websocket"
)

// GatewayStatusUpdater is implemented by the storage layer to authenticate agents
// and persist their online/offline state and metadata.
type GatewayStatusUpdater interface {
	GetSecurityGatewayByToken(token string) (*model.SecurityGateway, error)
	UpdateSecurityGatewayStatus(id, status, remoteIP, hostname, osName, arch, version string) error
}

// AgentRuntimeInfo contains live runtime telemetry for a connected Security Gateway agent.
type AgentRuntimeInfo struct {
	Online        bool      `json:"online"`
	LatencyMs     int64     `json:"latency_ms"`
	ActiveTunnels int       `json:"active_tunnels"`
	RemoteIP      string    `json:"remote_ip"`
	Hostname      string    `json:"hostname"`
	OS            string    `json:"os"`
	Arch          string    `json:"arch"`
	Version       string    `json:"version"`
	ConnectedAt   time.Time `json:"connected_at"`
}

type agentEntry struct {
	session     *MuxSession
	remoteIP    string
	connectedAt time.Time
}

// GatewayHub manages reverse WebSocket tunnel sessions from duoduo-agent instances.
type GatewayHub struct {
	store        GatewayStatusUpdater
	pingInterval time.Duration

	mu     sync.RWMutex
	agents map[string]*agentEntry
}

// NewGatewayHub creates a new GatewayHub with the given store updater.
func NewGatewayHub(store GatewayStatusUpdater) *GatewayHub {
	return &GatewayHub{
		store:        store,
		pingInterval: 15 * time.Second,
		agents:       make(map[string]*agentEntry),
	}
}

// HandleAgentConnect handles the HTTP WebSocket upgrade for a connecting duoduo-agent.
func (h *GatewayHub) HandleAgentConnect(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(r.Header.Get("X-Gateway-Token"))
	if token == "" {
		token = strings.TrimSpace(r.URL.Query().Get("token"))
	}
	if token == "" || h.store == nil {
		http.Error(w, "missing gateway token", http.StatusUnauthorized)
		return
	}

	gw, err := h.store.GetSecurityGatewayByToken(token)
	if err != nil || gw == nil {
		http.Error(w, "invalid gateway token", http.StatusUnauthorized)
		return
	}

	wsConn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true,
	})
	if err != nil {
		return
	}

	remoteIP := extractRemoteIP(r)
	session := NewMuxSession(r.Context(), wsConn, nil)
	entry := &agentEntry{
		session:     session,
		remoteIP:    remoteIP,
		connectedAt: time.Now(),
	}

	session.SetOnMeta(func(m AgentMeta) {
		if h.store != nil {
			_ = h.store.UpdateSecurityGatewayStatus(gw.ID, "online", remoteIP, m.Hostname, m.OS, m.Arch, m.Version)
		}
	})

	// Register new session and close any stale session for the same gateway ID.
	h.mu.Lock()
	old := h.agents[gw.ID]
	h.agents[gw.ID] = entry
	h.mu.Unlock()
	if old != nil {
		_ = old.session.Close()
	}

	if h.store != nil {
		m := session.Meta()
		_ = h.store.UpdateSecurityGatewayStatus(gw.ID, "online", remoteIP, m.Hostname, m.OS, m.Arch, m.Version)
	}

	// Send an initial ping to measure latency promptly, then keepalive every 15s.
	_ = session.Ping(r.Context())

	ticker := time.NewTicker(h.pingInterval)
	defer ticker.Stop()

	for {
		select {
		case <-session.Done():
			h.onDisconnect(gw.ID, entry)
			return
		case <-ticker.C:
			pingCtx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
			err := session.Ping(pingCtx)
			cancel()
			if err != nil {
				_ = session.Close()
				h.onDisconnect(gw.ID, entry)
				return
			}
		}
	}
}

func (h *GatewayHub) onDisconnect(gatewayID string, entry *agentEntry) {
	h.mu.Lock()
	current, ok := h.agents[gatewayID]
	isCurrent := ok && current == entry
	if isCurrent {
		delete(h.agents, gatewayID)
	}
	h.mu.Unlock()

	if isCurrent && h.store != nil {
		m := entry.session.Meta()
		_ = h.store.UpdateSecurityGatewayStatus(gatewayID, "offline", entry.remoteIP, m.Hostname, m.OS, m.Arch, m.Version)
	}
}

// DialViaAgent opens a multiplexed stream through the specified online Security Gateway agent.
func (h *GatewayHub) DialViaAgent(ctx context.Context, gatewayID, network, addr string) (net.Conn, error) {
	h.mu.RLock()
	entry, ok := h.agents[gatewayID]
	h.mu.RUnlock()

	if !ok || entry == nil {
		return nil, fmt.Errorf("security gateway %q is offline", gatewayID)
	}
	return entry.session.OpenStream(ctx, network, addr)
}

// GetRuntimeInfo returns live status and telemetry for the given Security Gateway ID.
func (h *GatewayHub) GetRuntimeInfo(gatewayID string) AgentRuntimeInfo {
	h.mu.RLock()
	entry, ok := h.agents[gatewayID]
	h.mu.RUnlock()

	if !ok || entry == nil {
		return AgentRuntimeInfo{Online: false}
	}
	select {
	case <-entry.session.Done():
		return AgentRuntimeInfo{Online: false}
	default:
	}

	meta := entry.session.Meta()
	return AgentRuntimeInfo{
		Online:        true,
		LatencyMs:     entry.session.LatencyMs(),
		ActiveTunnels: entry.session.ActiveStreams(),
		RemoteIP:      entry.remoteIP,
		Hostname:      meta.Hostname,
		OS:            meta.OS,
		Arch:          meta.Arch,
		Version:       meta.Version,
		ConnectedAt:   entry.connectedAt,
	}
}

// OnlineCount returns the number of currently connected Security Gateway agents.
func (h *GatewayHub) OnlineCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.agents)
}

func extractRemoteIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		if ip := strings.TrimSpace(parts[0]); ip != "" {
			return ip
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		return xri
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

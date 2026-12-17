package model

import (
	"encoding/json"
	"time"
)

const (
	ProtocolSSH = "ssh"
	ProtocolVNC = "vnc"
	ProtocolRDP = "rdp"

	GatewayTypeDirect   = "direct"
	GatewayTypeSSH      = "ssh_gateway"
	GatewayTypeSecurity = "security_gateway"

	AuthTypePassword   = "password"
	AuthTypePrivateKey = "private_key"

	RoleAdmin    = "admin"
	RoleOperator = "operator"
	RoleAuditor  = "auditor"

	SessionStatusActive = "active"
	SessionStatusClosed = "closed"
	SessionStatusKicked = "kicked"
	SessionStatusFailed = "failed"
)

type User struct {
	ID           string     `gorm:"primaryKey;size:36" json:"id"`
	Username     string     `gorm:"uniqueIndex;size:64;not null" json:"username"`
	PasswordHash string     `gorm:"size:128;not null" json:"-"`
	DisplayName  string     `gorm:"size:128" json:"display_name"`
	Role         string     `gorm:"size:32;default:operator" json:"role"`
	Enabled      bool       `gorm:"default:true" json:"enabled"`
	LastLoginAt  *time.Time `json:"last_login_at"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

type Credential struct {
	ID            string    `gorm:"primaryKey;size:36" json:"id"`
	Name          string    `gorm:"size:128;not null" json:"name"`
	Description   string    `gorm:"size:512" json:"description"`
	AuthType      string    `gorm:"size:32;default:password" json:"auth_type"` // password | private_key
	Username      string    `gorm:"size:128" json:"username"`
	SecretEnc     string    `gorm:"type:text" json:"-"`
	PassphraseEnc string    `gorm:"type:text" json:"-"`
	HasSecret     bool      `gorm:"-" json:"has_secret"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// SSHHop represents a single bastion jump layer in a multi-layer SSH Gateway.
type SSHHop struct {
	Name          string `json:"name"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	AuthType      string `json:"auth_type"` // password | private_key
	Username      string `json:"username"`
	SecretEnc     string `json:"secret_enc,omitempty"`     // stored encrypted in DB
	PassphraseEnc string `json:"passphrase_enc,omitempty"` // stored encrypted in DB
	Secret        string `json:"secret,omitempty"`         // plaintext only in API input
	Passphrase    string `json:"passphrase,omitempty"`     // plaintext only in API input
	HasSecret     bool   `json:"has_secret,omitempty"`
}

// SSHGateway represents a multi-layer forward-jump SSH bastion chain.
// Optionally, it can be chained after a SecurityGateway (hybrid reverse + forward jump).
type SSHGateway struct {
	ID                string    `gorm:"primaryKey;size:36" json:"id"`
	Name              string    `gorm:"size:128;not null" json:"name"`
	Description       string    `gorm:"size:512" json:"description"`
	SecurityGatewayID string    `gorm:"size:36" json:"security_gateway_id"` // optional parent reverse gateway
	HopsJSON          string    `gorm:"type:text;not null" json:"-"`
	Hops              []SSHHop  `gorm:"-" json:"hops"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

func (g *SSHGateway) ParseHops() ([]SSHHop, error) {
	if g.HopsJSON == "" {
		return nil, nil
	}
	var hops []SSHHop
	err := json.Unmarshal([]byte(g.HopsJSON), &hops)
	return hops, err
}

func (g *SSHGateway) MarshalHops(hops []SSHHop) error {
	b, err := json.Marshal(hops)
	if err != nil {
		return err
	}
	g.HopsJSON = string(b)
	return nil
}

// SecurityGateway represents a reverse-connection agent gateway (安全网关).
type SecurityGateway struct {
	ID              string     `gorm:"primaryKey;size:36" json:"id"`
	Name            string     `gorm:"size:128;not null" json:"name"`
	Description     string     `gorm:"size:512" json:"description"`
	Token           string     `gorm:"uniqueIndex;size:128;not null" json:"token"`
	Status          string     `gorm:"size:32;default:offline" json:"status"` // online | offline
	AgentVersion    string     `gorm:"size:64" json:"agent_version"`
	RemoteIP        string     `gorm:"size:64" json:"remote_ip"`
	Hostname        string     `gorm:"size:128" json:"hostname"`
	OS              string     `gorm:"size:32" json:"os"`
	Arch            string     `gorm:"size:32" json:"arch"`
	LatencyMs       int64      `gorm:"-" json:"latency_ms"`
	ActiveTunnels   int        `gorm:"-" json:"active_tunnels"`
	LastHeartbeatAt *time.Time `json:"last_heartbeat_at"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

type AssetExtraConfig struct {
	Domain         string `json:"domain,omitempty"`          // RDP domain
	Security       string `json:"security,omitempty"`        // RDP security: any, nla, tls, rdp
	IgnoreCert     bool   `json:"ignore_cert,omitempty"`     // RDP ignore server cert
	Width          int    `json:"width,omitempty"`           // RDP/VNC preferred width
	Height         int    `json:"height,omitempty"`          // RDP/VNC preferred height
	ColorDepth     int    `json:"color_depth,omitempty"`     // RDP/VNC color depth
	ReadOnly       bool   `json:"read_only,omitempty"`       // VNC view-only
	ConsoleSession bool   `json:"console_session,omitempty"` // RDP console/admin
}

type Asset struct {
	ID                string           `gorm:"primaryKey;size:36" json:"id"`
	Name              string           `gorm:"size:128;not null" json:"name"`
	Protocol          string           `gorm:"size:16;not null;index" json:"protocol"` // ssh | vnc | rdp
	Host              string           `gorm:"size:255;not null" json:"host"`
	Port              int              `gorm:"not null" json:"port"`
	Username          string           `gorm:"size:128" json:"username"`
	AuthType          string           `gorm:"size:32;default:password" json:"auth_type"`
	SecretEnc         string           `gorm:"type:text" json:"-"`
	PassphraseEnc     string           `gorm:"type:text" json:"-"`
	HasSecret         bool             `gorm:"-" json:"has_secret"`
	CredentialID      string           `gorm:"size:36" json:"credential_id"`
	GatewayType       string           `gorm:"size:32;default:direct" json:"gateway_type"` // direct | ssh_gateway | security_gateway
	SSHGatewayID      string           `gorm:"size:36" json:"ssh_gateway_id"`
	SecurityGatewayID string           `gorm:"size:36" json:"security_gateway_id"`
	Tags              string           `gorm:"size:255" json:"tags"`
	Description       string           `gorm:"size:512" json:"description"`
	ExtraConfigJSON   string           `gorm:"type:text" json:"-"`
	ExtraConfig       AssetExtraConfig `gorm:"-" json:"extra_config"`
	CreatedAt         time.Time        `json:"created_at"`
	UpdatedAt         time.Time        `json:"updated_at"`
}

func (a *Asset) ParseExtraConfig() AssetExtraConfig {
	var cfg AssetExtraConfig
	if a.ExtraConfigJSON != "" {
		_ = json.Unmarshal([]byte(a.ExtraConfigJSON), &cfg)
	}
	return cfg
}

func (a *Asset) MarshalExtraConfig(cfg AssetExtraConfig) {
	b, _ := json.Marshal(cfg)
	a.ExtraConfigJSON = string(b)
}

type Session struct {
	ID              string     `gorm:"primaryKey;size:36" json:"id"`
	AssetID         string     `gorm:"size:36;index" json:"asset_id"`
	AssetName       string     `gorm:"size:128" json:"asset_name"`
	AssetAddr       string     `gorm:"size:255" json:"asset_addr"`
	Protocol        string     `gorm:"size:16;index" json:"protocol"`
	UserID          string     `gorm:"size:36;index" json:"user_id"`
	Username        string     `gorm:"size:64;index" json:"username"`
	ClientIP        string     `gorm:"size:64" json:"client_ip"`
	GatewayType     string     `gorm:"size:32" json:"gateway_type"`
	GatewayName     string     `gorm:"size:128" json:"gateway_name"`
	Status          string     `gorm:"size:32;index" json:"status"` // active | closed | kicked | failed
	StartedAt       time.Time  `gorm:"index" json:"started_at"`
	EndedAt         *time.Time `json:"ended_at"`
	DurationSec     int64      `json:"duration_sec"`
	RecordingPath   string     `gorm:"size:512" json:"-"`
	HasRecording    bool       `gorm:"-" json:"has_recording"`
	RecordingFormat string     `gorm:"size:16" json:"recording_format"` // cast | guac | rfb
	BytesIn         int64      `json:"bytes_in"`
	BytesOut        int64      `json:"bytes_out"`
	ErrorMessage    string     `gorm:"size:512" json:"error_message"`
}

type AuditCommand struct {
	ID         string    `gorm:"primaryKey;size:36" json:"id"`
	SessionID  string    `gorm:"size:36;index" json:"session_id"`
	AssetID    string    `gorm:"size:36;index" json:"asset_id"`
	AssetName  string    `gorm:"size:128" json:"asset_name"`
	UserID     string    `gorm:"size:36;index" json:"user_id"`
	Username   string    `gorm:"size:64;index" json:"username"`
	Command    string    `gorm:"type:text;not null" json:"command"`
	ExecutedAt time.Time `gorm:"index" json:"executed_at"`
}

type LoginLog struct {
	ID        string    `gorm:"primaryKey;size:36" json:"id"`
	Username  string    `gorm:"size:64;index" json:"username"`
	ClientIP  string    `gorm:"size:64" json:"client_ip"`
	UserAgent string    `gorm:"size:255" json:"user_agent"`
	Success   bool      `json:"success"`
	Reason    string    `gorm:"size:255" json:"reason"`
	CreatedAt time.Time `gorm:"index" json:"created_at"`
}

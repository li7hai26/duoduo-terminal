package store

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"duoduo-terminal/internal/auth"
	"duoduo-terminal/internal/model"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "test.db")
	s, err := New(dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestEnsureAdminAndUsersCRUD(t *testing.T) {
	s := newTestStore(t)

	require.NoError(t, s.EnsureAdmin("admin", "admin123"))
	// Idempotent second call
	require.NoError(t, s.EnsureAdmin("admin", "different-pass"))

	admin, err := s.GetUserByUsername("admin")
	require.NoError(t, err)
	assert.Equal(t, model.RoleAdmin, admin.Role)
	assert.True(t, auth.CheckPassword(admin.PasswordHash, "admin123"))
	assert.Nil(t, admin.LastLoginAt)

	require.NoError(t, s.UpdateUserLastLogin(admin.ID))
	admin2, err := s.GetUserByID(admin.ID)
	require.NoError(t, err)
	assert.NotNil(t, admin2.LastLoginAt)

	u := &model.User{
		Username:     "operator1",
		PasswordHash: "hash",
		DisplayName:  "Op One",
		Role:         model.RoleOperator,
		Enabled:      true,
	}
	require.NoError(t, s.CreateUser(u))
	assert.NotEmpty(t, u.ID)

	u.DisplayName = "Op Updated"
	require.NoError(t, s.UpdateUser(u))
	got, err := s.GetUserByID(u.ID)
	require.NoError(t, err)
	assert.Equal(t, "Op Updated", got.DisplayName)

	users, err := s.ListUsers()
	require.NoError(t, err)
	assert.Len(t, users, 2)

	require.NoError(t, s.DeleteUser(u.ID))
	users, err = s.ListUsers()
	require.NoError(t, err)
	assert.Len(t, users, 1)
}

func TestCredentialsCRUD(t *testing.T) {
	s := newTestStore(t)

	c := &model.Credential{
		Name:      "prod-root",
		AuthType:  model.AuthTypePassword,
		Username:  "root",
		SecretEnc: "encrypted-secret",
	}
	require.NoError(t, s.CreateCredential(c))

	got, err := s.GetCredential(c.ID)
	require.NoError(t, err)
	assert.True(t, got.HasSecret)
	assert.Equal(t, "prod-root", got.Name)

	got.Description = "updated"
	require.NoError(t, s.UpdateCredential(got))

	list, err := s.ListCredentials()
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, "updated", list[0].Description)
	assert.True(t, list[0].HasSecret)

	require.NoError(t, s.DeleteCredential(c.ID))
	list, err = s.ListCredentials()
	require.NoError(t, err)
	assert.Empty(t, list)
}

func TestGatewaysCRUD(t *testing.T) {
	s := newTestStore(t)

	// Security Gateway
	sg := &model.SecurityGateway{
		Name:  "dmz-agent",
		Token: "tok-secret-1",
	}
	require.NoError(t, s.CreateSecurityGateway(sg))

	byTok, err := s.GetSecurityGatewayByToken("tok-secret-1")
	require.NoError(t, err)
	assert.Equal(t, sg.ID, byTok.ID)
	assert.Equal(t, "offline", byTok.Status)

	require.NoError(t, s.UpdateSecurityGatewayStatus(sg.ID, "online", "10.0.0.5", "agent-01", "linux", "amd64", "1.0.0"))
	gotSG, err := s.GetSecurityGateway(sg.ID)
	require.NoError(t, err)
	assert.Equal(t, "online", gotSG.Status)
	assert.Equal(t, "10.0.0.5", gotSG.RemoteIP)
	assert.Equal(t, "agent-01", gotSG.Hostname)
	assert.Equal(t, "linux", gotSG.OS)
	assert.Equal(t, "amd64", gotSG.Arch)
	assert.Equal(t, "1.0.0", gotSG.AgentVersion)
	assert.NotNil(t, gotSG.LastHeartbeatAt)

	// Setting offline without metadata preserves previous host info
	require.NoError(t, s.UpdateSecurityGatewayStatus(sg.ID, "offline", "", "", "", "", ""))
	gotSG, err = s.GetSecurityGateway(sg.ID)
	require.NoError(t, err)
	assert.Equal(t, "offline", gotSG.Status)
	assert.Equal(t, "agent-01", gotSG.Hostname)

	// SSH Gateway
	sshGW := &model.SSHGateway{
		Name:              "bastion-chain",
		SecurityGatewayID: sg.ID,
		Hops: []model.SSHHop{
			{Name: "hop1", Host: "10.1.1.1", Port: 22, AuthType: model.AuthTypePassword, Username: "jump", SecretEnc: "enc1"},
			{Name: "hop2", Host: "10.2.2.2", Port: 2222, AuthType: model.AuthTypePrivateKey, Username: "jump2", SecretEnc: "enc2"},
		},
	}
	require.NoError(t, s.CreateSSHGateway(sshGW))

	gotSSH, err := s.GetSSHGateway(sshGW.ID)
	require.NoError(t, err)
	require.Len(t, gotSSH.Hops, 2)
	assert.True(t, gotSSH.Hops[0].HasSecret)
	assert.Equal(t, "10.2.2.2", gotSSH.Hops[1].Host)

	listSSH, err := s.ListSSHGateways()
	require.NoError(t, err)
	assert.Len(t, listSSH, 1)

	require.NoError(t, s.DeleteSSHGateway(sshGW.ID))
	require.NoError(t, s.DeleteSecurityGateway(sg.ID))
}

func TestAssetsSessionsAuditAndDashboard(t *testing.T) {
	s := newTestStore(t)

	a1 := &model.Asset{
		Name:     "prod-web-01",
		Protocol: model.ProtocolSSH,
		Host:     "10.0.1.10",
		Port:     22,
		Tags:     "prod,linux",
	}
	a2 := &model.Asset{
		Name:     "win-desktop",
		Protocol: model.ProtocolRDP,
		Host:     "10.0.1.20",
		Port:     3389,
		ExtraConfig: model.AssetExtraConfig{
			Width:  1920,
			Height: 1080,
		},
	}
	a3 := &model.Asset{
		Name:     "mac-vnc",
		Protocol: model.ProtocolVNC,
		Host:     "10.0.1.30",
		Port:     5900,
	}
	require.NoError(t, s.CreateAsset(a1))
	require.NoError(t, s.CreateAsset(a2))
	require.NoError(t, s.CreateAsset(a3))

	gotA2, err := s.GetAsset(a2.ID)
	require.NoError(t, err)
	assert.Equal(t, 1920, gotA2.ExtraConfig.Width)

	sshAssets, err := s.ListAssets(model.ProtocolSSH, "")
	require.NoError(t, err)
	assert.Len(t, sshAssets, 1)

	matched, err := s.ListAssets("", "WIN-DESKTOP")
	require.NoError(t, err)
	require.Len(t, matched, 1)
	assert.Equal(t, a2.ID, matched[0].ID)

	// Gateways for dashboard stats
	sg := &model.SecurityGateway{Name: "gw1", Token: "t1", Status: "online"}
	require.NoError(t, s.CreateSecurityGateway(sg))
	require.NoError(t, s.CreateSSHGateway(&model.SSHGateway{Name: "jump1"}))

	// Sessions
	sess1 := &model.Session{
		AssetID:       a1.ID,
		AssetName:     a1.Name,
		Protocol:      model.ProtocolSSH,
		UserID:        "u1",
		Username:      "admin",
		Status:        model.SessionStatusActive,
		StartedAt:     time.Now().Add(-5 * time.Second),
		RecordingPath: "/tmp/s1.cast",
	}
	sess2 := &model.Session{
		AssetID:  a2.ID,
		Protocol: model.ProtocolRDP,
		UserID:   "u2",
		Username: "bob",
		Status:   model.SessionStatusActive,
	}
	require.NoError(t, s.CreateSession(sess1))
	require.NoError(t, s.CreateSession(sess2))

	require.NoError(t, s.FinishSession(sess1.ID, model.SessionStatusClosed, "", 1024, 4096))
	finished, err := s.GetSession(sess1.ID)
	require.NoError(t, err)
	assert.Equal(t, model.SessionStatusClosed, finished.Status)
	assert.NotNil(t, finished.EndedAt)
	assert.GreaterOrEqual(t, finished.DurationSec, int64(4))
	assert.Equal(t, int64(1024), finished.BytesIn)
	assert.Equal(t, int64(4096), finished.BytesOut)
	assert.True(t, finished.HasRecording)

	activeList, err := s.ListSessions(model.SessionStatusActive, "", "", 10)
	require.NoError(t, err)
	assert.Len(t, activeList, 1)

	// Audit Commands
	require.NoError(t, s.CreateAuditCommand(&model.AuditCommand{
		SessionID: sess1.ID,
		AssetID:   a1.ID,
		AssetName: a1.Name,
		UserID:    "u1",
		Username:  "admin",
		Command:   "systemctl restart nginx",
	}))
	cmds, err := s.ListAuditCommands(sess1.ID, "admin", "NGINX", 10)
	require.NoError(t, err)
	assert.Len(t, cmds, 1)

	// Login Logs
	require.NoError(t, s.CreateLoginLog(&model.LoginLog{
		Username: "admin",
		ClientIP: "127.0.0.1",
		Success:  true,
	}))
	logs, err := s.ListLoginLogs("admin", 10)
	require.NoError(t, err)
	assert.Len(t, logs, 1)

	// Dashboard Stats
	stats, err := s.GetDashboardStats()
	require.NoError(t, err)
	assert.Equal(t, int64(3), stats.TotalAssets)
	assert.Equal(t, int64(1), stats.SSHAssets)
	assert.Equal(t, int64(1), stats.VNCAssets)
	assert.Equal(t, int64(1), stats.RDPAssets)
	assert.Equal(t, int64(1), stats.SSHGateways)
	assert.Equal(t, int64(1), stats.SecurityGateways)
	assert.Equal(t, int64(1), stats.OnlineSecurityGateways)
	assert.Equal(t, int64(1), stats.ActiveSessions)
	assert.Equal(t, int64(2), stats.TotalSessions)
	assert.Equal(t, int64(1), stats.TotalCommands)
}

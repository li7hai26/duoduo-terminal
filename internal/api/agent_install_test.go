package api_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"duoduo-terminal/internal/api"
	"duoduo-terminal/internal/audit"
	"duoduo-terminal/internal/auth"
	"duoduo-terminal/internal/config"
	"duoduo-terminal/internal/crypto"
	"duoduo-terminal/internal/gateway"
	"duoduo-terminal/internal/store"
	"duoduo-terminal/internal/tunnel"
)

func TestAgentInstallScriptAndDownload(t *testing.T) {
	tmpDir := t.TempDir()
	agentDir := filepath.Join(tmpDir, "agents")
	require.NoError(t, os.MkdirAll(agentDir, 0o755))
	fakeBin := []byte("ELF-FAKE-AGENT-BINARY")
	require.NoError(t, os.WriteFile(filepath.Join(agentDir, "duoduo-agent-linux-arm64"), fakeBin, 0o755))

	cfg := &config.Config{
		DataDir:          tmpDir,
		DBPath:           filepath.Join(tmpDir, "test.db"),
		RecordDir:        filepath.Join(tmpDir, "recordings"),
		AgentDir:         agentDir,
		AgentReleaseBase: "https://github.com/li7hai26/duoduo-terminal/releases/latest/download",
		JWTSecret:        "test-jwt-secret-1234567890",
		EncryptKey:       "test-enc-key-1234567890",
	}
	st, err := store.New(cfg.DBPath)
	require.NoError(t, err)
	defer st.Close()
	require.NoError(t, st.EnsureAdmin("admin", "admin123"))

	cipher := crypto.NewCipher(cfg.EncryptKey)
	authSvc := auth.NewService(cfg.JWTSecret, time.Hour)
	hub := tunnel.NewGatewayHub(st)
	router := gateway.NewRouter(hub, cipher)
	srv := api.NewServer(cfg, st, cipher, authSvc, hub, router, audit.NewSessionManager())

	// 1. Install script renders token & server URL
	req := httptest.NewRequest(http.MethodGet, "http://bastion.example.com/api/v1/agent/install.sh?token=ddgw_demo123", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), "AGENT_TOKEN='ddgw_demo123'")
	assert.Contains(t, rec.Body.String(), "SERVER_URL='http://bastion.example.com'")
	assert.Contains(t, rec.Body.String(), "systemctl enable --now duoduo-agent")

	// 2. Uninstall script
	req = httptest.NewRequest(http.MethodGet, "http://bastion.example.com/api/v1/agent/install.sh?uninstall=1", nil)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), "Uninstalling...")

	// 3. Download locally hosted binary
	req = httptest.NewRequest(http.MethodGet, "/api/v1/agent/download/linux/arm64", nil)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, fakeBin, rec.Body.Bytes())

	// 4. Download missing platform returns 404 + release_url
	req = httptest.NewRequest(http.MethodGet, "/api/v1/agent/download/windows/amd64", nil)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNotFound, rec.Code)
	var notFound map[string]string
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &notFound))
	assert.Contains(t, notFound["release_url"], "duoduo-agent-windows-amd64.exe")

	// 5. Invalid os/arch returns 400
	req = httptest.NewRequest(http.MethodGet, "/api/v1/agent/download/freebsd/mips", nil)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)

	// 6. Authenticated /api/v1/agent/artifacts lists local_hosted accurately
	adminUser, err := st.GetUserByUsername("admin")
	require.NoError(t, err)
	jwtTok, err := authSvc.GenerateToken(adminUser)
	require.NoError(t, err)
	req = httptest.NewRequest(http.MethodGet, "http://bastion.example.com/api/v1/agent/artifacts", nil)
	req.Header.Set("Authorization", "Bearer "+jwtTok)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), `"local_hosted":true`)
}

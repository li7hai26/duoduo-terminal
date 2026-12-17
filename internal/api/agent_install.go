package api

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

var allowedAgentOS = map[string]bool{
	"linux":   true,
	"darwin":  true,
	"windows": true,
}

var allowedAgentArch = map[string]bool{
	"amd64": true,
	"arm64": true,
}

type agentPlatform struct {
	OS          string `json:"os"`
	Arch        string `json:"arch"`
	Filename    string `json:"filename"`
	LocalHosted bool   `json:"local_hosted"`
	LocalURL    string `json:"local_url"`
	ReleaseURL  string `json:"release_url"`
}

func agentBinaryName(goos, goarch string) string {
	name := fmt.Sprintf("duoduo-agent-%s-%s", goos, goarch)
	if goos == "windows" {
		name += ".exe"
	}
	return name
}

func (s *Server) findAgentBinary(goos, goarch string) string {
	name := agentBinaryName(goos, goarch)
	candidates := []string{
		filepath.Join(s.cfg.AgentDir, name),
		filepath.Join(s.cfg.DataDir, "agents", name),
		filepath.Join("./agents", name),
		filepath.Join("./bin", name),
	}
	// Also allow the local host binary name ./bin/duoduo-agent if os/arch matches current host
	if goos == runtime.GOOS && goarch == runtime.GOARCH {
		hostBin := "duoduo-agent"
		if goos == "windows" {
			hostBin += ".exe"
		}
		candidates = append(candidates, filepath.Join("./bin", hostBin))
	}
	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	return ""
}

func (s *Server) resolveServerURL(r *http.Request) string {
	if custom := strings.TrimSpace(r.URL.Query().Get("server")); custom != "" {
		return strings.TrimRight(custom, "/")
	}
	if s.cfg.PublicURL != "" {
		return strings.TrimRight(s.cfg.PublicURL, "/")
	}
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	host := r.Host
	if xfHost := strings.TrimSpace(r.Header.Get("X-Forwarded-Host")); xfHost != "" {
		host = xfHost
	}
	return fmt.Sprintf("%s://%s", scheme, host)
}

func sanitizeShellValue(v string) string {
	// Keep only safe printable characters for shell variable assignment inside single quotes.
	return strings.ReplaceAll(strings.TrimSpace(v), "'", "")
}

// handleAgentDownload serves prebuilt duoduo-agent-<os>-<arch> binaries hosted by this server
// so air-gapped/intranet hosts can install the agent directly without GitHub access.
func (s *Server) handleAgentDownload(w http.ResponseWriter, r *http.Request) {
	goos := strings.ToLower(strings.TrimSpace(r.PathValue("os")))
	goarch := strings.ToLower(strings.TrimSpace(r.PathValue("arch")))
	if !allowedAgentOS[goos] || !allowedAgentArch[goarch] {
		writeError(w, http.StatusBadRequest, "unsupported os or arch (supported: linux/darwin/windows, amd64/arm64)")
		return
	}

	binPath := s.findAgentBinary(goos, goarch)
	if binPath == "" {
		releaseURL := strings.TrimRight(s.cfg.AgentReleaseBase, "/") + "/" + agentBinaryName(goos, goarch)
		writeJSON(w, http.StatusNotFound, map[string]string{
			"error":       "agent binary not hosted locally on server; download from GitHub Releases or run 'make build-agents'",
			"release_url": releaseURL,
		})
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", agentBinaryName(goos, goarch)))
	http.ServeFile(w, r, binPath)
}

// handleAgentArtifacts returns available download URLs and which binaries are locally hosted.
func (s *Server) handleAgentArtifacts(w http.ResponseWriter, r *http.Request) {
	serverURL := s.resolveServerURL(r)
	releaseBase := strings.TrimRight(s.cfg.AgentReleaseBase, "/")
	targets := [][2]string{
		{"linux", "amd64"},
		{"linux", "arm64"},
		{"darwin", "arm64"},
		{"darwin", "amd64"},
		{"windows", "amd64"},
	}

	platforms := make([]agentPlatform, 0, len(targets))
	for _, t := range targets {
		fname := agentBinaryName(t[0], t[1])
		platforms = append(platforms, agentPlatform{
			OS:          t[0],
			Arch:        t[1],
			Filename:    fname,
			LocalHosted: s.findAgentBinary(t[0], t[1]) != "",
			LocalURL:    fmt.Sprintf("%s/api/v1/agent/download/%s/%s", serverURL, t[0], t[1]),
			ReleaseURL:  fmt.Sprintf("%s/%s", releaseBase, fname),
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"server_url":   serverURL,
		"release_base": releaseBase,
		"platforms":    platforms,
	})
}

// handleAgentInstallScript renders a one-line POSIX install/uninstall shell script for duoduo-agent.
// Usage:
//   curl -fsSL "http://<server>:8088/api/v1/agent/install.sh?token=<TOKEN>" | sudo sh
//   curl -fsSL "http://<server>:8088/api/v1/agent/install.sh?uninstall=1" | sudo sh
func (s *Server) handleAgentInstallScript(w http.ResponseWriter, r *http.Request) {
	token := sanitizeShellValue(r.URL.Query().Get("token"))
	serverURL := sanitizeShellValue(s.resolveServerURL(r))
	releaseBase := sanitizeShellValue(strings.TrimRight(s.cfg.AgentReleaseBase, "/"))
	uninstall := r.URL.Query().Get("uninstall") == "1" || r.URL.Query().Get("uninstall") == "true"

	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")

	if uninstall {
		_, _ = fmt.Fprint(w, `#!/bin/sh
set -e
echo "[duoduo-agent] Uninstalling..."
if command -v systemctl >/dev/null 2>&1 && [ -f /etc/systemd/system/duoduo-agent.service ]; then
  systemctl disable --now duoduo-agent 2>/dev/null || true
  rm -f /etc/systemd/system/duoduo-agent.service
  systemctl daemon-reload 2>/dev/null || true
fi
pkill -f '/usr/local/bin/duoduo-agent' 2>/dev/null || true
rm -f /usr/local/bin/duoduo-agent
echo "[duoduo-agent] Uninstalled successfully."
`)
		return
	}

	script := fmt.Sprintf(`#!/bin/sh
set -e

SERVER_URL='%s'
AGENT_TOKEN='%s'
RELEASE_BASE='%s'
INSTALL_BIN='/usr/local/bin/duoduo-agent'

if [ -z "$AGENT_TOKEN" ]; then
  echo "[duoduo-agent] ERROR: missing token parameter (?token=<GATEWAY_TOKEN>)" >&2
  exit 1
fi

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$OS" in
  linux|darwin) ;;
  *) echo "[duoduo-agent] ERROR: unsupported OS: $OS" >&2; exit 1 ;;
esac

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) echo "[duoduo-agent] ERROR: unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

BIN_NAME="duoduo-agent-${OS}-${ARCH}"
LOCAL_URL="${SERVER_URL}/api/v1/agent/download/${OS}/${ARCH}"
RELEASE_URL="${RELEASE_BASE}/${BIN_NAME}"

download_file() {
  URL="$1"
  OUT="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$URL" -o "$OUT"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$OUT" "$URL"
  else
    echo "[duoduo-agent] ERROR: curl or wget is required" >&2
    exit 1
  fi
}

TMP_FILE="$(mktemp)"
trap 'rm -f "$TMP_FILE"' EXIT

echo "[duoduo-agent] Detected platform: ${OS}/${ARCH}"
echo "[duoduo-agent] Trying server-hosted binary: ${LOCAL_URL}"
if download_file "$LOCAL_URL" "$TMP_FILE" 2>/dev/null; then
  echo "[duoduo-agent] Downloaded from duoduo-server."
else
  echo "[duoduo-agent] Server does not host ${BIN_NAME}, falling back to GitHub Releases: ${RELEASE_URL}"
  download_file "$RELEASE_URL" "$TMP_FILE"
fi

chmod +x "$TMP_FILE"
mkdir -p "$(dirname "$INSTALL_BIN")"
mv "$TMP_FILE" "$INSTALL_BIN"
echo "[duoduo-agent] Installed binary to ${INSTALL_BIN}"

if [ "$OS" = "linux" ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  cat >/etc/systemd/system/duoduo-agent.service <<EOF
[Unit]
Description=Duoduo Terminal Security Gateway Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${INSTALL_BIN} --server ${SERVER_URL} --token ${AGENT_TOKEN}
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now duoduo-agent
  systemctl restart duoduo-agent
  echo "[duoduo-agent] systemd service installed and started!"
  echo "[duoduo-agent] Check logs: journalctl -u duoduo-agent -f"
else
  pkill -f "${INSTALL_BIN}" 2>/dev/null || true
  nohup "${INSTALL_BIN}" --server "${SERVER_URL}" --token "${AGENT_TOKEN}" >/var/log/duoduo-agent.log 2>&1 &
  echo "[duoduo-agent] Started in background (PID: $!). Logs: /var/log/duoduo-agent.log"
fi
`, serverURL, token, releaseBase)

	_, _ = fmt.Fprint(w, script)
}

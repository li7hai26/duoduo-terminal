#!/bin/bash
set -e

VNC_PORT="${VNC_PORT:-6901}"
VNC_USER="${VNC_USER:-admin}"
VNC_PASS="${VNC_PASS:-duoduo123}"
VNC_DISABLE_AUTH="${VNC_DISABLE_AUTH:-false}"
VNC_SSL="${VNC_SSL:-false}"
SCREEN_WIDTH="${SCREEN_WIDTH:-1280}"
SCREEN_HEIGHT="${SCREEN_HEIGHT:-720}"
START_URL="${START_URL:-https://example.com}"

HOME_DIR="/home/kasmuser"
VNC_DIR="${HOME_DIR}/.vnc"
mkdir -p "${VNC_DIR}"

# Clean stale X locks on container restart
rm -f /tmp/.X1-lock /tmp/.X11-unix/X1

# Mark DE selection complete so KasmVNC never prompts interactively
touch "${VNC_DIR}/.de-was-selected"

# Write KasmVNC configuration (WebP/JPEG adaptive streaming, dynamic resize)
cat >"${VNC_DIR}/kasmvnc.yaml" <<EOF
desktop:
  resolution:
    width: ${SCREEN_WIDTH}
    height: ${SCREEN_HEIGHT}
  allow_resize: true
  pixel_depth: 24
encoding:
  max_frame_rate: 60
  rect_encoding_mode:
    min_quality: 7
    max_quality: 8
    consider_lossless_quality: 10
network:
  protocol: http
  interface: 0.0.0.0
  websocket_port: ${VNC_PORT}
  use_ipv4: true
  use_ipv6: false
  ssl:
    require_ssl: ${VNC_SSL}
EOF

# Configure KasmVNC user & password
printf "%s\n%s\n" "${VNC_PASS}" "${VNC_PASS}" | kasmvncpasswd -u "${VNC_USER}" -w -o >/dev/null 2>&1 || true

# Write xstartup to launch Openbox + Chromium
cat >"${VNC_DIR}/xstartup" <<EOF
#!/bin/sh
unset SESSION_MANAGER
unset DBUS_SESSION_BUS_ADDRESS
openbox-session &
sleep 1
chromium \
  --no-sandbox \
  --disable-gpu \
  --disable-dev-shm-usage \
  --no-first-run \
  --no-default-browser-check \
  --start-maximized \
  "${START_URL}" >/tmp/chromium.log 2>&1 &
wait
EOF
chmod +x "${VNC_DIR}/xstartup"

EXTRA_ARGS=""
if [ "${VNC_DISABLE_AUTH}" = "true" ]; then
  EXTRA_ARGS="-disableBasicAuth"
fi

echo "[kasmvnc] Starting KasmVNC on 0.0.0.0:${VNC_PORT} (SSL=${VNC_SSL}, AuthDisabled=${VNC_DISABLE_AUTH}, URL=${START_URL})..."
vncserver :1 \
  -select-de manual \
  -interface 0.0.0.0 \
  -websocketPort "${VNC_PORT}" \
  -geometry "${SCREEN_WIDTH}x${SCREEN_HEIGHT}" \
  -depth 24 \
  ${EXTRA_ARGS}

# Keep container alive and stream KasmVNC logs to stdout
LOG_FILE="$(ls -1 "${VNC_DIR}"/*:1.log 2>/dev/null | head -n 1 || true)"
if [ -n "${LOG_FILE}" ]; then
  exec tail -F "${LOG_FILE}"
else
  exec sleep infinity
fi

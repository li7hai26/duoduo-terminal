#!/bin/sh
set -e

export DISPLAY=:0
export WEBKIT_DISABLE_COMPOSITING_MODE=1
export WEBKIT_DISABLE_DMABUF_RENDERER=1
export LIBGL_ALWAYS_SOFTWARE=1

VNC_PORT="${VNC_PORT:-5900}"
VNC_PASS="${VNC_PASS:-duoduo123}"
SCREEN_RES="${SCREEN_RES:-1280x720x24}"
START_URL="${START_URL:-https://example.com}"

rm -f /tmp/.X0-lock /tmp/.X11-unix/X0

echo "[vnc-lab] Starting Xvfb (${SCREEN_RES}) on ${DISPLAY}..."
Xvfb "${DISPLAY}" -screen 0 "${SCREEN_RES}" -ac +render -noreset &

for i in $(seq 1 20); do
  if [ -S /tmp/.X11-unix/X0 ]; then
    break
  fi
  sleep 0.3
done

echo "[vnc-lab] Starting Fluxbox window manager..."
fluxbox >/tmp/fluxbox.log 2>&1 &
sleep 1

echo "[vnc-lab] Launching browser (${START_URL})..."
if command -v chromium-browser >/dev/null 2>&1; then
  chromium-browser \
    --no-sandbox \
    --disable-gpu \
    --disable-dev-shm-usage \
    --no-first-run \
    --no-default-browser-check \
    --window-position=0,0 \
    --window-size=1280,690 \
    "${START_URL}" >/tmp/browser.log 2>&1 &
elif command -v epiphany >/dev/null 2>&1; then
  dbus-run-session -- epiphany "${START_URL}" >/tmp/browser.log 2>&1 &
else
  xterm -geometry 100x30+40+40 >/tmp/xterm.log 2>&1 &
fi

echo "[vnc-lab] Starting x11vnc on port ${VNC_PORT}..."
if [ -n "${VNC_PASS}" ]; then
  mkdir -p /root/.vnc
  x11vnc -storepasswd "${VNC_PASS}" /root/.vnc/passwd >/dev/null
  exec x11vnc -display "${DISPLAY}" -rfbport "${VNC_PORT}" -rfbauth /root/.vnc/passwd -forever -shared -noxdamage -ncache 0
else
  exec x11vnc -display "${DISPLAY}" -rfbport "${VNC_PORT}" -nopw -forever -shared -noxdamage -ncache 0
fi

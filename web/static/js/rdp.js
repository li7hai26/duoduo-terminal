// Duoduo Terminal — HTML5 Canvas Guacamole Protocol RDP Client
import { authedUrl, escapeHtml, toast, wsUrl } from './api.js';
import { keyEventToX11Keysym } from './vnc.js';

export function encodeGuacInstruction(...elements) {
  return elements.map((el) => {
    const s = String(el ?? '');
    return `${s.length}.${s}`;
  }).join(',') + ';';
}

export class GuacParser {
  constructor(onInstruction) {
    this.onInstruction = onInstruction;
    this.buffer = '';
  }

  receive(chunk) {
    this.buffer += chunk;
    while (this.buffer.length > 0) {
      const parsed = this._parseOne(this.buffer);
      if (!parsed) break;
      this.buffer = this.buffer.slice(parsed.consumed);
      if (parsed.elements.length > 0) {
        this.onInstruction(parsed.elements[0], parsed.elements.slice(1));
      }
    }
  }

  _parseOne(buf) {
    let idx = 0;
    const elements = [];
    while (true) {
      const dot = buf.indexOf('.', idx);
      if (dot === -1) return null;
      const lenStr = buf.slice(idx, dot).trim();
      const len = parseInt(lenStr, 10);
      if (Number.isNaN(len) || len < 0) {
        // Recover by skipping to next semicolon
        const semi = buf.indexOf(';', idx);
        return semi === -1 ? null : { elements: [], consumed: semi + 1 };
      }
      const start = dot + 1;
      const end = start + len;
      if (end >= buf.length) return null;
      elements.push(buf.slice(start, end));
      const term = buf[end];
      idx = end + 1;
      if (term === ';') {
        return { elements, consumed: idx };
      }
      if (term !== ',') {
        const semi = buf.indexOf(';', idx);
        return semi === -1 ? null : { elements: [], consumed: semi + 1 };
      }
    }
  }
}

export class GuacCanvasRenderer {
  constructor(canvas) {
    this.mainCanvas = canvas;
    this.layers = new Map();
    this.layers.set(0, canvas);
    this.pendingPaths = new Map();
    this.streams = new Map();
  }

  reset() {
    this.layers.clear();
    this.layers.set(0, this.mainCanvas);
    this.pendingPaths.clear();
    this.streams.clear();
    const ctx = this.mainCanvas.getContext('2d');
    ctx.fillStyle = '#000';
    ctx.fillRect(0, 0, this.mainCanvas.width, this.mainCanvas.height);
  }

  _getLayer(index) {
    const id = parseInt(index, 10) || 0;
    if (!this.layers.has(id)) {
      const c = document.createElement('canvas');
      c.width = this.mainCanvas.width || 1280;
      c.height = this.mainCanvas.height || 800;
      this.layers.set(id, c);
    }
    return this.layers.get(id);
  }

  handleInstruction(opcode, args, callbacks = {}) {
    switch (opcode) {
      case 'size': {
        const layerIdx = parseInt(args[0], 10) || 0;
        const w = Math.max(1, parseInt(args[1], 10) || 1280);
        const h = Math.max(1, parseInt(args[2], 10) || 800);
        const layer = this._getLayer(layerIdx);
        layer.width = w;
        layer.height = h;
        if (layerIdx === 0 && callbacks.onResize) callbacks.onResize(w, h);
        break;
      }
      case 'img': {
        const streamId = args[0];
        const layerIdx = parseInt(args[2], 10) || 0;
        const mimetype = args[3] || 'image/png';
        const x = parseInt(args[4], 10) || 0;
        const y = parseInt(args[5], 10) || 0;
        this.streams.set(streamId, { layerIdx, mimetype, x, y, chunks: [] });
        break;
      }
      case 'blob': {
        const streamId = args[0];
        const s = this.streams.get(streamId);
        if (s) s.chunks.push(args[1] || '');
        break;
      }
      case 'end': {
        const streamId = args[0];
        const s = this.streams.get(streamId);
        if (s) {
          this.streams.delete(streamId);
          const b64 = s.chunks.join('');
          if (b64) {
            const img = new Image();
            const layer = this._getLayer(s.layerIdx);
            const ctx = layer.getContext('2d');
            img.onload = () => ctx.drawImage(img, s.x, s.y);
            img.src = `data:${s.mimetype};base64,${b64}`;
          }
        }
        break;
      }
      case 'rect': {
        const layerIdx = parseInt(args[0], 10) || 0;
        const rect = {
          x: parseInt(args[1], 10) || 0,
          y: parseInt(args[2], 10) || 0,
          w: parseInt(args[3], 10) || 0,
          h: parseInt(args[4], 10) || 0,
        };
        if (!this.pendingPaths.has(layerIdx)) this.pendingPaths.set(layerIdx, []);
        this.pendingPaths.get(layerIdx).push(rect);
        break;
      }
      case 'cfill': {
        const layerIdx = parseInt(args[1], 10) || 0;
        const r = parseInt(args[2], 10) || 0;
        const g = parseInt(args[3], 10) || 0;
        const b = parseInt(args[4], 10) || 0;
        const a = (parseInt(args[5], 10) ?? 255) / 255;
        const rects = this.pendingPaths.get(layerIdx) || [];
        this.pendingPaths.set(layerIdx, []);
        const layer = this._getLayer(layerIdx);
        const ctx = layer.getContext('2d');
        ctx.fillStyle = `rgba(${r},${g},${b},${a})`;
        for (const rc of rects) {
          ctx.fillRect(rc.x, rc.y, rc.w, rc.h);
        }
        break;
      }
      case 'copy':
      case 'transfer': {
        const srcIdx = parseInt(args[0], 10) || 0;
        const sx = parseInt(args[1], 10) || 0;
        const sy = parseInt(args[2], 10) || 0;
        const w = parseInt(args[3], 10) || 0;
        const h = parseInt(args[4], 10) || 0;
        const dstIdx = parseInt(args[6], 10) || 0;
        const dx = parseInt(args[7], 10) || 0;
        const dy = parseInt(args[8], 10) || 0;
        if (w > 0 && h > 0) {
          const src = this._getLayer(srcIdx);
          const dst = this._getLayer(dstIdx);
          dst.getContext('2d').drawImage(src, sx, sy, w, h, dx, dy, w, h);
        }
        break;
      }
      case 'dispose': {
        const layerIdx = parseInt(args[0], 10) || 0;
        if (layerIdx !== 0) this.layers.delete(layerIdx);
        break;
      }
      case 'sync':
        if (callbacks.onSync) callbacks.onSync(args[0]);
        break;
      case 'error':
        if (callbacks.onError) callbacks.onError(args[0] || 'Guacamole 协议错误', args[1] || '');
        break;
      default:
        break;
    }
  }
}

export class DuoduoRDP {
  constructor(opts = {}) {
    this.container = opts.container;
    this.asset = opts.asset;
    this.onStatusChange = opts.onStatusChange || (() => {});

    this.ws = null;
    this.status = 'connecting';
    this.destroyed = false;
    this.buttonMask = 0;

    this._buildDOM();
    this.renderer = new GuacCanvasRenderer(this.canvas);
    this.parser = new GuacParser((op, args) => this._onInstruction(op, args));
    this._bindEvents();
    this.connect();
  }

  _buildDOM() {
    this.container.innerHTML = `
      <div class="session-toolbar">
        <div class="session-toolbar-left">
          <span class="badge badge-rdp">RDP</span>
          <strong>${escapeHtml(this.asset?.name || '')}</strong>
          <span class="mono text-secondary">${escapeHtml(this.asset?.host || '')}:${escapeHtml(this.asset?.port || 3389)}</span>
          <span class="badge badge-muted" data-role="status">连接中...</span>
          <span class="mono text-muted" data-role="resolution">1280×800</span>
        </div>
        <div class="session-toolbar-right">
          <button class="btn btn-xs" data-act="cad">Ctrl+Alt+Del</button>
          <button class="btn btn-xs" data-act="rdp-file" title="下载本地 .rdp 快捷连接文件">下载 .rdp</button>
          <button class="btn btn-xs" data-act="fullscreen">全屏</button>
          <button class="btn btn-xs" data-act="reconnect">重连</button>
          <button class="btn btn-xs btn-danger" data-act="disconnect">断开</button>
        </div>
      </div>
      <div class="canvas-viewport" tabindex="0" data-role="viewport">
        <canvas data-role="canvas" width="1280" height="800"></canvas>
        <div class="viewport-overlay hidden" data-role="overlay"></div>
      </div>
    `;

    this.statusEl = this.container.querySelector('[data-role="status"]');
    this.resEl = this.container.querySelector('[data-role="resolution"]');
    this.viewportEl = this.container.querySelector('[data-role="viewport"]');
    this.canvas = this.container.querySelector('[data-role="canvas"]');
    this.overlayEl = this.container.querySelector('[data-role="overlay"]');
  }

  _bindEvents() {
    this.container.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-act]');
      if (!btn) return;
      const act = btn.dataset.act;
      if (act === 'cad') this.sendCtrlAltDel();
      else if (act === 'rdp-file') this.downloadRDPFile();
      else if (act === 'fullscreen') this._toggleFullscreen();
      else if (act === 'reconnect') this.connect();
      else if (act === 'disconnect') this.disconnect(true);
    });

    const getPos = (e) => {
      const rect = this.canvas.getBoundingClientRect();
      if (!rect.width || !rect.height) return { x: 0, y: 0 };
      const x = Math.max(0, Math.min(this.canvas.width - 1, Math.round((e.clientX - rect.left) * (this.canvas.width / rect.width))));
      const y = Math.max(0, Math.min(this.canvas.height - 1, Math.round((e.clientY - rect.top) * (this.canvas.height / rect.height))));
      return { x, y };
    };

    const btnBit = (b) => (b === 0 ? 1 : b === 1 ? 2 : b === 2 ? 4 : 0);

    this.canvas.addEventListener('mousemove', (e) => {
      if (this.status !== 'connected') return;
      const { x, y } = getPos(e);
      this._sendGuac('mouse', x, y, this.buttonMask);
    });

    this.canvas.addEventListener('mousedown', (e) => {
      this.viewportEl.focus();
      if (this.status !== 'connected') return;
      e.preventDefault();
      this.buttonMask |= btnBit(e.button);
      const { x, y } = getPos(e);
      this._sendGuac('mouse', x, y, this.buttonMask);
    });

    this.canvas.addEventListener('mouseup', (e) => {
      if (this.status !== 'connected') return;
      e.preventDefault();
      this.buttonMask &= ~btnBit(e.button);
      const { x, y } = getPos(e);
      this._sendGuac('mouse', x, y, this.buttonMask);
    });

    this.canvas.addEventListener('contextmenu', (e) => e.preventDefault());

    this.canvas.addEventListener('wheel', (e) => {
      if (this.status !== 'connected') return;
      e.preventDefault();
      const { x, y } = getPos(e);
      const wheelBit = e.deltaY < 0 ? 8 : 16;
      this._sendGuac('mouse', x, y, this.buttonMask | wheelBit);
      this._sendGuac('mouse', x, y, this.buttonMask);
    }, { passive: false });

    this.viewportEl.addEventListener('keydown', (e) => {
      if (this.status !== 'connected') return;
      const sym = keyEventToX11Keysym(e);
      if (sym) {
        e.preventDefault();
        this._sendGuac('key', sym, 1);
      }
    });

    this.viewportEl.addEventListener('keyup', (e) => {
      if (this.status !== 'connected') return;
      const sym = keyEventToX11Keysym(e);
      if (sym) {
        e.preventDefault();
        this._sendGuac('key', sym, 0);
      }
    });
  }

  _setStatus(status, label) {
    this.status = status;
    if (this.statusEl) {
      this.statusEl.textContent = label;
      this.statusEl.className = 'badge ' + (
        status === 'connected' ? 'badge-rdp' :
        status === 'error' ? 'badge-danger' : 'badge-muted'
      );
    }
    this.onStatusChange(status);
  }

  _showErrorBanner(title, desc) {
    this.overlayEl.innerHTML = `
      <div class="viewport-overlay-card">
        <h3>${escapeHtml(title)}</h3>
        <p class="text-secondary">${escapeHtml(desc)}</p>
        <div style="display:flex;gap:8px;flex-wrap:wrap;justify-content:center;margin-top:4px;">
          <button class="btn btn-primary btn-sm" data-ov-rdp="1">下载 .rdp 快捷文件</button>
          <button class="btn btn-sm" data-ov-retry="1">重新连接</button>
        </div>
      </div>
    `;
    this.overlayEl.classList.remove('hidden');
    this.overlayEl.querySelector('[data-ov-rdp]')?.addEventListener('click', () => this.downloadRDPFile());
    this.overlayEl.querySelector('[data-ov-retry]')?.addEventListener('click', () => this.connect());
  }

  _hideOverlay() {
    this.overlayEl.classList.add('hidden');
    this.overlayEl.innerHTML = '';
  }

  connect() {
    this.disconnect(false);
    this._hideOverlay();
    this.renderer.reset();
    this.parser = new GuacParser((op, args) => this._onInstruction(op, args));
    this.buttonMask = 0;
    this._setStatus('connecting', '连接中...');

    const width = Math.max(800, Math.floor(this.viewportEl.clientWidth || 1280));
    const height = Math.max(600, Math.floor(this.viewportEl.clientHeight || 800));
    this.canvas.width = width;
    this.canvas.height = height;
    if (this.resEl) this.resEl.textContent = `${width}×${height}`;

    const url = wsUrl(`/api/v1/ws/rdp/${encodeURIComponent(this.asset.id)}`, {
      width,
      height,
      dpi: 96,
    });

    const ws = new WebSocket(url);
    this.ws = ws;

    ws.onopen = () => {
      this._setStatus('connected', '已连接');
      this.viewportEl.focus();
    };

    ws.onmessage = (evt) => {
      if (typeof evt.data === 'string') {
        if (evt.data.startsWith('{')) {
          try {
            const msg = JSON.parse(evt.data);
            if (msg.type === 'error' || msg.error) {
              this._setStatus('error', '连接失败');
              this._showErrorBanner('RDP 网页连接失败', msg.message || msg.error || 'guacd 服务不可用');
              return;
            }
          } catch { /* fall through to Guacamole parser */ }
        }
        this.parser.receive(evt.data);
      }
    };

    ws.onerror = () => {
      this._setStatus('error', '连接异常');
      this._showErrorBanner(
        'RDP WebSocket 连接失败',
        '请确认已启动 guacd 服务，或点击下方按钮下载 .rdp 文件使用本机远程桌面连接。'
      );
    };

    ws.onclose = (evt) => {
      if (this.status !== 'error') {
        this._setStatus('disconnected', '已断开');
        if (!this.destroyed) {
          this._showErrorBanner('RDP 会话已断开', evt.reason || '远程桌面会话已结束');
        }
      }
    };
  }

  _onInstruction(opcode, args) {
    this.renderer.handleInstruction(opcode, args, {
      onResize: (w, h) => {
        if (this.resEl) this.resEl.textContent = `${w}×${h}`;
      },
      onSync: (ts) => {
        this._sendGuac('sync', ts);
      },
      onError: (msg, code) => {
        this._setStatus('error', '连接失败');
        this._showErrorBanner(
          'RDP 远程桌面错误',
          `${msg}${code ? ` (code: ${code})` : ''}。可使用下方 .rdp 文件在本地客户端连接。`
        );
      },
    });
  }

  _sendGuac(...args) {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(encodeGuacInstruction(...args));
    }
  }

  sendCtrlAltDel() {
    if (this.status !== 'connected') return;
    this._sendGuac('key', 0xffe3, 1);
    this._sendGuac('key', 0xffe9, 1);
    this._sendGuac('key', 0xffff, 1);
    setTimeout(() => {
      this._sendGuac('key', 0xffff, 0);
      this._sendGuac('key', 0xffe9, 0);
      this._sendGuac('key', 0xffe3, 0);
    }, 80);
    toast('已发送 Ctrl+Alt+Del', 'info', 1800);
  }

  downloadRDPFile() {
    const url = authedUrl(`/api/v1/assets/${encodeURIComponent(this.asset.id)}/rdp-file`);
    window.open(url, '_blank');
  }

  disconnect(userInitiated = false) {
    if (this.ws) {
      try { this.ws.close(); } catch { /* ignore */ }
      this.ws = null;
    }
    if (userInitiated) {
      this._setStatus('disconnected', '已断开');
      this._showErrorBanner('已断开 RDP 会话', '点击重新连接或下载 .rdp 文件');
    }
  }

  destroy() {
    this.destroyed = true;
    this.disconnect(false);
  }

  _toggleFullscreen() {
    if (!document.fullscreenElement) {
      this.viewportEl.requestFullscreen?.().catch(() => {});
    } else {
      document.exitFullscreen?.().catch(() => {});
    }
  }
}

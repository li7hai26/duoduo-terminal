// Duoduo Terminal — Pure-JS HTML5 Canvas RFB 3.8 VNC Client
import { escapeHtml, toast, wsUrl } from './api.js';

// ---- Standard FIPS 46-3 DES for RFB VNC Authentication (Type 2) ----
const DES_IP = [
  58,50,42,34,26,18,10,2, 60,52,44,36,28,20,12,4,
  62,54,46,38,30,22,14,6, 64,56,48,40,32,24,16,8,
  57,49,41,33,25,17,9,1,  59,51,43,35,27,19,11,3,
  61,53,45,37,29,21,13,5, 63,55,47,39,31,23,15,7,
];
const DES_FP = [
  40,8,48,16,56,24,64,32, 39,7,47,15,55,23,63,31,
  38,6,46,14,54,22,62,30, 37,5,45,13,53,21,61,29,
  36,4,44,12,52,20,60,28, 35,3,43,11,51,19,59,27,
  34,2,42,10,50,18,58,26, 33,1,41,9,49,17,57,25,
];
const DES_E = [
  32,1,2,3,4,5, 4,5,6,7,8,9, 8,9,10,11,12,13, 12,13,14,15,16,17,
  16,17,18,19,20,21, 20,21,22,23,24,25, 24,25,26,27,28,29, 28,29,30,31,32,1,
];
const DES_P = [
  16,7,20,21, 29,12,28,17, 1,15,23,26, 5,18,31,10,
  2,8,24,14,  32,27,3,9,   19,13,30,6, 22,11,4,25,
];
const DES_PC1 = [
  57,49,41,33,25,17,9,  1,58,50,42,34,26,18,
  10,2,59,51,43,35,27,  19,11,3,60,52,44,36,
  63,55,47,39,31,23,15, 7,62,54,46,38,30,22,
  14,6,61,53,45,37,29,  21,13,5,28,20,12,4,
];
const DES_PC2 = [
  14,17,11,24,1,5,  3,28,15,6,21,10, 23,19,12,4,26,8, 16,7,27,20,13,2,
  41,52,31,37,47,55, 30,40,51,45,33,48, 44,49,39,56,34,53, 46,42,50,36,29,32,
];
const DES_SHIFTS = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1];
const DES_S = [
  [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7, 0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8, 4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0, 15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13],
  [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10, 3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5, 0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15, 13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9],
  [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8, 13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1, 13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7, 1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12],
  [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15, 13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9, 10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4, 3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14],
  [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9, 14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6, 4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14, 11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3],
  [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11, 10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8, 9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6, 4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13],
  [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1, 13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6, 1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2, 6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12],
  [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7, 1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2, 7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8, 2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11],
];

function bytesToBits(bytes) {
  const bits = new Uint8Array(bytes.length * 8);
  for (let i = 0; i < bytes.length; i++) {
    for (let b = 0; b < 8; b++) {
      bits[i * 8 + b] = (bytes[i] >> (7 - b)) & 1;
    }
  }
  return bits;
}

function bitsToBytes(bits) {
  const out = new Uint8Array(bits.length / 8);
  for (let i = 0; i < out.length; i++) {
    let v = 0;
    for (let b = 0; b < 8; b++) v = (v << 1) | bits[i * 8 + b];
    out[i] = v;
  }
  return out;
}

function permute(bits, table) {
  const out = new Uint8Array(table.length);
  for (let i = 0; i < table.length; i++) out[i] = bits[table[i] - 1];
  return out;
}

function leftShift(arr, n) {
  const out = new Uint8Array(arr.length);
  for (let i = 0; i < arr.length; i++) out[i] = arr[(i + n) % arr.length];
  return out;
}

function desSubkeys(keyBytes) {
  // RFB reverses the bit order in each byte of the 8-byte key
  const rev = new Uint8Array(8);
  for (let i = 0; i < 8; i++) {
    let b = keyBytes[i] || 0;
    let r = 0;
    for (let k = 0; k < 8; k++) r = (r << 1) | ((b >> k) & 1);
    rev[i] = r;
  }
  const keyBits = permute(bytesToBits(rev), DES_PC1);
  let C = keyBits.slice(0, 28);
  let D = keyBits.slice(28, 56);
  const subkeys = [];
  for (let round = 0; round < 16; round++) {
    C = leftShift(C, DES_SHIFTS[round]);
    D = leftShift(D, DES_SHIFTS[round]);
    const cd = new Uint8Array(56);
    cd.set(C, 0);
    cd.set(D, 28);
    subkeys.push(permute(cd, DES_PC2));
  }
  return subkeys;
}

function desEncryptBlock(block8, subkeys) {
  const bits = permute(bytesToBits(block8), DES_IP);
  let L = bits.slice(0, 32);
  let R = bits.slice(32, 64);
  for (let round = 0; round < 16; round++) {
    const exp = permute(R, DES_E);
    const k = subkeys[round];
    const x = new Uint8Array(48);
    for (let i = 0; i < 48; i++) x[i] = exp[i] ^ k[i];

    const sOut = new Uint8Array(32);
    for (let box = 0; box < 8; box++) {
      const o = box * 6;
      const row = (x[o] << 1) | x[o + 5];
      const col = (x[o + 1] << 3) | (x[o + 2] << 2) | (x[o + 3] << 1) | x[o + 4];
      const val = DES_S[box][row * 16 + col];
      sOut[box * 4] = (val >> 3) & 1;
      sOut[box * 4 + 1] = (val >> 2) & 1;
      sOut[box * 4 + 2] = (val >> 1) & 1;
      sOut[box * 4 + 3] = val & 1;
    }
    const f = permute(sOut, DES_P);
    const nextR = new Uint8Array(32);
    for (let i = 0; i < 32; i++) nextR[i] = L[i] ^ f[i];
    L = R;
    R = nextR;
  }
  const pre = new Uint8Array(64);
  pre.set(R, 0);
  pre.set(L, 32);
  return bitsToBytes(permute(pre, DES_FP));
}

function rfbEncryptChallenge(challenge16, password) {
  const key = new Uint8Array(8);
  const enc = new TextEncoder().encode(password || '');
  for (let i = 0; i < 8 && i < enc.length; i++) key[i] = enc[i];
  const subkeys = desSubkeys(key);
  const out = new Uint8Array(16);
  out.set(desEncryptBlock(challenge16.slice(0, 8), subkeys), 0);
  out.set(desEncryptBlock(challenge16.slice(8, 16), subkeys), 8);
  return out;
}

// ---- X11 Keysym Mapping ----
export function keyEventToX11Keysym(e) {
  const special = {
    Backspace: 0xff08, Tab: 0xff09, Enter: 0xff0d, Escape: 0xff1b,
    Insert: 0xff63, Delete: 0xffff, Home: 0xff50, End: 0xff57,
    PageUp: 0xff55, PageDown: 0xff56,
    ArrowLeft: 0xff51, ArrowUp: 0xff52, ArrowRight: 0xff53, ArrowDown: 0xff54,
    Shift: 0xffe1, Control: 0xffe3, Alt: 0xffe9, Meta: 0xffe7,
    CapsLock: 0xffe5,
    F1: 0xffbe, F2: 0xffbf, F3: 0xffc0, F4: 0xffc1,
    F5: 0xffc2, F6: 0xffc3, F7: 0xffc4, F8: 0xffc5,
    F9: 0xffc6, F10: 0xffc7, F11: 0xffc8, F12: 0xffc9,
  };
  if (special[e.key]) return special[e.key];
  if (e.key && e.key.length === 1) {
    const code = e.key.charCodeAt(0);
    if (code >= 0x20 && code <= 0x7e) return code;
    return 0x01000000 | code;
  }
  return 0;
}

// ---- Stream ByteBuffer ----
class ByteStream {
  constructor() {
    this.buf = new Uint8Array(0);
    this.offset = 0;
  }
  append(chunk) {
    const rem = this.available();
    const next = new Uint8Array(rem + chunk.length);
    if (rem > 0) next.set(this.buf.subarray(this.offset), 0);
    next.set(chunk, rem);
    this.buf = next;
    this.offset = 0;
  }
  available() {
    return this.buf.length - this.offset;
  }
  peekU8(rel = 0) {
    return this.buf[this.offset + rel];
  }
  readBytes(n) {
    const slice = this.buf.slice(this.offset, this.offset + n);
    this.offset += n;
    this._compact();
    return slice;
  }
  readU8() {
    const v = this.buf[this.offset++];
    this._compact();
    return v;
  }
  readU16() {
    const v = (this.buf[this.offset] << 8) | this.buf[this.offset + 1];
    this.offset += 2;
    this._compact();
    return v;
  }
  readU32() {
    const v = (
      (this.buf[this.offset] * 0x1000000) +
      ((this.buf[this.offset + 1] << 16) | (this.buf[this.offset + 2] << 8) | this.buf[this.offset + 3])
    ) >>> 0;
    this.offset += 4;
    this._compact();
    return v;
  }
  readI32() {
    const u = this.readU32();
    return u | 0;
  }
  skip(n) {
    this.offset += n;
    this._compact();
  }
  _compact() {
    if (this.offset > 65536 && this.offset > this.buf.length / 2) {
      this.buf = this.buf.slice(this.offset);
      this.offset = 0;
    }
  }
}

export class DuoduoVNC {
  constructor(opts = {}) {
    this.container = opts.container;
    this.asset = opts.asset;
    this.onStatusChange = opts.onStatusChange || (() => {});

    this.ws = null;
    this.stream = new ByteStream();
    this.state = 'VERSION';
    this.status = 'connecting';
    this.destroyed = false;

    this.fbWidth = 1024;
    this.fbHeight = 768;
    this.pixelFormat = {
      bpp: 32, depth: 24, bigEndian: 0, trueColor: 1,
      rMax: 255, gMax: 255, bMax: 255, rShift: 0, gShift: 8, bShift: 16,
    };
    this.desktopName = '';
    this.buttonMask = 0;
    this.pendingRects = 0;
    this.currentRect = null;
    this.vncPassword = null;

    this._buildDOM();
    this._bindEvents();
    this.connect();
  }

  _buildDOM() {
    this.container.innerHTML = `
      <div class="session-toolbar">
        <div class="session-toolbar-left">
          <span class="badge badge-vnc">VNC</span>
          <strong>${escapeHtml(this.asset?.name || '')}</strong>
          <span class="mono text-secondary">${escapeHtml(this.asset?.host || '')}:${escapeHtml(this.asset?.port || 5900)}</span>
          <span class="badge badge-muted" data-role="status">连接中...</span>
          <span class="mono text-muted" data-role="resolution">-</span>
        </div>
        <div class="session-toolbar-right">
          <button class="btn btn-xs" data-act="cad" title="发送 Ctrl+Alt+Del">Ctrl+Alt+Del</button>
          <button class="btn btn-xs" data-act="fullscreen">全屏</button>
          <button class="btn btn-xs" data-act="reconnect">重连</button>
          <button class="btn btn-xs btn-danger" data-act="disconnect">断开</button>
        </div>
      </div>
      <div class="canvas-viewport" tabindex="0" data-role="viewport">
        <canvas data-role="canvas" width="1024" height="768"></canvas>
        <div class="viewport-overlay hidden" data-role="overlay"></div>
      </div>
    `;

    this.statusEl = this.container.querySelector('[data-role="status"]');
    this.resEl = this.container.querySelector('[data-role="resolution"]');
    this.viewportEl = this.container.querySelector('[data-role="viewport"]');
    this.canvas = this.container.querySelector('[data-role="canvas"]');
    this.ctx = this.canvas.getContext('2d');
    this.overlayEl = this.container.querySelector('[data-role="overlay"]');
  }

  _bindEvents() {
    this.container.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-act]');
      if (!btn) return;
      const act = btn.dataset.act;
      if (act === 'cad') this.sendCtrlAltDel();
      else if (act === 'fullscreen') this._toggleFullscreen();
      else if (act === 'reconnect') this.connect();
      else if (act === 'disconnect') this.disconnect(true);
    });

    // Pointer events
    const getPos = (e) => {
      const rect = this.canvas.getBoundingClientRect();
      if (!rect.width || !rect.height) return { x: 0, y: 0 };
      const x = Math.max(0, Math.min(this.fbWidth - 1, Math.round((e.clientX - rect.left) * (this.fbWidth / rect.width))));
      const y = Math.max(0, Math.min(this.fbHeight - 1, Math.round((e.clientY - rect.top) * (this.fbHeight / rect.height))));
      return { x, y };
    };

    const btnBit = (b) => (b === 0 ? 1 : b === 1 ? 2 : b === 2 ? 4 : 0);

    this.canvas.addEventListener('mousemove', (e) => {
      if (this.state !== 'NORMAL') return;
      const { x, y } = getPos(e);
      this._sendPointer(x, y, this.buttonMask);
    });

    this.canvas.addEventListener('mousedown', (e) => {
      this.viewportEl.focus();
      if (this.state !== 'NORMAL') return;
      e.preventDefault();
      this.buttonMask |= btnBit(e.button);
      const { x, y } = getPos(e);
      this._sendPointer(x, y, this.buttonMask);
    });

    this.canvas.addEventListener('mouseup', (e) => {
      if (this.state !== 'NORMAL') return;
      e.preventDefault();
      this.buttonMask &= ~btnBit(e.button);
      const { x, y } = getPos(e);
      this._sendPointer(x, y, this.buttonMask);
    });

    this.canvas.addEventListener('contextmenu', (e) => e.preventDefault());

    this.canvas.addEventListener('wheel', (e) => {
      if (this.state !== 'NORMAL') return;
      e.preventDefault();
      const { x, y } = getPos(e);
      const wheelBit = e.deltaY < 0 ? 8 : 16;
      this._sendPointer(x, y, this.buttonMask | wheelBit);
      this._sendPointer(x, y, this.buttonMask);
    }, { passive: false });

    // Keyboard events
    this.viewportEl.addEventListener('keydown', (e) => {
      if (this.state !== 'NORMAL') return;
      const sym = keyEventToX11Keysym(e);
      if (sym) {
        e.preventDefault();
        this._sendKey(sym, true);
      }
    });

    this.viewportEl.addEventListener('keyup', (e) => {
      if (this.state !== 'NORMAL') return;
      const sym = keyEventToX11Keysym(e);
      if (sym) {
        e.preventDefault();
        this._sendKey(sym, false);
      }
    });
  }

  _setStatus(status, label) {
    this.status = status;
    if (this.statusEl) {
      this.statusEl.textContent = label;
      this.statusEl.className = 'badge ' + (
        status === 'connected' ? 'badge-vnc' :
        status === 'error' ? 'badge-danger' : 'badge-muted'
      );
    }
    this.onStatusChange(status);
  }

  _showOverlay(title, desc, showRetry = true) {
    this.overlayEl.innerHTML = `
      <div class="viewport-overlay-card">
        <h3>${escapeHtml(title)}</h3>
        <p class="text-secondary">${escapeHtml(desc)}</p>
        ${showRetry ? '<button class="btn btn-primary btn-sm" data-ov-retry="1">重新连接</button>' : ''}
      </div>
    `;
    this.overlayEl.classList.remove('hidden');
    const retry = this.overlayEl.querySelector('[data-ov-retry]');
    if (retry) retry.addEventListener('click', () => this.connect());
  }

  _hideOverlay() {
    this.overlayEl.classList.add('hidden');
    this.overlayEl.innerHTML = '';
  }

  connect() {
    this.disconnect(false);
    this._hideOverlay();
    this.stream = new ByteStream();
    this.state = 'VERSION';
    this.pendingRects = 0;
    this.currentRect = null;
    this.buttonMask = 0;
    this._setStatus('connecting', '握手连接中...');

    const url = wsUrl(`/api/v1/ws/vnc/${encodeURIComponent(this.asset.id)}`);
    const ws = new WebSocket(url);
    ws.binaryType = 'arraybuffer';
    this.ws = ws;

    ws.onmessage = (evt) => {
      if (evt.data instanceof ArrayBuffer) {
        this.stream.append(new Uint8Array(evt.data));
        this._processStream();
      } else if (typeof evt.data === 'string') {
        try {
          const msg = JSON.parse(evt.data);
          if (msg.type === 'error' || msg.error) {
            this._setStatus('error', '连接错误');
            this._showOverlay('VNC 连接失败', msg.message || msg.error || '未知错误');
          }
        } catch { /* ignore */ }
      }
    };

    ws.onerror = () => {
      this._setStatus('error', '连接异常');
      this._showOverlay('VNC 连接异常', '无法建立到 VNC 服务器的 WebSocket 通道');
    };

    ws.onclose = (evt) => {
      if (this.status !== 'error') {
        this._setStatus('disconnected', '已断开');
        if (!this.destroyed) {
          this._showOverlay('VNC 会话已断开', evt.reason || '远程主机关闭了连接');
        }
      }
    };
  }

  disconnect(userInitiated = false) {
    if (this.ws) {
      try { this.ws.close(); } catch { /* ignore */ }
      this.ws = null;
    }
    if (userInitiated) {
      this._setStatus('disconnected', '已断开');
      this._showOverlay('已断开 VNC 会话', '点击下方按钮可重新连接');
    }
  }

  destroy() {
    this.destroyed = true;
    this.disconnect(false);
  }

  _sendRaw(bytes) {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(bytes);
    }
  }

  _processStream() {
    while (true) {
      if (this.state === 'VERSION') {
        if (this.stream.available() < 12) return;
        const ver = new TextDecoder().decode(this.stream.readBytes(12));
        if (!ver.startsWith('RFB ')) {
          this._setStatus('error', '协议错误');
          this._showOverlay('协议不兼容', `非 VNC/RFB 服务响应: ${ver.slice(0, 20)}`);
          this.disconnect(false);
          return;
        }
        this._sendRaw(new TextEncoder().encode('RFB 003.008\n'));
        this.state = 'SEC_COUNT';
      } else if (this.state === 'SEC_COUNT') {
        if (this.stream.available() < 1) return;
        this._secCount = this.stream.readU8();
        if (this._secCount === 0) {
          this.state = 'FAIL_REASON_LEN';
        } else {
          this.state = 'SEC_TYPES';
        }
      } else if (this.state === 'SEC_TYPES') {
        if (this.stream.available() < this._secCount) return;
        const types = this.stream.readBytes(this._secCount);
        if (types.includes(1)) {
          this._sendRaw(new Uint8Array([1]));
          this.state = 'SEC_RESULT';
        } else if (types.includes(2)) {
          this._sendRaw(new Uint8Array([2]));
          this.state = 'VNC_CHALLENGE';
        } else {
          this._setStatus('error', '认证不支持');
          this._showOverlay('不支持的 VNC 安全类型', `服务端支持类型: [${Array.from(types).join(', ')}]`);
          this.disconnect(false);
          return;
        }
      } else if (this.state === 'VNC_CHALLENGE') {
        if (this.stream.available() < 16) return;
        const challenge = this.stream.readBytes(16);
        let pwd = this.vncPassword;
        if (pwd === null) {
          pwd = prompt(`请输入 VNC (${this.asset?.name || ''}) 认证密码：`, '') ?? '';
          this.vncPassword = pwd;
        }
        const resp = rfbEncryptChallenge(challenge, pwd);
        this._sendRaw(resp);
        this.state = 'SEC_RESULT';
      } else if (this.state === 'SEC_RESULT') {
        if (this.stream.available() < 4) return;
        const status = this.stream.readU32();
        if (status === 0) {
          this._sendRaw(new Uint8Array([1])); // ClientInit: shared = 1
          this.state = 'SERVER_INIT';
        } else {
          this.vncPassword = null;
          this.state = 'FAIL_REASON_LEN';
        }
      } else if (this.state === 'FAIL_REASON_LEN') {
        if (this.stream.available() < 4) return;
        this._failLen = this.stream.readU32();
        this.state = 'FAIL_REASON';
      } else if (this.state === 'FAIL_REASON') {
        if (this.stream.available() < this._failLen) return;
        const reason = new TextDecoder().decode(this.stream.readBytes(this._failLen));
        this._setStatus('error', '认证失败');
        this._showOverlay('VNC 认证失败', reason || '密码错误或被服务器拒绝');
        this.disconnect(false);
        return;
      } else if (this.state === 'SERVER_INIT') {
        if (this.stream.available() < 24) return;
        const w = this.stream.readU16();
        const h = this.stream.readU16();
        const pf = this.stream.readBytes(16);
        const nameLen = this.stream.readU32();
        this.fbWidth = w || 1024;
        this.fbHeight = h || 768;
        this.pixelFormat = {
          bpp: pf[0],
          depth: pf[1],
          bigEndian: pf[2],
          trueColor: pf[3],
          rMax: (pf[4] << 8) | pf[5],
          gMax: (pf[6] << 8) | pf[7],
          bMax: (pf[8] << 8) | pf[9],
          rShift: pf[10],
          gShift: pf[11],
          bShift: pf[12],
        };
        this._nameLen = nameLen;
        this.state = 'SERVER_NAME';
      } else if (this.state === 'SERVER_NAME') {
        if (this.stream.available() < this._nameLen) return;
        this.desktopName = new TextDecoder().decode(this.stream.readBytes(this._nameLen));
        this.canvas.width = this.fbWidth;
        this.canvas.height = this.fbHeight;
        if (this.resEl) {
          this.resEl.textContent = `${this.desktopName ? this.desktopName + ' · ' : ''}${this.fbWidth}×${this.fbHeight}`;
        }
        this._setStatus('connected', '已连接');
        this.viewportEl.focus();

        // Request standard 32bpp little-endian RGBX pixel format
        this._sendSetPixelFormat();
        // Encodings: Raw (0), CopyRect (1), DesktopSize (-223)
        this._sendSetEncodings([0, 1, -223]);
        this._requestFramebufferUpdate(false);
        this.state = 'NORMAL';
      } else if (this.state === 'NORMAL') {
        if (!this._processServerMessage()) return;
      } else {
        return;
      }
    }
  }

  _sendSetPixelFormat() {
    const msg = new Uint8Array(20);
    msg[0] = 0; // SetPixelFormat
    msg[4] = 32; // bpp
    msg[5] = 24; // depth
    msg[6] = 0;  // bigEndian = false
    msg[7] = 1;  // trueColor = true
    msg[8] = 0; msg[9] = 255;   // rMax = 255
    msg[10] = 0; msg[11] = 255; // gMax = 255
    msg[12] = 0; msg[13] = 255; // bMax = 255
    msg[14] = 0;  // rShift
    msg[15] = 8;  // gShift
    msg[16] = 16; // bShift
    this._sendRaw(msg);
    this.pixelFormat = {
      bpp: 32, depth: 24, bigEndian: 0, trueColor: 1,
      rMax: 255, gMax: 255, bMax: 255, rShift: 0, gShift: 8, bShift: 16,
    };
  }

  _sendSetEncodings(list) {
    const msg = new Uint8Array(4 + list.length * 4);
    const dv = new DataView(msg.buffer);
    dv.setUint8(0, 2); // SetEncodings
    dv.setUint16(2, list.length, false);
    for (let i = 0; i < list.length; i++) {
      dv.setInt32(4 + i * 4, list[i], false);
    }
    this._sendRaw(msg);
  }

  _requestFramebufferUpdate(incremental) {
    const msg = new Uint8Array(10);
    const dv = new DataView(msg.buffer);
    dv.setUint8(0, 3); // FramebufferUpdateRequest
    dv.setUint8(1, incremental ? 1 : 0);
    dv.setUint16(2, 0, false);
    dv.setUint16(4, 0, false);
    dv.setUint16(6, this.fbWidth, false);
    dv.setUint16(8, this.fbHeight, false);
    this._sendRaw(msg);
  }

  _processServerMessage() {
    if (this.pendingRects > 0) {
      return this._processRect();
    }
    if (this.stream.available() < 1) return false;
    const msgType = this.stream.peekU8(0);

    if (msgType === 0) {
      // FramebufferUpdate
      if (this.stream.available() < 4) return false;
      this.stream.skip(2); // type + pad
      this.pendingRects = this.stream.readU16();
      this.currentRect = null;
      if (this.pendingRects === 0) {
        this._requestFramebufferUpdate(true);
      }
      return true;
    } else if (msgType === 1) {
      // SetColourMapEntries
      if (this.stream.available() < 6) return false;
      const count = (this.stream.buf[this.stream.offset + 4] << 8) | this.stream.buf[this.stream.offset + 5];
      if (this.stream.available() < 6 + count * 6) return false;
      this.stream.skip(6 + count * 6);
      return true;
    } else if (msgType === 2) {
      // Bell
      this.stream.skip(1);
      return true;
    } else if (msgType === 3) {
      // ServerCutText
      if (this.stream.available() < 8) return false;
      const len = (
        (this.stream.buf[this.stream.offset + 4] * 0x1000000) +
        ((this.stream.buf[this.stream.offset + 5] << 16) |
         (this.stream.buf[this.stream.offset + 6] << 8) |
         this.stream.buf[this.stream.offset + 7])
      ) >>> 0;
      if (this.stream.available() < 8 + len) return false;
      this.stream.skip(8 + len);
      return true;
    } else {
      // Unknown message type — disconnect cleanly
      this._setStatus('error', '流同步错误');
      this._showOverlay('VNC 协议流错误', `收到未知消息类型: ${msgType}`);
      this.disconnect(false);
      return false;
    }
  }

  _processRect() {
    if (!this.currentRect) {
      if (this.stream.available() < 12) return false;
      this.currentRect = {
        x: this.stream.readU16(),
        y: this.stream.readU16(),
        w: this.stream.readU16(),
        h: this.stream.readU16(),
        enc: this.stream.readI32(),
      };
    }

    const r = this.currentRect;
    if (r.enc === 0) {
      // Raw encoding
      const bppBytes = Math.max(1, this.pixelFormat.bpp >> 3);
      const needed = r.w * r.h * bppBytes;
      if (this.stream.available() < needed) return false;
      const raw = this.stream.readBytes(needed);
      if (r.w > 0 && r.h > 0) {
        this._drawRawRect(r.x, r.y, r.w, r.h, raw);
      }
    } else if (r.enc === 1) {
      // CopyRect
      if (this.stream.available() < 4) return false;
      const srcX = this.stream.readU16();
      const srcY = this.stream.readU16();
      if (r.w > 0 && r.h > 0) {
        this.ctx.drawImage(this.canvas, srcX, srcY, r.w, r.h, r.x, r.y, r.w, r.h);
      }
    } else if (r.enc === -223) {
      // DesktopSize pseudo-encoding
      this.fbWidth = r.w || this.fbWidth;
      this.fbHeight = r.h || this.fbHeight;
      this.canvas.width = this.fbWidth;
      this.canvas.height = this.fbHeight;
      if (this.resEl) this.resEl.textContent = `${this.fbWidth}×${this.fbHeight}`;
    } else {
      this._setStatus('error', '编码不支持');
      this._showOverlay('VNC 编码不支持', `收到不支持的编码类型: ${r.enc}`);
      this.disconnect(false);
      return false;
    }

    this.currentRect = null;
    this.pendingRects--;
    if (this.pendingRects === 0) {
      this._requestFramebufferUpdate(true);
    }
    return true;
  }

  _drawRawRect(x, y, w, h, raw) {
    const img = this.ctx.createImageData(w, h);
    const dst = img.data;
    const pf = this.pixelFormat;
    const total = w * h;

    if (pf.bpp === 32 && pf.bigEndian === 0 && pf.rShift === 0 && pf.gShift === 8 && pf.bShift === 16) {
      for (let i = 0; i < total; i++) {
        const o = i * 4;
        dst[o] = raw[o];
        dst[o + 1] = raw[o + 1];
        dst[o + 2] = raw[o + 2];
        dst[o + 3] = 255;
      }
    } else if (pf.bpp === 32) {
      for (let i = 0; i < total; i++) {
        const o = i * 4;
        const px = pf.bigEndian
          ? ((raw[o] << 24) | (raw[o + 1] << 16) | (raw[o + 2] << 8) | raw[o + 3]) >>> 0
          : (raw[o] | (raw[o + 1] << 8) | (raw[o + 2] << 16) | (raw[o + 3] << 24)) >>> 0;
        dst[o] = (((px >>> pf.rShift) & pf.rMax) * 255) / (pf.rMax || 1);
        dst[o + 1] = (((px >>> pf.gShift) & pf.gMax) * 255) / (pf.gMax || 1);
        dst[o + 2] = (((px >>> pf.bShift) & pf.bMax) * 255) / (pf.bMax || 1);
        dst[o + 3] = 255;
      }
    } else if (pf.bpp === 16) {
      for (let i = 0; i < total; i++) {
        const s = i * 2;
        const o = i * 4;
        const px = pf.bigEndian ? ((raw[s] << 8) | raw[s + 1]) : (raw[s] | (raw[s + 1] << 8));
        dst[o] = (((px >>> pf.rShift) & pf.rMax) * 255) / (pf.rMax || 1);
        dst[o + 1] = (((px >>> pf.gShift) & pf.gMax) * 255) / (pf.gMax || 1);
        dst[o + 2] = (((px >>> pf.bShift) & pf.bMax) * 255) / (pf.bMax || 1);
        dst[o + 3] = 255;
      }
    } else {
      for (let i = 0; i < total; i++) {
        const o = i * 4;
        const v = raw[i];
        dst[o] = v; dst[o + 1] = v; dst[o + 2] = v; dst[o + 3] = 255;
      }
    }
    this.ctx.putImageData(img, x, y);
  }

  _sendPointer(x, y, mask) {
    const msg = new Uint8Array(6);
    const dv = new DataView(msg.buffer);
    dv.setUint8(0, 5); // PointerEvent
    dv.setUint8(1, mask & 0xff);
    dv.setUint16(2, x, false);
    dv.setUint16(4, y, false);
    this._sendRaw(msg);
  }

  _sendKey(keysym, down) {
    const msg = new Uint8Array(8);
    const dv = new DataView(msg.buffer);
    dv.setUint8(0, 4); // KeyEvent
    dv.setUint8(1, down ? 1 : 0);
    dv.setUint32(4, keysym >>> 0, false);
    this._sendRaw(msg);
  }

  sendCtrlAltDel() {
    if (this.state !== 'NORMAL') return;
    this._sendKey(0xffe3, true);  // Ctrl
    this._sendKey(0xffe9, true);  // Alt
    this._sendKey(0xffff, true);  // Delete
    setTimeout(() => {
      this._sendKey(0xffff, false);
      this._sendKey(0xffe9, false);
      this._sendKey(0xffe3, false);
    }, 80);
    toast('已发送 Ctrl+Alt+Del', 'info', 1800);
  }

  _toggleFullscreen() {
    if (!document.fullscreenElement) {
      this.viewportEl.requestFullscreen?.().catch(() => {});
    } else {
      document.exitFullscreen?.().catch(() => {});
    }
  }
}

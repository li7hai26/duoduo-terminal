// Duoduo Terminal — VT100/ANSI Web Terminal Emulator + SFTP File Manager Drawer
import { api, authedUrl, copyText, escapeHtml, extractList, formatBytes, formatTime, toast, wsUrl } from './api.js';

const ANSI_16 = [
  '#1e293b', '#ef4444', '#10b981', '#f59e0b', '#3b82f6', '#a855f7', '#06b6d4', '#cbd5e1',
  '#475569', '#f87171', '#34d399', '#fbbf24', '#60a5fa', '#c084fc', '#22d3ee', '#f8fafc',
];

function color256(n) {
  if (n < 0 || n > 255) return null;
  if (n < 16) return ANSI_16[n];
  if (n >= 232) {
    const v = 8 + (n - 232) * 10;
    return `rgb(${v},${v},${v})`;
  }
  const idx = n - 16;
  const r = Math.floor(idx / 36);
  const g = Math.floor((idx % 36) / 6);
  const b = idx % 6;
  const lvl = (c) => (c === 0 ? 0 : 55 + c * 40);
  return `rgb(${lvl(r)},${lvl(g)},${lvl(b)})`;
}

function defaultAttr() {
  return { fg: null, bg: null, bold: false, dim: false, italic: false, underline: false, inverse: false };
}

function cloneAttr(a) {
  return { fg: a.fg, bg: a.bg, bold: a.bold, dim: a.dim, italic: a.italic, underline: a.underline, inverse: a.inverse };
}

function attrEqual(a, b) {
  return a.fg === b.fg && a.bg === b.bg && a.bold === b.bold && a.dim === b.dim &&
    a.italic === b.italic && a.underline === b.underline && a.inverse === b.inverse;
}

function makeEmptyRow(cols) {
  const row = new Array(cols);
  for (let i = 0; i < cols; i++) {
    row[i] = { ch: ' ', attr: defaultAttr() };
  }
  return row;
}

export class DuoduoTerminal {
  constructor(opts = {}) {
    this.container = opts.container;
    this.asset = opts.asset || null;
    this.mode = opts.mode || 'live'; // 'live' | 'replay'
    this.onStatusChange = opts.onStatusChange || (() => {});
    this.onClose = opts.onClose || (() => {});

    this.cols = opts.cols || 100;
    this.rows = opts.rows || 30;
    this.fontSize = opts.fontSize || 14;
    this.maxScrollback = 1500;

    this.ws = null;
    this.pingTimer = null;
    this.sessionId = '';
    this.gatewayLabel = '';
    this.status = 'connecting';
    this.destroyed = false;

    // SFTP state
    this.sftpOpen = false;
    this.sftpPath = '.';
    this.sftpLoading = false;

    // VT100 parser & screen state
    this.resetScreenState();
    this._renderPending = false;
    this._resizeObserver = null;
    this._resizeDebounce = null;

    this._buildDOM();
    if (this.mode === 'live') {
      this._bindEvents();
      this._measureAndResize(false);
      this.connect();
    } else {
      this._scheduleRender();
    }
  }

  resetScreenState() {
    this.scrollback = [];
    this.grid = [];
    for (let r = 0; r < this.rows; r++) this.grid.push(makeEmptyRow(this.cols));
    this.altGrid = null;
    this.altCursor = null;
    this.inAltScreen = false;
    this.cx = 0;
    this.cy = 0;
    this.savedCursor = { cx: 0, cy: 0 };
    this.scrollTop = 0;
    this.scrollBottom = this.rows - 1;
    this.showCursor = true;
    this.attr = defaultAttr();
    this.wrapPending = false;

    // Parser state: 0=normal, 1=ESC, 2=CSI, 3=OSC, 4=OSC_ESC, 5=CHARSET
    this.pState = 0;
    this.csiBuf = '';
  }

  reset() {
    this.resetScreenState();
    this._scheduleRender();
  }

  _buildDOM() {
    this.container.innerHTML = '';
    if (this.mode === 'live') {
      const gwDesc = this.asset?.gateway_type === 'ssh_gateway'
        ? 'SSH多跳网关'
        : this.asset?.gateway_type === 'security_gateway'
          ? '安全网关(反向)'
          : '直连';

      this.container.innerHTML = `
        <div class="session-toolbar">
          <div class="session-toolbar-left">
            <span class="badge badge-ssh">SSH</span>
            <strong>${escapeHtml(this.asset?.name || '')}</strong>
            <span class="mono text-secondary">${escapeHtml(this.asset?.host || '')}:${escapeHtml(this.asset?.port || 22)}</span>
            <span class="badge badge-muted" data-role="status">连接中...</span>
            <span class="badge badge-accent" data-role="gateway">${escapeHtml(gwDesc)}</span>
          </div>
          <div class="session-toolbar-right">
            <button class="btn btn-xs btn-ghost" data-act="copy" title="复制选中文本">复制</button>
            <button class="btn btn-xs btn-ghost" data-act="paste" title="从剪贴板粘贴">粘贴</button>
            <button class="btn btn-xs btn-ghost" data-act="font-dec" title="缩小字体">A-</button>
            <button class="btn btn-xs btn-ghost" data-act="font-inc" title="放大字体">A+</button>
            <button class="btn btn-xs" data-act="sftp" title="打开/关闭 SFTP 文件管理">📁 SFTP</button>
            <button class="btn btn-xs" data-act="reconnect">重连</button>
            <button class="btn btn-xs btn-danger" data-act="disconnect">断开</button>
          </div>
        </div>
        <div class="terminal-workspace">
          <div class="terminal-screen-wrap" tabindex="0" data-role="screen">
            <div class="terminal-output" data-role="output"></div>
          </div>
          <div class="sftp-drawer hidden" data-role="sftp-drawer">
            <div class="sftp-header">
              <strong>📁 SFTP 文件管理</strong>
              <div style="display:flex;gap:6px;">
                <label class="btn btn-xs btn-primary" style="margin:0;cursor:pointer;">
                  上传
                  <input type="file" data-role="sftp-upload" style="display:none;">
                </label>
                <button class="btn btn-xs" data-act="sftp-mkdir">新建目录</button>
                <button class="btn btn-xs btn-ghost" data-act="sftp-close">×</button>
              </div>
            </div>
            <div class="sftp-pathbar">
              <button class="btn btn-xs" data-act="sftp-up" title="上级目录">↑</button>
              <input type="text" data-role="sftp-path" value="." placeholder="远程路径">
              <button class="btn btn-xs" data-act="sftp-go">前往</button>
              <button class="btn btn-xs btn-ghost" data-act="sftp-refresh" title="刷新">↻</button>
            </div>
            <div class="sftp-list" data-role="sftp-list">
              <div class="empty-state">打开目录以浏览远程文件</div>
            </div>
          </div>
        </div>
      `;
    } else {
      this.container.innerHTML = `
        <div class="terminal-screen-wrap" data-role="screen">
          <div class="terminal-output" data-role="output"></div>
        </div>
      `;
    }

    this.screenEl = this.container.querySelector('[data-role="screen"]');
    this.outputEl = this.container.querySelector('[data-role="output"]');
    this.statusEl = this.container.querySelector('[data-role="status"]');
    this.gatewayEl = this.container.querySelector('[data-role="gateway"]');
    this.sftpDrawerEl = this.container.querySelector('[data-role="sftp-drawer"]');
    this.sftpPathInput = this.container.querySelector('[data-role="sftp-path"]');
    this.sftpListEl = this.container.querySelector('[data-role="sftp-list"]');
    this.sftpUploadInput = this.container.querySelector('[data-role="sftp-upload"]');
    this.outputEl.style.fontSize = `${this.fontSize}px`;
  }

  _bindEvents() {
    // Toolbar clicks
    this.container.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-act]');
      if (!btn) return;
      const act = btn.dataset.act;
      if (act === 'copy') this._copySelection();
      else if (act === 'paste') this._pasteClipboard();
      else if (act === 'font-dec') this.setFontSize(this.fontSize - 1);
      else if (act === 'font-inc') this.setFontSize(this.fontSize + 1);
      else if (act === 'sftp') this.toggleSFTP();
      else if (act === 'sftp-close') this.toggleSFTP(false);
      else if (act === 'sftp-up') this._sftpUp();
      else if (act === 'sftp-go') this._loadSFTP(this.sftpPathInput.value.trim() || '.');
      else if (act === 'sftp-refresh') this._loadSFTP(this.sftpPath);
      else if (act === 'sftp-mkdir') this._sftpMkdir();
      else if (act === 'reconnect') this.connect();
      else if (act === 'disconnect') this.disconnect(true);
    });

    if (this.sftpPathInput) {
      this.sftpPathInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          this._loadSFTP(this.sftpPathInput.value.trim() || '.');
        }
      });
    }

    if (this.sftpUploadInput) {
      this.sftpUploadInput.addEventListener('change', (e) => {
        const file = e.target.files && e.target.files[0];
        if (file) {
          this._sftpUpload(file);
          e.target.value = '';
        }
      });
    }

    // Keyboard input on terminal screen
    this.screenEl.addEventListener('keydown', (e) => this._onKeyDown(e));
    this.screenEl.addEventListener('paste', (e) => {
      e.preventDefault();
      const text = (e.clipboardData || window.clipboardData)?.getData('text');
      if (text) this.sendInput(text);
    });
    this.screenEl.addEventListener('compositionend', (e) => {
      if (e.data) this.sendInput(e.data);
    });

    // ResizeObserver for dynamic cols/rows
    if (typeof ResizeObserver !== 'undefined') {
      this._resizeObserver = new ResizeObserver(() => {
        clearTimeout(this._resizeDebounce);
        this._resizeDebounce = setTimeout(() => this._measureAndResize(true), 120);
      });
      this._resizeObserver.observe(this.screenEl);
    }
  }

  focus() {
    if (this.screenEl) this.screenEl.focus();
  }

  setFontSize(size) {
    this.fontSize = Math.max(10, Math.min(24, size));
    this.outputEl.style.fontSize = `${this.fontSize}px`;
    this._measureAndResize(true);
  }

  _measureAndResize(notifyBackend) {
    if (!this.screenEl || this.screenEl.clientWidth < 40 || this.screenEl.clientHeight < 40) return;
    const probe = document.createElement('span');
    probe.style.fontFamily = getComputedStyle(this.outputEl).fontFamily;
    probe.style.fontSize = `${this.fontSize}px`;
    probe.style.lineHeight = '1.35';
    probe.style.position = 'absolute';
    probe.style.visibility = 'hidden';
    probe.textContent = 'MMMMMMMMMM';
    document.body.appendChild(probe);
    const rect = probe.getBoundingClientRect();
    probe.remove();

    const charW = rect.width / 10 || 8.4;
    const charH = rect.height || (this.fontSize * 1.35);
    const availW = this.screenEl.clientWidth - 28;
    const availH = this.screenEl.clientHeight - 20;
    const newCols = Math.max(40, Math.floor(availW / charW));
    const newRows = Math.max(12, Math.floor(availH / charH));

    if (newCols !== this.cols || newRows !== this.rows) {
      this.resize(newCols, newRows);
      if (notifyBackend && this.ws && this.ws.readyState === WebSocket.OPEN) {
        this.ws.send(JSON.stringify({ type: 'resize', cols: this.cols, rows: this.rows }));
      }
    }
  }

  resize(newCols, newRows) {
    const oldGrid = this.grid;
    const nextGrid = [];
    for (let r = 0; r < newRows; r++) {
      const row = makeEmptyRow(newCols);
      if (r < oldGrid.length) {
        const copyLen = Math.min(newCols, oldGrid[r].length);
        for (let c = 0; c < copyLen; c++) row[c] = oldGrid[r][c];
      }
      nextGrid.push(row);
    }
    this.cols = newCols;
    this.rows = newRows;
    this.grid = nextGrid;
    this.scrollTop = 0;
    this.scrollBottom = newRows - 1;
    this.cx = Math.min(this.cx, newCols - 1);
    this.cy = Math.min(this.cy, newRows - 1);
    this._scheduleRender();
  }

  _setStatus(status, label) {
    this.status = status;
    if (this.statusEl) {
      this.statusEl.textContent = label;
      this.statusEl.className = 'badge ' + (
        status === 'connected' ? 'badge-ssh' :
        status === 'error' ? 'badge-danger' : 'badge-muted'
      );
    }
    this.onStatusChange(status);
  }

  connect() {
    this.disconnect(false);
    this._setStatus('connecting', '连接中...');
    this.write(`\r\n\x1b[36m[Duoduo Terminal]\x1b[0m 正在连接 ${this.asset.name} (${this.asset.host}:${this.asset.port})...\r\n`);

    const url = wsUrl(`/api/v1/ws/ssh/${encodeURIComponent(this.asset.id)}`, {
      cols: this.cols,
      rows: this.rows,
    });

    const ws = new WebSocket(url);
    this.ws = ws;

    ws.onopen = () => {
      this._setStatus('connected', '已连接');
      this.focus();
      ws.send(JSON.stringify({ type: 'resize', cols: this.cols, rows: this.rows }));
      this.pingTimer = setInterval(() => {
        if (this.ws && this.ws.readyState === WebSocket.OPEN) {
          this.ws.send(JSON.stringify({ type: 'ping' }));
        }
      }, 25000);
    };

    ws.onmessage = (evt) => {
      if (typeof evt.data === 'string') {
        try {
          const msg = JSON.parse(evt.data);
          if (msg.type === 'output' && typeof msg.data === 'string') {
            this.write(msg.data);
          } else if (msg.type === 'status') {
            if (msg.session_id) this.sessionId = msg.session_id;
            if (msg.gateway && this.gatewayEl) {
              this.gatewayLabel = msg.gateway;
              this.gatewayEl.textContent = msg.gateway;
            }
            if (msg.status === 'connected') {
              this._setStatus('connected', '已连接');
            } else if (msg.status === 'closed' || msg.status === 'kicked') {
              this._setStatus('disconnected', msg.status === 'kicked' ? '已被强制断开' : '已断开');
            }
          } else if (msg.type === 'error') {
            this._setStatus('error', '连接错误');
            this.write(`\r\n\x1b[31m[错误] ${msg.message || '未知错误'}\x1b[0m\r\n`);
          }
        } catch {
          this.write(evt.data);
        }
      }
    };

    ws.onerror = () => {
      this._setStatus('error', '连接异常');
    };

    ws.onclose = (evt) => {
      clearInterval(this.pingTimer);
      this.pingTimer = null;
      if (this.status !== 'error') {
        this._setStatus('disconnected', '已断开');
      }
      if (!this.destroyed) {
        this.write(`\r\n\x1b[33m[会话已关闭${evt.reason ? ': ' + evt.reason : ''}]\x1b[0m\r\n`);
      }
    };
  }

  disconnect(userInitiated = false) {
    clearInterval(this.pingTimer);
    this.pingTimer = null;
    if (this.ws) {
      try { this.ws.close(); } catch { /* ignore */ }
      this.ws = null;
    }
    if (userInitiated) {
      this._setStatus('disconnected', '已断开');
    }
  }

  destroy() {
    this.destroyed = true;
    this.disconnect(false);
    if (this._resizeObserver) {
      this._resizeObserver.disconnect();
      this._resizeObserver = null;
    }
    clearTimeout(this._resizeDebounce);
  }

  sendInput(data) {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
    this.ws.send(JSON.stringify({ type: 'input', data }));
  }

  _onKeyDown(e) {
    if (e.isComposing) return;
    // Allow browser copy/paste shortcuts
    if ((e.metaKey || (e.ctrlKey && e.shiftKey)) && (e.key === 'c' || e.key === 'C')) {
      return;
    }
    if ((e.metaKey || (e.ctrlKey && e.shiftKey)) && (e.key === 'v' || e.key === 'V')) {
      return;
    }

    let seq = null;
    if (e.ctrlKey && !e.altKey && !e.metaKey) {
      const k = e.key.toLowerCase();
      if (k.length === 1 && k >= 'a' && k <= 'z') {
        seq = String.fromCharCode(k.charCodeAt(0) - 96);
      } else if (e.key === '[') {
        seq = '\x1b';
      } else if (e.key === '\\') {
        seq = '\x1c';
      } else if (e.key === ']') {
        seq = '\x1d';
      }
    } else if (!e.metaKey) {
      const map = {
        Enter: '\r',
        Backspace: '\x7f',
        Tab: '\t',
        Escape: '\x1b',
        ArrowUp: '\x1b[A',
        ArrowDown: '\x1b[B',
        ArrowRight: '\x1b[C',
        ArrowLeft: '\x1b[D',
        Home: '\x1b[H',
        End: '\x1b[F',
        Delete: '\x1b[3~',
        Insert: '\x1b[2~',
        PageUp: '\x1b[5~',
        PageDown: '\x1b[6~',
        F1: '\x1bOP', F2: '\x1bOQ', F3: '\x1bOR', F4: '\x1bOS',
        F5: '\x1b[15~', F6: '\x1b[17~', F7: '\x1b[18~', F8: '\x1b[19~',
        F9: '\x1b[20~', F10: '\x1b[21~', F11: '\x1b[23~', F12: '\x1b[24~',
      };
      if (map[e.key]) {
        seq = map[e.key];
      } else if (e.key.length === 1) {
        seq = e.altKey ? `\x1b${e.key}` : e.key;
      }
    }

    if (seq !== null) {
      e.preventDefault();
      e.stopPropagation();
      this.sendInput(seq);
    }
  }

  _copySelection() {
    const sel = window.getSelection()?.toString();
    if (sel) copyText(sel);
    else toast('请先在终端中拖选文本', 'info', 2000);
  }

  async _pasteClipboard() {
    try {
      const text = await navigator.clipboard.readText();
      if (text) this.sendInput(text);
    } catch {
      toast('请直接使用 Ctrl+V / Cmd+V 粘贴', 'info');
    }
    this.focus();
  }

  // ---- VT100 / ANSI Stream Parser ----
  write(str) {
    if (!str) return;
    for (let i = 0; i < str.length; i++) {
      const ch = str[i];
      const code = str.charCodeAt(i);

      if (this.pState === 0) {
        if (code === 0x1b) {
          this.pState = 1;
        } else if (code === 0x0d) {
          this.cx = 0;
          this.wrapPending = false;
        } else if (code === 0x0a || code === 0x0b || code === 0x0c) {
          this._lineFeed();
        } else if (code === 0x08) {
          if (this.wrapPending) {
            this.wrapPending = false;
          } else if (this.cx > 0) {
            this.cx--;
          }
        } else if (code === 0x09) {
          this.wrapPending = false;
          this.cx = Math.min(this.cols - 1, (Math.floor(this.cx / 8) + 1) * 8);
        } else if (code === 0x07 || code === 0x00 || code === 0x0e || code === 0x0f) {
          // Ignore BEL / NUL / SI / SO
        } else if (code >= 0x20) {
          this._putChar(ch);
        }
      } else if (this.pState === 1) {
        // After ESC
        if (ch === '[') {
          this.pState = 2;
          this.csiBuf = '';
        } else if (ch === ']') {
          this.pState = 3;
        } else if (ch === '(' || ch === ')' || ch === '*' || ch === '+') {
          this.pState = 5;
        } else if (ch === '7') {
          this.savedCursor = { cx: this.cx, cy: this.cy };
          this.pState = 0;
        } else if (ch === '8') {
          this.cx = this.savedCursor.cx;
          this.cy = this.savedCursor.cy;
          this.pState = 0;
        } else if (ch === 'M') {
          // Reverse Index
          if (this.cy === this.scrollTop) this._scrollDown(1);
          else if (this.cy > 0) this.cy--;
          this.pState = 0;
        } else if (ch === 'D') {
          this._lineFeed();
          this.pState = 0;
        } else if (ch === 'E') {
          this.cx = 0;
          this._lineFeed();
          this.pState = 0;
        } else if (ch === 'c') {
          this.resetScreenState();
        } else {
          this.pState = 0;
        }
      } else if (this.pState === 2) {
        // CSI sequence
        if (code >= 0x40 && code <= 0x7e) {
          this._handleCSI(this.csiBuf, ch);
          this.pState = 0;
        } else {
          this.csiBuf += ch;
          if (this.csiBuf.length > 64) this.pState = 0;
        }
      } else if (this.pState === 3) {
        // OSC sequence (window title, etc.)
        if (code === 0x07) this.pState = 0;
        else if (code === 0x1b) this.pState = 4;
      } else if (this.pState === 4) {
        this.pState = 0; // ST (ESC \)
      } else if (this.pState === 5) {
        this.pState = 0; // Charset designation byte
      }
    }
    this._scheduleRender();
  }

  _putChar(ch) {
    if (this.wrapPending) {
      this.cx = 0;
      this._lineFeed();
      this.wrapPending = false;
    }
    if (this.cy >= 0 && this.cy < this.rows && this.cx >= 0 && this.cx < this.cols) {
      this.grid[this.cy][this.cx] = { ch, attr: cloneAttr(this.attr) };
    }
    if (this.cx === this.cols - 1) {
      this.wrapPending = true;
    } else {
      this.cx++;
    }
  }

  _lineFeed() {
    this.wrapPending = false;
    if (this.cy === this.scrollBottom) {
      this._scrollUp(1);
    } else if (this.cy < this.rows - 1) {
      this.cy++;
    }
  }

  _scrollUp(n) {
    for (let i = 0; i < n; i++) {
      const removed = this.grid.splice(this.scrollTop, 1)[0];
      if (!this.inAltScreen && this.scrollTop === 0 && removed) {
        this.scrollback.push(removed);
        if (this.scrollback.length > this.maxScrollback) {
          this.scrollback.shift();
        }
      }
      this.grid.splice(this.scrollBottom, 0, makeEmptyRow(this.cols));
    }
  }

  _scrollDown(n) {
    for (let i = 0; i < n; i++) {
      this.grid.splice(this.scrollBottom, 1);
      this.grid.splice(this.scrollTop, 0, makeEmptyRow(this.cols));
    }
  }

  _handleCSI(buf, cmd) {
    const isPrivate = buf.startsWith('?');
    const cleanBuf = isPrivate ? buf.slice(1) : buf;
    const rawParams = cleanBuf === '' ? [] : cleanBuf.split(';');
    const p = (idx, def = 1) => {
      const v = parseInt(rawParams[idx], 10);
      return Number.isNaN(v) || v === 0 ? def : v;
    };
    const p0 = (idx, def = 0) => {
      const v = parseInt(rawParams[idx], 10);
      return Number.isNaN(v) ? def : v;
    };

    if (isPrivate) {
      const modes = rawParams.map((x) => parseInt(x, 10));
      if (cmd === 'h' || cmd === 'l') {
        const enable = cmd === 'h';
        for (const m of modes) {
          if (m === 25) this.showCursor = enable;
          else if (m === 1049 || m === 47 || m === 1047) {
            if (enable && !this.inAltScreen) {
              this.altGrid = this.grid;
              this.altCursor = { cx: this.cx, cy: this.cy };
              this.grid = [];
              for (let r = 0; r < this.rows; r++) this.grid.push(makeEmptyRow(this.cols));
              this.cx = 0;
              this.cy = 0;
              this.inAltScreen = true;
            } else if (!enable && this.inAltScreen) {
              if (this.altGrid) this.grid = this.altGrid;
              if (this.altCursor) {
                this.cx = Math.min(this.altCursor.cx, this.cols - 1);
                this.cy = Math.min(this.altCursor.cy, this.rows - 1);
              }
              this.altGrid = null;
              this.inAltScreen = false;
            }
          }
        }
      }
      return;
    }

    switch (cmd) {
      case 'm':
        this._handleSGR(rawParams);
        break;
      case 'H':
      case 'f':
        this.cy = Math.max(0, Math.min(this.rows - 1, p(0, 1) - 1));
        this.cx = Math.max(0, Math.min(this.cols - 1, p(1, 1) - 1));
        this.wrapPending = false;
        break;
      case 'A':
        this.cy = Math.max(0, this.cy - p(0, 1));
        this.wrapPending = false;
        break;
      case 'B':
        this.cy = Math.min(this.rows - 1, this.cy + p(0, 1));
        this.wrapPending = false;
        break;
      case 'C':
        this.cx = Math.min(this.cols - 1, this.cx + p(0, 1));
        this.wrapPending = false;
        break;
      case 'D':
        this.cx = Math.max(0, this.cx - p(0, 1));
        this.wrapPending = false;
        break;
      case 'G':
        this.cx = Math.max(0, Math.min(this.cols - 1, p(0, 1) - 1));
        this.wrapPending = false;
        break;
      case 'd':
        this.cy = Math.max(0, Math.min(this.rows - 1, p(0, 1) - 1));
        this.wrapPending = false;
        break;
      case 'J': {
        const mode = p0(0, 0);
        if (mode === 0) {
          for (let c = this.cx; c < this.cols; c++) this.grid[this.cy][c] = { ch: ' ', attr: defaultAttr() };
          for (let r = this.cy + 1; r < this.rows; r++) this.grid[r] = makeEmptyRow(this.cols);
        } else if (mode === 1) {
          for (let r = 0; r < this.cy; r++) this.grid[r] = makeEmptyRow(this.cols);
          for (let c = 0; c <= this.cx; c++) this.grid[this.cy][c] = { ch: ' ', attr: defaultAttr() };
        } else if (mode === 2 || mode === 3) {
          for (let r = 0; r < this.rows; r++) this.grid[r] = makeEmptyRow(this.cols);
          if (mode === 3) this.scrollback = [];
        }
        break;
      }
      case 'K': {
        const mode = p0(0, 0);
        const row = this.grid[this.cy];
        if (mode === 0) {
          for (let c = this.cx; c < this.cols; c++) row[c] = { ch: ' ', attr: defaultAttr() };
        } else if (mode === 1) {
          for (let c = 0; c <= this.cx; c++) row[c] = { ch: ' ', attr: defaultAttr() };
        } else if (mode === 2) {
          this.grid[this.cy] = makeEmptyRow(this.cols);
        }
        break;
      }
      case 'P': {
        const n = p(0, 1);
        const row = this.grid[this.cy];
        row.splice(this.cx, n);
        while (row.length < this.cols) row.push({ ch: ' ', attr: defaultAttr() });
        break;
      }
      case '@': {
        const n = p(0, 1);
        const row = this.grid[this.cy];
        for (let i = 0; i < n; i++) row.splice(this.cx, 0, { ch: ' ', attr: defaultAttr() });
        row.length = this.cols;
        break;
      }
      case 'X': {
        const n = p(0, 1);
        for (let i = 0; i < n && this.cx + i < this.cols; i++) {
          this.grid[this.cy][this.cx + i] = { ch: ' ', attr: defaultAttr() };
        }
        break;
      }
      case 'L': {
        const n = p(0, 1);
        for (let i = 0; i < n; i++) {
          this.grid.splice(this.scrollBottom, 1);
          this.grid.splice(this.cy, 0, makeEmptyRow(this.cols));
        }
        break;
      }
      case 'M': {
        const n = p(0, 1);
        for (let i = 0; i < n; i++) {
          this.grid.splice(this.cy, 1);
          this.grid.splice(this.scrollBottom, 0, makeEmptyRow(this.cols));
        }
        break;
      }
      case 'S':
        this._scrollUp(p(0, 1));
        break;
      case 'T':
        this._scrollDown(p(0, 1));
        break;
      case 'r': {
        const top = Math.max(1, p(0, 1)) - 1;
        const bot = Math.min(this.rows, p(1, this.rows)) - 1;
        if (top < bot) {
          this.scrollTop = top;
          this.scrollBottom = bot;
        }
        this.cx = 0;
        this.cy = 0;
        break;
      }
      case 's':
        this.savedCursor = { cx: this.cx, cy: this.cy };
        break;
      case 'u':
        this.cx = this.savedCursor.cx;
        this.cy = this.savedCursor.cy;
        break;
    }
  }

  _handleSGR(rawParams) {
    if (rawParams.length === 0) {
      this.attr = defaultAttr();
      return;
    }
    const nums = rawParams.map((x) => (x === '' ? 0 : parseInt(x, 10)));
    for (let i = 0; i < nums.length; i++) {
      const c = nums[i];
      if (c === 0) this.attr = defaultAttr();
      else if (c === 1) this.attr.bold = true;
      else if (c === 2) this.attr.dim = true;
      else if (c === 3) this.attr.italic = true;
      else if (c === 4) this.attr.underline = true;
      else if (c === 7) this.attr.inverse = true;
      else if (c === 22) { this.attr.bold = false; this.attr.dim = false; }
      else if (c === 23) this.attr.italic = false;
      else if (c === 24) this.attr.underline = false;
      else if (c === 27) this.attr.inverse = false;
      else if (c >= 30 && c <= 37) this.attr.fg = ANSI_16[c - 30];
      else if (c === 39) this.attr.fg = null;
      else if (c >= 40 && c <= 47) this.attr.bg = ANSI_16[c - 40];
      else if (c === 49) this.attr.bg = null;
      else if (c >= 90 && c <= 97) this.attr.fg = ANSI_16[c - 90 + 8];
      else if (c >= 100 && c <= 107) this.attr.bg = ANSI_16[c - 100 + 8];
      else if (c === 38 || c === 48) {
        const isFg = c === 38;
        if (nums[i + 1] === 5 && i + 2 < nums.length) {
          const col = color256(nums[i + 2]);
          if (isFg) this.attr.fg = col;
          else this.attr.bg = col;
          i += 2;
        } else if (nums[i + 1] === 2 && i + 4 < nums.length) {
          const col = `rgb(${nums[i + 2]},${nums[i + 3]},${nums[i + 4]})`;
          if (isFg) this.attr.fg = col;
          else this.attr.bg = col;
          i += 4;
        }
      }
    }
  }

  _scheduleRender() {
    if (this._renderPending) return;
    this._renderPending = true;
    requestAnimationFrame(() => {
      this._renderPending = false;
      this._render();
    });
  }

  _renderRow(row, cursorCol) {
    let html = '';
    let lastNonSpace = row.length - 1;
    while (lastNonSpace >= 0 && row[lastNonSpace].ch === ' ' && !row[lastNonSpace].attr.bg && !row[lastNonSpace].attr.inverse && !row[lastNonSpace].attr.underline) {
      lastNonSpace--;
    }
    const endCol = Math.max(lastNonSpace, cursorCol);
    if (endCol < 0) return '<div class="term-line"> </div>';

    let runText = '';
    let runAttr = null;

    const flush = () => {
      if (!runText) return;
      const style = this._attrToStyle(runAttr);
      if (style) html += `<span style="${style}">${escapeHtml(runText)}</span>`;
      else html += escapeHtml(runText);
      runText = '';
    };

    for (let c = 0; c <= endCol; c++) {
      const cell = row[c] || { ch: ' ', attr: defaultAttr() };
      if (c === cursorCol) {
        flush();
        runAttr = null;
        html += `<span class="term-cursor">${escapeHtml(cell.ch || ' ')}</span>`;
        continue;
      }
      if (!runAttr || !attrEqual(runAttr, cell.attr)) {
        flush();
        runAttr = cell.attr;
      }
      runText += cell.ch;
    }
    flush();
    return `<div class="term-line">${html}</div>`;
  }

  _attrToStyle(a) {
    if (!a) return '';
    let fg = a.fg;
    let bg = a.bg;
    if (a.inverse) {
      const tmp = fg || '#e2e8f0';
      fg = bg || '#090d16';
      bg = tmp;
    }
    const parts = [];
    if (fg) parts.push(`color:${fg}`);
    if (bg) parts.push(`background:${bg}`);
    if (a.bold) parts.push('font-weight:700');
    if (a.dim) parts.push('opacity:0.65');
    if (a.italic) parts.push('font-style:italic');
    if (a.underline) parts.push('text-decoration:underline');
    return parts.join(';');
  }

  _render() {
    if (!this.outputEl) return;
    const wasAtBottom =
      this.screenEl.scrollHeight - this.screenEl.scrollTop - this.screenEl.clientHeight < 36;

    const lines = [];
    if (!this.inAltScreen) {
      for (let i = 0; i < this.scrollback.length; i++) {
        lines.push(this._renderRow(this.scrollback[i], -1));
      }
    }
    for (let r = 0; r < this.rows; r++) {
      const cursorCol = (this.showCursor && r === this.cy) ? this.cx : -1;
      lines.push(this._renderRow(this.grid[r], cursorCol));
    }
    this.outputEl.innerHTML = lines.join('');

    if (wasAtBottom) {
      this.screenEl.scrollTop = this.screenEl.scrollHeight;
    }
  }

  // ---- SFTP File Manager Drawer ----
  toggleSFTP(force) {
    if (!this.sftpDrawerEl) return;
    this.sftpOpen = typeof force === 'boolean' ? force : !this.sftpOpen;
    this.sftpDrawerEl.classList.toggle('hidden', !this.sftpOpen);
    if (this.sftpOpen) {
      this._loadSFTP(this.sftpPath || '.');
    }
    setTimeout(() => this._measureAndResize(true), 60);
  }

  _sftpUp() {
    let p = this.sftpPath || '.';
    if (p === '/' || p === '.') {
      this._loadSFTP('/');
      return;
    }
    p = p.replace(/\/+$/, '');
    const idx = p.lastIndexOf('/');
    this._loadSFTP(idx <= 0 ? '/' : p.slice(0, idx));
  }

  async _loadSFTP(dirPath) {
    if (!this.asset || this.sftpLoading) return;
    this.sftpLoading = true;
    this.sftpListEl.innerHTML = '<div class="empty-state">加载目录中...</div>';
    try {
      const res = await api.get(`/api/v1/sftp/${encodeURIComponent(this.asset.id)}/list?path=${encodeURIComponent(dirPath)}`);
      const actualPath = (res && typeof res === 'object' && res.path) ? res.path : dirPath;
      this.sftpPath = actualPath;
      if (this.sftpPathInput) this.sftpPathInput.value = actualPath;

      const entries = extractList(res).sort((a, b) => {
        const ad = Boolean(a.is_dir || a.isDir);
        const bd = Boolean(b.is_dir || b.isDir);
        if (ad !== bd) return ad ? -1 : 1;
        return String(a.name || '').localeCompare(String(b.name || ''));
      });

      if (entries.length === 0) {
        this.sftpListEl.innerHTML = '<div class="empty-state">目录为空</div>';
        return;
      }

      this.sftpListEl.innerHTML = entries.map((f) => {
        const isDir = Boolean(f.is_dir || f.isDir);
        const name = f.name || '';
        const fullPath = f.path || (actualPath === '/' ? `/${name}` : `${actualPath.replace(/\/+$/, '')}/${name}`);
        return `
          <div class="sftp-row">
            <div class="sftp-name" data-sftp-open="${escapeHtml(fullPath)}" data-is-dir="${isDir ? '1' : '0'}" title="${escapeHtml(fullPath)}">
              <span>${isDir ? '📁' : '📄'}</span>
              <span>${escapeHtml(name)}</span>
            </div>
            <span class="sftp-meta">${isDir ? 'DIR' : formatBytes(f.size)}</span>
            <div style="display:flex;gap:4px;">
              ${!isDir ? `<button class="btn btn-xs btn-ghost" data-sftp-dl="${escapeHtml(fullPath)}" title="下载">↓</button>` : ''}
              <button class="btn btn-xs btn-ghost text-danger" data-sftp-del="${escapeHtml(fullPath)}" title="删除">×</button>
            </div>
          </div>
        `;
      }).join('');

      this.sftpListEl.querySelectorAll('[data-sftp-open]').forEach((el) => {
        el.addEventListener('click', () => {
          if (el.dataset.isDir === '1') {
            this._loadSFTP(el.dataset.sftpOpen);
          }
        });
      });

      this.sftpListEl.querySelectorAll('[data-sftp-dl]').forEach((el) => {
        el.addEventListener('click', () => {
          const url = authedUrl(`/api/v1/sftp/${encodeURIComponent(this.asset.id)}/download`, {
            path: el.dataset.sftpDl,
          });
          window.open(url, '_blank');
        });
      });

      this.sftpListEl.querySelectorAll('[data-sftp-del]').forEach((el) => {
        el.addEventListener('click', async () => {
          const target = el.dataset.sftpDel;
          if (!confirm(`确认删除远程路径 ${target} 吗？`)) return;
          try {
            await api.del(`/api/v1/sftp/${encodeURIComponent(this.asset.id)}/remove?path=${encodeURIComponent(target)}`);
            toast('已删除', 'success');
            this._loadSFTP(this.sftpPath);
          } catch (err) {
            toast(`删除失败: ${err.message}`, 'error');
          }
        });
      });
    } catch (err) {
      this.sftpListEl.innerHTML = `<div class="empty-state text-danger">加载失败: ${escapeHtml(err.message)}</div>`;
    } finally {
      this.sftpLoading = false;
    }
  }

  async _sftpUpload(file) {
    try {
      const fd = new FormData();
      fd.append('file', file);
      fd.append('path', this.sftpPath || '.');
      toast(`正在上传 ${file.name}...`, 'info');
      await api.upload(
        `/api/v1/sftp/${encodeURIComponent(this.asset.id)}/upload?path=${encodeURIComponent(this.sftpPath || '.')}`,
        fd
      );
      toast(`上传成功: ${file.name}`, 'success');
      this._loadSFTP(this.sftpPath);
    } catch (err) {
      toast(`上传失败: ${err.message}`, 'error');
    }
  }

  async _sftpMkdir() {
    const name = prompt('请输入新目录名称：');
    if (!name || !name.trim()) return;
    const base = (this.sftpPath || '.').replace(/\/+$/, '');
    const full = base === '/' ? `/${name.trim()}` : `${base}/${name.trim()}`;
    try {
      await api.post(`/api/v1/sftp/${encodeURIComponent(this.asset.id)}/mkdir`, { path: full });
      toast('目录已创建', 'success');
      this._loadSFTP(this.sftpPath);
    } catch (err) {
      toast(`创建目录失败: ${err.message}`, 'error');
    }
  }
}

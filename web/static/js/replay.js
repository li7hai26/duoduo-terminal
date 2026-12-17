// Duoduo Terminal — Interactive Session Replay Player (.cast & .guac)
import { api, escapeHtml } from './api.js';
import { DuoduoTerminal } from './terminal.js';
import { GuacCanvasRenderer, GuacParser } from './rdp.js';

function fmtClock(sec) {
  const s = Math.max(0, Math.floor(sec || 0));
  const m = Math.floor(s / 60);
  const r = s % 60;
  return `${String(m).padStart(2, '0')}:${String(r).padStart(2, '0')}`;
}

export class SessionReplayPlayer {
  constructor(opts = {}) {
    this.container = opts.container;
    this.session = opts.session;
    this.format = (opts.session?.recording_format || '').toLowerCase();

    this.events = []; // [{ time (sec), type, data }]
    this.duration = 0;
    this.currentTime = 0;
    this.cursorIdx = 0;
    this.playing = false;
    this.speed = 1;
    this._raf = null;
    this._lastTick = 0;
    this.destroyed = false;

    this.term = null;
    this.guacRenderer = null;

    this._buildDOM();
    this._load();
  }

  _buildDOM() {
    this.container.innerHTML = `
      <div class="replay-container">
        <div class="replay-stage" data-role="stage">
          <div class="empty-state">正在加载会话录像...</div>
        </div>
        <div class="replay-controls">
          <button class="btn btn-primary btn-sm" data-act="toggle">▶ 播放</button>
          <button class="btn btn-sm" data-act="restart">↺ 重播</button>
          <input type="range" class="replay-scrubber" data-role="scrubber" min="0" max="1000" value="0" step="1">
          <span class="replay-time" data-role="time">00:00 / 00:00</span>
          <select data-role="speed" style="width:76px;padding:4px 6px;">
            <option value="0.5">0.5x</option>
            <option value="1" selected>1x</option>
            <option value="2">2x</option>
            <option value="4">4x</option>
          </select>
        </div>
      </div>
    `;

    this.stageEl = this.container.querySelector('[data-role="stage"]');
    this.toggleBtn = this.container.querySelector('[data-act="toggle"]');
    this.restartBtn = this.container.querySelector('[data-act="restart"]');
    this.scrubber = this.container.querySelector('[data-role="scrubber"]');
    this.timeEl = this.container.querySelector('[data-role="time"]');
    this.speedSel = this.container.querySelector('[data-role="speed"]');

    this.toggleBtn.addEventListener('click', () => {
      if (this.playing) this.pause();
      else this.play();
    });

    this.restartBtn.addEventListener('click', () => {
      this.seek(0);
      this.play();
    });

    this.scrubber.addEventListener('input', () => {
      const target = (Number(this.scrubber.value) / 1000) * this.duration;
      this.seek(target);
    });

    this.speedSel.addEventListener('change', () => {
      this.speed = Number(this.speedSel.value) || 1;
    });
  }

  async _load() {
    try {
      const raw = await api.getText(`/api/v1/sessions/${encodeURIComponent(this.session.id)}/recording`);
      if (this.destroyed) return;
      if (!raw || !raw.trim()) {
        this.stageEl.innerHTML = '<div class="empty-state">录像文件为空</div>';
        return;
      }

      const trimmed = raw.trimStart();
      if (this.format === 'cast' || (!this.format && trimmed.startsWith('{'))) {
        this.format = 'cast';
        this._parseCast(raw);
      } else {
        this.format = 'guac';
        this._parseGuac(raw);
      }

      this._updateUI();
      this.play();
    } catch (err) {
      this.stageEl.innerHTML = `<div class="empty-state text-danger">加载录像失败: ${escapeHtml(err.message)}</div>`;
    }
  }

  _parseCast(raw) {
    const lines = raw.split(/\r?\n/);
    let cols = 100;
    let rows = 28;
    let startIdx = 0;

    if (lines.length > 0 && lines[0].trim().startsWith('{')) {
      try {
        const hdr = JSON.parse(lines[0]);
        if (hdr.width) cols = hdr.width;
        if (hdr.height) rows = hdr.height;
      } catch { /* ignore */ }
      startIdx = 1;
    }

    this.events = [];
    for (let i = startIdx; i < lines.length; i++) {
      const line = lines[i].trim();
      if (!line) continue;
      try {
        const ev = JSON.parse(line);
        if (Array.isArray(ev) && ev.length >= 3 && ev[1] === 'o') {
          this.events.push({ time: Number(ev[0]) || 0, data: String(ev[2]) });
        }
      } catch { /* ignore malformed line */ }
    }

    this.duration = this.events.length > 0 ? this.events[this.events.length - 1].time : 0;
    this.term = new DuoduoTerminal({
      container: this.stageEl,
      mode: 'replay',
      cols,
      rows,
      fontSize: 13,
    });
  }

  _parseGuac(raw) {
    const canvas = document.createElement('canvas');
    canvas.width = 1280;
    canvas.height = 800;
    this.stageEl.innerHTML = '';
    this.stageEl.appendChild(canvas);
    this.guacRenderer = new GuacCanvasRenderer(canvas);

    this.events = [];
    let baseTs = null;
    let currentTime = 0;

    const parser = new GuacParser((op, args) => {
      if (op === 'sync' && args[0]) {
        const ts = Number(args[0]);
        if (!Number.isNaN(ts)) {
          if (baseTs === null) baseTs = ts;
          // Handle both ms timestamps and sec timestamps
          const diff = ts - baseTs;
          currentTime = diff > 100000 ? diff / 1000 : (ts > 1e11 ? diff / 1000 : diff);
          if (currentTime < 0) currentTime = 0;
        }
      }
      this.events.push({ time: currentTime, op, args });
    });

    // Support both raw Guacamole stream and timestamp-prefixed lines (`elapsed_ms <instruction>`)
    const lines = raw.split(/\r?\n/);
    let hasPrefix = false;
    for (const l of lines) {
      const t = l.trim();
      if (!t) continue;
      const m = t.match(/^(\d+(?:\.\d+)?)\s+(\d+\..*;)$/);
      if (m) {
        hasPrefix = true;
        currentTime = Number(m[1]);
        parser.receive(m[2]);
      } else if (!hasPrefix) {
        parser.receive(t);
      }
    }

    this.duration = this.events.length > 0 ? this.events[this.events.length - 1].time : 0;
  }

  _applyEvent(ev) {
    if (this.format === 'cast' && this.term) {
      this.term.write(ev.data);
    } else if (this.format === 'guac' && this.guacRenderer) {
      this.guacRenderer.handleInstruction(ev.op, ev.args);
    }
  }

  seek(targetSec) {
    const t = Math.max(0, Math.min(this.duration, targetSec));
    if (t < this.currentTime || t === 0) {
      if (this.term) this.term.reset();
      if (this.guacRenderer) this.guacRenderer.reset();
      this.cursorIdx = 0;
    }
    while (this.cursorIdx < this.events.length && this.events[this.cursorIdx].time <= t) {
      this._applyEvent(this.events[this.cursorIdx]);
      this.cursorIdx++;
    }
    this.currentTime = t;
    this._updateUI();
  }

  play() {
    if (this.playing || this.events.length === 0) return;
    if (this.currentTime >= this.duration && this.duration > 0) {
      this.seek(0);
    }
    this.playing = true;
    this._lastTick = performance.now();
    this.toggleBtn.textContent = '⏸ 暂停';
    this._tick();
  }

  pause() {
    this.playing = false;
    if (this._raf) {
      cancelAnimationFrame(this._raf);
      this._raf = null;
    }
    if (this.toggleBtn) this.toggleBtn.textContent = '▶ 播放';
  }

  _tick() {
    if (!this.playing || this.destroyed) return;
    const now = performance.now();
    const dt = ((now - this._lastTick) / 1000) * this.speed;
    this._lastTick = now;

    this.currentTime = Math.min(this.duration, this.currentTime + dt);
    while (this.cursorIdx < this.events.length && this.events[this.cursorIdx].time <= this.currentTime) {
      this._applyEvent(this.events[this.cursorIdx]);
      this.cursorIdx++;
    }
    this._updateUI();

    if (this.cursorIdx >= this.events.length) {
      this.pause();
      return;
    }
    this._raf = requestAnimationFrame(() => this._tick());
  }

  _updateUI() {
    if (this.timeEl) {
      this.timeEl.textContent = `${fmtClock(this.currentTime)} / ${fmtClock(this.duration)}`;
    }
    if (this.scrubber) {
      this.scrubber.value = this.duration > 0 ? Math.round((this.currentTime / this.duration) * 1000) : 0;
    }
  }

  destroy() {
    this.destroyed = true;
    this.pause();
    if (this.term) this.term.destroy();
  }
}

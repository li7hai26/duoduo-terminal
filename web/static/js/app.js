// Duoduo Terminal — Main SPA Controller
import {
  api, clearAuth, copyText, escapeHtml, extractList,
  formatBytes, formatDuration, formatTime, getToken, getUser, setAuth, toast,
} from './api.js';
import { DuoduoTerminal } from './terminal.js';
import { DuoduoVNC } from './vnc.js';
import { DuoduoRDP } from './rdp.js';
import { SessionReplayPlayer } from './replay.js';

const state = {
  user: null,
  route: 'dashboard',
  activeTab: 'console', // 'console' | sessionTabId
  sessions: new Map(),  // tabId -> { id, asset, instance, paneEl, status }
  tabCounter: 0,

  // Cached lookup maps
  assets: [],
  credentials: [],
  sshGateways: [],
  securityGateways: [],

  // View filters
  assetProtoFilter: 'all',
  assetSearch: '',
  sessionSubTab: 'active', // 'active' | 'history'
  commandSearch: '',
};

const ROUTE_TITLES = {
  dashboard: '概览',
  assets: '资产管理',
  'ssh-gateways': 'SSH 网关 (正向跳转)',
  'security-gateways': '安全网关 (反向连接)',
  credentials: '凭证管理',
  sessions: '会话审计',
  commands: '命令审计',
  'login-logs': '登录日志',
  users: '用户管理',
};

// ---- DOM References ----
const loginView = document.getElementById('login-view');
const appShell = document.getElementById('app-shell');
const viewContainer = document.getElementById('view-container');
const sessionContainers = document.getElementById('session-containers');
const workspaceTabs = document.getElementById('workspace-tabs');
const modalRoot = document.getElementById('modal-root');

// ---- Modal Helpers ----
let activeModalCleanup = null;

function openModal({ title, bodyHtml, footerHtml = '', size = '', onMount = null, onClose = null }) {
  closeModal();
  modalRoot.innerHTML = `
    <div class="modal-dialog ${size}">
      <div class="modal-header">
        <h3 class="modal-title">${escapeHtml(title)}</h3>
        <button class="modal-close" data-modal-close="1">&times;</button>
      </div>
      <div class="modal-body">${bodyHtml}</div>
      ${footerHtml ? `<div class="modal-footer">${footerHtml}</div>` : ''}
    </div>
  `;
  modalRoot.classList.remove('hidden');
  activeModalCleanup = onClose;

  modalRoot.querySelectorAll('[data-modal-close]').forEach((el) => {
    el.addEventListener('click', closeModal);
  });
  modalRoot.onclick = (e) => {
    if (e.target === modalRoot) closeModal();
  };
  if (onMount) onMount(modalRoot);
}

function closeModal() {
  if (activeModalCleanup) {
    try { activeModalCleanup(); } catch { /* ignore */ }
    activeModalCleanup = null;
  }
  modalRoot.classList.add('hidden');
  modalRoot.innerHTML = '';
}

// ---- Auth Flow ----
function showLogin() {
  closeAllLiveSessions();
  appShell.classList.add('hidden');
  loginView.classList.remove('hidden');
  document.getElementById('login-username')?.focus();
}

function showApp() {
  loginView.classList.add('hidden');
  appShell.classList.remove('hidden');

  const u = state.user || {};
  const name = u.display_name || u.username || 'User';
  document.getElementById('sidebar-user-avatar').textContent = name.charAt(0).toUpperCase();
  document.getElementById('sidebar-user-name').textContent = name;
  document.getElementById('sidebar-user-role').textContent = roleLabel(u.role);
  document.getElementById('nav-admin-section').classList.toggle('hidden', u.role !== 'admin');

  const hashRoute = location.hash.replace(/^#/, '');
  navigate(ROUTE_TITLES[hashRoute] ? hashRoute : 'dashboard');
}

function roleLabel(role) {
  if (role === 'admin') return '管理员 (admin)';
  if (role === 'auditor') return '审计员 (auditor)';
  return '运维员 (operator)';
}

function protocolBadge(proto) {
  const p = (proto || '').toLowerCase();
  if (p === 'ssh') return '<span class="badge badge-ssh">SSH</span>';
  if (p === 'vnc') return '<span class="badge badge-vnc">VNC</span>';
  if (p === 'rdp') return '<span class="badge badge-rdp">RDP</span>';
  return `<span class="badge badge-muted">${escapeHtml(proto)}</span>`;
}

function gatewayBadge(asset) {
  const gt = asset.gateway_type || 'direct';
  if (gt === 'ssh_gateway') {
    const gw = state.sshGateways.find((g) => g.id === asset.ssh_gateway_id);
    const label = gw ? `SSH网关 · ${gw.name}` : 'SSH多跳网关';
    return `<span class="badge badge-accent">⇄ ${escapeHtml(label)}</span>`;
  }
  if (gt === 'security_gateway') {
    const gw = state.securityGateways.find((g) => g.id === asset.security_gateway_id);
    const label = gw ? `安全网关 · ${gw.name}` : '安全网关(反向)';
    return `<span class="badge badge-vnc">⛨ ${escapeHtml(label)}</span>`;
  }
  return '<span class="badge badge-muted">直连</span>';
}

function sessionStatusBadge(status) {
  if (status === 'active') return '<span class="badge badge-ssh"><span class="status-dot online"></span> 在线</span>';
  if (status === 'kicked') return '<span class="badge badge-danger">已强制断开</span>';
  if (status === 'failed') return '<span class="badge badge-danger">失败</span>';
  return '<span class="badge badge-muted">已关闭</span>';
}

// ---- Workspace Multi-Tab Management ----
function renderWorkspaceTabs() {
  const consoleTitle = ROUTE_TITLES[state.route] || '管理控制台';
  let html = `
    <button class="ws-tab ${state.activeTab === 'console' ? 'active' : ''}" data-tab="console">
      <span class="ws-tab-dot console"></span>
      <span class="ws-tab-label">${escapeHtml(consoleTitle)}</span>
    </button>
  `;

  for (const [tabId, sess] of state.sessions.entries()) {
    const proto = (sess.asset.protocol || 'ssh').toLowerCase();
    const dotCls = sess.status === 'connected' ? proto : 'disconnected';
    html += `
      <div class="ws-tab ${state.activeTab === tabId ? 'active' : ''}" data-tab="${escapeHtml(tabId)}">
        <span class="ws-tab-dot ${dotCls}"></span>
        <span class="ws-tab-label">${escapeHtml(proto.toUpperCase())} · ${escapeHtml(sess.asset.name)}</span>
        <span class="ws-tab-close" data-close-tab="${escapeHtml(tabId)}" title="关闭会话">&times;</span>
      </div>
    `;
  }

  workspaceTabs.innerHTML = html;
  workspaceTabs.querySelectorAll('[data-tab]').forEach((el) => {
    el.addEventListener('click', (e) => {
      const closeBtn = e.target.closest('[data-close-tab]');
      if (closeBtn) {
        e.stopPropagation();
        closeLiveSession(closeBtn.dataset.closeTab);
        return;
      }
      switchTab(el.dataset.tab);
    });
  });
}

function switchTab(tabId) {
  state.activeTab = tabId;
  renderWorkspaceTabs();

  if (tabId === 'console') {
    viewContainer.classList.remove('hidden');
    sessionContainers.classList.add('hidden');
  } else {
    viewContainer.classList.add('hidden');
    sessionContainers.classList.remove('hidden');
    for (const [id, sess] of state.sessions.entries()) {
      const isCurrent = id === tabId;
      sess.paneEl.classList.toggle('hidden', !isCurrent);
      if (isCurrent && sess.instance?.focus) {
        setTimeout(() => sess.instance.focus(), 30);
      }
    }
  }
}

function openAssetSession(asset) {
  const tabId = `sess-${++state.tabCounter}`;
  const paneEl = document.createElement('div');
  paneEl.className = 'session-pane';
  sessionContainers.appendChild(paneEl);

  const entry = { id: tabId, asset, paneEl, instance: null, status: 'connecting' };
  state.sessions.set(tabId, entry);

  const onStatusChange = (st) => {
    entry.status = st;
    renderWorkspaceTabs();
  };

  switchTab(tabId);

  const proto = (asset.protocol || 'ssh').toLowerCase();
  if (proto === 'vnc') {
    entry.instance = new DuoduoVNC({ container: paneEl, asset, onStatusChange });
  } else if (proto === 'rdp') {
    entry.instance = new DuoduoRDP({ container: paneEl, asset, onStatusChange });
  } else {
    entry.instance = new DuoduoTerminal({ container: paneEl, asset, mode: 'live', onStatusChange });
  }
}

function closeLiveSession(tabId) {
  const entry = state.sessions.get(tabId);
  if (!entry) return;
  try { entry.instance?.destroy(); } catch { /* ignore */ }
  entry.paneEl.remove();
  state.sessions.delete(tabId);
  if (state.activeTab === tabId) {
    const keys = Array.from(state.sessions.keys());
    switchTab(keys.length > 0 ? keys[keys.length - 1] : 'console');
  } else {
    renderWorkspaceTabs();
  }
}

function closeAllLiveSessions() {
  for (const tabId of Array.from(state.sessions.keys())) {
    closeLiveSession(tabId);
  }
}

// ---- Navigation ----
function navigate(route) {
  if (!ROUTE_TITLES[route]) route = 'dashboard';
  state.route = route;
  if (location.hash !== `#${route}`) {
    history.replaceState(null, '', `#${route}`);
  }

  document.querySelectorAll('#sidebar-nav .nav-item').forEach((el) => {
    el.classList.toggle('active', el.dataset.route === route);
  });

  switchTab('console');
  renderCurrentView();
}

async function renderCurrentView() {
  viewContainer.innerHTML = '<div class="empty-state">加载中...</div>';
  try {
    switch (state.route) {
      case 'dashboard': await renderDashboard(); break;
      case 'assets': await renderAssets(); break;
      case 'ssh-gateways': await renderSSHGateways(); break;
      case 'security-gateways': await renderSecurityGateways(); break;
      case 'credentials': await renderCredentials(); break;
      case 'sessions': await renderSessions(); break;
      case 'commands': await renderCommands(); break;
      case 'login-logs': await renderLoginLogs(); break;
      case 'users': await renderUsers(); break;
    }
  } catch (err) {
    viewContainer.innerHTML = `<div class="card"><div class="empty-state text-danger">加载失败: ${escapeHtml(err.message)}</div></div>`;
  }
}

async function preloadGatewaysAndCredentials() {
  const [creds, sshGws, secGws] = await Promise.all([
    api.get('/api/v1/credentials').then(extractList).catch(() => []),
    api.get('/api/v1/ssh-gateways').then(extractList).catch(() => []),
    api.get('/api/v1/security-gateways').then(extractList).catch(() => []),
  ]);
  state.credentials = creds;
  state.sshGateways = sshGws;
  state.securityGateways = secGws;
}

// =========================================================================
// 1. Dashboard (概览)
// =========================================================================
async function renderDashboard() {
  const [stats, assetsRes, secGwsRes] = await Promise.all([
    api.get('/api/v1/dashboard/stats').catch(() => ({})),
    api.get('/api/v1/assets').then(extractList).catch(() => []),
    api.get('/api/v1/security-gateways').then(extractList).catch(() => []),
  ]);
  state.assets = assetsRes;
  state.securityGateways = secGwsRes;

  const sshCount = stats.ssh_assets ?? assetsRes.filter((a) => a.protocol === 'ssh').length;
  const vncCount = stats.vnc_assets ?? assetsRes.filter((a) => a.protocol === 'vnc').length;
  const rdpCount = stats.rdp_assets ?? assetsRes.filter((a) => a.protocol === 'rdp').length;
  const totalAssets = stats.total_assets ?? assetsRes.length;
  const sshGwCount = stats.ssh_gateways ?? stats.total_ssh_gateways ?? 0;
  const secOnline = stats.online_security_gateways ?? secGwsRes.filter((g) => g.status === 'online').length;
  const secTotal = stats.total_security_gateways ?? secGwsRes.length;
  const activeSessions = stats.active_sessions ?? 0;
  const totalCommands = stats.total_commands ?? stats.audit_commands ?? 0;

  const recentAssets = assetsRes.slice(0, 8);

  viewContainer.innerHTML = `
    <div class="page-header">
      <div>
        <h2 class="page-title">系统概览</h2>
        <div class="page-subtitle">实时掌握资产接入、多跳与安全网关状态及审计动态</div>
      </div>
      <button class="btn btn-primary btn-sm" id="dash-new-asset">+ 新建资产</button>
    </div>

    <div class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">资产总数</div>
        <div class="kpi-value">${totalAssets}</div>
        <div class="kpi-sub">
          <span class="text-success">SSH ${sshCount}</span>
          <span style="color:var(--cyan);">VNC ${vncCount}</span>
          <span style="color:var(--amber);">RDP ${rdpCount}</span>
        </div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">SSH 网关 (正向多跳)</div>
        <div class="kpi-value">${sshGwCount}</div>
        <div class="kpi-sub"><span>支持任意层级跳板链</span></div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">安全网关 (反向代理)</div>
        <div class="kpi-value"><span class="text-success">${secOnline}</span> / ${secTotal}</div>
        <div class="kpi-sub"><span>在线 Agent / 总数</span></div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">当前在线会话</div>
        <div class="kpi-value">${activeSessions}</div>
        <div class="kpi-sub"><span>支持实时监控与强制断开</span></div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">累计审计命令</div>
        <div class="kpi-value">${totalCommands}</div>
        <div class="kpi-sub"><span>SSH 全量命令与录像留痕</span></div>
      </div>
    </div>

    <div class="dashboard-grid">
      <div class="card">
        <div class="card-header">
          <h3 class="card-title">快速连接资产</h3>
          <button class="btn btn-ghost btn-xs" id="dash-all-assets">查看全部 →</button>
        </div>
        ${recentAssets.length === 0 ? '<div class="empty-state">暂无资产，点击右上角「新建资产」开始接入</div>' : `
          <div class="quick-assets-grid">
            ${recentAssets.map((a) => `
              <div class="quick-asset-item">
                <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;">
                  <strong style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(a.name)}</strong>
                  ${protocolBadge(a.protocol)}
                </div>
                <div class="mono text-secondary">${escapeHtml(a.host)}:${escapeHtml(a.port)}</div>
                <div style="display:flex;align-items:center;justify-content:space-between;margin-top:2px;">
                  <span class="text-muted" style="font-size:12px;">${escapeHtml(a.username || '-')}</span>
                  <button class="btn btn-success btn-xs" data-quick-connect="${escapeHtml(a.id)}">连接</button>
                </div>
              </div>
            `).join('')}
          </div>
        `}
      </div>

      <div class="card">
        <div class="card-header">
          <h3 class="card-title">安全网关在线状态</h3>
          <button class="btn btn-ghost btn-xs" id="dash-all-secgw">管理 →</button>
        </div>
        ${secGwsRes.length === 0 ? '<div class="empty-state">尚未配置反向安全网关</div>' : `
          <div style="display:flex;flex-direction:column;gap:10px;">
            ${secGwsRes.map((g) => `
              <div style="display:flex;align-items:center;justify-content:space-between;padding:10px 12px;background:var(--bg-surface);border:1px solid var(--border);border-radius:8px;">
                <div>
                  <div style="display:flex;align-items:center;gap:8px;">
                    <span class="status-dot ${g.status === 'online' ? 'online' : 'offline'}"></span>
                    <strong>${escapeHtml(g.name)}</strong>
                  </div>
                  <div class="mono text-muted" style="font-size:11.5px;margin-top:3px;">
                    ${escapeHtml(g.remote_ip || '-')} · ${escapeHtml(g.os || '-')}/${escapeHtml(g.arch || '-')}
                  </div>
                </div>
                <div style="text-align:right;">
                  <div class="mono" style="font-size:12px;">${g.status === 'online' ? `${g.latency_ms ?? 0} ms` : '离线'}</div>
                  <div class="text-muted" style="font-size:11.5px;">隧道: ${g.active_tunnels ?? 0}</div>
                </div>
              </div>
            `).join('')}
          </div>
        `}
      </div>
    </div>
  `;

  document.getElementById('dash-new-asset')?.addEventListener('click', () => openAssetModal(null));
  document.getElementById('dash-all-assets')?.addEventListener('click', () => navigate('assets'));
  document.getElementById('dash-all-secgw')?.addEventListener('click', () => navigate('security-gateways'));
  viewContainer.querySelectorAll('[data-quick-connect]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const asset = state.assets.find((a) => a.id === btn.dataset.quickConnect);
      if (asset) openAssetSession(asset);
    });
  });
}

// =========================================================================
// 2. Assets (资产管理)
// =========================================================================
async function renderAssets() {
  await preloadGatewaysAndCredentials();
  state.assets = await api.get('/api/v1/assets').then(extractList);

  const filtered = state.assets.filter((a) => {
    if (state.assetProtoFilter !== 'all' && a.protocol !== state.assetProtoFilter) return false;
    if (state.assetSearch) {
      const q = state.assetSearch.toLowerCase();
      const hay = `${a.name} ${a.host} ${a.tags || ''} ${a.description || ''}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  viewContainer.innerHTML = `
    <div class="page-header">
      <div>
        <h2 class="page-title">资产管理</h2>
        <div class="page-subtitle">统一纳管 SSH / VNC / RDP 主机，支持直连、SSH 多跳网关与反向安全网关</div>
      </div>
      <button class="btn btn-primary btn-sm" id="btn-new-asset">+ 新建资产</button>
    </div>

    <div class="toolbar">
      <div class="toolbar-left">
        <div class="pill-group" id="asset-proto-pills">
          <button class="pill-btn ${state.assetProtoFilter === 'all' ? 'active' : ''}" data-proto="all">全部 (${state.assets.length})</button>
          <button class="pill-btn ${state.assetProtoFilter === 'ssh' ? 'active' : ''}" data-proto="ssh">SSH</button>
          <button class="pill-btn ${state.assetProtoFilter === 'vnc' ? 'active' : ''}" data-proto="vnc">VNC</button>
          <button class="pill-btn ${state.assetProtoFilter === 'rdp' ? 'active' : ''}" data-proto="rdp">RDP</button>
        </div>
      </div>
      <div class="toolbar-right">
        <input type="search" id="asset-search" class="search-input" placeholder="搜索名称 / IP / 标签..." value="${escapeHtml(state.assetSearch)}">
      </div>
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>名称</th>
            <th>协议</th>
            <th>主机地址</th>
            <th>账号</th>
            <th>网关路由</th>
            <th>标签</th>
            <th>操作</th>
          </tr>
        </thead>
        <tbody>
          ${filtered.length === 0 ? `<tr><td colspan="7"><div class="empty-state">暂无匹配资产</div></td></tr>` : filtered.map((a) => `
            <tr>
              <td>
                <strong>${escapeHtml(a.name)}</strong>
                ${a.description ? `<div class="text-muted" style="font-size:12px;">${escapeHtml(a.description)}</div>` : ''}
              </td>
              <td>${protocolBadge(a.protocol)}</td>
              <td class="mono">${escapeHtml(a.host)}:${escapeHtml(a.port)}</td>
              <td class="mono text-secondary">${escapeHtml(a.username || (a.credential_id ? '[引用凭证]' : '-'))}</td>
              <td>${gatewayBadge(a)}</td>
              <td>${a.tags ? a.tags.split(',').map((t) => `<span class="badge badge-muted" style="margin-right:4px;">${escapeHtml(t.trim())}</span>`).join('') : '<span class="text-muted">-</span>'}</td>
              <td>
                <div class="actions-cell">
                  <button class="btn btn-success btn-xs" data-act="connect" data-id="${escapeHtml(a.id)}">连接</button>
                  <button class="btn btn-xs" data-act="test" data-id="${escapeHtml(a.id)}">测试</button>
                  <button class="btn btn-xs btn-ghost" data-act="edit" data-id="${escapeHtml(a.id)}">编辑</button>
                  <button class="btn btn-xs btn-ghost text-danger" data-act="delete" data-id="${escapeHtml(a.id)}">删除</button>
                </div>
              </td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    </div>
  `;

  document.getElementById('btn-new-asset')?.addEventListener('click', () => openAssetModal(null));
  document.getElementById('asset-proto-pills')?.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-proto]');
    if (!btn) return;
    state.assetProtoFilter = btn.dataset.proto;
    renderAssets();
  });
  const searchEl = document.getElementById('asset-search');
  searchEl?.addEventListener('input', () => {
    state.assetSearch = searchEl.value.trim();
    renderAssets();
  });

  viewContainer.querySelectorAll('[data-act]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const id = btn.dataset.id;
      const asset = state.assets.find((x) => x.id === id);
      if (!asset) return;
      const act = btn.dataset.act;
      if (act === 'connect') {
        openAssetSession(asset);
      } else if (act === 'edit') {
        openAssetModal(asset);
      } else if (act === 'test') {
        btn.disabled = true;
        btn.textContent = '测试中...';
        try {
          const res = await api.post(`/api/v1/assets/${encodeURIComponent(id)}/test`);
          const ms = res?.latency_ms ?? res?.duration_ms ?? '';
          toast(`连通性测试成功${ms !== '' ? ` (${ms} ms)` : ''}`, 'success');
        } catch (err) {
          toast(`连接测试失败: ${err.message}`, 'error', 5000);
        } finally {
          btn.disabled = false;
          btn.textContent = '测试';
        }
      } else if (act === 'delete') {
        if (!confirm(`确认删除资产「${asset.name}」吗？`)) return;
        try {
          await api.del(`/api/v1/assets/${encodeURIComponent(id)}`);
          toast('资产已删除', 'success');
          renderAssets();
        } catch (err) {
          toast(`删除失败: ${err.message}`, 'error');
        }
      }
    });
  });
}

async function openAssetModal(existing) {
  await preloadGatewaysAndCredentials();
  const a = existing || {
    name: '', protocol: 'ssh', host: '', port: 22,
    username: 'root', auth_type: 'password', credential_id: '',
    gateway_type: 'direct', ssh_gateway_id: '', security_gateway_id: '',
    tags: '', description: '', extra_config: {},
  };
  const extra = a.extra_config || {};

  const bodyHtml = `
    <form id="asset-form" style="display:flex;flex-direction:column;gap:12px;">
      <div class="form-row">
        <div class="form-group">
          <label>资产名称 *</label>
          <input name="name" type="text" required value="${escapeHtml(a.name)}" placeholder="例如：生产 Web-01">
        </div>
        <div class="form-group">
          <label>协议 *</label>
          <select name="protocol" id="af-proto">
            <option value="ssh" ${a.protocol === 'ssh' ? 'selected' : ''}>SSH (终端 + SFTP)</option>
            <option value="vnc" ${a.protocol === 'vnc' ? 'selected' : ''}>VNC (RFB 远程桌面)</option>
            <option value="rdp" ${a.protocol === 'rdp' ? 'selected' : ''}>RDP (Windows 远程桌面)</option>
          </select>
        </div>
      </div>

      <div class="form-row">
        <div class="form-group">
          <label>主机地址 (IP / 域名) *</label>
          <input name="host" type="text" required value="${escapeHtml(a.host)}" placeholder="10.0.0.10">
        </div>
        <div class="form-group">
          <label>端口 *</label>
          <input name="port" id="af-port" type="number" required value="${escapeHtml(a.port)}">
        </div>
      </div>

      <div class="form-group">
        <label>认证方式：引用凭证（可选，留空则使用下方手动配置）</label>
        <select name="credential_id" id="af-cred">
          <option value="">-- 手动填写账号与密钥 --</option>
          ${state.credentials.map((c) => `
            <option value="${escapeHtml(c.id)}" ${a.credential_id === c.id ? 'selected' : ''}>
              ${escapeHtml(c.name)} (${escapeHtml(c.username || '-')} · ${c.auth_type === 'private_key' ? '私钥' : '密码'})
            </option>
          `).join('')}
        </select>
      </div>

      <div id="af-inline-auth" style="display:flex;flex-direction:column;gap:10px;">
        <div class="form-row">
          <div class="form-group">
            <label>用户名</label>
            <input name="username" type="text" value="${escapeHtml(a.username || '')}" placeholder="root / Administrator">
          </div>
          <div class="form-group">
            <label>密钥类型</label>
            <select name="auth_type" id="af-authtype">
              <option value="password" ${a.auth_type !== 'private_key' ? 'selected' : ''}>密码</option>
              <option value="private_key" ${a.auth_type === 'private_key' ? 'selected' : ''}>SSH 私钥</option>
            </select>
          </div>
        </div>
        <div class="form-group" id="af-pwd-wrap">
          <label>密码 ${existing?.has_secret ? '<span class="text-muted">(留空保持原密钥不变)</span>' : ''}</label>
          <input name="secret_pwd" type="password" placeholder="${existing?.has_secret ? '••••••••' : '输入密码'}">
        </div>
        <div class="form-group hidden" id="af-key-wrap">
          <label>SSH 私钥 (PEM) ${existing?.has_secret ? '<span class="text-muted">(留空保持不变)</span>' : ''}</label>
          <textarea name="secret_key" rows="4" class="mono-input" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"></textarea>
          <input name="passphrase" type="password" placeholder="私钥口令 (如无请留空)" style="margin-top:6px;">
        </div>
      </div>

      <div class="form-row">
        <div class="form-group">
          <label>网关路由模式</label>
          <select name="gateway_type" id="af-gwtype">
            <option value="direct" ${a.gateway_type === 'direct' ? 'selected' : ''}>直连 (Direct)</option>
            <option value="ssh_gateway" ${a.gateway_type === 'ssh_gateway' ? 'selected' : ''}>SSH 网关 (正向多跳)</option>
            <option value="security_gateway" ${a.gateway_type === 'security_gateway' ? 'selected' : ''}>安全网关 (反向 Agent)</option>
          </select>
        </div>
        <div class="form-group hidden" id="af-sshgw-wrap">
          <label>选择 SSH 网关</label>
          <select name="ssh_gateway_id">
            <option value="">-- 请选择 --</option>
            ${state.sshGateways.map((g) => `<option value="${escapeHtml(g.id)}" ${a.ssh_gateway_id === g.id ? 'selected' : ''}>${escapeHtml(g.name)} (${(g.hops || []).length}跳)</option>`).join('')}
          </select>
        </div>
        <div class="form-group hidden" id="af-secgw-wrap">
          <label>选择安全网关</label>
          <select name="security_gateway_id">
            <option value="">-- 请选择 --</option>
            ${state.securityGateways.map((g) => `<option value="${escapeHtml(g.id)}" ${a.security_gateway_id === g.id ? 'selected' : ''}>${escapeHtml(g.name)} (${g.status === 'online' ? '在线' : '离线'})</option>`).join('')}
          </select>
        </div>
      </div>

      <div id="af-rdp-extra" class="form-row hidden">
        <div class="form-group">
          <label>RDP 域 (Domain，可选)</label>
          <input name="rdp_domain" type="text" value="${escapeHtml(extra.domain || '')}" placeholder="CORP">
        </div>
        <div class="form-group">
          <label>RDP 安全模式</label>
          <select name="rdp_security">
            <option value="any" ${!extra.security || extra.security === 'any' ? 'selected' : ''}>自动 (any)</option>
            <option value="nla" ${extra.security === 'nla' ? 'selected' : ''}>NLA</option>
            <option value="tls" ${extra.security === 'tls' ? 'selected' : ''}>TLS</option>
            <option value="rdp" ${extra.security === 'rdp' ? 'selected' : ''}>标准 RDP</option>
          </select>
        </div>
      </div>

      <div class="form-row">
        <div class="form-group">
          <label>标签 (逗号分隔)</label>
          <input name="tags" type="text" value="${escapeHtml(a.tags || '')}" placeholder="prod, web, beijing">
        </div>
        <div class="form-group">
          <label>备注</label>
          <input name="description" type="text" value="${escapeHtml(a.description || '')}" placeholder="可选描述">
        </div>
      </div>
    </form>
  `;

  openModal({
    title: existing ? `编辑资产：${existing.name}` : '新建资产',
    bodyHtml,
    size: 'modal-lg',
    footerHtml: `
      <button class="btn" data-modal-close="1">取消</button>
      <button class="btn btn-primary" id="af-submit">保存</button>
    `,
    onMount: (root) => {
      const protoSel = root.querySelector('#af-proto');
      const portInput = root.querySelector('#af-port');
      const credSel = root.querySelector('#af-cred');
      const inlineAuth = root.querySelector('#af-inline-auth');
      const authTypeSel = root.querySelector('#af-authtype');
      const pwdWrap = root.querySelector('#af-pwd-wrap');
      const keyWrap = root.querySelector('#af-key-wrap');
      const gwTypeSel = root.querySelector('#af-gwtype');
      const sshGwWrap = root.querySelector('#af-sshgw-wrap');
      const secGwWrap = root.querySelector('#af-secgw-wrap');
      const rdpExtra = root.querySelector('#af-rdp-extra');

      const syncUI = () => {
        inlineAuth.classList.toggle('hidden', Boolean(credSel.value));
        const isKey = authTypeSel.value === 'private_key';
        pwdWrap.classList.toggle('hidden', isKey);
        keyWrap.classList.toggle('hidden', !isKey);
        sshGwWrap.classList.toggle('hidden', gwTypeSel.value !== 'ssh_gateway');
        secGwWrap.classList.toggle('hidden', gwTypeSel.value !== 'security_gateway');
        rdpExtra.classList.toggle('hidden', protoSel.value !== 'rdp');
      };

      protoSel.addEventListener('change', () => {
        if (!existing) {
          portInput.value = protoSel.value === 'vnc' ? 5900 : protoSel.value === 'rdp' ? 3389 : 22;
        }
        syncUI();
      });
      credSel.addEventListener('change', syncUI);
      authTypeSel.addEventListener('change', syncUI);
      gwTypeSel.addEventListener('change', syncUI);
      syncUI();

      root.querySelector('#af-submit').addEventListener('click', async () => {
        const form = root.querySelector('#asset-form');
        if (!form.reportValidity()) return;
        const fd = new FormData(form);
        const authType = fd.get('auth_type');
        const secret = authType === 'private_key' ? fd.get('secret_key') : fd.get('secret_pwd');
        const payload = {
          name: fd.get('name').trim(),
          protocol: fd.get('protocol'),
          host: fd.get('host').trim(),
          port: parseInt(fd.get('port'), 10) || 22,
          credential_id: fd.get('credential_id') || '',
          username: fd.get('username').trim(),
          auth_type: authType,
          gateway_type: fd.get('gateway_type'),
          ssh_gateway_id: fd.get('gateway_type') === 'ssh_gateway' ? fd.get('ssh_gateway_id') : '',
          security_gateway_id: fd.get('gateway_type') === 'security_gateway' ? fd.get('security_gateway_id') : '',
          tags: fd.get('tags').trim(),
          description: fd.get('description').trim(),
          extra_config: fd.get('protocol') === 'rdp' ? {
            domain: fd.get('rdp_domain').trim(),
            security: fd.get('rdp_security') || 'any',
            ignore_cert: true,
          } : {},
        };
        if (secret) payload.secret = secret;
        if (fd.get('passphrase')) payload.passphrase = fd.get('passphrase');

        try {
          if (existing) {
            await api.put(`/api/v1/assets/${encodeURIComponent(existing.id)}`, payload);
            toast('资产已更新', 'success');
          } else {
            await api.post('/api/v1/assets', payload);
            toast('资产已创建', 'success');
          }
          closeModal();
          if (state.route === 'assets') renderAssets();
          else renderDashboard();
        } catch (err) {
          toast(`保存失败: ${err.message}`, 'error');
        }
      });
    },
  });
}

// =========================================================================
// 3. SSH Gateways (正向多跳网关)
// =========================================================================
async function renderSSHGateways() {
  const [gws, secGws] = await Promise.all([
    api.get('/api/v1/ssh-gateways').then(extractList),
    api.get('/api/v1/security-gateways').then(extractList).catch(() => []),
  ]);
  state.sshGateways = gws;
  state.securityGateways = secGws;

  viewContainer.innerHTML = `
    <div class="page-header">
      <div>
        <h2 class="page-title">SSH 网关 (正向多跳)</h2>
        <div class="page-subtitle">配置多层 SSH 跳板链路（跳板1 → 跳板2 → … → 目标），支持与反向安全网关混合串联</div>
      </div>
      <button class="btn btn-primary btn-sm" id="btn-new-sshgw">+ 新建 SSH 网关</button>
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>网关名称</th>
            <th>跳板拓扑链路</th>
            <th>层级</th>
            <th>操作</th>
          </tr>
        </thead>
        <tbody>
          ${gws.length === 0 ? `<tr><td colspan="4"><div class="empty-state">暂无 SSH 网关，点击右上角创建多层正向跳板链路</div></td></tr>` : gws.map((g) => {
            const parentSec = g.security_gateway_id ? secGws.find((s) => s.id === g.security_gateway_id) : null;
            const hops = g.hops || [];
            return `
              <tr>
                <td>
                  <strong>${escapeHtml(g.name)}</strong>
                  ${g.description ? `<div class="text-muted" style="font-size:12px;">${escapeHtml(g.description)}</div>` : ''}
                </td>
                <td>
                  <div class="hop-chain">
                    ${parentSec ? `<span class="hop-node sec-gw">⛨ ${escapeHtml(parentSec.name)}</span><span class="hop-arrow">→</span>` : ''}
                    ${hops.map((h, i) => `
                      <span class="hop-node" title="${escapeHtml(h.username || '')}@${escapeHtml(h.host)}:${escapeHtml(h.port || 22)}">
                        ${escapeHtml(h.name || `跳板${i + 1}`)} (${escapeHtml(h.host)}:${escapeHtml(h.port || 22)})
                      </span>
                      <span class="hop-arrow">→</span>
                    `).join('')}
                    <span class="hop-node target">目标资产</span>
                  </div>
                </td>
                <td><span class="badge badge-accent">${hops.length} 跳${parentSec ? ' + 反向网关' : ''}</span></td>
                <td>
                  <div class="actions-cell">
                    <button class="btn btn-xs btn-success" data-act="test" data-id="${escapeHtml(g.id)}">测试链路</button>
                    <button class="btn btn-xs btn-ghost" data-act="edit" data-id="${escapeHtml(g.id)}">编辑</button>
                    <button class="btn btn-xs btn-ghost text-danger" data-act="delete" data-id="${escapeHtml(g.id)}">删除</button>
                  </div>
                </td>
              </tr>
            `;
          }).join('')}
        </tbody>
      </table>
    </div>
  `;

  document.getElementById('btn-new-sshgw')?.addEventListener('click', () => openSSHGatewayModal(null));
  viewContainer.querySelectorAll('[data-act]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const gw = state.sshGateways.find((x) => x.id === btn.dataset.id);
      if (!gw) return;
      const act = btn.dataset.act;
      if (act === 'edit') {
        openSSHGatewayModal(gw);
      } else if (act === 'delete') {
        if (!confirm(`确认删除 SSH 网关「${gw.name}」吗？`)) return;
        try {
          await api.del(`/api/v1/ssh-gateways/${encodeURIComponent(gw.id)}`);
          toast('SSH 网关已删除', 'success');
          renderSSHGateways();
        } catch (err) {
          toast(`删除失败: ${err.message}`, 'error');
        }
      } else if (act === 'test') {
        btn.disabled = true;
        btn.textContent = '测试中...';
        try {
          const res = await api.post(`/api/v1/ssh-gateways/${encodeURIComponent(gw.id)}/test`);
          const hopResults = res?.hops || res?.results || [];
          if (Array.isArray(hopResults) && hopResults.length > 0) {
            const summary = hopResults.map((r, i) => `跳板${i + 1}(${r.host || r.name || ''}): ${r.latency_ms ?? r.duration_ms ?? 0}ms`).join(' → ');
            toast(`链路连通！${summary}`, 'success', 5500);
          } else {
            toast(`链路连通成功${res?.latency_ms ? ` (${res.latency_ms} ms)` : ''}`, 'success');
          }
        } catch (err) {
          toast(`链路测试失败: ${err.message}`, 'error', 5500);
        } finally {
          btn.disabled = false;
          btn.textContent = '测试链路';
        }
      }
    });
  });
}

function openSSHGatewayModal(existing) {
  const hops = existing?.hops?.length
    ? existing.hops.map((h) => ({ ...h }))
    : [{ name: '跳板机 1', host: '', port: 22, username: 'root', auth_type: 'password', secret: '', passphrase: '' }];

  const bodyHtml = `
    <div style="display:flex;flex-direction:column;gap:12px;">
      <div class="form-row">
        <div class="form-group">
          <label>网关名称 *</label>
          <input id="sg-name" type="text" value="${escapeHtml(existing?.name || '')}" placeholder="例如：生产三级跳板链">
        </div>
        <div class="form-group">
          <label>前置安全网关 (可选，混合反向+正向跳转)</label>
          <select id="sg-parent-secgw">
            <option value="">-- 不使用（从服务端直连第一跳） --</option>
            ${state.securityGateways.map((s) => `
              <option value="${escapeHtml(s.id)}" ${existing?.security_gateway_id === s.id ? 'selected' : ''}>
                ${escapeHtml(s.name)} (${s.status === 'online' ? '在线' : '离线'})
              </option>
            `).join('')}
          </select>
        </div>
      </div>
      <div class="form-group">
        <label>描述</label>
        <input id="sg-desc" type="text" value="${escapeHtml(existing?.description || '')}" placeholder="可选备注">
      </div>
      <div style="display:flex;align-items:center;justify-content:space-between;margin-top:4px;">
        <strong>跳板层级配置 (按顺序逐跳穿透)</strong>
        <button type="button" class="btn btn-xs btn-primary" id="sg-add-hop">+ 添加跳板层</button>
      </div>
      <div class="hop-builder-list" id="sg-hops-list"></div>
    </div>
  `;

  openModal({
    title: existing ? `编辑 SSH 网关：${existing.name}` : '新建 SSH 网关 (多跳链)',
    bodyHtml,
    size: 'modal-lg',
    footerHtml: `
      <button class="btn" data-modal-close="1">取消</button>
      <button class="btn btn-primary" id="sg-submit">保存网关</button>
    `,
    onMount: (root) => {
      const listEl = root.querySelector('#sg-hops-list');

      const syncFromDom = () => {
        listEl.querySelectorAll('.hop-card').forEach((card, idx) => {
          const h = hops[idx];
          if (!h) return;
          h.name = card.querySelector('[data-f="name"]').value.trim();
          h.host = card.querySelector('[data-f="host"]').value.trim();
          h.port = parseInt(card.querySelector('[data-f="port"]').value, 10) || 22;
          h.username = card.querySelector('[data-f="username"]').value.trim();
          h.auth_type = card.querySelector('[data-f="auth_type"]').value;
          h.secret = card.querySelector('[data-f="secret"]').value;
          h.passphrase = card.querySelector('[data-f="passphrase"]')?.value || '';
        });
      };

      const renderHops = () => {
        listEl.innerHTML = hops.map((h, i) => `
          <div class="hop-card">
            <div class="hop-card-header">
              <span class="hop-card-title">第 ${i + 1} 跳</span>
              <div style="display:flex;gap:4px;">
                <button type="button" class="btn btn-xs btn-ghost" data-hop-up="${i}" ${i === 0 ? 'disabled' : ''}>↑</button>
                <button type="button" class="btn btn-xs btn-ghost" data-hop-down="${i}" ${i === hops.length - 1 ? 'disabled' : ''}>↓</button>
                <button type="button" class="btn btn-xs btn-ghost text-danger" data-hop-del="${i}" ${hops.length <= 1 ? 'disabled' : ''}>删除</button>
              </div>
            </div>
            <div class="form-row-3">
              <div class="form-group">
                <label>节点名称</label>
                <input data-f="name" type="text" value="${escapeHtml(h.name || '')}" placeholder="跳板 ${i + 1}">
              </div>
              <div class="form-group">
                <label>主机 IP / 域名 *</label>
                <input data-f="host" type="text" value="${escapeHtml(h.host || '')}" placeholder="10.0.1.1">
              </div>
              <div class="form-group">
                <label>端口</label>
                <input data-f="port" type="number" value="${escapeHtml(h.port || 22)}">
              </div>
            </div>
            <div class="form-row">
              <div class="form-group">
                <label>SSH 用户名 *</label>
                <input data-f="username" type="text" value="${escapeHtml(h.username || 'root')}">
              </div>
              <div class="form-group">
                <label>认证方式</label>
                <select data-f="auth_type" data-hop-auth="${i}">
                  <option value="password" ${h.auth_type !== 'private_key' ? 'selected' : ''}>密码</option>
                  <option value="private_key" ${h.auth_type === 'private_key' ? 'selected' : ''}>SSH 私钥</option>
                </select>
              </div>
            </div>
            ${h.auth_type === 'private_key' ? `
              <div class="form-group">
                <label>私钥内容 ${h.has_secret ? '(留空保持不变)' : ''}</label>
                <textarea data-f="secret" rows="3" class="mono-input" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----">${escapeHtml(h.secret || '')}</textarea>
                <input data-f="passphrase" type="password" value="${escapeHtml(h.passphrase || '')}" placeholder="私钥口令 (可选)" style="margin-top:6px;">
              </div>
            ` : `
              <div class="form-group">
                <label>密码 ${h.has_secret ? '(留空保持不变)' : ''}</label>
                <input data-f="secret" type="password" value="${escapeHtml(h.secret || '')}" placeholder="${h.has_secret ? '••••••••' : '输入密码'}">
              </div>
            `}
          </div>
        `).join('');

        listEl.querySelectorAll('[data-hop-up]').forEach((b) => b.addEventListener('click', () => {
          syncFromDom();
          const idx = Number(b.dataset.hopUp);
          [hops[idx - 1], hops[idx]] = [hops[idx], hops[idx - 1]];
          renderHops();
        }));
        listEl.querySelectorAll('[data-hop-down]').forEach((b) => b.addEventListener('click', () => {
          syncFromDom();
          const idx = Number(b.dataset.hopDown);
          [hops[idx + 1], hops[idx]] = [hops[idx], hops[idx + 1]];
          renderHops();
        }));
        listEl.querySelectorAll('[data-hop-del]').forEach((b) => b.addEventListener('click', () => {
          syncFromDom();
          hops.splice(Number(b.dataset.hopDel), 1);
          renderHops();
        }));
        listEl.querySelectorAll('[data-hop-auth]').forEach((sel) => sel.addEventListener('change', () => {
          syncFromDom();
          renderHops();
        }));
      };

      renderHops();

      root.querySelector('#sg-add-hop').addEventListener('click', () => {
        syncFromDom();
        hops.push({
          name: `跳板机 ${hops.length + 1}`,
          host: '', port: 22, username: 'root', auth_type: 'password', secret: '', passphrase: '',
        });
        renderHops();
      });

      root.querySelector('#sg-submit').addEventListener('click', async () => {
        syncFromDom();
        const name = root.querySelector('#sg-name').value.trim();
        if (!name) return toast('请输入网关名称', 'warning');
        if (hops.some((h) => !h.host || !h.username)) {
          return toast('请完整填写每一跳的主机地址和用户名', 'warning');
        }
        const payload = {
          name,
          description: root.querySelector('#sg-desc').value.trim(),
          security_gateway_id: root.querySelector('#sg-parent-secgw').value,
          hops,
        };
        try {
          if (existing) {
            await api.put(`/api/v1/ssh-gateways/${encodeURIComponent(existing.id)}`, payload);
            toast('SSH 网关已更新', 'success');
          } else {
            await api.post('/api/v1/ssh-gateways', payload);
            toast('SSH 网关已创建', 'success');
          }
          closeModal();
          renderSSHGateways();
        } catch (err) {
          toast(`保存失败: ${err.message}`, 'error');
        }
      });
    },
  });
}

// =========================================================================
// 4. Security Gateways (安全网关 - 反向连接)
// =========================================================================
async function renderSecurityGateways() {
  const gws = await api.get('/api/v1/security-gateways').then(extractList);
  state.securityGateways = gws;

  viewContainer.innerHTML = `
    <div class="page-header">
      <div>
        <h2 class="page-title">安全网关 (反向连接 Agent)</h2>
        <div class="page-subtitle">在无公网 IP / NAT 内网部署轻量级 duoduo-agent，主动反向建立加密多路复用隧道</div>
      </div>
      <button class="btn btn-primary btn-sm" id="btn-new-secgw">+ 新建安全网关</button>
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>名称</th>
            <th>状态</th>
            <th>延迟</th>
            <th>活跃隧道</th>
            <th>远端 IP / 主机名</th>
            <th>系统 / 版本</th>
            <th>最近心跳</th>
            <th>操作</th>
          </tr>
        </thead>
        <tbody>
          ${gws.length === 0 ? `<tr><td colspan="8"><div class="empty-state">暂无安全网关，点击右上角创建并获取一键部署命令</div></td></tr>` : gws.map((g) => `
            <tr>
              <td>
                <strong>${escapeHtml(g.name)}</strong>
                ${g.description ? `<div class="text-muted" style="font-size:12px;">${escapeHtml(g.description)}</div>` : ''}
              </td>
              <td>
                <span class="badge ${g.status === 'online' ? 'badge-ssh' : 'badge-muted'}">
                  <span class="status-dot ${g.status === 'online' ? 'online' : 'offline'}"></span>
                  ${g.status === 'online' ? '在线' : '离线'}
                </span>
              </td>
              <td class="mono">${g.status === 'online' ? `${g.latency_ms ?? 0} ms` : '-'}</td>
              <td class="mono">${g.active_tunnels ?? 0}</td>
              <td class="mono text-secondary">${escapeHtml(g.remote_ip || '-')}${g.hostname ? `<div style="font-size:11.5px;color:var(--text-muted);">${escapeHtml(g.hostname)}</div>` : ''}</td>
              <td class="mono text-secondary">${g.os ? `${escapeHtml(g.os)}/${escapeHtml(g.arch || '')}` : '-'}${g.agent_version ? ` · ${escapeHtml(g.agent_version)}` : ''}</td>
              <td class="mono text-muted" style="font-size:12px;">${formatTime(g.last_heartbeat_at)}</td>
              <td>
                <div class="actions-cell">
                  <button class="btn btn-xs btn-primary" data-act="install" data-id="${escapeHtml(g.id)}">部署命令</button>
                  <button class="btn btn-xs" data-act="regen" data-id="${escapeHtml(g.id)}">重置 Token</button>
                  <button class="btn btn-xs btn-ghost" data-act="edit" data-id="${escapeHtml(g.id)}">编辑</button>
                  <button class="btn btn-xs btn-ghost text-danger" data-act="delete" data-id="${escapeHtml(g.id)}">删除</button>
                </div>
              </td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    </div>
  `;

  document.getElementById('btn-new-secgw')?.addEventListener('click', () => openSecurityGatewayModal(null));
  viewContainer.querySelectorAll('[data-act]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const gw = state.securityGateways.find((x) => x.id === btn.dataset.id);
      if (!gw) return;
      const act = btn.dataset.act;
      if (act === 'install') {
        openInstallAgentModal(gw);
      } else if (act === 'edit') {
        openSecurityGatewayModal(gw);
      } else if (act === 'regen') {
        if (!confirm(`重置「${gw.name}」的 Token 将导致当前在线的 Agent 断开并需要更新配置，确认继续吗？`)) return;
        try {
          const updated = await api.post(`/api/v1/security-gateways/${encodeURIComponent(gw.id)}/regenerate-token`);
          toast('Token 已重置', 'success');
          await renderSecurityGateways();
          openInstallAgentModal(updated || gw);
        } catch (err) {
          toast(`重置失败: ${err.message}`, 'error');
        }
      } else if (act === 'delete') {
        if (!confirm(`确认删除安全网关「${gw.name}」吗？`)) return;
        try {
          await api.del(`/api/v1/security-gateways/${encodeURIComponent(gw.id)}`);
          toast('安全网关已删除', 'success');
          renderSecurityGateways();
        } catch (err) {
          toast(`删除失败: ${err.message}`, 'error');
        }
      }
    });
  });
}

function openSecurityGatewayModal(existing) {
  openModal({
    title: existing ? `编辑安全网关：${existing.name}` : '新建安全网关',
    bodyHtml: `
      <div class="form-group">
        <label>网关名称 *</label>
        <input id="secgw-name" type="text" value="${escapeHtml(existing?.name || '')}" placeholder="例如：北京机房内网 Agent">
      </div>
      <div class="form-group">
        <label>描述</label>
        <input id="secgw-desc" type="text" value="${escapeHtml(existing?.description || '')}" placeholder="可选备注">
      </div>
    `,
    footerHtml: `
      <button class="btn" data-modal-close="1">取消</button>
      <button class="btn btn-primary" id="secgw-submit">保存</button>
    `,
    onMount: (root) => {
      root.querySelector('#secgw-submit').addEventListener('click', async () => {
        const name = root.querySelector('#secgw-name').value.trim();
        const description = root.querySelector('#secgw-desc').value.trim();
        if (!name) return toast('请输入网关名称', 'warning');
        try {
          if (existing) {
            await api.put(`/api/v1/security-gateways/${encodeURIComponent(existing.id)}`, { name, description });
            toast('已更新', 'success');
            closeModal();
            renderSecurityGateways();
          } else {
            const created = await api.post('/api/v1/security-gateways', { name, description });
            toast('安全网关已创建', 'success');
            closeModal();
            await renderSecurityGateways();
            if (created) openInstallAgentModal(created);
          }
        } catch (err) {
          toast(`保存失败: ${err.message}`, 'error');
        }
      });
    },
  });
}

async function openInstallAgentModal(gw) {
  let artifacts = null;
  try {
    artifacts = await api.get('/api/v1/agent/artifacts');
  } catch {
    artifacts = null;
  }
  const initialServer = (artifacts && artifacts.server_url) || location.origin;
  const releaseBase =
    (artifacts && artifacts.release_base) ||
    'https://github.com/li7hai26/duoduo-terminal/releases/latest/download';

  const buildCommands = (srv) => {
    const base = (srv || location.origin).replace(/\/+$/, '');
    const encServer = encodeURIComponent(base);
    const encToken = encodeURIComponent(gw.token);
    return {
      oneLine: `curl -fsSL "${base}/api/v1/agent/install.sh?token=${encToken}&server=${encServer}" | sudo sh`,
      docker: `docker run -d --name duoduo-agent --restart unless-stopped --network host --entrypoint /usr/local/bin/duoduo-agent ghcr.io/li7hai26/duoduo-terminal:latest --server ${base} --token ${gw.token}`,
      manual: `./duoduo-agent --server ${base} --token ${gw.token}`,
      uninstall: `curl -fsSL "${base}/api/v1/agent/install.sh?uninstall=1" | sudo sh`,
    };
  };

  const renderDownloads = (srv) => {
    const base = (srv || location.origin).replace(/\/+$/, '');
    const platforms = (artifacts && artifacts.platforms) || [
      { os: 'linux', arch: 'amd64', filename: 'duoduo-agent-linux-amd64', local_hosted: false },
      { os: 'linux', arch: 'arm64', filename: 'duoduo-agent-linux-arm64', local_hosted: false },
      { os: 'darwin', arch: 'arm64', filename: 'duoduo-agent-darwin-arm64', local_hosted: false },
      { os: 'windows', arch: 'amd64', filename: 'duoduo-agent-windows-amd64.exe', local_hosted: false },
    ];
    return platforms
      .map((p) => {
        const localUrl = `${base}/api/v1/agent/download/${p.os}/${p.arch}`;
        const relUrl = `${releaseBase.replace(/\/+$/, '')}/${p.filename}`;
        const primaryUrl = p.local_hosted ? localUrl : relUrl;
        const badge = p.local_hosted
          ? '<span class="badge badge-online">服务端直下</span>'
          : '<span class="badge">GitHub Release</span>';
        return `<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;padding:6px 0;border-bottom:1px solid var(--border)">
          <span><code>${escapeHtml(p.os)}/${escapeHtml(p.arch)}</code> ${badge}</span>
          <span style="display:flex;gap:6px">
            <a class="btn btn-sm" href="${escapeHtml(primaryUrl)}" target="_blank" rel="noopener">下载</a>
            <button class="btn btn-sm" data-copy-url="${escapeHtml(primaryUrl)}">复制链接</button>
          </span>
        </div>`;
      })
      .join('');
  };

  let currentCmds = buildCommands(initialServer);

  openModal({
    title: `部署安全网关 Agent：${gw.name}`,
    wide: true,
    bodyHtml: `
      <p class="text-secondary">在目标内网机器运行下方任一命令，Agent 将自动识别架构（优先从本服务端内网下载，其次回退 GitHub Releases），注册 systemd 服务并主动反向建立加密多路复用隧道：</p>
      <div class="form-group">
        <label>服务端访问地址（内网机器可访问的本服务 URL）</label>
        <input class="input" id="agent-server-url" value="${escapeHtml(initialServer)}" placeholder="http://your-server:8088" />
      </div>
      <div class="form-group">
        <label style="display:flex;justify-content:space-between;align-items:center">
          <span>方式一：Linux / macOS 一键安装（推荐，自动注册 systemd 开机自启）</span>
          <button class="btn btn-sm btn-primary" id="btn-copy-oneline">复制一键安装</button>
        </label>
        <div class="code-block" id="agent-cmd-oneline">${escapeHtml(currentCmds.oneLine)}</div>
      </div>
      <div class="form-group">
        <label style="display:flex;justify-content:space-between;align-items:center">
          <span>方式二：Docker 一键启动（Host 网络）</span>
          <button class="btn btn-sm" id="btn-copy-docker">复制 Docker 命令</button>
        </label>
        <div class="code-block" id="agent-cmd-docker">${escapeHtml(currentCmds.docker)}</div>
      </div>
      <div class="form-group">
        <label style="display:flex;justify-content:space-between;align-items:center">
          <span>方式三：手动下载二进制并运行</span>
          <button class="btn btn-sm" id="btn-copy-manual">复制启动命令</button>
        </label>
        <div class="code-block" id="agent-cmd-manual">${escapeHtml(currentCmds.manual)}</div>
        <div id="agent-downloads-list" style="margin-top:8px">${renderDownloads(initialServer)}</div>
      </div>
      <div class="form-group">
        <label style="display:flex;justify-content:space-between;align-items:center">
          <span>卸载命令</span>
          <button class="btn btn-sm" id="btn-copy-uninstall">复制卸载命令</button>
        </label>
        <div class="code-block" id="agent-cmd-uninstall">${escapeHtml(currentCmds.uninstall)}</div>
      </div>
    `,
    footerHtml: `
      <button class="btn" id="btn-copy-token">复制 Token</button>
      <button class="btn btn-primary" id="btn-copy-cmd">复制一键安装命令</button>
      <button class="btn" data-modal-close="1">关闭</button>
    `,
    onMount: (root) => {
      const serverInput = root.querySelector('#agent-server-url');
      const bindDownloadCopies = () => {
        root.querySelectorAll('[data-copy-url]').forEach((btn) => {
          btn.addEventListener('click', () => copyText(btn.dataset.copyUrl));
        });
      };
      bindDownloadCopies();

      serverInput.addEventListener('input', () => {
        currentCmds = buildCommands(serverInput.value.trim());
        root.querySelector('#agent-cmd-oneline').textContent = currentCmds.oneLine;
        root.querySelector('#agent-cmd-docker').textContent = currentCmds.docker;
        root.querySelector('#agent-cmd-manual').textContent = currentCmds.manual;
        root.querySelector('#agent-cmd-uninstall').textContent = currentCmds.uninstall;
        root.querySelector('#agent-downloads-list').innerHTML = renderDownloads(serverInput.value.trim());
        bindDownloadCopies();
      });

      root.querySelector('#btn-copy-oneline').addEventListener('click', () => copyText(currentCmds.oneLine));
      root.querySelector('#btn-copy-cmd').addEventListener('click', () => copyText(currentCmds.oneLine));
      root.querySelector('#btn-copy-docker').addEventListener('click', () => copyText(currentCmds.docker));
      root.querySelector('#btn-copy-manual').addEventListener('click', () => copyText(currentCmds.manual));
      root.querySelector('#btn-copy-uninstall').addEventListener('click', () => copyText(currentCmds.uninstall));
      root.querySelector('#btn-copy-token').addEventListener('click', () => copyText(gw.token));
    },
  });
}

// =========================================================================
// 5. Credentials (凭证管理)
// =========================================================================
async function renderCredentials() {
  const list = await api.get('/api/v1/credentials').then(extractList);
  state.credentials = list;

  viewContainer.innerHTML = `
    <div class="page-header">
      <div>
        <h2 class="page-title">凭证管理</h2>
        <div class="page-subtitle">集中托管加密存储 (AES-256-GCM) 的密码与 SSH 私钥，供多个资产复用</div>
      </div>
      <button class="btn btn-primary btn-sm" id="btn-new-cred">+ 新建凭证</button>
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>凭证名称</th>
            <th>类型</th>
            <th>用户名</th>
            <th>密钥状态</th>
            <th>更新时间</th>
            <th>操作</th>
          </tr>
        </thead>
        <tbody>
          ${list.length === 0 ? `<tr><td colspan="6"><div class="empty-state">暂无凭证</div></td></tr>` : list.map((c) => `
            <tr>
              <td>
                <strong>${escapeHtml(c.name)}</strong>
                ${c.description ? `<div class="text-muted" style="font-size:12px;">${escapeHtml(c.description)}</div>` : ''}
              </td>
              <td><span class="badge ${c.auth_type === 'private_key' ? 'badge-accent' : 'badge-ssh'}">${c.auth_type === 'private_key' ? 'SSH 私钥' : '密码'}</span></td>
              <td class="mono">${escapeHtml(c.username || '-')}</td>
              <td>${c.has_secret ? '<span class="text-success">已加密存储</span>' : '<span class="text-muted">未设置</span>'}</td>
              <td class="mono text-muted" style="font-size:12px;">${formatTime(c.updated_at)}</td>
              <td>
                <div class="actions-cell">
                  <button class="btn btn-xs btn-ghost" data-act="edit" data-id="${escapeHtml(c.id)}">编辑</button>
                  <button class="btn btn-xs btn-ghost text-danger" data-act="delete" data-id="${escapeHtml(c.id)}">删除</button>
                </div>
              </td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    </div>
  `;

  document.getElementById('btn-new-cred')?.addEventListener('click', () => openCredentialModal(null));
  viewContainer.querySelectorAll('[data-act]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const c = state.credentials.find((x) => x.id === btn.dataset.id);
      if (!c) return;
      if (btn.dataset.act === 'edit') {
        openCredentialModal(c);
      } else if (btn.dataset.act === 'delete') {
        if (!confirm(`确认删除凭证「${c.name}」吗？`)) return;
        try {
          await api.del(`/api/v1/credentials/${encodeURIComponent(c.id)}`);
          toast('凭证已删除', 'success');
          renderCredentials();
        } catch (err) {
          toast(`删除失败: ${err.message}`, 'error');
        }
      }
    });
  });
}

function openCredentialModal(existing) {
  const c = existing || { name: '', description: '', auth_type: 'password', username: 'root' };
  openModal({
    title: existing ? `编辑凭证：${existing.name}` : '新建凭证',
    bodyHtml: `
      <div class="form-row">
        <div class="form-group">
          <label>凭证名称 *</label>
          <input id="cf-name" type="text" value="${escapeHtml(c.name)}" placeholder="例如：生产统一 root 私钥">
        </div>
        <div class="form-group">
          <label>认证类型</label>
          <select id="cf-type">
            <option value="password" ${c.auth_type !== 'private_key' ? 'selected' : ''}>密码</option>
            <option value="private_key" ${c.auth_type === 'private_key' ? 'selected' : ''}>SSH 私钥</option>
          </select>
        </div>
      </div>
      <div class="form-row">
        <div class="form-group">
          <label>用户名</label>
          <input id="cf-user" type="text" value="${escapeHtml(c.username || '')}">
        </div>
        <div class="form-group">
          <label>描述</label>
          <input id="cf-desc" type="text" value="${escapeHtml(c.description || '')}">
        </div>
      </div>
      <div class="form-group" id="cf-pwd-wrap">
        <label>密码 ${existing?.has_secret ? '(留空保持不变)' : '*'}</label>
        <input id="cf-pwd" type="password" placeholder="${existing?.has_secret ? '••••••••' : '输入密码'}">
      </div>
      <div class="form-group hidden" id="cf-key-wrap">
        <label>SSH 私钥 (PEM) ${existing?.has_secret ? '(留空保持不变)' : '*'}</label>
        <textarea id="cf-key" rows="5" class="mono-input" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"></textarea>
        <input id="cf-pass" type="password" placeholder="私钥口令 (可选)" style="margin-top:6px;">
      </div>
    `,
    footerHtml: `
      <button class="btn" data-modal-close="1">取消</button>
      <button class="btn btn-primary" id="cf-submit">保存</button>
    `,
    onMount: (root) => {
      const typeSel = root.querySelector('#cf-type');
      const pwdWrap = root.querySelector('#cf-pwd-wrap');
      const keyWrap = root.querySelector('#cf-key-wrap');
      const sync = () => {
        const isKey = typeSel.value === 'private_key';
        pwdWrap.classList.toggle('hidden', isKey);
        keyWrap.classList.toggle('hidden', !isKey);
      };
      typeSel.addEventListener('change', sync);
      sync();

      root.querySelector('#cf-submit').addEventListener('click', async () => {
        const name = root.querySelector('#cf-name').value.trim();
        if (!name) return toast('请输入凭证名称', 'warning');
        const auth_type = typeSel.value;
        const secret = auth_type === 'private_key' ? root.querySelector('#cf-key').value : root.querySelector('#cf-pwd').value;
        const payload = {
          name,
          auth_type,
          username: root.querySelector('#cf-user').value.trim(),
          description: root.querySelector('#cf-desc').value.trim(),
        };
        if (secret) payload.secret = secret;
        const pass = root.querySelector('#cf-pass').value;
        if (pass) payload.passphrase = pass;
        try {
          if (existing) {
            await api.put(`/api/v1/credentials/${encodeURIComponent(existing.id)}`, payload);
            toast('凭证已更新', 'success');
          } else {
            await api.post('/api/v1/credentials', payload);
            toast('凭证已创建', 'success');
          }
          closeModal();
          renderCredentials();
        } catch (err) {
          toast(`保存失败: ${err.message}`, 'error');
        }
      });
    },
  });
}

// =========================================================================
// 6. Sessions & Audit (会话审计 + 实时强踢 + 录像回放)
// =========================================================================
async function renderSessions() {
  const statusParam = state.sessionSubTab === 'active' ? '?status=active' : '';
  const all = await api.get(`/api/v1/sessions${statusParam}`).then(extractList);
  const rows = state.sessionSubTab === 'active'
    ? all.filter((s) => s.status === 'active')
    : all;

  viewContainer.innerHTML = `
    <div class="page-header">
      <div>
        <h2 class="page-title">会话审计</h2>
        <div class="page-subtitle">实时查看并强制断开在线会话，支持 SSH (.cast) 与 RDP (.guac) 会话录像回放</div>
      </div>
    </div>

    <div class="toolbar">
      <div class="pill-group" id="session-subtabs">
        <button class="pill-btn ${state.sessionSubTab === 'active' ? 'active' : ''}" data-sub="active">在线会话</button>
        <button class="pill-btn ${state.sessionSubTab === 'history' ? 'active' : ''}" data-sub="history">全部 / 历史会话</button>
      </div>
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>资产</th>
            <th>协议</th>
            <th>用户 / 来源 IP</th>
            <th>网关路由</th>
            <th>状态</th>
            <th>开始时间</th>
            <th>时长 / 流量</th>
            <th>操作</th>
          </tr>
        </thead>
        <tbody>
          ${rows.length === 0 ? `<tr><td colspan="8"><div class="empty-state">${state.sessionSubTab === 'active' ? '当前无在线会话' : '暂无会话记录'}</div></td></tr>` : rows.map((s) => `
            <tr>
              <td>
                <strong>${escapeHtml(s.asset_name || s.asset_id)}</strong>
                <div class="mono text-muted" style="font-size:11.5px;">${escapeHtml(s.asset_addr || '')}</div>
              </td>
              <td>${protocolBadge(s.protocol)}</td>
              <td>
                <div>${escapeHtml(s.username)}</div>
                <div class="mono text-muted" style="font-size:11.5px;">${escapeHtml(s.client_ip || '-')}</div>
              </td>
              <td class="text-secondary">${escapeHtml(s.gateway_name || s.gateway_type || '直连')}</td>
              <td>${sessionStatusBadge(s.status)}</td>
              <td class="mono text-muted" style="font-size:12px;">${formatTime(s.started_at)}</td>
              <td class="mono text-secondary" style="font-size:12px;">
                ${formatDuration(s.duration_sec)}
                <div class="text-muted" style="font-size:11px;">↓${formatBytes(s.bytes_in)} / ↑${formatBytes(s.bytes_out)}</div>
              </td>
              <td>
                <div class="actions-cell">
                  ${s.status === 'active' ? `<button class="btn btn-xs btn-danger" data-act="kick" data-id="${escapeHtml(s.id)}">强制断开</button>` : ''}
                  ${s.has_recording ? `<button class="btn btn-xs btn-primary" data-act="replay" data-id="${escapeHtml(s.id)}">▶ 回放录像</button>` : '<span class="text-muted" style="font-size:12px;">无录像</span>'}
                </div>
              </td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    </div>
  `;

  document.getElementById('session-subtabs')?.addEventListener('click', (e) => {
    const b = e.target.closest('[data-sub]');
    if (!b) return;
    state.sessionSubTab = b.dataset.sub;
    renderSessions();
  });

  viewContainer.querySelectorAll('[data-act="kick"]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      if (!confirm('确认强制断开该在线会话吗？')) return;
      try {
        await api.post(`/api/v1/sessions/${encodeURIComponent(btn.dataset.id)}/kick`);
        toast('已强制断开会话', 'success');
        renderSessions();
      } catch (err) {
        toast(`操作失败: ${err.message}`, 'error');
      }
    });
  });

  viewContainer.querySelectorAll('[data-act="replay"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const sess = rows.find((x) => x.id === btn.dataset.id);
      if (!sess) return;
      let player = null;
      openModal({
        title: `会话录像回放 — ${sess.asset_name || ''} (${sess.username})`,
        size: 'modal-xl',
        bodyHtml: '<div id="replay-mount"></div>',
        onMount: (root) => {
          player = new SessionReplayPlayer({
            container: root.querySelector('#replay-mount'),
            session: sess,
          });
        },
        onClose: () => {
          player?.destroy();
        },
      });
    });
  });
}

// =========================================================================
// 7. Command Audit (命令审计)
// =========================================================================
async function renderCommands() {
  const q = state.commandSearch ? `?q=${encodeURIComponent(state.commandSearch)}` : '';
  const list = await api.get(`/api/v1/audit/commands${q}`).then(extractList);

  viewContainer.innerHTML = `
    <div class="page-header">
      <div>
        <h2 class="page-title">命令审计</h2>
        <div class="page-subtitle">记录所有 SSH 终端交互中执行的历史命令</div>
      </div>
    </div>

    <div class="toolbar">
      <div class="toolbar-left">
        <input type="search" id="cmd-search" class="search-input" placeholder="按命令关键字 / 用户 / 资产搜索..." value="${escapeHtml(state.commandSearch)}">
        <button class="btn btn-sm" id="cmd-search-btn">搜索</button>
      </div>
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>执行时间</th>
            <th>操作用户</th>
            <th>目标资产</th>
            <th>执行命令</th>
          </tr>
        </thead>
        <tbody>
          ${list.length === 0 ? `<tr><td colspan="4"><div class="empty-state">暂无命令审计记录</div></td></tr>` : list.map((c) => `
            <tr>
              <td class="mono text-muted" style="font-size:12px;white-space:nowrap;">${formatTime(c.executed_at)}</td>
              <td>${escapeHtml(c.username)}</td>
              <td>${escapeHtml(c.asset_name || c.asset_id)}</td>
              <td class="mono" style="color:#e2e8f0;word-break:break-all;">${escapeHtml(c.command)}</td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    </div>
  `;

  const input = document.getElementById('cmd-search');
  const doSearch = () => {
    state.commandSearch = input.value.trim();
    renderCommands();
  };
  document.getElementById('cmd-search-btn')?.addEventListener('click', doSearch);
  input?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') doSearch();
  });
}

// =========================================================================
// 8. Login Logs (登录日志)
// =========================================================================
async function renderLoginLogs() {
  const list = await api.get('/api/v1/audit/login-logs').then(extractList);

  viewContainer.innerHTML = `
    <div class="page-header">
      <div>
        <h2 class="page-title">登录日志</h2>
        <div class="page-subtitle">审计所有堡垒机控制台登录尝试记录</div>
      </div>
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>时间</th>
            <th>用户名</th>
            <th>来源 IP</th>
            <th>结果</th>
            <th>原因</th>
            <th>客户端 User-Agent</th>
          </tr>
        </thead>
        <tbody>
          ${list.length === 0 ? `<tr><td colspan="6"><div class="empty-state">暂无登录日志</div></td></tr>` : list.map((l) => `
            <tr>
              <td class="mono text-muted" style="font-size:12px;white-space:nowrap;">${formatTime(l.created_at)}</td>
              <td><strong>${escapeHtml(l.username)}</strong></td>
              <td class="mono">${escapeHtml(l.client_ip || '-')}</td>
              <td>${l.success ? '<span class="badge badge-ssh">成功</span>' : '<span class="badge badge-danger">失败</span>'}</td>
              <td class="text-secondary">${escapeHtml(l.reason || '-')}</td>
              <td class="text-muted" style="font-size:12px;max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtml(l.user_agent || '')}">${escapeHtml(l.user_agent || '-')}</td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    </div>
  `;
}

// =========================================================================
// 9. Users (用户管理 - Admin Only)
// =========================================================================
async function renderUsers() {
  const list = await api.get('/api/v1/users').then(extractList);

  viewContainer.innerHTML = `
    <div class="page-header">
      <div>
        <h2 class="page-title">用户管理</h2>
        <div class="page-subtitle">管理系统用户及 RBAC 角色权限 (admin / operator / auditor)</div>
      </div>
      <button class="btn btn-primary btn-sm" id="btn-new-user">+ 新建用户</button>
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>用户名</th>
            <th>显示名称</th>
            <th>角色</th>
            <th>状态</th>
            <th>最近登录</th>
            <th>操作</th>
          </tr>
        </thead>
        <tbody>
          ${list.length === 0 ? `<tr><td colspan="6"><div class="empty-state">暂无用户</div></td></tr>` : list.map((u) => `
            <tr>
              <td><strong>${escapeHtml(u.username)}</strong></td>
              <td>${escapeHtml(u.display_name || '-')}</td>
              <td><span class="badge ${u.role === 'admin' ? 'badge-accent' : u.role === 'auditor' ? 'badge-vnc' : 'badge-ssh'}">${escapeHtml(u.role)}</span></td>
              <td>${u.enabled ? '<span class="badge badge-ssh">启用</span>' : '<span class="badge badge-danger">禁用</span>'}</td>
              <td class="mono text-muted" style="font-size:12px;">${formatTime(u.last_login_at)}</td>
              <td>
                <div class="actions-cell">
                  <button class="btn btn-xs btn-ghost" data-act="edit" data-id="${escapeHtml(u.id)}">编辑</button>
                  ${u.id !== state.user?.id ? `<button class="btn btn-xs btn-ghost text-danger" data-act="delete" data-id="${escapeHtml(u.id)}">删除</button>` : ''}
                </div>
              </td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    </div>
  `;

  document.getElementById('btn-new-user')?.addEventListener('click', () => openUserModal(null));
  viewContainer.querySelectorAll('[data-act]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const u = list.find((x) => x.id === btn.dataset.id);
      if (!u) return;
      if (btn.dataset.act === 'edit') {
        openUserModal(u);
      } else if (btn.dataset.act === 'delete') {
        if (!confirm(`确认删除用户「${u.username}」吗？`)) return;
        try {
          await api.del(`/api/v1/users/${encodeURIComponent(u.id)}`);
          toast('用户已删除', 'success');
          renderUsers();
        } catch (err) {
          toast(`删除失败: ${err.message}`, 'error');
        }
      }
    });
  });
}

function openUserModal(existing) {
  const u = existing || { username: '', display_name: '', role: 'operator', enabled: true };
  openModal({
    title: existing ? `编辑用户：${existing.username}` : '新建用户',
    bodyHtml: `
      <div class="form-row">
        <div class="form-group">
          <label>用户名 *</label>
          <input id="uf-username" type="text" value="${escapeHtml(u.username)}" ${existing ? 'disabled' : ''}>
        </div>
        <div class="form-group">
          <label>显示名称</label>
          <input id="uf-display" type="text" value="${escapeHtml(u.display_name || '')}">
        </div>
      </div>
      <div class="form-row">
        <div class="form-group">
          <label>角色</label>
          <select id="uf-role">
            <option value="admin" ${u.role === 'admin' ? 'selected' : ''}>管理员 (admin)</option>
            <option value="operator" ${u.role === 'operator' ? 'selected' : ''}>运维员 (operator)</option>
            <option value="auditor" ${u.role === 'auditor' ? 'selected' : ''}>审计员 (auditor)</option>
          </select>
        </div>
        <div class="form-group">
          <label>密码 ${existing ? '(留空不修改)' : '*'}</label>
          <input id="uf-password" type="password" placeholder="${existing ? '••••••••' : '至少 6 位'}">
        </div>
      </div>
      <label class="checkbox-label">
        <input id="uf-enabled" type="checkbox" ${u.enabled !== false ? 'checked' : ''}>
        <span>启用该账号</span>
      </label>
    `,
    footerHtml: `
      <button class="btn" data-modal-close="1">取消</button>
      <button class="btn btn-primary" id="uf-submit">保存</button>
    `,
    onMount: (root) => {
      root.querySelector('#uf-submit').addEventListener('click', async () => {
        const username = root.querySelector('#uf-username').value.trim();
        const password = root.querySelector('#uf-password').value;
        if (!existing && (!username || !password)) {
          return toast('请输入用户名和密码', 'warning');
        }
        const payload = {
          username,
          display_name: root.querySelector('#uf-display').value.trim(),
          role: root.querySelector('#uf-role').value,
          enabled: root.querySelector('#uf-enabled').checked,
        };
        if (password) payload.password = password;
        try {
          if (existing) {
            await api.put(`/api/v1/users/${encodeURIComponent(existing.id)}`, payload);
            toast('用户已更新', 'success');
          } else {
            await api.post('/api/v1/users', payload);
            toast('用户已创建', 'success');
          }
          closeModal();
          renderUsers();
        } catch (err) {
          toast(`保存失败: ${err.message}`, 'error');
        }
      });
    },
  });
}

function openChangePasswordModal() {
  openModal({
    title: '修改当前账号密码',
    bodyHtml: `
      <div class="form-group">
        <label>原密码 *</label>
        <input id="cp-old" type="password">
      </div>
      <div class="form-group">
        <label>新密码 *</label>
        <input id="cp-new" type="password" placeholder="至少 6 位">
      </div>
    `,
    footerHtml: `
      <button class="btn" data-modal-close="1">取消</button>
      <button class="btn btn-primary" id="cp-submit">确认修改</button>
    `,
    onMount: (root) => {
      root.querySelector('#cp-submit').addEventListener('click', async () => {
        const old_password = root.querySelector('#cp-old').value;
        const new_password = root.querySelector('#cp-new').value;
        if (!old_password || !new_password) return toast('请填写原密码和新密码', 'warning');
        try {
          await api.post('/api/v1/auth/change-password', { old_password, new_password });
          toast('密码修改成功', 'success');
          closeModal();
        } catch (err) {
          toast(`修改失败: ${err.message}`, 'error');
        }
      });
    },
  });
}

// ---- Global Event Bindings & Bootstrap ----
document.getElementById('login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const username = document.getElementById('login-username').value.trim();
  const password = document.getElementById('login-password').value;
  const errEl = document.getElementById('login-error');
  const submitBtn = document.getElementById('login-submit');
  errEl.classList.add('hidden');
  submitBtn.disabled = true;
  submitBtn.textContent = '登录中...';

  try {
    const res = await api.post('/api/v1/auth/login', { username, password }, { skipAuthRedirect: true });
    const token = res?.token || res?.access_token;
    const user = res?.user || { username, role: 'admin' };
    if (!token) throw new Error('服务端未返回有效 Token');
    setAuth(token, user);
    state.user = user;
    document.getElementById('login-password').value = '';
    showApp();
  } catch (err) {
    errEl.textContent = err.message || '登录失败';
    errEl.classList.remove('hidden');
  } finally {
    submitBtn.disabled = false;
    submitBtn.textContent = '登录控制台';
  }
});

document.getElementById('sidebar-nav').addEventListener('click', (e) => {
  const link = e.target.closest('[data-route]');
  if (!link) return;
  e.preventDefault();
  navigate(link.dataset.route);
});

document.getElementById('btn-refresh-view').addEventListener('click', () => {
  if (state.activeTab === 'console') renderCurrentView();
});

document.getElementById('btn-change-pwd').addEventListener('click', openChangePasswordModal);

document.getElementById('btn-logout').addEventListener('click', () => {
  clearAuth();
  state.user = null;
  showLogin();
  toast('已退出登录', 'info');
});

window.addEventListener('duoduo:unauthorized', () => {
  state.user = null;
  showLogin();
  toast('登录已失效，请重新登录', 'warning');
});

window.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && !modalRoot.classList.contains('hidden')) {
    closeModal();
  }
});

async function bootstrap() {
  const token = getToken();
  if (!token) {
    showLogin();
    return;
  }
  try {
    const me = await api.get('/api/v1/auth/me', { skipAuthRedirect: true });
    state.user = me?.user || me || getUser();
    setAuth(token, state.user);
    showApp();
  } catch {
    clearAuth();
    showLogin();
  }
}

bootstrap();

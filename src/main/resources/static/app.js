// Shared helpers for the team pages: theme, the top navigation bar, the signed-in user, the current
// workspace, API calls and small formatting and escaping helpers. Loaded by every /app page.
window.App = (function () {
  'use strict';

  const PAGES = [
    { href: '/dashboard.html', label: 'Dashboard', key: 'dashboard' },
    { href: '/findings.html', label: 'Cases', key: 'findings' },
    { href: '/analytics.html', label: 'Analytics', key: 'analytics' },
    { href: '/workspace.html', label: 'Workspace', key: 'workspace' },
    { href: '/rules.html', label: 'Rules', key: 'rules' },
    { href: '/settings.html', label: 'Settings', key: 'settings' }
  ];

  let me = null;
  let ws = null;

  function esc(v) {
    return String(v == null ? '' : v).replace(/[&<>"']/g, c =>
      ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }
  function when(iso) { return iso ? new Date(iso).toLocaleString() : ''; }
  function day(iso) { return iso ? new Date(iso).toLocaleDateString() : ''; }
  function badge(sev) {
    const s = String(sev || '').toLowerCase();
    return '<span class="badge sev-' + esc(s) + '">' + esc(s.toUpperCase()) + '</span>';
  }

  // --- theme (saved on the server for signed-in users, in localStorage otherwise) ---
  function applyTheme(theme) {
    document.documentElement.setAttribute('data-theme', theme === 'dark' ? 'dark' : 'light');
    try { localStorage.setItem('theme', theme); } catch (e) { /* ignore */ }
  }
  function initTheme() {
    let t = 'light';
    try { t = localStorage.getItem('theme') || 'light'; } catch (e) { /* ignore */ }
    applyTheme(t);
  }
  async function toggleTheme() {
    const next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
    applyTheme(next);
    if (me && me.authenticated) {
      try { await api('/api/account/profile', { method: 'PUT', json: { theme: next } }); } catch (e) { /* ignore */ }
    }
  }

  async function api(url, options) {
    const opts = Object.assign({}, options);
    if (opts.json !== undefined) {
      opts.headers = Object.assign({ 'Content-Type': 'application/json' }, opts.headers);
      opts.body = JSON.stringify(opts.json);
      delete opts.json;
    }
    const res = await fetch(url, opts);
    if (res.status === 401 && !url.endsWith('/me')) {
      location.href = '/login.html';
      throw new Error('Sign in first.');
    }
    const text = await res.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch (e) { data = null; }
    if (!res.ok) throw new Error((data && (data.error || data.detail)) || ('HTTP ' + res.status));
    return data;
  }

  function flash(message, isError) {
    document.querySelectorAll('.flash').forEach(f => f.remove());
    if (!message) return;
    const div = document.createElement('div');
    div.className = 'flash ' + (isError ? 'err' : 'ok');
    div.textContent = message;
    document.body.appendChild(div);
    setTimeout(() => div.remove(), 4000);
  }
  async function act(fn, done) {
    try { const r = await fn(); if (done) flash(done); return r; }
    catch (e) { flash(e.message, true); throw e; }
  }

  // --- top bar: brand, page links, workspace picker, theme, account ---
  function renderBar(activeKey) {
    const bar = document.createElement('div');
    bar.className = 'topbar';
    const links = PAGES.map(p => '<a href="' + p.href + '"' + (p.key === activeKey ? ' class="on"' : '') + '>' + p.label + '</a>').join('');
    const workspaces = (me.workspaces || []).map(w =>
      '<option value="' + w.id + '"' + (w.id === ws ? ' selected' : '') + '>' + esc(w.name) + '</option>').join('');
    bar.innerHTML =
      '<div class="inner"><a class="brand" href="/dashboard.html">🛡 AI Log Analyzer</a>' +
      '<nav>' + links + '</nav>' +
      '<div class="right">' +
      (me.workspaces && me.workspaces.length ? '<select id="barWs" aria-label="Workspace">' + workspaces + '</select>' : '') +
      '<button class="iconbtn" id="barTheme" title="Toggle theme" aria-label="Toggle light or dark theme">◐</button>' +
      '<a class="iconbtn" href="/profile.html" title="Your profile">' + esc((me.user && me.user.name) || 'Account') + '</a>' +
      '<button class="iconbtn" id="barOut">Sign out</button>' +
      '</div></div>';
    document.body.prepend(bar);
    const sel = document.getElementById('barWs');
    if (sel) sel.addEventListener('change', async e => {
      await api('/api/workspaces/' + e.target.value + '/select', { method: 'POST' });
      location.reload();
    });
    document.getElementById('barTheme').addEventListener('click', toggleTheme);
    document.getElementById('barOut').addEventListener('click', async () => {
      await fetch('/api/auth/logout', { method: 'POST' });
      location.href = '/';
    });
  }

  // Every app page calls this first: it guarantees a signed-in user, a selected workspace and the bar.
  async function start(activeKey) {
    initTheme();
    try {
      me = await api('/api/auth/me');
    } catch (e) {
      location.href = '/login.html';
      return null;
    }
    if (!me || !me.authenticated) { location.href = '/login.html'; return null; }
    if (!me.workspaces || !me.workspaces.length) {
      await api('/api/workspaces', { method: 'POST', json: { name: me.user.name + "'s workspace" } });
      me = await api('/api/auth/me');
    }
    ws = me.currentWorkspace || me.workspaces[0].id;
    if (!me.currentWorkspace) await api('/api/workspaces/' + ws + '/select', { method: 'POST' });
    try {
      const profile = await api('/api/account/profile');
      applyTheme(profile.theme);
    } catch (e) { /* keep local theme */ }
    renderBar(activeKey);
    return { me, ws, role: (me.workspaces.find(w => w.id === ws) || {}).role || 'viewer' };
  }

  function can(role, needed) {
    const rank = { viewer: 0, analyst: 1, admin: 2, owner: 3 };
    return rank[role] >= rank[needed];
  }

  function wsId() { return ws; }
  function user() { return me ? me.user : null; }

  return { esc, when, day, badge, api, flash, act, start, can, toggleTheme, applyTheme, initTheme, wsId, user };
})();

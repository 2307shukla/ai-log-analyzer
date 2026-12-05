// Workspace page: members, history, detection rules, indicators, alert channels, live stream, audit.
(function () {
  'use strict';
  const $ = id => document.getElementById(id);
  const RANK = { viewer: 0, analyst: 1, admin: 2, owner: 3 };
  const SEV = { CRITICAL: '#dc2626', HIGH: '#ea580c', MEDIUM: '#d97706', LOW: '#0284c7' };
  let ws = null;      // current workspace id
  let role = 'viewer';
  let source = null;  // EventSource of the live stream

  function esc(v) {
    return String(v == null ? '' : v).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }
  function when(iso) { return iso ? new Date(iso).toLocaleString() : ''; }
  function badge(sev) { const s = String(sev || '').toUpperCase(); return '<span class="badge" style="background:' + (SEV[s] || '#57534e') + '">' + esc(s) + '</span>'; }

  async function api(url, options) {
    const opts = Object.assign({}, options);
    if (opts.json !== undefined) {
      opts.headers = Object.assign({ 'Content-Type': 'application/json' }, opts.headers);
      opts.body = JSON.stringify(opts.json);
      delete opts.json;
    }
    const res = await fetch(url, opts);
    if (res.status === 401) { location.href = '/login.html'; throw new Error('Sign in first.'); }
    const text = await res.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch (e) { data = null; }
    if (!res.ok) throw new Error((data && (data.error || data.detail)) || ('HTTP ' + res.status));
    return data;
  }

  function flash(message, isError) {
    $('flash').innerHTML = message ? '<div class="panel ' + (isError ? 'err' : 'ok') + '" style="padding:10px 14px">' + esc(message) + '</div>' : '';
    if (message && !isError) setTimeout(() => { if ($('flash').textContent === message) flash(''); }, 4000);
  }
  async function act(fn, done) {
    try { const r = await fn(); if (done) flash(done); return r; } catch (e) { flash(e.message, true); }
  }
  function can(r) { return RANK[role] >= RANK[r]; }
  function applyRole() {
    document.querySelectorAll('.analyst').forEach(el => { el.hidden = !can('analyst'); });
    document.querySelectorAll('.admin').forEach(el => { el.hidden = !can('admin'); });
    document.querySelectorAll('.owner').forEach(el => { el.hidden = !can('owner'); });
  }

  // ------------------------------------------------------------------- tabs
  let tab = 'overview';
  $('tabs').addEventListener('click', e => {
    const t = e.target.getAttribute && e.target.getAttribute('data-tab');
    if (t) show(t);
  });
  function show(t) {
    tab = t;
    document.querySelectorAll('#tabs button').forEach(b => b.classList.toggle('on', b.dataset.tab === t));
    document.querySelectorAll('section[data-pane]').forEach(s => { s.hidden = s.dataset.pane !== t; });
    flash('');
    load(t);
    if (t !== 'stream' && source) { source.close(); source = null; $('streamStats').textContent = 'Not connected'; }
  }
  function load(t) {
    ({ overview, rules: loadRules, iocs: loadIocs, channels: loadChannels, stream, audit: loadAudit }[t])();
  }

  // ------------------------------------------------------------ workspaces
  async function init() {
    const me = await api('/api/auth/me');
    if (!me.authenticated) { location.href = '/login.html'; return; }
    $('who').textContent = me.user.name + ' (' + me.user.email + ')';
    if (!me.workspaces.length) {
      const name = prompt('Name your first workspace', me.user.name + "'s workspace");
      if (!name) return;
      await api('/api/workspaces', { method: 'POST', json: { name } });
      return init();
    }
    ws = me.currentWorkspace || me.workspaces[0].id;
    $('wsSelect').innerHTML = me.workspaces.map(w => '<option value="' + w.id + '"' + (w.id === ws ? ' selected' : '') + '>' + esc(w.name) + '</option>').join('');
    if (!me.currentWorkspace) await api('/api/workspaces/' + ws + '/select', { method: 'POST' });
    load(tab);
  }
  $('wsSelect').addEventListener('change', async e => {
    await act(() => api('/api/workspaces/' + e.target.value + '/select', { method: 'POST' }));
    if (source) { source.close(); source = null; }
    init();
  });
  $('newWs').addEventListener('click', async () => {
    const name = prompt('Name of the new workspace');
    if (!name) return;
    await act(() => api('/api/workspaces', { method: 'POST', json: { name } }), 'Workspace created.');
    init();
  });
  $('logout').addEventListener('click', async () => { await fetch('/api/auth/logout', { method: 'POST' }); location.href = '/'; });

  // --------------------------------------------------------------- overview
  async function overview() {
    const w = await act(() => api('/api/workspaces/' + ws));
    if (!w) return;
    role = w.role;
    $('wsName').textContent = w.name;
    $('role').textContent = w.role;
    $('renameInput').value = w.name;
    applyRole();
    $('members').innerHTML = '<table><thead><tr><th>Name</th><th>Email</th><th>Role</th><th></th></tr></thead><tbody>'
      + w.members.map(m => '<tr><td>' + esc(m.name) + (m.you ? ' <span class="muted">(you)</span>' : '') + '</td><td>' + esc(m.email) + '</td><td>'
        + (can('admin') && !m.you ? '<select data-role="' + m.userId + '">' + Object.keys(RANK).map(r => '<option' + (r === m.role ? ' selected' : '') + '>' + r + '</option>').join('') + '</select>' : esc(m.role))
        + '</td><td>' + (can('admin') || m.you ? '<button class="btn alt small" data-remove="' + m.userId + '">' + (m.you ? 'Leave' : 'Remove') + '</button>' : '') + '</td></tr>').join('')
      + '</tbody></table>';
    const runs = await act(() => api('/api/workspaces/' + ws + '/runs')) || [];
    $('runs').innerHTML = runs.length ? '<table><thead><tr><th>When</th><th>Source</th><th>File</th><th>Events</th><th>Risk</th><th>Findings</th><th>By</th></tr></thead><tbody>'
      + runs.map(r => '<tr><td>' + esc(when(r.createdAt)) + '</td><td>' + esc(r.source) + '</td><td class="mono">' + esc(r.fileName) + '</td><td>' + r.events
        + '</td><td>' + badge(r.riskLevel) + ' ' + r.riskScore + '</td><td>' + r.findings + (r.critical ? ' (' + r.critical + ' critical)' : '')
        + '<div class="muted">' + r.topFindings.map(f => esc(f.title)).join(', ') + '</div></td><td>' + esc(r.createdBy || '') + '</td></tr>').join('')
      + '</tbody></table>' : '<div class="muted">No analyses yet. Open the analyzer with this workspace selected and upload or load a log (analysts and above).</div>';
  }
  $('members').addEventListener('change', async e => {
    const id = e.target.getAttribute('data-role');
    if (id) { await act(() => api('/api/workspaces/' + ws + '/members/' + id, { method: 'PUT', json: { role: e.target.value } }), 'Role changed.'); overview(); }
  });
  $('members').addEventListener('click', async e => {
    const id = e.target.getAttribute && e.target.getAttribute('data-remove');
    if (id && confirm('Remove this member?')) {
      await act(() => api('/api/workspaces/' + ws + '/members/' + id, { method: 'DELETE' }), 'Removed.');
      init();
    }
  });
  $('addMember').addEventListener('submit', async e => {
    e.preventDefault();
    await act(() => api('/api/workspaces/' + ws + '/members', { method: 'POST', json: { email: $('memberEmail').value, role: $('memberRole').value } }), 'Member added.');
    $('memberEmail').value = '';
    overview();
  });
  $('renameForm').addEventListener('submit', async e => {
    e.preventDefault();
    await act(() => api('/api/workspaces/' + ws, { method: 'PATCH', json: { name: $('renameInput').value } }), 'Renamed.');
    init();
  });
  $('deleteWs').addEventListener('click', async () => {
    if (!confirm('Delete this workspace and everything in it? This cannot be undone.')) return;
    await act(() => api('/api/workspaces/' + ws, { method: 'DELETE' }), 'Workspace deleted.');
    ws = null;
    init();
  });

  // ------------------------------------------------------------------ rules
  let rulesCache = [];
  async function loadRules() {
    rulesCache = await act(() => api('/api/workspaces/' + ws + '/rules')) || [];
    $('rules').innerHTML = rulesCache.length ? '<table><thead><tr><th>Rule</th><th>Logic</th><th>MITRE</th><th>Version</th><th></th></tr></thead><tbody>'
      + rulesCache.map(r => '<tr><td>' + badge(r.severity) + ' <b>' + esc(r.name) + '</b>' + (r.enabled ? '' : ' <span class="muted">(off)</span>')
        + '<div class="muted">' + esc(r.description || '') + '</div></td><td class="mono">' + esc(r.field.toLowerCase()) + ' ' + esc(r.operator.toLowerCase()) + ' "' + esc(r.value) + '"'
        + (r.threshold > 1 ? ' &ge; ' + r.threshold + (r.groupBy !== 'NONE' ? ' per ' + esc(r.groupBy.toLowerCase()) : '') + (r.windowMinutes ? ' in ' + r.windowMinutes + ' min' : '') : '')
        + '</td><td>' + esc(r.mitre || '') + '</td><td>v' + r.version + '</td><td>'
        + '<button class="btn alt small" data-edit="' + r.id + '">' + (can('analyst') ? 'Edit' : 'View') + '</button> '
        + (can('analyst') ? '<button class="btn alt small" data-del="' + r.id + '">Delete</button>' : '') + '</td></tr>').join('')
      + '</tbody></table>' : '<div class="muted">No custom rules yet. The built-in rules always run; add your own below.</div>';
    applyRole();
  }
  function ruleBody() {
    return {
      name: $('rName').value, description: $('rDesc').value, severity: $('rSeverity').value, field: $('rField').value,
      operator: $('rOperator').value, value: $('rValue').value, threshold: Number($('rThreshold').value || 1),
      groupBy: $('rGroup').value, windowMinutes: Number($('rWindow').value || 0), mitre: $('rMitre').value,
      recommendation: $('rFix').value, enabled: $('rEnabled').checked
    };
  }
  function fillRule(r) {
    $('ruleId').value = r ? r.id : '';
    $('ruleFormTitle').textContent = r ? 'Edit rule (v' + r.version + ')' : 'New rule';
    $('rName').value = r ? r.name : ''; $('rDesc').value = r ? r.description || '' : '';
    $('rSeverity').value = r ? r.severity.toLowerCase() : 'high'; $('rField').value = r ? r.field.toLowerCase() : 'raw';
    $('rOperator').value = r ? r.operator.toLowerCase() : 'contains'; $('rValue').value = r ? r.value : '';
    $('rThreshold').value = r ? r.threshold : 1; $('rGroup').value = r ? r.groupBy.toLowerCase() : 'none';
    $('rWindow').value = r ? r.windowMinutes : 0; $('rMitre').value = r ? r.mitre || '' : '';
    $('rFix').value = r ? r.recommendation || '' : ''; $('rEnabled').checked = r ? r.enabled : true;
    $('testResult').innerHTML = '';
    $('versions').innerHTML = '';
  }
  $('rules').addEventListener('click', async e => {
    const edit = e.target.getAttribute && e.target.getAttribute('data-edit');
    const del = e.target.getAttribute && e.target.getAttribute('data-del');
    if (edit) {
      const r = rulesCache.find(x => String(x.id) === edit);
      fillRule(r);
      document.getElementById('ruleForm').hidden = false;
      const versions = await act(() => api('/api/workspaces/' + ws + '/rules/' + edit + '/versions')) || [];
      $('versions').innerHTML = '<h2>History</h2><table><tbody>' + versions.map(v => '<tr><td>v' + v.version + '</td><td>' + esc(when(v.changedAt)) + '</td><td>'
        + esc(v.changedByName || '') + '</td><td class="mono">' + esc((v.rule.field || '').toLowerCase() + ' ' + (v.rule.operator || '').toLowerCase() + ' "' + v.rule.value + '"')
        + '</td><td>' + (can('analyst') && v.version !== r.version ? '<button class="btn alt small" data-restore="' + v.version + '" type="button">Restore</button>' : '') + '</td></tr>').join('') + '</tbody></table>';
      $('ruleForm').scrollIntoView({ behavior: 'smooth' });
    }
    if (del && confirm('Delete this rule?')) {
      await act(() => api('/api/workspaces/' + ws + '/rules/' + del, { method: 'DELETE' }), 'Rule deleted.');
      fillRule(null);
      loadRules();
    }
  });
  $('versions').addEventListener('click', async e => {
    const v = e.target.getAttribute && e.target.getAttribute('data-restore');
    if (!v) return;
    const saved = await act(() => api('/api/workspaces/' + ws + '/rules/' + $('ruleId').value + '/versions/' + v + '/restore', { method: 'POST' }), 'Restored as a new version.');
    if (saved) { await loadRules(); fillRule(saved); }
  });
  $('ruleForm').addEventListener('submit', async e => {
    e.preventDefault();
    const id = $('ruleId').value;
    const saved = await act(() => api('/api/workspaces/' + ws + '/rules' + (id ? '/' + id : ''), { method: id ? 'PUT' : 'POST', json: ruleBody() }), 'Rule saved.');
    if (saved) { fillRule(null); loadRules(); }
  });
  $('resetRule').addEventListener('click', () => fillRule(null));
  $('testRule').addEventListener('click', async () => {
    const r = await act(() => api('/api/workspaces/' + ws + '/rules/test', { method: 'POST', json: ruleBody() }));
    if (!r) return;
    $('testResult').innerHTML = '<div class="' + (r.fires ? 'err' : 'ok') + '"><b>' + (r.fires ? 'Fires' : 'Does not fire') + '</b> on ' + esc(r.file)
      + ': ' + r.matched + ' of ' + r.events + ' events match' + (r.peak !== r.matched ? ', peak ' + r.peak + ' in one group/window' : '') + '.'
      + (r.timedOut ? ' <b>The regex was too slow and was stopped.</b>' : '') + '</div>'
      + (r.finding && r.finding.evidence.length ? '<div class="secret" style="margin-top:6px">' + r.finding.evidence.slice(0, 3).map(esc).join('<br>') + '</div>' : '');
  });

  // ------------------------------------------------------------------- IOCs
  async function loadIocs() {
    const list = await act(() => api('/api/workspaces/' + ws + '/iocs')) || [];
    $('iocs').innerHTML = list.length ? '<table><thead><tr><th>Kind</th><th>Value</th><th>Note</th><th>Added</th><th></th></tr></thead><tbody>'
      + list.map(i => '<tr><td>' + esc(i.kind.toLowerCase()) + '</td><td class="mono">' + esc(i.value) + '</td><td>' + esc(i.note || '') + '</td><td>' + esc(when(i.createdAt))
        + '</td><td>' + (can('analyst') ? '<button class="btn alt small" data-del="' + i.id + '">Remove</button>' : '') + '</td></tr>').join('')
      + '</tbody></table>' : '<div class="muted">No indicators yet. Public threat feeds are checked either way.</div>';
    applyRole();
  }
  $('iocForm').addEventListener('submit', async e => {
    e.preventDefault();
    const r = await act(() => api('/api/workspaces/' + ws + '/iocs/bulk', { method: 'POST', json: { kind: $('iocKind').value, text: $('iocText').value } }));
    if (r) {
      flash('Added ' + r.added + (r.duplicates ? ', ' + r.duplicates + ' already listed' : '') + (r.rejected.length ? '. Not valid: ' + r.rejected.join(', ') : '') + '.', r.rejected.length > 0 && r.added === 0);
      $('iocText').value = '';
      loadIocs();
    }
  });
  $('iocs').addEventListener('click', async e => {
    const id = e.target.getAttribute && e.target.getAttribute('data-del');
    if (id) { await act(() => api('/api/workspaces/' + ws + '/iocs/' + id, { method: 'DELETE' })); loadIocs(); }
  });

  // --------------------------------------------------------------- channels
  const HELP = {
    slack: 'In Slack: Apps → Incoming Webhooks → Add to a channel, then paste the https://hooks.slack.com/… URL.',
    teams: 'In Teams: the channel’s ⋯ → Workflows → “Post to a channel when a webhook request is received”, then paste its URL.',
    webhook: 'Any https endpoint. Each POST carries X-LogAnalyzer-Timestamp and X-LogAnalyzer-Signature: sha256=HMAC(secret, timestamp + "." + body).',
    email: 'Needs SMTP settings on the server (SMTP_HOST, SMTP_FROM).'
  };
  $('cKind').addEventListener('change', () => { $('cHelp').textContent = HELP[$('cKind').value]; });
  $('cHelp').textContent = HELP.slack;
  async function loadChannels() {
    const r = await act(() => api('/api/workspaces/' + ws + '/channels'));
    if (!r) return;
    $('channels').innerHTML = r.channels.length ? '<table><thead><tr><th>Name</th><th>Kind</th><th>Target</th><th>From</th><th>On</th><th></th></tr></thead><tbody>'
      + r.channels.map(c => '<tr><td>' + esc(c.name) + '</td><td>' + esc(c.kind) + '</td><td class="mono">' + esc(c.target) + '</td><td>' + badge(c.minSeverity) + '</td><td>'
        + (can('admin') ? '<input type="checkbox" data-toggle="' + c.id + '"' + (c.enabled ? ' checked' : '') + ' aria-label="Enabled">' : (c.enabled ? 'yes' : 'no')) + '</td><td>'
        + (can('admin') ? '<button class="btn alt small" data-test="' + c.id + '">Send test</button> <button class="btn alt small" data-del="' + c.id + '">Remove</button>' : '') + '</td></tr>').join('')
      + '</tbody></table>' : '<div class="muted">No alert channels. Findings from analyses and the live stream are sent to every channel here.</div>';
    applyRole();
  }
  $('channels').addEventListener('click', async e => {
    const t = e.target.getAttribute && e.target.getAttribute('data-test');
    const d = e.target.getAttribute && e.target.getAttribute('data-del');
    if (t) {
      const r = await act(() => api('/api/workspaces/' + ws + '/channels/' + t + '/test', { method: 'POST' }));
      if (r) flash(r.message, !r.ok);
    }
    if (d && confirm('Remove this channel?')) { await act(() => api('/api/workspaces/' + ws + '/channels/' + d, { method: 'DELETE' })); loadChannels(); }
  });
  $('channels').addEventListener('change', async e => {
    const id = e.target.getAttribute('data-toggle');
    if (id) { await act(() => api('/api/workspaces/' + ws + '/channels/' + id, { method: 'PATCH', json: { enabled: e.target.checked } })); loadChannels(); }
  });
  $('channelForm').addEventListener('submit', async e => {
    e.preventDefault();
    const r = await act(() => api('/api/workspaces/' + ws + '/channels', { method: 'POST', json: { kind: $('cKind').value, name: $('cName').value, target: $('cTarget').value, minSeverity: $('cMin').value } }), 'Channel added.');
    if (r) {
      $('cTarget').value = '';
      $('channelSecret').innerHTML = r.secret ? '<div class="muted">' + esc(r.note) + '</div><div class="secret">' + esc(r.secret) + '</div>' : '';
      loadChannels();
    }
  });

  // ----------------------------------------------------------------- stream
  async function stream() {
    const w = await act(() => api('/api/workspaces/' + ws));
    if (w) { role = w.role; applyRole(); $('keyInfo').textContent = w.ingestKeyPrefix ? 'Current key starts with ' + w.ingestKeyPrefix + '…' : 'No ingest key yet.'; }
    if (source) return;
    $('live').textContent = '';
    source = new EventSource('/api/workspaces/' + ws + '/stream');
    source.addEventListener('lines', e => {
      const d = JSON.parse(e.data);
      const live = $('live');
      const atBottom = live.scrollTop + live.clientHeight >= live.scrollHeight - 20;
      live.textContent += (d.skipped ? '… ' + d.skipped + ' more lines\n' : '') + d.lines.join('\n') + '\n';
      if (live.textContent.length > 200000) live.textContent = live.textContent.slice(-150000);
      if (atBottom) live.scrollTop = live.scrollHeight;
    });
    source.addEventListener('stats', e => {
      const d = JSON.parse(e.data);
      $('streamStats').innerHTML = 'Live &middot; ' + d.buffered.toLocaleString() + ' buffered &middot; ' + d.received.toLocaleString() + ' received &middot; ' + d.watchers + ' watching'
        + (d.riskLevel ? ' &middot; risk ' + badge(d.riskLevel) + ' ' + d.riskScore : '');
      if (d.findings) $('streamFindings').innerHTML = d.findings.map(f => '<div>' + badge(f.severity) + ' ' + esc(f.title) + ' <span class="muted">(' + f.count + ')</span></div>').join('');
    });
    source.addEventListener('findings', e => {
      const d = JSON.parse(e.data);
      flash('New finding: ' + d.findings.map(f => f.title).join(', '), true);
    });
    source.onerror = () => { $('streamStats').textContent = 'Reconnecting…'; };
  }
  $('snapshot').addEventListener('click', async () => {
    const r = await act(() => api('/api/workspaces/' + ws + '/stream/snapshot', { method: 'POST' }));
    if (r) location.href = '/';
  });
  $('clearStream').addEventListener('click', async () => {
    await act(() => api('/api/workspaces/' + ws + '/stream', { method: 'DELETE' }), 'Stream cleared.');
    $('live').textContent = ''; $('streamFindings').innerHTML = '';
  });
  $('newKey').addEventListener('click', async () => {
    if (!confirm('Create a new key? The old key stops working.')) return;
    const r = await act(() => api('/api/workspaces/' + ws + '/ingest-key', { method: 'POST' }));
    if (r) { $('keyOut').innerHTML = '<div class="muted">' + esc(r.note) + '</div><div class="secret">' + esc(r.key) + '</div>'; $('keyInfo').textContent = 'Current key starts with ' + r.prefix + '…'; }
  });
  $('revokeKey').addEventListener('click', async () => {
    if (!confirm('Revoke the key? Shippers using it stop working.')) return;
    await act(() => api('/api/workspaces/' + ws + '/ingest-key', { method: 'DELETE' }), 'Key revoked.');
    $('keyOut').innerHTML = ''; $('keyInfo').textContent = 'No ingest key yet.';
  });

  // ------------------------------------------------------------------ audit
  async function loadAudit() {
    if (!can('admin')) { $('audit').innerHTML = '<div class="muted">Only admins and owners can read the audit trail.</div>'; return; }
    const list = await act(() => api('/api/workspaces/' + ws + '/audit')) || [];
    $('audit').innerHTML = '<table><thead><tr><th>When</th><th>Who</th><th>Action</th><th>Detail</th></tr></thead><tbody>'
      + list.map(a => '<tr><td>' + esc(when(a.at)) + '</td><td>' + esc(a.userName || '') + '</td><td class="mono">' + esc(a.action) + '</td><td>' + esc(a.detail || '') + '</td></tr>').join('')
      + '</tbody></table>';
  }

  init().catch(e => flash(e.message, true));
})();

// Extra panels for the analyzer page: account bar, MITRE ATT&CK heatmap, attack timeline,
// threat intelligence and the AI root cause. Uses esc(), request() and COLORS from index.html.
(function () {
  'use strict';

  const dash = document.getElementById('dash');
  const sevColor = s => COLORS[s] || COLORS.LOW;

  function panel(id, title) {
    let el = document.getElementById(id);
    if (!el) {
      el = document.createElement('div');
      el.className = 'panel';
      el.id = id;
      dash.appendChild(el);
    }
    el.innerHTML = '<h2>' + title + '</h2><div class="muted">Loading&hellip;</div>';
    return el;
  }

  // ----------------------------------------------------------- MITRE heatmap

  function heatmap(h) {
    const cols = h.tactics.filter(c => c.techniques.length > 0);
    return '<div class="muted" style="margin-bottom:10px">' + h.observed + ' of ' + h.detectable
      + ' detectable techniques seen, across ' + h.observedTactics + ' tactics. Grey cells show what the rules can detect.</div>'
      + '<div class="heat">' + cols.map(c => '<div class="col"><h3>' + esc(c.tactic)
        + (c.hits ? ' <span class="cnt">' + c.hits + '</span>' : '') + '</h3>'
        + c.techniques.map(t => t.hits
          ? '<div class="cell hit" style="background:' + sevColor(t.severity) + '" title="' + esc(t.rules.join(', ')) + '">'
            + esc(t.technique) + ' ' + esc(t.name) + ' &middot; ' + t.hits + '</div>'
          : '<div class="cell muted">' + esc(t.technique) + ' ' + esc(t.name) + '</div>').join('')
        + '</div>').join('') + '</div>';
  }

  // ---------------------------------------------------------- attack timeline

  function when(iso) {
    if (!iso) return '';
    const d = new Date(iso);
    return isNaN(d) ? '' : d.toISOString().replace('T', ' ').slice(0, 19) + 'Z';
  }

  function attackTimeline(t) {
    if (!t.actors.length) return '<div class="clean">No attacker activity reconstructed from this log.</div>';
    const actors = t.actors.map(a => '<div class="actor"><div class="fhead">'
      + '<span class="badge" style="background:' + sevColor(a.worst) + '">' + esc(a.worst) + '</span>'
      + '<b style="font-family:ui-monospace,Menlo,monospace">' + esc(a.actor) + '</b>'
      + (a.compromised ? '<span class="badge" style="background:#7f1d1d">LIKELY COMPROMISE</span>' : '')
      + '<span class="cnt">' + a.events + ' events</span></div>'
      + '<div class="muted">' + a.tactics.map(esc).join(' &rarr; ') + '</div></div>').join('');
    const story = '<div class="story">' + t.story.map(s => '<div class="st" style="--sev:' + sevColor(s.severity) + '">'
      + '<b>' + esc(s.label) + '</b> <span class="chip">' + esc(s.tactic) + '</span> '
      + '<span class="muted">' + esc(s.actor) + ' &middot; ' + s.count + '&times;'
      + (s.firstSeen ? ' &middot; ' + esc(when(s.firstSeen)) + (s.lastSeen && s.lastSeen !== s.firstSeen ? ' &rarr; ' + esc(when(s.lastSeen)) : '') : '')
      + '</span></div>').join('') + '</div>';
    return '<div class="grid3"><div><h2>Attackers</h2>' + actors + '</div><div><h2>What happened, in order</h2>' + story + '</div></div>';
  }

  // -------------------------------------------------------------- attack chains

  function chains(c) {
    if (!c.chains.length) return '<div class="clean">No multi-stage attack chains correlated from this log.</div>';
    const head = '<div class="muted" style="margin-bottom:10px">' + c.multiStage + ' multi-stage chain(s)'
      + (c.crossSource ? ', ' + c.crossSource + ' correlated across more than one log source' : '') + '.</div>';
    return head + c.chains.map(ch => '<div class="actor"><div class="fhead">'
      + '<span class="badge" style="background:' + sevColor(ch.severity) + '">' + esc(ch.severity) + '</span>'
      + '<b style="font-family:ui-monospace,Menlo,monospace">' + esc(ch.actor) + '</b>'
      + '<span class="chip">score ' + ch.score + '</span>'
      + (ch.compromised ? '<span class="badge" style="background:#7f1d1d">COMPROMISE</span>' : '')
      + (ch.crossSource ? '<span class="badge" style="background:#1e3a8a">CROSS-SOURCE</span>' : '')
      + '<span class="cnt">' + ch.tacticsReached + ' stages</span></div>'
      + '<div class="story" style="margin-top:8px">' + ch.stages.map(s => '<div class="st" style="--sev:' + sevColor(s.severity) + '">'
        + '<b>' + esc(s.label) + '</b> <span class="chip">' + esc(s.tactic) + '</span> '
        + '<span class="muted">' + s.events + ' events' + (s.firstSeen ? ' · ' + esc(when(s.firstSeen)) : '') + '</span></div>').join('') + '</div>'
      + (ch.sources.length > 1 ? '<div class="muted" style="margin-top:6px">Sources: ' + ch.sources.map(esc).join(', ') + '</div>' : '')
      + '</div>').join('');
  }

  // ------------------------------------------------------------ threat intel

  function threat(data) {
    const r = data.report;
    const loaded = (data.feeds || []).filter(f => f.ranges > 0);
    let html = '<div class="muted" style="margin-bottom:10px">Feeds loaded: '
      + (loaded.length ? loaded.map(f => esc(f.name) + ' (' + f.ranges.toLocaleString() + ')').join(', ') : 'none yet')
      + ' &middot; workspace indicators: ' + num(data.indicators) + '</div>';
    if (!r.feedMatches.length && !r.iocMatches.length) {
      return html + '<div class="clean">No address or indicator in this log is on a threat list.</div>';
    }
    if (r.feedMatches.length) {
      html += '<div class="tablewrap"><table class="off"><thead><tr><th>Address</th><th>Events</th><th>Listed by</th></tr></thead><tbody>'
        + r.feedMatches.map(m => '<tr><td class="ip">' + esc(m.ip) + '</td><td>' + m.events + '</td><td>'
          + m.feeds.map(f => '<span class="badge" style="background:' + sevColor(f.severity) + '">' + esc(f.feed) + '</span> '
            + '<span class="muted">' + esc(f.category) + '</span>').join('<br>') + '</td></tr>').join('')
        + '</tbody></table></div>';
    }
    if (r.iocMatches.length) {
      html += '<h2 style="margin-top:14px">Workspace indicators found</h2>' + r.iocMatches.map(m => '<div class="alert" style="border-left-color:#ea580c">'
        + '<div><b>' + esc(m.kind) + ' ' + esc(m.value) + '</b> &middot; ' + m.events + ' events'
        + (m.note ? ' <span class="muted">(' + esc(m.note) + ')</span>' : '')
        + (m.examples.length ? '<div class="ev">' + esc(m.examples[0]) + '</div>' : '') + '</div></div>').join('');
    }
    return html;
  }

  async function show(id, title, url, view) {
    const el = panel(id, title);
    try {
      const data = await fetch(url).then(r => r.ok ? r.json() : Promise.reject(new Error('HTTP ' + r.status)));
      if (data.message) { el.innerHTML = '<h2>' + title + '</h2><div class="muted">' + esc(data.message) + '</div>'; return; }
      el.innerHTML = '<h2>' + title + '</h2>' + view(data);
    } catch (e) {
      el.innerHTML = '<h2>' + title + '</h2><div class="err">Could not load: ' + esc(e.message) + '</div>';
    }
  }

  window.loadInsights = function () {
    show('mitrePanel', 'MITRE ATT&amp;CK heatmap', '/api/logs/mitre', d => heatmap(d.heatmap));
    show('chainsPanel', 'Attack chains (multi-stage correlation)', '/api/logs/attack-chains', d => chains(d.chains));
    show('attackPanel', 'Attack timeline', '/api/logs/attack-timeline', d => attackTimeline(d.timeline));
    show('threatPanel', 'Threat intelligence', '/api/logs/threat-intel', threat);
    document.getElementById('rootCause').innerHTML = '<span class="muted">Press <b>Find the root cause</b> to ask the AI.</span>';
  };

  // --------------------------------------------------------------- root cause

  const rcBtn = document.getElementById('rootCauseBtn');
  const rcEl = document.getElementById('rootCause');
  rcBtn.addEventListener('click', async () => {
    rcBtn.disabled = true;
    rcEl.innerHTML = '<span class="muted">Thinking&hellip;</span>';
    try {
      const data = await request('/api/logs/root-cause', { method: 'POST' }, 'The AI is looking for the root cause…');
      if (data.message) { rcEl.innerHTML = '<span class="muted">' + esc(data.message) + '</span>'; return; }
      const rc = data.rootCause;
      rcEl.innerHTML = '<h3>' + esc(rc.rootCause) + '</h3>'
        + '<p class="muted">Confidence: <b>' + esc(rc.confidence) + '</b>' + (rc.category ? ' &middot; ' + esc(rc.category) : '') + '</p>'
        + (rc.evidence.length ? '<h4>Evidence</h4><ul>' + rc.evidence.map(e => '<li>' + esc(e) + '</li>').join('') + '</ul>' : '')
        + (rc.impact ? '<h4>Impact</h4><p>' + esc(rc.impact) + '</p>' : '')
        + (rc.remediation.length ? '<h4>Fixes, most urgent first</h4><ol class="fixes">' + rc.remediation.map(f => '<li><b>' + esc(f.action) + '</b>'
          + (f.owner ? ' <span class="chip">' + esc(f.owner) + '</span>' : '')
          + (f.why ? '<div class="muted">' + esc(f.why) + '</div>' : '')
          + (f.command ? '<pre>' + esc(f.command) + '</pre>' : '') + '</li>').join('') + '</ol>' : '')
        + (rc.preventRecurrence.length ? '<h4>Prevent it happening again</h4><ul>' + rc.preventRecurrence.map(p => '<li>' + esc(p) + '</li>').join('') + '</ul>' : '');
    } catch (e) {
      rcEl.innerHTML = '<span class="err">Could not get the root cause: ' + esc(e.message) + '</span>';
    } finally { rcBtn.disabled = false; }
  });

  // ------------------------------------------------------------- account bar

  const accountEl = document.getElementById('account');
  async function account() {
    let me;
    try {
      const res = await fetch('/api/auth/me');
      if (!res.ok) return;
      me = await res.json();
    } catch (e) { return; }
    if (!me.authenticated) return;
    accountEl.innerHTML = '<span>' + esc(me.user.name) + '</span>'
      + '<select class="select" id="wsSelect" aria-label="Workspace">'
      + me.workspaces.map(w => '<option value="' + w.id + '"' + (w.id === me.currentWorkspace ? ' selected' : '') + '>'
        + esc(w.name) + ' (' + esc(w.role) + ')</option>').join('') + '</select>'
      + '<a class="link" href="/workspace.html">Workspace</a>'
      + '<button class="btn alt" id="logout" type="button" style="padding:5px 10px">Sign out</button>';
    document.getElementById('wsSelect').addEventListener('change', async e => {
      await request('/api/workspaces/' + encodeURIComponent(e.target.value) + '/select', { method: 'POST' });
      request('/api/logs/summary').then(render).catch(() => {});
    });
    document.getElementById('logout').addEventListener('click', async () => {
      await fetch('/api/auth/logout', { method: 'POST' });
      location.reload();
    });
  }
  account();
})();

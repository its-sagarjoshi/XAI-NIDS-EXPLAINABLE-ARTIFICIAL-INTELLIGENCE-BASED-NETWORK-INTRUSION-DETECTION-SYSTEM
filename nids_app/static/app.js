'use strict';
/* =====================================================================================
   XAI-NIDS dashboard
   - polls the Python backend for finished flows (every second while a session runs)
   - classes: Benign = normal; attack with confidence >= threshold = alert; attack below = uncertain.       
   ===================================================================================== */

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// ---------------------------------------------------------------- state
const S = {
  flows: [], seq: 0, status: {}, sessionId: null, reviewId: null,
  benign: 'Benign', classes: [], threshold: 0.80,
  filter: 'all', search: '', showN: 100, selected: null,
  mode: 'live', sources: { csv: [], pcap: [] }, polling: false, charts: {}, lastChartDraw: 0,
};
const PALETTE = ['#2fbf71', '#a78bfa', '#f59e0b', '#ef4444', '#fb7185', '#38bdf8', '#facc15', '#14b8a6'];
const CLASS_COLORS = { Benign: '#2fbf71', Bot: '#a78bfa', 'Brute Force': '#f59e0b', DDoS: '#ef4444', DoS: '#fb7185', Infiltration: '#38bdf8' };
const classColor = c => CLASS_COLORS[c] || PALETTE[Math.abs([...String(c)].reduce((a, ch) => a + ch.charCodeAt(0), 0)) % PALETTE.length];

// ---------------------------------------------------------------- storage helpers (never crash if blocked)
const store = {
  get(k, d) { try { const v = localStorage.getItem(k); return v === null ? d : v; } catch { return d; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch { /* ignore */ } },
};

// ---------------------------------------------------------------- formatting
const pad = n => String(n).padStart(2, '0');
const fmtClock = t => { const d = new Date(t * 1000); return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`; };
const fmtElapsed = s => { s = Math.max(0, Math.floor(s)); const h = Math.floor(s / 3600); return (h ? pad(h) + ':' : '') + pad(Math.floor(s % 3600 / 60)) + ':' + pad(s % 60); };
const fmtBytes = b => b < 1024 ? `${b} B` : b < 1048576 ? `${(b / 1024).toFixed(1)} KB` : `${(b / 1048576).toFixed(1)} MB`;
const fmtDur = us => us < 1000 ? `${us} µs` : us < 1e6 ? `${(us / 1000).toFixed(1)} ms` : `${(us / 1e6).toFixed(2)} s`;
const fmtVal = v => v === null || v === undefined ? '' : Number(Number(v).toPrecision(5)).toLocaleString(undefined, { maximumFractionDigits: 4 });
const fmtDate = t => { if (!t) return '-'; const d = new Date(t * 1000); return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`; };
const PROTO = { 6: 'TCP', 17: 'UDP', 1: 'ICMP', 0: 'HOPOPT' };

const statusOf = f => f.pred === S.benign ? 'normal' : (f.conf >= S.threshold ? 'alert' : 'uncertain');
const STATUS_TEXT = { alert: 'ALERT', uncertain: 'Uncertain', normal: 'Normal' };

// ---------------------------------------------------------------- API
async function api(path, opts = {}) {
  const headers = Object.assign({ 'X-NIDS': '1' }, opts.headers || {});
  if (typeof opts.body === 'string') headers['Content-Type'] = 'application/json';
  const r = await fetch(path, Object.assign({}, opts, { headers }));
  if (!r.ok) {
    let msg = r.statusText || `HTTP ${r.status}`;
    try { const j = await r.json(); msg = j.detail || msg; } catch { /* not json */ }
    throw new Error(typeof msg === 'string' ? msg : JSON.stringify(msg));
  }
  const ct = (r.headers.get('content-type') || '');
  return ct.includes('json') ? r.json() : r;
}

function toast(msg, kind = '') {
  const el = document.createElement('div');
  el.className = 'toast ' + kind; el.textContent = msg;
  $('#toasts').appendChild(el);
  setTimeout(() => el.remove(), kind === 'error' ? 8000 : 3500);
}

// ---------------------------------------------------------------- theme + settings
function applyTheme(t) {
  document.documentElement.dataset.theme = t;
  $('#themeBtn').textContent = t === 'dark' ? 'Light mode' : 'Dark mode';
  store.set('theme', t);
  Object.values(S.charts).forEach(c => c && c.destroy());
  S.charts = {};
  drawCharts(true);
}
function initSettings() {
  const thr = parseFloat(store.get('threshold', '0.80'));
  S.threshold = isFinite(thr) ? Math.min(0.99, Math.max(0.5, thr)) : 0.8;
  $('#thrRange').value = Math.round(S.threshold * 100);
  $('#thrVal').textContent = Math.round(S.threshold * 100) + '%';
  $('#thrRange').addEventListener('input', e => {
    S.threshold = e.target.value / 100;
    $('#thrVal').textContent = e.target.value + '%';
    store.set('threshold', S.threshold);
    renderAll(true);
  });
  $('#settingsBtn').onclick = () => { $('#modal').hidden = false; };
  $('#settingsClose').onclick = () => { $('#modal').hidden = true; };
  $('#modal').addEventListener('click', e => { if (e.target.id === 'modal') $('#modal').hidden = true; });
  $('#themeBtn').onclick = () => applyTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark');
}

// ---------------------------------------------------------------- rendering: KPIs
function counts() {
  const c = { alert: 0, uncertain: 0, normal: 0, byClass: {}, labelled: 0, correct: 0 };
  for (const f of S.flows) {
    c[statusOf(f)]++;
    c.byClass[f.pred] = (c.byClass[f.pred] || 0) + 1;
    if (f.tl) { c.labelled++; if (f.tl === f.pred) c.correct++; }
  }
  return c;
}

function renderKpis(c) {
  $('#kFlows').textContent = S.flows.length.toLocaleString();
  $('#kAlerts').textContent = c.alert.toLocaleString();
  $('#kUnc').textContent = c.uncertain.toLocaleString();
  $('#kNormal').textContent = c.normal.toLocaleString();
  const st = S.status || {};
  let elapsed = 0;
  if (S.reviewId) { const s = (S.reviewInfo || {}); elapsed = s.duration || 0; }
  else if (st.started) elapsed = (st.running ? Date.now() / 1000 : (st.ended || Date.now() / 1000)) - st.started;
  $('#kTime').textContent = fmtElapsed(elapsed);
  if (c.labelled > 0) {
    $('#kLastLabel').textContent = 'Accuracy vs true labels';
    $('#kLast').textContent = (100 * c.correct / c.labelled).toFixed(1) + '%';
  } else {
    $('#kLastLabel').textContent = 'Packets seen';
    $('#kLast').textContent = (S.reviewId ? (S.reviewInfo || {}).packets || 0 : st.packets || 0).toLocaleString();
  }
}

// ---------------------------------------------------------------- rendering: table
function matchesFilter(f) {
  if (S.filter !== 'all' && statusOf(f) !== S.filter) return false;
  if (S.search) {
    const hay = [f.si, f.sp, f.di, f.dp, f.pred, f.tl, f.end, PROTO[f.pr]].join(' ').toLowerCase();
    if (!hay.includes(S.search)) return false;
  }
  return true;
}

function renderTable() {
  const hasTl = S.flows.some(f => f.tl);
  $$('.tl-col').forEach(e => e.classList.toggle('hidden-col', !hasTl));
  const rows = [];
  let total = 0;
  for (let i = S.flows.length - 1; i >= 0; i--) {
    const f = S.flows[i];
    if (!matchesFilter(f)) continue;
    total++;
    if (rows.length >= S.showN) continue;
    const st = statusOf(f);
    const src = f.si ? `${esc(f.si)}${f.sp != null ? ':' + f.sp : ''}` : '<span class="muted">-</span>';
    const dst = f.di ? `${esc(f.di)}:${f.dp}` : `<span class="muted">port ${f.dp}</span>`;
    const tl = hasTl ? `<td class="${f.tl ? '' : 'hidden-col'}">${f.tl ? esc(f.tl) + ' ' + (f.tl === f.pred ? '<span class="ok">&#10003;</span>' : '<span class="wrong">&#10007;</span>') : ''}</td>` : '<td class="hidden-col"></td>';
    rows.push(`<tr data-seq="${f.seq}" class="${S.selected === f.seq ? 'sel' : ''}">
      <td>${fmtClock(f.t)}</td>
      <td><span class="badge ${st}">${STATUS_TEXT[st]}</span></td>
      <td><span class="dot" style="background:${classColor(f.pred)}"></span>${esc(f.pred)}</td>
      <td><span class="conf"><i style="--w:${(f.conf * 100).toFixed(0)}%"></i>${(f.conf * 100).toFixed(1)}%</span></td>
      <td>${src}</td><td>${dst}</td><td>${PROTO[f.pr] || f.pr}</td>
      <td>${f.fp} / ${f.bp}</td><td>${fmtBytes(f.fb)} / ${fmtBytes(f.bb)}</td><td>${fmtDur(f.dur)}</td>
      <td>${esc(f.end || '-')}</td>${tl}</tr>`);
  }
  $('#flowBody').innerHTML = rows.length ? rows.join('')
    : `<tr><td colspan="12" class="empty">${S.flows.length ? 'No flows match the current filter.' : 'No flows yet. Press "Start capturing" to begin.'}</td></tr>`;
  $('#tableInfo').textContent = S.flows.length ? `Showing ${Math.min(rows.length, total).toLocaleString()} of ${total.toLocaleString()} matching flows` : '';
  $('#moreBtn').hidden = rows.length >= total;
}

// ---------------------------------------------------------------- rendering: charts
function cssVar(n) { return getComputedStyle(document.documentElement).getPropertyValue(n).trim(); }

function timelineData() {
  const fl = S.flows;
  if (!fl.length) return { labels: [], n: [], u: [], a: [] };
  let t0 = Infinity, t1 = -Infinity;
  for (const f of fl) { if (f.t < t0) t0 = f.t; if (f.t > t1) t1 = f.t; }
  const span = Math.max(1, t1 - t0);
  const widths = [1, 2, 5, 10, 30, 60, 120, 300, 600, 1800, 3600];
  const w = widths.find(x => span / x <= 40) || 3600;
  const nb = Math.floor(span / w) + 1;
  const n = new Array(nb).fill(0), u = new Array(nb).fill(0), a = new Array(nb).fill(0);
  for (const f of fl) {
    const b = Math.min(nb - 1, Math.floor((f.t - t0) / w));
    const s = statusOf(f);
    (s === 'alert' ? a : s === 'uncertain' ? u : n)[b]++;
  }
  const labels = n.map((_, i) => { const s = i * w; return w < 60 ? `${s}s` : `${pad(Math.floor(s / 60))}:${pad(s % 60)}`; });
  return { labels, n, u, a };
}

function drawCharts(force = false) {
  if (typeof Chart === 'undefined') return;                    // offline: CDN not loaded
  const now = Date.now();
  if (!force && now - S.lastChartDraw < 900) return;
  S.lastChartDraw = now;
  const text = cssVar('--muted'), grid = cssVar('--grid');
  Chart.defaults.color = text; Chart.defaults.font.family = getComputedStyle(document.body).fontFamily;

  const td = timelineData();
  if (!S.charts.time) {
    S.charts.time = new Chart($('#timeChart'), {
      type: 'bar',
      data: { labels: td.labels, datasets: [
        { label: 'Normal', data: td.n, backgroundColor: cssVar('--good'), stack: 's' },
        { label: 'Uncertain', data: td.u, backgroundColor: cssVar('--warn'), stack: 's' },
        { label: 'Alert', data: td.a, backgroundColor: cssVar('--bad'), stack: 's' }] },
      options: { responsive: true, maintainAspectRatio: false, animation: false,
        scales: { x: { stacked: true, grid: { display: false } }, y: { stacked: true, beginAtZero: true, ticks: { precision: 0 }, grid: { color: grid } } },
        plugins: { legend: { position: 'bottom', labels: { boxWidth: 12 } } } },
    });
  } else {
    const c = S.charts.time;
    c.data.labels = td.labels; c.data.datasets[0].data = td.n; c.data.datasets[1].data = td.u; c.data.datasets[2].data = td.a;
    c.update('none');
  }

  const cc = counts().byClass;
  const names = Object.keys(cc).sort((x, y) => cc[y] - cc[x]);
  if (!S.charts.cls) {
    S.charts.cls = new Chart($('#classChart'), {
      type: 'doughnut',
      data: { labels: names, datasets: [{ data: names.map(k => cc[k]), backgroundColor: names.map(classColor), borderColor: cssVar('--panel'), borderWidth: 2 }] },
      options: { responsive: true, maintainAspectRatio: false, animation: false, cutout: '62%',
        plugins: { legend: { position: 'bottom', labels: { boxWidth: 12 } } } },
    });
  } else {
    const c = S.charts.cls;
    c.data.labels = names; c.data.datasets[0].data = names.map(k => cc[k]); c.data.datasets[0].backgroundColor = names.map(classColor);
    c.update('none');
  }
}

function renderAll(force = false) {
  const c = counts();
  renderKpis(c);
  renderTable();
  drawCharts(force);
}

// ---------------------------------------------------------------- controls + status pill
function renderControls() {
  const st = S.status || {};
  const running = !!st.running;
  const pill = $('#statusPill');
  if (running) { pill.className = 'pill run'; pill.textContent = st.mode === 'live' ? 'Capturing' : 'Replaying'; }
  else if (st.error) { pill.className = 'pill err'; pill.textContent = 'Error'; }
  else if (st.session_id) { pill.className = 'pill stopped'; pill.textContent = 'Stopped'; }
  else { pill.className = 'pill idle'; pill.textContent = 'Idle'; }
  $('#startBtn').disabled = running;
  $('#stopBtn').disabled = !running;
  $$('#liveFields select, #liveFields input, #replayFields select, #replayFields input, #modeSwitch button').forEach(e => { e.disabled = running; });
  if (st.error && !running) $('#controlHint').textContent = 'Last session reported: ' + st.error;
  else if (running) $('#controlHint').textContent = `Saving to sessions/${st.session_id}/   |   open flows: ${st.open_flows || 0}   |   queued: ${st.queued || 0}`;
  else if (st.session_id) $('#controlHint').textContent = `Last session saved in sessions/${st.session_id}/`;
  else $('#controlHint').textContent = S.mode === 'live'
    ? 'Live capture reads packets from the chosen interface. The server must run with sudo.'
    : 'Replay streams recorded flows as if they were live, so you can present without generating attacks.';
}

function setMode(m) {
  S.mode = m;
  $$('#modeSwitch button').forEach(b => b.classList.toggle('active', b.dataset.mode === m));
  $('#liveFields').hidden = m !== 'live';
  $('#replayFields').hidden = m !== 'replay';
  $('#startBtn').textContent = m === 'live' ? 'Start capturing' : 'Start replay';
  renderControls();
}

function fillSourceControls() {
  const type = $('#srcType').value;
  const files = S.sources[type] || [];
  $('#srcFile').innerHTML = files.length
    ? files.map(f => `<option value="${esc(f.name)}">${esc(f.name)} (${fmtBytes(f.size)})</option>`).join('')
    : '<option value="">(none yet: upload a file)</option>';
  const speeds = type === 'csv' ? [['slow', 'Slow (2 flows/s)'], ['normal', 'Normal (7 flows/s)'], ['fast', 'Fast (30 flows/s)'], ['max', 'Maximum']]
    : [['1x', 'Real time'], ['10x', '10x faster'], ['50x', '50x faster'], ['max', 'Maximum']];
  $('#speedSel').innerHTML = speeds.map(s => `<option value="${s[0]}" ${s[0] === (type === 'csv' ? 'normal' : '10x') ? 'selected' : ''}>${s[1]}</option>`).join('');
  $('#limitWrap').hidden = type !== 'csv';
  $('#shuffleWrap').hidden = type !== 'csv';
}

async function loadSources() {
  try { S.sources = await api('/api/sources'); } catch { /* ignore */ }
  fillSourceControls();
}

async function startSession() {
  let body;
  if (S.mode === 'live') {
    const iface = $('#ifaceSel').value;
    if (!iface) return toast('Choose a network interface first.', 'error');
    body = { mode: 'live', iface, idle: +$('#idleLive').value || 10, ipv6: $('#ipv6Live').checked };
  } else {
    const type = $('#srcType').value, file = $('#srcFile').value;
    if (!file) return toast('Choose or upload a file to replay.', 'error');
    body = { mode: type, file, speed: $('#speedSel').value, shuffle: $('#shuffleIn').checked, limit: +$('#limitIn').value || 500, idle: 10 };
  }
  $('#startBtn').disabled = true;
  try {
    const r = await api('/api/start', { method: 'POST', body: JSON.stringify(body) });
    S.reviewId = null; $('#reviewBanner').hidden = true;
    S.flows = []; S.seq = 0; S.sessionId = r.session_id; S.selected = null;
    Object.values(S.charts).forEach(c => c && c.destroy()); S.charts = {};
    toast('Session started: ' + r.session_id, 'ok');
    await poll(true);
  } catch (e) {
    toast(e.message, 'error');
    $('#startBtn').disabled = false;
  }
}

async function stopSession() {
  $('#stopBtn').disabled = true;
  try { S.status = await api('/api/stop', { method: 'POST', body: '{}' }); toast('Stopped. Session saved.', 'ok'); }
  catch (e) { toast(e.message, 'error'); }
  await poll(true);
}

// ---------------------------------------------------------------- polling
async function poll(immediate = false) {
  if (S.polling && !immediate) return;
  S.polling = true;
  try {
    if (S.reviewId) {
      S.status = await api('/api/status');
    } else {
      const r = await api(`/api/live?since=${S.seq}`);
      const st = r.status;
      if (st.session_id !== S.sessionId) {               // a different session (page reload, or started elsewhere)
        S.sessionId = st.session_id; S.flows = []; S.seq = 0; S.selected = null;
        if (st.session_id) { const full = await api('/api/live?since=0'); S.flows = full.flows; S.seq = full.total; }
      } else if (r.flows.length) {
        S.flows = S.flows.concat(r.flows); S.seq = r.total;
      }
      S.status = st;
    }
  } catch (e) {
    S.status = Object.assign({}, S.status, { error: 'Cannot reach the server: ' + e.message });
  }
  renderControls();
  renderAll();
  S.polling = false;
}
function scheduleNext() {
  const running = S.status && S.status.running;
  setTimeout(async () => { await poll(); scheduleNext(); }, running ? 1000 : 2500);
}

// ---------------------------------------------------------------- explanation drawer
function mdLite(s) {
  return esc(s).replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>').replace(/`(.+?)`/g, '<code>$1</code>');
}

function renderShap(d) {
  const rows = d.contributions.slice();
  if (Math.abs(d.others) > 1e-9) rows.push({ feature: `${d.n_others} other features`, value: null, shap: d.others, unit: '' });
  const max = Math.max(...rows.map(r => Math.abs(r.shap)), 1e-9);
  return rows.map(r => {
    const w = Math.abs(r.shap) / max * 50, pos = r.shap >= 0;
    const style = pos ? `left:50%;width:${w}%` : `left:${50 - w}%;width:${w}%`;
    const val = r.value === null ? '' : `${fmtVal(r.value)} ${esc(r.unit)}`;
    return `<div class="shap-row"><div class="shap-label" title="${esc(r.feature)}"><b>${esc(r.feature)}</b><span>${val}</span></div>
      <div class="shap-bar"><div class="center"></div><div class="bar ${pos ? 'pos' : 'neg'}" style="${style}"></div></div>
      <div class="shap-num ${pos ? 'pos' : 'neg'}">${pos ? '+' : ''}${r.shap.toFixed(2)}</div></div>`;
  }).join('');
}

async function openDrawer(seq) {
  const sid = S.reviewId || S.sessionId;
  const f = S.flows.find(x => x.seq === seq);
  if (!sid || !f) return;
  S.selected = seq;
  $('#drawer').classList.add('open'); $('#drawer').setAttribute('aria-hidden', 'false'); $('#scrim').hidden = false;
  $('#drawerBody').innerHTML = '<p class="hint">Computing explanation ...</p>';
  renderTable();
  try {
    const d = await api(`/api/explain?session=${encodeURIComponent(sid)}&seq=${seq}`);
    if (S.selected !== seq) return;                       // user clicked another flow meanwhile
    const st = statusOf(f);
    const probs = Object.entries(d.probabilities).sort((a, b) => b[1] - a[1]).map(([k, v]) =>
      `<div class="prob-row"><span><span class="dot" style="background:${classColor(k)}"></span>${esc(k)}</span>
       <span class="prob-bar"><i style="width:${(v * 100).toFixed(1)}%;background:${classColor(k)}"></i></span><span>${(v * 100).toFixed(1)}%</span></div>`).join('');
    const where = f.si ? `${esc(f.si)}:${f.sp} &rarr; ${esc(f.di)}:${f.dp}` : `destination port ${f.dp}`;
    const tl = f.tl ? `<span>True label</span><span>${esc(f.tl)} ${f.tl === f.pred ? '<span class="ok">&#10003; correct</span>' : '<span class="wrong">&#10007; wrong</span>'}</span>` : '';
    $('#drawerBody').innerHTML = `
      <div class="verdict ${st}">
        <div class="big"><span class="dot" style="background:${classColor(d.class)}"></span>${esc(d.class)} <span class="badge ${st}">${STATUS_TEXT[st]}</span></div>
        <p>${mdLite(d.summary)}</p>
      </div>
      <div><div class="sec-title">Flow</div><div class="kv">
        <span>Connection</span><span>${where}</span><span>Protocol</span><span>${PROTO[f.pr] || f.pr}</span>
        <span>Packets (out / in)</span><span>${f.fp} / ${f.bp}</span><span>Bytes (out / in)</span><span>${fmtBytes(f.fb)} / ${fmtBytes(f.bb)}</span>
        <span>Duration</span><span>${fmtDur(f.dur)}</span><span>Ended by</span><span>${esc(f.end || '-')}</span>${tl}</div></div>
      <div><div class="sec-title">Class probabilities</div>${probs}</div>
      <div><div class="sec-title">Feature contributions (SHAP) for "${esc(d.class)}"</div>${renderShap(d)}
        <div class="legend"><span><i style="background:var(--bad)"></i>pushes toward this class</span><span><i style="background:var(--accent)"></i>pushes away from it</span></div></div>`;
  } catch (e) {
    $('#drawerBody').innerHTML = `<p class="hint">Could not compute the explanation: ${esc(e.message)}</p>`;
  }
}
function closeDrawer() {
  S.selected = null;
  $('#drawer').classList.remove('open'); $('#drawer').setAttribute('aria-hidden', 'true'); $('#scrim').hidden = true;
  renderTable();
}

// ---------------------------------------------------------------- history view
async function loadHistory() {
  let list = [];
  try { list = await api('/api/sessions'); } catch (e) { return toast(e.message, 'error'); }
  $('#histBody').innerHTML = list.length ? list.map(s => {
    const attacks = Object.entries(s.counts || {}).filter(([k]) => k !== S.benign).reduce((a, [, v]) => a + v, 0);
    const src = s.source ? esc(s.source) : '-';
    return `<tr><td>${fmtDate(s.started)}</td><td>${esc(s.mode)}</td><td>${src}</td><td>${fmtElapsed(s.duration || 0)}</td>
      <td>${(s.flows || 0).toLocaleString()}</td><td>${attacks.toLocaleString()}</td><td>${esc(s.status)}</td>
      <td><button class="small" data-act="open" data-id="${esc(s.id)}">Open</button>
          <a class="small" style="text-decoration:none;color:inherit;display:inline-block" href="/api/sessions/${encodeURIComponent(s.id)}/download">CSV</a>
          <button class="small" data-act="del" data-id="${esc(s.id)}">Delete</button></td></tr>`;
  }).join('') : '<tr><td colspan="8" class="empty">No sessions yet.</td></tr>';
  try { const m = await api('/api/model'); $('#sessionsPath').textContent = m.data_dir + '/sessions/'; } catch { /* ignore */ }
}

async function openSession(id) {
  try {
    const flows = await api(`/api/sessions/${encodeURIComponent(id)}/flows`);
    const info = (await api('/api/sessions')).find(s => s.id === id) || {};
    S.reviewId = id; S.reviewInfo = info; S.flows = flows; S.selected = null;
    Object.values(S.charts).forEach(c => c && c.destroy()); S.charts = {};
    $('#reviewText').textContent = `Reviewing saved session ${id} (${flows.length.toLocaleString()} flows)`;
    $('#reviewBanner').hidden = false;
    showView('dash'); renderAll(true);
  } catch (e) { toast(e.message, 'error'); }
}

async function backToLive() {
  S.reviewId = null; S.reviewInfo = null; $('#reviewBanner').hidden = true;
  S.flows = []; S.seq = 0; S.sessionId = null; S.selected = null;
  Object.values(S.charts).forEach(c => c && c.destroy()); S.charts = {};
  await poll(true);
}

async function deleteSession(id) {
  if (!confirm(`Delete session ${id} and its files? This cannot be undone.`)) return;
  try { await api(`/api/sessions/${encodeURIComponent(id)}`, { method: 'DELETE' }); toast('Session deleted.', 'ok'); loadHistory(); }
  catch (e) { toast(e.message, 'error'); }
}

function showView(v) {
  $$('#mainTabs button').forEach(b => b.classList.toggle('active', b.dataset.view === v));
  $('#view-dash').hidden = v !== 'dash';
  $('#view-history').hidden = v !== 'history';
  if (v === 'history') loadHistory(); else drawCharts(true);
}

// ---------------------------------------------------------------- uploads
async function uploadFile(file) {
  if (!file) return;
  const type = /\.csv$/i.test(file.name) ? 'csv' : /\.(pcap|pcapng|cap)$/i.test(file.name) ? 'pcap' : null;
  if (!type) return toast('Use a .csv, .pcap or .pcapng file.', 'error');
  toast(`Uploading ${file.name} ...`);
  try {
    await api(`/api/upload?kind=${type}&name=${encodeURIComponent(file.name)}`, { method: 'POST', body: file });
    await loadSources();
    $('#srcType').value = type; fillSourceControls();
    $('#srcFile').value = file.name;
    toast('Upload complete.', 'ok');
  } catch (e) { toast(e.message, 'error'); }
}

// ---------------------------------------------------------------- init
async function init() {
  applyTheme(store.get('theme', 'dark'));
  initSettings();

  $$('#mainTabs button').forEach(b => b.onclick = () => showView(b.dataset.view));
  $$('#modeSwitch button').forEach(b => b.onclick = () => setMode(b.dataset.mode));
  $('#srcType').onchange = fillSourceControls;
  $('#startBtn').onclick = startSession;
  $('#stopBtn').onclick = stopSession;
  $('#backLive').onclick = backToLive;
  $('#refreshHist').onclick = loadHistory;
  $('#moreBtn').onclick = () => { S.showN += 200; renderTable(); };
  $('#uploadIn').onchange = e => { uploadFile(e.target.files[0]); e.target.value = ''; };
  $('#searchIn').oninput = e => { S.search = e.target.value.trim().toLowerCase(); S.showN = 100; renderTable(); };
  $$('#statusFilter button').forEach(b => b.onclick = () => {
    S.filter = b.dataset.f; S.showN = 100;
    $$('#statusFilter button').forEach(x => x.classList.toggle('active', x === b)); renderTable();
  });
  $('#flowBody').addEventListener('click', e => { const tr = e.target.closest('tr[data-seq]'); if (tr) openDrawer(+tr.dataset.seq); });
  $('#histBody').addEventListener('click', e => {
    const b = e.target.closest('button[data-act]'); if (!b) return;
    b.dataset.act === 'open' ? openSession(b.dataset.id) : deleteSession(b.dataset.id);
  });
  $('#drawerClose').onclick = closeDrawer; $('#scrim').onclick = closeDrawer;
  document.addEventListener('keydown', e => { if (e.key === 'Escape') { closeDrawer(); $('#modal').hidden = true; } });

  try {
    const m = await api('/api/model');
    S.benign = m.benign || 'Benign'; S.classes = m.classes;
    if (!m.root) $('#controlHint').textContent = 'Server is not running as administrator: live capture is disabled, replay demos work.';
  } catch (e) { toast('Cannot reach the server: ' + e.message, 'error'); }

  try {
    const ifs = await api('/api/interfaces');
    $('#ifaceSel').innerHTML = ifs.map(i => `<option value="${esc(i.name)}">${esc(i.name)}${i.hint ? ' - ' + esc(i.hint) : ''}${i.ip ? ' (' + esc(i.ip) + ')' : ''}</option>`).join('');
  } catch { $('#ifaceSel').innerHTML = '<option value="">(could not list interfaces)</option>'; }

  await loadSources();
  setMode('live');
  await poll(true);
  scheduleNext();
  setInterval(() => { if (S.status && S.status.running) renderKpis(counts()); }, 1000);   // keep the clock ticking
}

document.addEventListener('DOMContentLoaded', init);

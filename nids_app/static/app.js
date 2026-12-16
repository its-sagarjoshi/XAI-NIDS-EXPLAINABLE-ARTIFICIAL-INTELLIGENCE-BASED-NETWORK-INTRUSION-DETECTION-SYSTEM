'use strict';
/* =====================================================================================
   XAI-NIDS dashboard
   Modes:  Live capture | Import data (existing files) | Replay demo
   - polls the Python backend for classified flows (every second while a session runs)
   - Benign = normal; attack with confidence >= threshold = alert; attack below it = uncertain
   ===================================================================================== */

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// ---------------------------------------------------------------- state
const S = {
  flows: [], seq: 0, status: {}, sessionId: null, reviewId: null, reviewInfo: null,
  benign: 'Benign', classes: [], threshold: 0.80, root: true, importMax: 100000,
  filter: 'all', search: '', showN: 100, selected: null,
  mode: 'live', sources: { csv: [], pcap: [], data: [] }, polling: false, charts: {}, lastChartDraw: 0,
  importPreview: null, previewToken: 0, previewLoading: false, prepShownFor: null,
};
const PALETTE = ['#2fbf71', '#a78bfa', '#f59e0b', '#ef4444', '#fb7185', '#38bdf8', '#facc15', '#14b8a6'];
const CLASS_COLORS = { Benign: '#2fbf71', Bot: '#a78bfa', 'Brute Force': '#f59e0b', DDoS: '#ef4444', DoS: '#fb7185', Infiltration: '#38bdf8' };
const classColor = c => CLASS_COLORS[c] || PALETTE[Math.abs([...String(c)].reduce((a, ch) => a + ch.charCodeAt(0), 0)) % PALETTE.length];
const DATA_EXT = /\.(csv|tsv|txt|json|jsonl|ndjson|xlsx|parquet|gz)$/i;
const PCAP_EXT = /\.(pcap|pcapng|cap)$/i;

// ---------------------------------------------------------------- storage helpers (never crash if blocked)
const store = {
  get(k, d) { try { const v = localStorage.getItem(k); return v === null ? d : v; } catch { return d; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch { /* ignore */ } },
};

// ---------------------------------------------------------------- formatting
const pad = n => String(n).padStart(2, '0');
const fmtClock = t => {
  const d = new Date(t * 1000), time = `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  return d.toDateString() === new Date().toDateString() ? time : `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${time}`;
};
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

function resetCharts() { Object.values(S.charts).forEach(c => c && c.destroy()); S.charts = {}; }

// ---------------------------------------------------------------- theme + settings
function applyTheme(t) {
  document.documentElement.dataset.theme = t;
  $('#themeBtn').textContent = t === 'dark' ? 'Light mode' : 'Dark mode';
  store.set('theme', t);
  resetCharts();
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

// ---------------------------------------------------------------- KPIs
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
  if (S.reviewId) elapsed = (S.reviewInfo || {}).duration || 0;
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

// ---------------------------------------------------------------- flow table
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
    : `<tr><td colspan="12" class="empty">${S.flows.length ? 'No flows match the current filter.' : 'No flows yet. Choose a mode above: capture live traffic, import a file, or replay a demo.'}</td></tr>`;
  $('#tableInfo').textContent = S.flows.length ? `Showing ${Math.min(rows.length, total).toLocaleString()} of ${total.toLocaleString()} matching flows` : '';
  $('#moreBtn').hidden = rows.length >= total;
  const sid = S.reviewId || S.sessionId;
  const full = $('#exportFull');
  full.hidden = !sid || !S.flows.length;
  if (sid) full.href = `/api/sessions/${encodeURIComponent(sid)}/download`;
}

// ---------------------------------------------------------------- export (what you see, as CSV)
const csvCell = v => { v = v == null ? '' : String(v); return /[",\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; };
function exportView() {
  try {
    const hdr = ['time', 'status', 'prediction', 'confidence', 'src_ip', 'src_port', 'dst_ip', 'dst_port', 'protocol',
      'pkts_out', 'pkts_in', 'bytes_out', 'bytes_in', 'duration_us', 'ended_by', 'true_label'];
    const lines = [hdr.join(',')];
    for (const f of S.flows) {
      if (!matchesFilter(f)) continue;
      lines.push([new Date(f.t * 1000).toISOString(), statusOf(f), f.pred, f.conf.toFixed(4), f.si, f.sp, f.di, f.dp,
        PROTO[f.pr] || f.pr, f.fp, f.bp, f.fb, f.bb, f.dur, f.end, f.tl].map(csvCell).join(','));
    }
    if (lines.length === 1) return toast('Nothing to export with the current filter.', 'error');
    const url = URL.createObjectURL(new Blob([lines.join('\n')], { type: 'text/csv' }));
    const a = document.createElement('a');
    a.href = url; a.download = `xai-nids_${S.reviewId || S.sessionId || 'flows'}_view.csv`;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
    toast(`Exported ${lines.length - 1} flows.`, 'ok');
  } catch (e) { toast('Export failed: ' + e.message, 'error'); }
}

// ---------------------------------------------------------------- charts
function cssVar(n) { return getComputedStyle(document.documentElement).getPropertyValue(n).trim(); }

function timelineData() {
  const fl = S.flows;
  if (!fl.length) return { labels: [], n: [], u: [], a: [] };
  let t0 = Infinity, t1 = -Infinity;
  for (const f of fl) { if (f.t < t0) t0 = f.t; if (f.t > t1) t1 = f.t; }
  const span = Math.max(1, t1 - t0);
  let nb, bucketOf, labelOf;
  if (span <= 2 && fl.length > 60) {                     // data arrived in one burst: bucket by row order instead
    nb = Math.min(40, Math.ceil(fl.length / 25));
    bucketOf = (f, i) => Math.min(nb - 1, Math.floor(i * nb / fl.length));
    labelOf = b => `#${Math.round(b * fl.length / nb) + 1}`;
  } else {
    const widths = [1, 2, 5, 10, 30, 60, 120, 300, 600, 1800, 3600, 7200, 21600, 86400];
    const w = widths.find(x => span / x <= 40) || 86400;
    nb = Math.floor(span / w) + 1;
    bucketOf = f => Math.min(nb - 1, Math.floor((f.t - t0) / w));
    labelOf = b => {
      const s = b * w;
      if (span > 2 * 86400) return fmtDate(t0 + s).slice(5, 16);
      if (span > 6 * 3600) return fmtClock(t0 + s).slice(-8, -3);
      return w < 60 ? `${s}s` : `${pad(Math.floor(s / 60))}:${pad(s % 60)}`;
    };
  }
  const n = new Array(nb).fill(0), u = new Array(nb).fill(0), a = new Array(nb).fill(0);
  fl.forEach((f, i) => { const b = bucketOf(f, i), s = statusOf(f); (s === 'alert' ? a : s === 'uncertain' ? u : n)[b]++; });
  return { labels: n.map((_, b) => labelOf(b)), n, u, a };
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

// ---------------------------------------------------------------- evaluation against true labels
function evaluation() {
  const lab = S.flows.filter(f => f.tl);
  if (!lab.length) return null;
  const names = [...S.classes];
  lab.forEach(f => { if (!names.includes(f.tl)) names.push(f.tl); });
  const idx = Object.fromEntries(names.map((n, i) => [n, i]));
  const m = names.map(() => names.map(() => 0));
  let correct = 0;
  for (const f of lab) {
    const t = idx[f.tl], p = idx[f.pred];
    if (p === undefined) continue;
    m[t][p]++; if (t === p) correct++;
  }
  const rowSum = m.map(r => r.reduce((a, b) => a + b, 0));
  const colSum = names.map((_, j) => m.reduce((a, r) => a + r[j], 0));
  const per = names.map((n, i) => {
    const tp = m[i][i], prec = colSum[i] ? tp / colSum[i] : null, rec = rowSum[i] ? tp / rowSum[i] : null;
    const f1 = prec != null && rec != null && (prec + rec) ? 2 * prec * rec / (prec + rec) : null;
    return { n, support: rowSum[i], predicted: colSum[i], prec, rec, f1 };
  }).filter(x => x.support > 0 || x.predicted > 0);
  const f1s = per.filter(x => x.support > 0 && x.f1 != null).map(x => x.f1);
  return { names, m, rowSum, per, accuracy: correct / lab.length, macroF1: f1s.length ? f1s.reduce((a, b) => a + b, 0) / f1s.length : null, n: lab.length };
}

function renderEval() {
  const card = $('#evalCard');
  const has = S.flows.some(f => f.tl);
  card.hidden = !has;
  if (!has) { S.evalShownFor = null; return; }
  const key = S.reviewId || S.sessionId || 'x';
  if (S.evalShownFor !== key) { card.open = true; S.evalShownFor = key; }     // open it the first time labelled data appears
  if (!card.open) return;
  const e = evaluation();
  const pct = v => v == null ? '-' : (v * 100).toFixed(1) + '%';
  const rows = e.per.map(x => `<tr><td><span class="dot" style="background:${classColor(x.n)}"></span>${esc(x.n)}</td><td>${x.support.toLocaleString()}</td><td>${pct(x.prec)}</td><td>${pct(x.rec)}</td><td>${pct(x.f1)}</td></tr>`).join('');
  const shown = e.names.map((n, i) => i).filter(i => e.rowSum[i] > 0 || e.per.some(x => x.n === e.names[i]));
  const predCols = e.names.map((n, j) => j).filter(j => S.classes.includes(e.names[j]));
  const head = predCols.map(j => `<th>${esc(e.names[j])}</th>`).join('');
  const body = shown.map(i => {
    const cells = predCols.map(j => {
      const v = e.m[i][j], p = e.rowSum[i] ? Math.round(100 * v / e.rowSum[i]) : 0;
      return `<td class="${i === j ? 'cell diag' : (v ? 'bad' : '')}" style="--p:${Math.round(p * 0.7)}">${v || ''}</td>`;
    }).join('');
    return `<tr><th class="rowh">${esc(e.names[i])}</th>${cells}</tr>`;
  }).join('');
  $('#evalBody').innerHTML = `
    <div class="prep-grid"><div><span>Labelled flows</span><b>${e.n.toLocaleString()}</b></div>
      <div><span>Accuracy</span><b>${pct(e.accuracy)}</b></div><div><span>Macro F1</span><b>${pct(e.macroF1)}</b></div></div>
    <div class="eval-grid">
      <div class="table-wrap"><table><thead><tr><th>Class</th><th>Support</th><th>Precision</th><th>Recall</th><th>F1</th></tr></thead><tbody>${rows}</tbody></table></div>
      <div class="table-wrap"><table class="cm"><thead><tr><th class="rowh">True \\ Predicted</th>${head}</tr></thead><tbody>${body}</tbody></table></div>
    </div>
    <p class="eval-note">Uses the predicted class and ignores the alert threshold. Labels that are not one of the model's classes count as errors.</p>`;
}

// ---------------------------------------------------------------- data preparation report
function renderPrep() {
  const card = $('#prepCard');
  const prep = S.reviewId ? (S.reviewInfo || {}).prep : ((S.status || {}).mode === 'import' ? (S.status || {}).prep : null);
  if (!prep) { card.hidden = true; S.prepShownFor = null; return; }
  const key = S.reviewId || S.sessionId;
  if (S.prepShownFor !== key) { card.open = true; S.prepShownFor = key; }
  card.hidden = false;
  const drop = (prep.dropped_missing_or_inf || 0) + (prep.dropped_negative || 0);
  const lm = Object.entries(prep.label_map || {}).map(([k, v]) => `<span>${esc(k)} &rarr; ${esc(v)}</span>`).join('');
  $('#prepBody').innerHTML = `
    <div class="prep-grid">
      <div><span>Rows read</span><b>${(prep.rows_read || 0).toLocaleString()}</b></div>
      <div><span>Rows analysed</span><b>${(prep.rows_kept || 0).toLocaleString()}</b></div>
      <div><span>Rows dropped</span><b>${drop.toLocaleString()}</b></div>
      <div><span>Features found</span><b>${prep.features_mapped}/${prep.features_total}</b></div>
      <div><span>Columns renamed</span><b>${prep.columns_renamed}</b></div>
      <div><span>Time unit</span><b>${{ us: 'µs', ms: 'ms', s: 's' }[prep.time_unit] || prep.time_unit}</b></div>
    </div>
    <p class="hint">Dropped: ${(prep.dropped_missing_or_inf || 0).toLocaleString()} with missing or infinite values, ${(prep.dropped_negative || 0).toLocaleString()} with negative values
      (the training data contained neither). ${prep.features_filled && prep.features_filled.length ? `<b>Filled ${prep.features_filled.length} missing feature(s)</b>: ${esc(prep.features_filled.join(', '))}.` : ''}</p>
    ${prep.label_column ? `<div class="sec-title" style="margin-top:10px">Label column "${esc(prep.label_column.trim())}" mapped to model classes</div><div class="taglist">${lm}</div>` : ''}`;
}

function renderProgress() {
  const st = S.status || {}, pr = st.progress, wrap = $('#progressWrap');
  if (st.running && pr && pr.total) {
    const pct = Math.min(100, Math.round(100 * pr.done / pr.total));
    wrap.hidden = false;
    $('#progressBar').style.width = pct + '%';
    $('#progressText').textContent = `${pr.done.toLocaleString()} / ${pr.total.toLocaleString()} flows (${pct}%)`;
  } else wrap.hidden = true;
}

function renderAll(force = false) {
  const c = counts();
  renderKpis(c);
  renderTable();
  renderPrep();
  renderEval();
  drawCharts(force);
}

// ---------------------------------------------------------------- controls
function importReady() {
  const sel = selectedImport();
  if (!sel) return false;
  if (sel.type === 'pcap') return true;
  return !!(S.importPreview && S.importPreview.can_import) && !S.previewLoading;
}

function renderControls() {
  const st = S.status || {};
  const running = !!st.running;
  const pill = $('#statusPill');
  if (running) { pill.className = 'pill run'; pill.textContent = st.mode === 'live' ? 'Capturing' : st.mode === 'import' ? 'Analysing' : 'Replaying'; }
  else if (st.error) { pill.className = 'pill err'; pill.textContent = 'Error'; }
  else if (st.session_id) { pill.className = 'pill stopped'; pill.textContent = 'Stopped'; }
  else { pill.className = 'pill idle'; pill.textContent = 'Idle'; }
  $$('#liveFields select, #liveFields input, #replayFields select, #replayFields input, #importFields select, #importFields input, #modeSwitch button').forEach(e => { e.disabled = running; });
  $('#startBtn').disabled = running || (S.mode === 'live' && !S.root) || (S.mode === 'import' && !importReady());
  $('#stopBtn').disabled = !running;
  renderProgress();

  const hint = $('#controlHint');
  if (st.error && !running) hint.textContent = 'Last session reported: ' + st.error;
  else if (running) hint.textContent = `Saving to sessions/${st.session_id}/   |   ${st.mode === 'live' ? 'open flows: ' + (st.open_flows || 0) + '   |   ' : ''}queued: ${st.queued || 0}`;
  else if (S.mode === 'live' && !S.root) hint.textContent = 'Live capture needs this server to run on your own computer with administrator rights (sudo). Use "Import data" or "Replay demo" here.';
  else if (S.mode === 'import' && S.importPreview && S.importPreview.blocking) hint.textContent = S.importPreview.blocking;
  else if (st.session_id) hint.textContent = `Last session saved in sessions/${st.session_id}/`;
  else hint.textContent = S.mode === 'live' ? 'Live capture reads packets from the chosen interface. The server must run with sudo.'
    : S.mode === 'import' ? 'Upload an existing file; it is converted to the model\'s 47 features first, then every flow is classified and explained.'
      : 'Replay streams recorded flows as if they were live, so you can present without generating attacks.';
}

function setMode(m) {
  S.mode = m;
  $$('#modeSwitch button').forEach(b => b.classList.toggle('active', b.dataset.mode === m));
  $('#liveFields').hidden = m !== 'live';
  $('#replayFields').hidden = m !== 'replay';
  $('#importFields').hidden = m !== 'import';
  $('#startBtn').textContent = m === 'live' ? 'Start capturing' : m === 'import' ? 'Process & analyse' : 'Start replay';
  if (m === 'import') refreshPreview();
  renderControls();
}

// ---- replay (original demo mode)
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

async function loadSources(selectImport) {
  try { S.sources = Object.assign({ csv: [], pcap: [], data: [] }, await api('/api/sources')); } catch { /* ignore */ }
  fillSourceControls();
  fillImportFiles(selectImport);
}

// ---- import existing data
function selectedImport() {
  const v = ($('#impFile') || {}).value;
  if (!v) return null;
  const i = v.indexOf('|');
  return { type: v.slice(0, i), name: v.slice(i + 1) };
}

function fillImportFiles(keep) {
  const sel = $('#impFile');
  const prev = keep || sel.value;
  const opt = (t, f) => `<option value="${t}|${esc(f.name)}">${esc(f.name)} (${fmtBytes(f.size)})</option>`;
  let html = '';
  if (S.sources.data.length) html += `<optgroup label="Flow tables">${S.sources.data.map(f => opt('data', f)).join('')}</optgroup>`;
  if (S.sources.pcap.length) html += `<optgroup label="Packet recordings">${S.sources.pcap.map(f => opt('pcap', f)).join('')}</optgroup>`;
  sel.innerHTML = html || '<option value="">(no files yet: drop one above)</option>';
  if (prev && [...sel.options].some(o => o.value === prev)) sel.value = prev;
  $('#impDelete').disabled = !sel.value;
}

function setImportSpeeds(type) {
  const speeds = type === 'pcap' ? [['max', 'Maximum'], ['50x', '50x faster'], ['10x', '10x faster'], ['1x', 'Real time']]
    : [['max', 'Maximum (analyse now)'], ['fast', 'Fast (30 flows/s)'], ['normal', 'Normal (7 flows/s)'], ['slow', 'Slow (2 flows/s)']];
  const cur = $('#impSpeed').value;
  $('#impSpeed').innerHTML = speeds.map(s => `<option value="${s[0]}">${s[1]}</option>`).join('');
  if (speeds.some(s => s[0] === cur)) $('#impSpeed').value = cur;
}

let previewTimer = null;
function schedulePreview() { clearTimeout(previewTimer); previewTimer = setTimeout(refreshPreview, 250); }

async function refreshPreview() {
  const sel = selectedImport(), box = $('#impPreview');
  S.importPreview = null;
  $('#impDelete').disabled = !sel;
  if (!sel) { box.hidden = true; S.previewLoading = false; renderControls(); return; }
  const isPcap = sel.type === 'pcap';
  $('#impDataOpts').hidden = isPcap;
  $('#impIpv6Wrap').hidden = !isPcap;
  setImportSpeeds(sel.type);
  box.hidden = false;
  if (isPcap) {
    box.innerHTML = `<div class="pv-head"><b>${esc(sel.name)}</b><span class="chip">Packet recording</span></div>
      <ul class="pv-msgs"><li class="good">Packets are grouped into flows and converted to the 47 features by the built-in CICFlowMeter-style extractor, then classified.</li></ul>`;
    S.importPreview = { kind: 'pcap', can_import: true };
    S.previewLoading = false; renderControls(); return;
  }
  const tok = ++S.previewToken;
  S.previewLoading = true;
  box.innerHTML = '<p class="hint">Reading the file ...</p>';
  renderControls();
  try {
    const q = new URLSearchParams({ file: sel.name, time_unit: $('#impUnit').value, fill: $('#impFill').value });
    if ($('#impLabel').value) q.set('label_col', $('#impLabel').value);
    const p = await api('/api/import/preview?' + q.toString());
    if (tok !== S.previewToken) return;
    S.importPreview = p;
    fillLabelOptions(p);
    renderPreview(p, sel);
  } catch (e) {
    if (tok !== S.previewToken) return;
    box.innerHTML = `<ul class="pv-msgs"><li class="bad">Could not read the file: ${esc(e.message)}</li></ul>`;
    S.importPreview = { can_import: false, blocking: e.message };
  }
  S.previewLoading = false;
  renderControls();
}

function fillLabelOptions(p) {
  const cur = $('#impLabel').value;
  const cols = p.all_columns || [];
  $('#impLabel').innerHTML = '<option value="">Auto-detect' + (p.label_column && !cur ? ` (${esc(String(p.label_column).trim())})` : '') + '</option>'
    + cols.map(c => `<option value="${esc(c)}">${esc(String(c).trim())}</option>`).join('');
  if (cur && cols.includes(cur)) $('#impLabel').value = cur;
}

function renderPreview(p, sel) {
  const box = $('#impPreview');
  if (p.blocking && !p.mapped && p.mapped !== 0) {            // unreadable file: only the message
    box.innerHTML = `<div class="pv-head"><b>${esc(sel.name)}</b></div><ul class="pv-msgs"><li class="bad">${esc(p.blocking)}</li></ul>`;
    return;
  }
  const mapCls = p.mapped === p.total_features ? 'ok' : p.mapped >= p.total_features / 2 ? 'warn' : 'bad';
  const msgs = [];
  if (p.blocking) msgs.push(`<li class="bad">${esc(p.blocking)}</li>`);
  (p.warnings || []).forEach(w => msgs.push(`<li class="warn">${esc(w)}</li>`));
  if (p.can_import && p.mapped === p.total_features) msgs.push(`<li class="good">All ${p.total_features} model features were found${p.renamed_count ? ` (${p.renamed_count} columns renamed to the model's names)` : ''}. Ready to analyse.</li>`);
  if (p.label_column) msgs.push(`<li class="good">Label column: <b>${esc(String(p.label_column).trim())}</b>. Predictions will be compared with it.</li>`);

  const renamed = (p.renamed || []).length
    ? `<details><summary>Column mapping (${p.renamed_count} renamed)</summary><div class="scroll-y"><table class="mini"><thead><tr><th>In your file</th><th>Model feature</th></tr></thead><tbody>${p.renamed.map(r => `<tr><td>${esc(String(r[0]).trim())}</td><td>${esc(r[1])}</td></tr>`).join('')}</tbody></table></div></details>` : '';
  const missing = (p.missing || []).length
    ? `<details open><summary>Missing features (${p.missing.length})</summary><div class="taglist">${p.missing.map(m => `<span>${esc(m)}</span>`).join('')}</div></details>` : '';
  const ignored = p.ignored_count
    ? `<details><summary>Columns not used by the model (${p.ignored_count})</summary><div class="taglist">${p.ignored.map(m => `<span>${esc(String(m).trim())}</span>`).join('')}</div></details>` : '';
  const labels = (p.label_values || []).length
    ? `<details><summary>Labels found in the first rows</summary><div class="scroll-y"><table class="mini"><thead><tr><th>Label in file</th><th>Rows</th><th>Model class</th></tr></thead><tbody>${p.label_values.map(l => `<tr><td>${esc(l.value)}</td><td>${l.count.toLocaleString()}</td><td>${l.mapped ? esc(l.mapped) : '<span class="muted">not recognised</span>'}</td></tr>`).join('')}</tbody></table></div></details>` : '';
  let sample = '';
  if ((p.sample_norm || []).length) {
    const feats = Object.keys(p.sample_norm[0]);
    sample = `<details><summary>What the model will receive (first ${p.sample_norm.length} rows, after conversion)</summary><div class="scroll-y"><table class="mini"><thead><tr><th>Feature</th>${p.sample_norm.map((_, i) => `<th>Row ${i + 1}</th>`).join('')}</tr></thead><tbody>${feats.map(f => `<tr><td>${esc(f)}</td>${p.sample_norm.map(r => `<td>${fmtVal(r[f])}</td>`).join('')}</tr>`).join('')}</tbody></table></div></details>`;
  }
  const rows = p.rows_estimate != null ? `~${p.rows_estimate.toLocaleString()} rows` : 'row count unknown';
  box.innerHTML = `<div class="pv-head"><b>${esc(sel.name)}</b><span class="chip">${esc(p.format)}</span><span class="chip">${rows}</span>
      <span class="chip">${p.columns} columns</span><span class="chip ${mapCls}">${p.mapped}/${p.total_features} features found</span>
      ${p.has_timestamps ? '<span class="chip ok">timestamps found</span>' : ''}</div>
    <ul class="pv-msgs">${msgs.join('')}</ul>${missing}${renamed}${labels}${sample}${ignored}`;
}

// ---- start / stop
async function startSession() {
  let body;
  if (S.mode === 'live') {
    const iface = $('#ifaceSel').value;
    if (!iface) return toast('Choose a network interface first.', 'error');
    body = { mode: 'live', iface, idle: +$('#idleLive').value || 10, ipv6: $('#ipv6Live').checked };
  } else if (S.mode === 'import') {
    const sel = selectedImport();
    if (!sel) return toast('Drop or choose a file to analyse.', 'error');
    if (sel.type === 'pcap') body = { mode: 'pcap', file: sel.name, speed: $('#impSpeed').value, idle: 10, ipv6: $('#impIpv6').checked };
    else {
      const limit = Math.max(10, Math.min(+$('#impLimit').value || 20000, S.importMax));
      body = { mode: 'import', file: sel.name, speed: $('#impSpeed').value, limit, time_unit: $('#impUnit').value,
        fill: $('#impFill').value, label_col: $('#impLabel').value || null };
    }
  } else {
    const type = $('#srcType').value, file = $('#srcFile').value;
    if (!file) return toast('Choose or upload a file to replay.', 'error');
    body = { mode: type, file, speed: $('#speedSel').value, shuffle: $('#shuffleIn').checked, limit: +$('#limitIn').value || 500, idle: 10 };
  }
  $('#startBtn').disabled = true;
  try {
    const r = await api('/api/start', { method: 'POST', body: JSON.stringify(body) });
    S.reviewId = null; S.reviewInfo = null; $('#reviewBanner').hidden = true;
    S.flows = []; S.seq = 0; S.sessionId = r.session_id; S.selected = null; S.prepShownFor = null;
    resetCharts();
    toast('Session started: ' + r.session_id, 'ok');
    await poll(true);
  } catch (e) {
    toast(e.message, 'error');
    renderControls();
  }
}

async function stopSession() {
  $('#stopBtn').disabled = true;
  try { S.status = await api('/api/stop', { method: 'POST', body: '{}' }); toast('Stopped. Session saved.', 'ok'); }
  catch (e) { toast(e.message, 'error'); }
  await poll(true);
}

// ---------------------------------------------------------------- polling (pages through big sessions)
async function poll(immediate = false) {
  if (S.polling && !immediate) return;
  S.polling = true;
  try {
    if (S.reviewId) {
      S.status = await api('/api/status');
    } else {
      let guard = 0, more = true;
      while (more && guard++ < 40) {
        const r = await api(`/api/live?since=${S.seq}&limit=5000`);
        const st = r.status;
        if (st.session_id !== S.sessionId) {               // another session (page reload, or started elsewhere): reload from the start
          S.sessionId = st.session_id; S.flows = []; S.seq = 0; S.selected = null; S.prepShownFor = null; resetCharts();
          S.status = st;
          if (st.session_id) continue;
          break;
        }
        for (const f of r.flows) S.flows.push(f);
        S.seq += r.flows.length;
        S.status = st;
        more = r.flows.length > 0 && S.seq < r.total;
      }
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
    const where = f.si ? `${esc(f.si)}${f.sp != null ? ':' + f.sp : ''} &rarr; ${esc(f.di)}:${f.dp}` : `destination port ${f.dp}`;
    const tl = f.tl ? `<span>True label</span><span>${esc(f.tl)} ${f.tl === f.pred ? '<span class="ok">&#10003; correct</span>' : '<span class="wrong">&#10007; wrong</span>'}</span>` : '';
    $('#drawerBody').innerHTML = `
      <div class="verdict ${st}">
        <div class="big"><span class="dot" style="background:${classColor(d.class)}"></span>${esc(d.class)} <span class="badge ${st}">${STATUS_TEXT[st]}</span></div>
        <p>${mdLite(d.summary)}</p>
      </div>
      <div><div class="sec-title">Flow</div><div class="kv">
        <span>Time</span><span>${fmtDate(f.t)}</span>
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
          <a class="small linkbtn" href="/api/sessions/${encodeURIComponent(s.id)}/download">CSV</a>
          <button class="small" data-act="del" data-id="${esc(s.id)}">Delete</button></td></tr>`;
  }).join('') : '<tr><td colspan="8" class="empty">No sessions yet.</td></tr>';
  try { const m = await api('/api/model'); $('#sessionsPath').textContent = m.data_dir + '/sessions/'; } catch { /* ignore */ }
}

async function openSession(id) {
  try {
    const flows = await api(`/api/sessions/${encodeURIComponent(id)}/flows`);
    const info = (await api('/api/sessions')).find(s => s.id === id) || {};
    S.reviewId = id; S.reviewInfo = info; S.flows = flows; S.selected = null; S.prepShownFor = null;
    resetCharts();
    $('#reviewText').textContent = `Reviewing saved session ${id} (${flows.length.toLocaleString()} flows)`;
    $('#reviewBanner').hidden = false;
    showView('dash'); renderAll(true);
  } catch (e) { toast(e.message, 'error'); }
}

async function backToLive() {
  S.reviewId = null; S.reviewInfo = null; $('#reviewBanner').hidden = true;
  S.flows = []; S.seq = 0; S.sessionId = null; S.selected = null; S.prepShownFor = null;
  resetCharts();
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
async function uploadFile(file) {                          // replay mode (original behaviour)
  if (!file) return;
  const type = /\.csv$/i.test(file.name) ? 'csv' : PCAP_EXT.test(file.name) ? 'pcap' : null;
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

async function uploadImportFiles(files) {                  // import mode: tables and recordings
  let last = null;
  for (const file of Array.from(files || [])) {
    const kind = PCAP_EXT.test(file.name) ? 'pcap' : DATA_EXT.test(file.name) ? 'data' : null;
    if (!kind) { toast(`${file.name}: unsupported file type.`, 'error'); continue; }
    toast(`Uploading ${file.name} (${fmtBytes(file.size)}) ...`);
    try {
      await api(`/api/upload?kind=${kind}&name=${encodeURIComponent(file.name)}`, { method: 'POST', body: file });
      last = `${kind}|${file.name}`;
    } catch (e) { toast(`${file.name}: ${e.message}`, 'error'); }
  }
  if (last) { await loadSources(last); $('#impFile').value = last; toast('Upload complete.', 'ok'); refreshPreview(); }
}

async function deleteImportFile() {
  const sel = selectedImport();
  if (!sel || !confirm(`Delete ${sel.name} from the server?`)) return;
  try {
    await api(`/api/files?kind=${sel.type}&name=${encodeURIComponent(sel.name)}`, { method: 'DELETE' });
    toast('File removed.', 'ok');
    await loadSources(); refreshPreview();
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
  $('#exportView').onclick = exportView;
  $('#evalCard').addEventListener('toggle', renderEval);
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

  // import panel
  const dz = $('#dropZone');
  ['dragenter', 'dragover'].forEach(ev => dz.addEventListener(ev, e => { e.preventDefault(); dz.classList.add('over'); }));
  ['dragleave', 'drop'].forEach(ev => dz.addEventListener(ev, e => { e.preventDefault(); dz.classList.remove('over'); }));
  dz.addEventListener('drop', e => uploadImportFiles(e.dataTransfer && e.dataTransfer.files));
  dz.addEventListener('click', e => { if (!e.target.closest('label')) $('#importUpload').click(); });
  dz.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); $('#importUpload').click(); } });
  $('#importUpload').onchange = e => { uploadImportFiles(e.target.files); e.target.value = ''; };
  $('#impFile').onchange = () => { $('#impLabel').value = ''; refreshPreview(); };
  ['impUnit', 'impFill', 'impLabel'].forEach(id => { $('#' + id).onchange = schedulePreview; });
  $('#impRefresh').onclick = async () => { await loadSources(); refreshPreview(); };
  $('#impDelete').onclick = deleteImportFile;

  try {
    const m = await api('/api/model');
    S.benign = m.benign || 'Benign'; S.classes = m.classes; S.root = !!m.root;
    if (m.import_max) { S.importMax = m.import_max; $('#impLimit').max = m.import_max; $('#impLimit').value = Math.min(20000, m.import_max); }
    if (!S.root) $$('#modeSwitch button[data-mode="live"]').forEach(b => { b.textContent = 'Live capture (local only)'; });
  } catch (e) { toast('Cannot reach the server: ' + e.message, 'error'); }

  try {
    const ifs = await api('/api/interfaces');
    $('#ifaceSel').innerHTML = ifs.map(i => `<option value="${esc(i.name)}">${esc(i.name)}${i.hint ? ' - ' + esc(i.hint) : ''}${i.ip ? ' (' + esc(i.ip) + ')' : ''}</option>`).join('');
  } catch { $('#ifaceSel').innerHTML = '<option value="">(could not list interfaces)</option>'; }

  await loadSources();
  setMode(S.root ? 'live' : 'import');                    // hosted servers have no packet capture: start on Import
  await poll(true);
  scheduleNext();
  setInterval(() => { if (S.status && S.status.running) renderKpis(counts()); }, 1000);   // keep the clock ticking
}

document.addEventListener('DOMContentLoaded', init);

'use strict';
// All log-derived text goes through textContent: hostnames and app names are attacker-controlled.
const $ = s => document.querySelector(s);
const el = (tag, attrs = {}, ...kids) => {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else if (k === 'class') n.className = v;
    else n.setAttribute(k, v);
  }
  n.append(...kids.filter(k => k !== null && k !== undefined).map(k => k instanceof Node ? k : String(k)));
  return n;
};
const svg = (tag, attrs, ...kids) => {
  const n = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
  n.append(...kids);
  return n;
};
const full = n => Number(n).toLocaleString();
const short = n => n < 10000 ? full(n) : Intl.NumberFormat(undefined, {notation: 'compact', maximumFractionDigits: 1}).format(n);
const bytes = n => { let i = 0; while (n >= 1000 && i < 4) { n /= 1000; i++; } return (i && n < 10 ? n.toFixed(1) : Math.round(n)) + ' ' + ['B', 'KB', 'MB', 'GB', 'TB'][i]; };
const when = t => new Date(t * 1000).toLocaleString([], {month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit'});
const day = t => new Date(t * 1000).toLocaleDateString([], {month: 'short', day: 'numeric', year: 'numeric'});
const ago = t => { const s = Math.max(0, Date.now() / 1000 - t); return s < 90 ? 'just now' : s < 5400 ? Math.round(s / 60) + ' min ago' : s < 129600 ? Math.round(s / 3600) + ' h ago' : Math.round(s / 86400) + ' days ago'; };
const plural = (n, w) => `${full(n)} ${w}${n === 1 ? '' : 's'}`;
let range = '7d', devs = [];

async function api(path, body) {
  const r = await fetch(path + (path.includes('?') ? '&' : '?') + 'range=' + range, body ? {
    method: 'POST', headers: {'Content-Type': 'application/json', 'X-Lanwatch': '1'}, body: JSON.stringify(body)} : {});
  if (r.status === 401) location.replace('/login');       // session ended
  if (!r.ok) throw new Error(`${path} returned ${r.status}`);
  return r.json();
}

function tile(label, value, note) {
  return el('dl', {class: 'tile'}, el('dt', {}, label), el('dd', {}, value), note ? el('p', {}, note) : null);
}

function drawSummary(s) {
  const o = s.open, urgent = (o.critical || 0) + (o.high || 0);
  $('#tiles').replaceChildren(
    tile('Open high alerts', full(urgent), `${full(o.medium || 0)} medium, ${full(o.low || 0)} low`),
    tile('Active devices', full(s.active)),
    tile('New devices', full(s.new_devices)),
    tile('New internal paths', full(s.new_paths), 'device, host and port'),
    tile('Denied sessions', short(s.denies), `of ${short(s.sessions + s.denies)} total`));
  const quiet = Date.now() / 1000 - s.last_log > s.silent_minutes * 60;
  const dead = Date.now() / 1000 - s.heartbeat > 180;
  $('#status').textContent = s.last_log ? `Last log ${ago(s.last_log)}. ${short(s.lines)} lines read from ${plural(s.days, 'day')}.` : 'Waiting for the first log lines.';
  const msg = [];
  if (dead) msg.push('The collector is not running or has stalled.');
  else if (!s.caught_up) msg.push('Still importing history. Numbers will keep changing until it catches up.');
  else if (quiet) msg.push('Firewall logs have stopped arriving, so new activity is not being seen.');
  // Recent holes are a problem to act on; old ones are just context for the baseline.
  const list = gs => gs.map(g => g.days === 1 ? g.from : `${g.from} to ${g.to}`).join(', ');
  const recent = s.gaps.filter(g => Date.now() - new Date(g.to) < 14 * 864e5), old = s.gaps.filter(g => !recent.includes(g));
  if (recent.length) msg.push(`Logs missing for ${list(recent)}.`);
  if (old.length) $('#status').textContent += ` Older gaps: ${list(old)}.`;
  if (s.damaged.length) msg.push(`Damaged log files: ${s.damaged.map(d => d.name).join(', ')}.`);
  if (s.bad_lines > s.lines * 0.02) msg.push(`${full(s.bad_lines)} lines could not be read.`);
  $('#banner').hidden = !msg.length;
  $('#banner').textContent = msg.join(' ');
}

const detailText = d => Object.entries(d).map(([k, v]) => `${k.replaceAll('_', ' ')}: ${v === true ? 'yes' : Array.isArray(v) ? v.join(', ') : v}`).join(' · ');

function drawEvents(list) {
  const closed = $('#state').value === 'closed';
  const act = (e, action) => async ev => { ev.target.disabled = true; await api('/api/events/act', {ids: [e.id], action}); load(); };
  $('#events').replaceChildren(...(list.length ? list.map(e => el('li', {},
    el('span', {class: 'sev ' + e.severity}, e.severity),
    el('div', {}, el('div', {class: 't'}, e.title, e.status === 'investigating' ? el('span', {class: 'tag'}, 'investigating') : null),
      el('div', {class: 'm'}, when(e.last_ts) + (e.hits > 1 ? ` · ${full(e.hits)} times since ${when(e.ts)}` : '')),
      el('div', {class: 'm'}, detailText(e.detail))),
    el('div', {class: 'acts'},
      e.device_id ? el('button', {onclick: () => openDevice(e.device_id)}, 'Device') : null,
      ...(closed ? [el('button', {onclick: act(e, 'reopen')}, 'Reopen')] : [
        el('button', {onclick: act(e, 'approve')}, 'Approve'),
        e.status === 'open' ? el('button', {onclick: act(e, 'investigate')}, 'Investigate') : null,
        e.device_id ? el('button', {onclick: act(e, 'mute')}, 'Mute') : null])))) :
    [el('li', {class: 'empty'}, closed ? 'Nothing closed yet.' : 'No open alerts at this level.')]));
}

// ---- charts: stacked columns, shared hover tooltip, table twin ----
function niceMax(v) { const p = 10 ** Math.floor(Math.log10(Math.max(v, 1))); return [1, 2, 4, 5, 10].map(m => m * p).find(m => m >= v); }

function columns(box, data, keys, unit) {
  const W = Math.max(320, box.clientWidth), H = 220, L = 44, B = 24, T = 8;
  const asTable = box.dataset.table === '1';
  const legend = keys.length > 1 ? el('div', {class: 'legend'}, ...keys.map((k, i) => el('span', {class: 'k' + (i + 1)}, k.name))) : null;
  if (!data.length) { box.replaceChildren(el('p', {class: 'empty'}, 'No data in this range.')); return; }
  if (asTable) {
    box.replaceChildren(el('div', {class: 'tbl'}, el('table', {}, el('tr', {}, el('th', {}, unit === 'hour' ? 'Hour' : 'Day'), ...keys.map(k => el('th', {class: 'n'}, k.name))),
      ...data.toReversed().map(d => el('tr', {}, el('td', {}, d.t), ...keys.map(k => el('td', {class: 'n'}, full(d[k.id]))))))));
    return;
  }
  // Fill missing buckets so an outage shows as a hole rather than closing up.
  const step = unit === 'hour' ? 3600e3 : 864e5, parse = t => new Date(t.length > 10 ? t.replace(' ', 'T') : t + 'T00:00').getTime();
  const t0 = parse(data[0].t), n = Math.round((parse(data.at(-1).t) - t0) / step) + 1, slots = Array(n).fill(null);
  data.forEach(d => { slots[Math.min(n - 1, Math.round((parse(d.t) - t0) / step))] = d; });
  const max = niceMax(Math.max(...data.map(d => keys.reduce((a, k) => a + d[k.id], 0))));
  const pw = W - L, ph = H - B - T, bw = pw / n, gap = bw > 5 ? 2 : bw > 2.5 ? 1 : 0, w = Math.min(24, bw - gap);
  const y = v => T + ph - v / max * ph;
  const g = svg('svg', {viewBox: `0 0 ${W} ${H}`, tabindex: 0, role: 'img', 'aria-label': keys.map(k => k.name).join(' and ') + ` per ${unit}. Use arrow keys to read values, or switch to the table.`});
  const lab = max >= 10000 ? short : full;
  for (const v of [0, max / 2, max]) {
    g.append(svg('line', {x1: L, x2: W, y1: y(v), y2: y(v), stroke: v ? 'var(--grid)' : 'var(--axis)'}));
    g.append(svg('text', {x: L - 8, y: y(v) + 4, 'text-anchor': 'end'}, lab(v)));
  }
  const multi = unit === 'hour' && n > 30;
  let marks = [...Array(n).keys()].filter(i => !multi || new Date(t0 + i * step).getHours() === 0);
  marks = marks.filter((_, i) => i % Math.max(1, Math.ceil(marks.length / Math.floor(pw / 70))) === 0);
  const fmt = i => { const d = new Date(t0 + i * step); return unit === 'hour' && n <= 30 ? d.toLocaleTimeString([], {hour: 'numeric'}) : d.toLocaleDateString([], {month: 'short', day: 'numeric'}); };
  for (const i of marks) { const x = L + i * bw + bw / 2; if (x < W - 24) g.append(svg('text', {x: Math.max(x, L + 14), y: H - 6, 'text-anchor': 'middle'}, fmt(i))); }
  const hl = svg('rect', {x: 0, y: T, width: Math.max(bw, 2), height: ph, fill: 'var(--wash)', visibility: 'hidden'});
  g.append(hl);
  slots.forEach((d, i) => {
    if (!d) return;
    let base = T + ph; const x = L + i * bw + (bw - w) / 2;
    const live = keys.map((k, j) => [d[k.id], j]).filter(p => p[0] > 0);
    live.forEach(([v, j], pos) => {
      let h = v / max * ph; const top = pos === live.length - 1;
      const inner = top ? h : Math.max(0.5, h - (h > 3 ? 2 : 0)), r = top ? Math.min(4, w / 2, inner) : 0, yt = base - inner;
      g.append(svg('path', {fill: `var(--s${j + 1})`, d: `M${x},${base}V${yt + r}Q${x},${yt} ${x + r},${yt}H${x + w - r}Q${x + w},${yt} ${x + w},${yt + r}V${base}Z`}));
      base -= h;
    });
  });
  let cur = -1;
  const show = (i, px, py) => {
    cur = Math.max(0, Math.min(n - 1, i)); const d = slots[cur], tip = $('#tip');
    hl.setAttribute('x', L + cur * bw); hl.setAttribute('visibility', 'visible');
    const label = new Date(t0 + cur * step).toLocaleString([], unit === 'hour' ? {weekday: 'short', month: 'short', day: 'numeric', hour: 'numeric'} : {weekday: 'short', month: 'short', day: 'numeric'});
    tip.replaceChildren(el('div', {}, label), ...(d ? keys.map((k, j) => el('div', keys.length > 1 ? {class: 'legend k' + (j + 1)} : {}, el('span', {}, el('b', {}, full(d[k.id])), k.name.toLowerCase()))) : [el('div', {}, 'No logs')]));
    tip.hidden = false;
    const r = tip.getBoundingClientRect();
    tip.style.left = Math.min(innerWidth - r.width - 8, px + 14) + 'px'; tip.style.top = Math.max(8, py - r.height - 10) + 'px';
  };
  const hide = () => { $('#tip').hidden = true; hl.setAttribute('visibility', 'hidden'); };
  g.addEventListener('pointermove', e => { const r = g.getBoundingClientRect(); show(Math.floor(((e.clientX - r.left) / r.width * W - L) / bw), e.clientX, e.clientY); });
  g.addEventListener('pointerleave', hide); g.addEventListener('blur', hide);
  g.addEventListener('keydown', e => {
    const m = {ArrowRight: 1, ArrowLeft: -1}[e.key]; if (!m) return; e.preventDefault();
    const r = g.getBoundingClientRect(), i = cur < 0 ? n - 1 : cur + m; show(i, r.left + (L + Math.max(0, i) * bw) / W * r.width, r.top + 40);
  });
  box.replaceChildren(...(legend ? [legend] : []), g);
}

let last = null;
function drawCharts(s) {
  last = s || last; if (!last) return;
  columns($('#c1'), last.points, [{id: 'sessions', name: 'Sessions'}], last.unit);
  columns($('#c2'), last.points, [{id: 'internal_denies', name: 'From your devices'}, {id: 'internet_denies', name: 'From the internet'}], last.unit);
}

const nameOf = d => d.label || d.name || d.ip || d.key;
function drawDevices() {
  const q = $('#find').value.trim().toLowerCase();
  const list = devs.filter(d => !q || [d.label, d.name, d.ip, d.mac].some(x => x && x.toLowerCase().includes(q)));
  $('#devices').replaceChildren(
    el('tr', {}, ...['Device', 'IP', 'MAC', 'Last seen'].map(h => el('th', {}, h)), ...['Alerts', 'Sessions', 'Denied', 'Sent', 'Received'].map(h => el('th', {class: 'n'}, h))),
    ...(list.length ? list.map(d => el('tr', {},
      el('td', {}, el('button', {class: 'link', onclick: () => openDevice(d.id)}, nameOf(d)), d.status === 'new' ? el('span', {class: 'tag'}, 'new') : null),
      el('td', {}, d.ip || ''), el('td', {}, d.mac || 'unknown', d.randomized ? el('span', {class: 'tag'}, 'randomized') : null),
      el('td', {}, ago(d.last_seen)), ...[full(d.alerts), full(d.sessions), full(d.denies), bytes(d.sent), bytes(d.rcvd)].map(v => el('td', {class: 'n'}, v))))
      : [el('tr', {}, el('td', {colspan: 9, class: 'empty'}, 'No devices match.'))]));
}

function drawReview(list) {
  const act = (ids, action) => async () => { await api('/api/review', {ids, action}); load(); };
  $('#review').replaceChildren(...(list.length ? [
    el('tr', {}, ...['From', 'To', 'Port', 'Last seen'].map(h => el('th', {}, h)), el('th', {class: 'n'}, 'Days seen'), el('th', {class: 'n'}, 'Sessions'), el('th', {})),
    ...list.map(f => el('tr', {}, el('td', {}, el('button', {class: 'link', onclick: () => openDevice(f.device_id)}, f.device)), el('td', {}, f.dst), el('td', {}, f.port_label), el('td', {}, day(f.last_seen)),
      el('td', {class: 'n'}, full(f.days)), el('td', {class: 'n'}, full(f.sessions)),
      el('td', {}, el('button', {onclick: act([f.id], 'approve')}, 'Approve'), ' ', el('button', {onclick: act([f.id], 'flag')}, 'Flag'))))]
    : [el('tr', {}, el('td', {class: 'empty'}, 'Nothing left to review.'))]));
}

function drawMutes(list) {
  $('#mutecard').hidden = !list.length;
  $('#mutes').replaceChildren(...list.map(m => el('li', {}, `${m.device}: ${m.kind.replaceAll('_', ' ')} `,
    el('button', {class: 'link', onclick: async () => { await api('/api/mutes/remove', {kind: m.kind, device_id: m.device_id}); load(); }}, 'Unmute'))));
}

async function openDevice(id) {
  const {device: d, flows} = await api('/api/devices/' + id), box = $('#drawer');
  const input = el('input', {value: d.label || '', maxlength: 80, placeholder: d.name || 'Friendly name', 'aria-label': 'Friendly name'});
  const table = (title, rows, head) => rows.length ? [el('h3', {}, title), el('div', {class: 'scroll'}, el('table', {},
    el('tr', {}, ...head.map(h => el('th', {}, h)), ...['Sessions', 'Denied'].map(h => el('th', {class: 'n'}, h)), el('th', {}, 'First seen')),
    ...rows.map(f => el('tr', {}, el('td', {}, f.dst), el('td', {}, f.port_label), head.length > 2 ? el('td', {}, f.app) : null,
      el('td', {class: 'n'}, full(f.n)), el('td', {class: 'n'}, full(f.nd)), el('td', {}, day(f.first_seen), f.status === 'new' ? el('span', {class: 'tag'}, 'new') : null)))))] : [];
  const facts = {IP: d.ip, MAC: d.mac, Reported: d.name, System: d.os, Type: d.vendor, Interface: d.intf, 'First seen': d.first_seen ? day(d.first_seen) : null, 'Last seen': d.last_seen ? when(d.last_seen) : null};
  const by = s => flows.filter(f => f.scope === s);
  box.replaceChildren(el('div', {class: 'head'}, el('h2', {}, nameOf(d)), el('button', {onclick: () => box.close()}, 'Close')),
    d.key === 'internet' ? '' : el('div', {class: 'tools'}, input, el('button', {onclick: async () => { await api('/api/devices/' + id, {label: input.value}); box.close(); load(); }}, 'Save name')),
    el('dl', {class: 'facts'}, ...Object.entries(facts).filter(e => e[1]).flatMap(([k, v]) => [el('dt', {}, k), el('dd', {}, v)])),
    ...table('Reached from the internet', by('inbound'), ['Host', 'Port']),
    ...table('Internal destinations', by('internal'), ['Host', 'Port']),
    ...table('Internet destinations', by('external'), ['Country', 'Port', 'App']),
    flows.length ? '' : el('p', {class: 'empty'}, 'No connections in this range.'));
  if (!box.open) box.showModal();
}

async function load() {
  $('main').classList.add('busy');
  try {
    const [s, se, ev, dv, rv, mu] = await Promise.all([api('/api/summary'), api('/api/series'),
      api(`/api/events?status=${$('#state').value}&min=${$('#min').value}`), api('/api/devices'), api('/api/review'), api('/api/mutes')]);
    drawSummary(s); drawCharts(se); drawEvents(ev); devs = dv; drawDevices(); drawReview(rv); drawMutes(mu);
  } catch (e) { $('#banner').hidden = false; $('#banner').textContent = `Could not refresh: ${e.message}`; }
  $('main').classList.remove('busy');
}

$('#range').addEventListener('click', e => { if (!e.target.dataset.v) return; range = e.target.dataset.v;
  for (const b of $('#range').children) b.setAttribute('aria-pressed', b === e.target); load(); });
for (const id of ['#min', '#state']) $(id).addEventListener('change', load);
$('#find').addEventListener('input', drawDevices);
$('#signout').addEventListener('click', async () => { await api('/api/logout', {}); location.replace('/login'); });
document.querySelectorAll('[data-table]').forEach(b => b.addEventListener('click', () => { const c = $('#' + b.dataset.table);
  c.dataset.table = c.dataset.table === '1' ? '' : '1'; b.textContent = c.dataset.table ? 'Chart' : 'Table'; drawCharts(); }));
let rz; addEventListener('resize', () => { clearTimeout(rz); rz = setTimeout(() => drawCharts(), 150); });
load(); setInterval(() => { if (!document.hidden && !$('#drawer').open) load(); }, 60000);

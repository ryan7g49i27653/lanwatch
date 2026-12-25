'use strict';
// All log-derived text goes through textContent: hostnames and app names are attacker-controlled.
const $ = s => document.querySelector(s);
const el = (tag, attrs = {}, ...kids) => {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else if (k === 'class') n.className = v;
    else if (k === 'key') n.sortKey = v;                  // what a table cell sorts by, when not its text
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

// Click a header to sort by it, click again to reverse. The choice is kept by name, so a live update doesn't undo it.
const sorts = {}, order = new Intl.Collator(undefined, {numeric: true, sensitivity: 'base'});
const macKey = m => m ? parseInt(m.replace(/[^0-9a-f]/gi, ''), 16) : '';
function sortable(table, name) {
  const [head, ...rows] = table.rows;
  if (!head || !head.querySelector('th')) return table;
  const keyOf = (row, i) => { const c = row.cells[i]; return c ? c.sortKey ?? c.textContent.trim() : ''; };
  const apply = () => {
    const s = sorts[name], i = s ? [...head.cells].findIndex(th => th.dataset.col === s.col) : -1;
    for (const th of head.cells) if (th.dataset.col) th.setAttribute('aria-sort', i >= 0 && th === head.cells[i] ? (s.down ? 'descending' : 'ascending') : 'none');
    if (i < 0) return;
    const list = rows.map(row => ({row, k: keyOf(row, i)}));
    list.sort((a, b) => (a.k === '') - (b.k === '') ||      // blanks go last either way
      (typeof a.k === 'number' && typeof b.k === 'number' ? a.k - b.k : order.compare(a.k, b.k)) * (s.down ? -1 : 1));
    head.after(...list.map(x => x.row));
  };
  for (const th of head.cells) {
    const col = th.textContent;
    if (!col || col === 'Trend') continue;                // buttons and sparklines have no order
    th.dataset.col = col;
    th.replaceChildren(el('button', {onclick: () => { sorts[name] = {col, down: sorts[name]?.col === col && !sorts[name].down}; apply(); }}, col));
  }
  apply();
  return table;
}

async function api(path, body) {
  const r = await fetch(path + (path.includes('?') ? '&' : '?') + 'range=' + range, body ? {
    method: 'POST', headers: {'Content-Type': 'application/json', 'X-Lanwatch': '1'}, body: JSON.stringify(body)} : {});
  if (r.status === 401) location.replace('/login');       // session ended
  if (!r.ok) throw new Error(`${path} returned ${r.status}`);
  return r.json();
}

const calm = matchMedia('(prefers-reduced-motion: reduce)');
const setText = (n, t) => { if (n.textContent !== t) n.textContent = t; };

// Roll a number from what it shows now to its new value.
const shown = new WeakMap();
function count(node, to, fmt) {
  const was = shown.get(node) || {n: 0};
  cancelAnimationFrame(was.raf);
  const now = {n: to}; shown.set(node, now);
  if (was.n === to || calm.matches || document.hidden) { setText(node, fmt(to)); return; }
  const t0 = performance.now(), step = t => {
    const p = Math.min(1, Math.max(0, (t - t0) / 700));
    setText(node, fmt(Math.round(was.n + (to - was.n) * (1 - (1 - p) ** 3))));
    if (p < 1) now.raf = requestAnimationFrame(step);
  };
  now.raf = requestAnimationFrame(step);
}

const tiles = {};
// `to` is the section the card jumps to when clicked.
function tile(id, label, value, note, to, fmt = full) {
  if (!tiles[id]) {
    const t = tiles[id] = {dd: el('dd'), note: el('p'), spark: el('div', {class: 'spark', 'aria-hidden': 'true'})};
    $('#tiles').append(el('dl', {class: 'tile'}, el('dt', {}, el('a', {href: to}, label)), t.dd, t.note, t.spark));
  }
  count(tiles[id].dd, value, fmt);
  setText(tiles[id].note, note);
}

function spark(values, W, H, draw) {
  const max = Math.max(...values, 1), x = i => values.length > 1 ? i * W / (values.length - 1) : W / 2, y = v => H - 2 - v / max * (H - 4);
  const line = values.map((v, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)},${y(v).toFixed(1)}`).join('');
  return svg('svg', {viewBox: `0 0 ${W} ${H}`, width: W, height: H, class: draw && !calm.matches ? 'draw' : ''},
    svg('path', {class: 'area', d: `${line}L${x(values.length - 1)},${H}L${x(0)},${H}Z`}), svg('path', {class: 'line', d: line, pathLength: 1}));
}

function drawSummary(s) {
  const o = s.open, urgent = (o.critical || 0) + (o.high || 0);
  tile('high', 'Open high alerts', urgent, `${full(o.medium || 0)} medium, ${full(o.low || 0)} low`, '#alerts');
  tile('active', 'Active devices', s.active, 'seen in this range', '#devicecard');
  tile('devices', 'New devices', s.new_devices, 'since alerts began', '#devicecard');
  tile('paths', 'New internal paths', s.new_paths, 'device, host and port', '#pathcard');
  tile('denies', 'Denied sessions', s.denies, `of ${short(s.sessions + s.denies)} total`, '#deniedcard', short);
  const quiet = Date.now() / 1000 - s.last_log > s.silent_minutes * 60;
  const dead = Date.now() / 1000 - s.heartbeat > 180;
  let status = s.last_log ? `Last log ${ago(s.last_log)}. ${short(s.lines)} lines read from ${plural(s.days, 'day')}.` : 'Waiting for the first log lines.';
  const msg = [];
  if (dead) msg.push('The collector is not running or has stalled.');
  else if (!s.caught_up) msg.push('Still importing history. Numbers will keep changing until it catches up.');
  else if (quiet) msg.push('Firewall logs have stopped arriving, so new activity is not being seen.');
  // Recent holes are a problem to act on; old ones are just context for the baseline.
  const list = gs => gs.map(g => g.days === 1 ? g.from : `${g.from} to ${g.to}`).join(', ');
  const recent = s.gaps.filter(g => Date.now() - new Date(g.to) < 14 * 864e5), old = s.gaps.filter(g => !recent.includes(g));
  if (recent.length) msg.push(`Logs missing for ${list(recent)}.`);
  if (old.length) status += ` Older gaps: ${list(old)}.`;
  setText($('#status'), status);
  if (s.damaged.length) msg.push(`Damaged log files: ${s.damaged.map(d => d.name).join(', ')}.`);
  if (s.bad_lines > s.lines * 0.02) msg.push(`${full(s.bad_lines)} lines could not be read.`);
  $('#banner').hidden = !msg.length;
  setText($('#banner'), msg.join(' '));
}

const detailText = d => Object.entries(d).map(([k, v]) => `${k.replaceAll('_', ' ')}: ${v === true ? 'yes' : Array.isArray(v) ? v.join(', ') : v}`).join(' · ');

function drawEvents(list) {
  const closed = $('#state').value === 'closed';
  const act = (e, action) => async ev => { ev.target.disabled = true; await api('/api/events/act', {ids: [e.id], action}); load(true); };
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
function niceMax(v) { const p = 10 ** Math.floor(Math.log10(Math.max(v, 2))); return [1, 2, 4, 5, 10].map(m => m * p).find(m => m >= v); }

const parseT = t => new Date(t.length > 10 ? t.replace(' ', 'T') : t + 'T00:00').getTime();
const stepOf = unit => unit === 'hour' ? 3600e3 : 864e5;
// One slot per bucket from the first to the last time in `span`, null where nothing was recorded.
function fill(data, span, unit) {
  const t0 = parseT(span[0].t), step = stepOf(unit), n = Math.round((parseT(span.at(-1).t) - t0) / step) + 1, slots = Array(n).fill(null);
  for (const d of data) { const i = Math.round((parseT(d.t) - t0) / step); if (i >= 0 && i < n) slots[i] = d; }
  return slots;
}
const paintKey = (node, k, i) => { node.style.setProperty('--k', k.color || `var(--s${i + 1})`); return node; };

function columns(box, data, keys, unit, {fmt: value = full, axis = null, gap: hole = 'No logs', none = 'No data in this range.', span = data, draw = false} = {}) {
  const W = Math.max(320, box.clientWidth), H = 220, L = axis ? 58 : 44, B = 24, T = 8;
  const asTable = box.dataset.table === '1';
  const legend = keys.length > 1 ? el('div', {class: 'legend'}, ...keys.map((k, i) => paintKey(el('span', {}, k.name), k, i))) : null;
  if (!data.length) { box.replaceChildren(el('p', {class: 'empty'}, none)); return; }
  if (asTable) {
    const at = box.firstElementChild?.scrollTop || 0;
    box.replaceChildren(el('div', {class: 'tbl'}, sortable(el('table', {}, el('tr', {}, el('th', {}, unit === 'hour' ? 'Hour' : 'Day'), ...keys.map(k => el('th', {class: 'n'}, k.name))),
      ...data.toReversed().map(d => el('tr', {}, el('td', {}, d.t), ...keys.map(k => el('td', {class: 'n', key: d[k.id]}, value(d[k.id])))))), box.id)));
    box.firstElementChild.scrollTop = at;
    return;
  }
  // Fill missing buckets so an outage shows as a hole rather than closing up.
  const step = stepOf(unit), t0 = parseT(span[0].t), slots = fill(data, span, unit), n = slots.length;
  const max = niceMax(Math.max(...data.map(d => keys.reduce((a, k) => a + d[k.id], 0))));
  const pw = W - L, ph = H - B - T, bw = pw / n, gap = bw > 5 ? 2 : bw > 2.5 ? 1 : 0, w = Math.min(24, bw - gap);
  const y = v => T + ph - v / max * ph;
  const g = svg('svg', {class: draw && !calm.matches ? 'draw' : '', viewBox: `0 0 ${W} ${H}`, tabindex: 0, role: 'img', 'aria-label': keys.map(k => k.name).join(' and ') + ` per ${unit}. Use arrow keys to read values, or switch to the table.`});
  const lab = axis || (max >= 10000 ? short : full);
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
    const col = svg('g', {class: 'col'}); col.style.animationDelay = Math.round(i / n * 400) + 'ms';
    let base = T + ph; const x = L + i * bw + (bw - w) / 2;
    const live = keys.map((k, j) => [d[k.id], j]).filter(p => p[0] > 0);
    live.forEach(([v, j], pos) => {
      let h = v / max * ph; const top = pos === live.length - 1;
      const inner = top ? h : Math.max(0.5, h - (h > 3 ? 2 : 0)), r = top ? Math.min(4, w / 2, inner) : 0, yt = base - inner;
      col.append(svg('path', {fill: keys[j].color || `var(--s${j + 1})`, d: `M${x},${base}V${yt + r}Q${x},${yt} ${x + r},${yt}H${x + w - r}Q${x + w},${yt} ${x + w},${yt + r}V${base}Z`}));
      base -= h;
    });
    g.append(col);
  });
  let cur = -1;
  const show = (i, px, py) => {
    cur = Math.max(0, Math.min(n - 1, i)); const d = slots[cur], tip = $('#tip');
    hl.setAttribute('x', L + cur * bw); hl.setAttribute('visibility', 'visible');
    const label = new Date(t0 + cur * step).toLocaleString([], unit === 'hour' ? {weekday: 'short', month: 'short', day: 'numeric', hour: 'numeric'} : {weekday: 'short', month: 'short', day: 'numeric'});
    tip.replaceChildren(el('div', {}, label), ...(d ? keys.map((k, j) => paintKey(el('div', keys.length > 1 ? {class: 'legend'} : {}, el('span', {}, el('b', {}, value(d[k.id])), k.name.toLowerCase())), k, j)) : [el('div', {}, hole)]));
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
const CHARTS = {
  c1: (s, o) => columns($('#c1'), s.points, [{id: 'sessions', name: 'Sessions'}], s.unit, o),
  c2: (s, o) => columns($('#c2'), s.points, [{id: 'internal_denies', name: 'From your devices'}, {id: 'internet_denies', name: 'From the internet'}], s.unit, o),
  c3: (s, o) => columns($('#c3'), s.uploads, [{id: 'sent', name: 'Sent'}], 'day', {...o, fmt: bytes, axis: bytes, none: 'Nothing sent in this range.'}),
  c4: (s, o) => columns($('#c4'), s.alerts, [{id: 'high', name: 'High', color: 'var(--high)'}, {id: 'medium', name: 'Medium', color: 'var(--medium)'},
    {id: 'low', name: 'Low', color: 'var(--low)'}], s.unit, {...o, span: s.points.length ? s.points : s.alerts, gap: 'No alerts', none: 'No alerts in this range.'}),
};
function drawSparks(s, draw) {
  if (!s.points.length) return;
  const line = (id, data, value) => { const box = tiles[id].spark; box.replaceChildren(spark(fill(data, s.points, s.unit).map(d => d ? value(d) : 0), Math.max(60, box.clientWidth), 32, draw)); };
  line('high', s.alerts, d => d.high); line('active', s.points, d => d.active); line('devices', s.devices, d => d.n);
  line('paths', s.paths, d => d.n); line('denies', s.points, d => d.internal_denies + d.internet_denies);
}
function drawCharts() { if (last) { drawSparks(last); for (const id in CHARTS) CHARTS[id](last, {}); } }

const deviceLink = (id, name) => el('button', {class: 'link', onclick: () => openDevice(id)}, name);
const headRow = (text, numbers = [], tail = []) => el('tr', {}, ...text.map(h => el('th', {}, h)), ...numbers.map(h => el('th', {class: 'n'}, h)), ...tail.map(h => el('th', {}, h)));
const num = (v, key) => el('td', {class: 'n', key}, v);
const time = (t, fmt) => el('td', {key: t}, fmt(t));

function drawRisky(list) {
  const act = (id, action) => async ev => { ev.target.disabled = true; await api('/api/review', {ids: [id], action}); load(true); };
  const tag = {learned: 'before alerts', known: 'approved', flagged: 'flagged', new: 'new'};
  $('#risky').replaceChildren(...(list.length ? [headRow(['From', 'To', 'Port'], ['Sessions', 'Blocked', 'Sent'], ['Last seen', 'Status', '']),
    ...list.map(f => el('tr', {}, el('td', {}, deviceLink(f.device_id, f.device)), el('td', {}, f.dst), el('td', {}, f.port_label, f.app && f.app.toUpperCase() !== f.port_label.toUpperCase() ? ` (${f.app})` : ''),
      num(full(f.n), f.n), num(full(f.nd), f.nd), num(bytes(f.sent), f.sent), time(f.last_seen, ago), el('td', {}, tag[f.status] || f.status),
      el('td', {}, ...(f.status === 'learned' ? [el('button', {onclick: act(f.id, 'approve')}, 'Approve'), ' ', el('button', {onclick: act(f.id, 'flag')}, 'Flag')] : []))))]
    : [el('tr', {}, el('td', {class: 'empty'}, 'None in this range.'))]));
  sortable($('#risky'), 'risky');
}

function drawExposed(list) {
  $('#exposed').replaceChildren(...(list.length ? [headRow(['Host', 'Port'], ['Sessions'], ['First seen', 'Last seen']),
    ...list.map(f => el('tr', {}, el('td', {}, f.dst), el('td', {}, f.port_label), num(full(f.sessions), f.sessions), time(f.first_seen, day), time(f.last_seen, ago)))]
    : [el('tr', {}, el('td', {class: 'empty'}, 'Nothing has been reached from the internet.'))]));
  sortable($('#exposed'), 'exposed');
}

function drawPaths(list) {
  const tag = {known: 'approved', flagged: 'flagged', new: 'new'};
  $('#paths').replaceChildren(...(list.length ? [headRow(['From', 'To', 'Port'], ['Sessions', 'Blocked'], ['First seen', 'Last seen', 'Status']),
    ...list.map(f => el('tr', {}, el('td', {}, deviceLink(f.device_id, f.device)), el('td', {}, f.dst), el('td', {}, f.port_label), num(full(f.sessions), f.sessions), num(full(f.denies), f.denies),
      time(f.first_seen, when), time(f.last_seen, ago), el('td', {}, tag[f.status] || f.status)))]
    : [el('tr', {}, el('td', {class: 'empty'}, 'None in this range.'))]));
  sortable($('#paths'), 'paths');
}

function drawUploads(u, draw) {
  $('#uploads').replaceChildren(...(u.top.length ? [headRow(['Device', 'Trend'], ['Sent', 'Share']),
    ...u.top.map(d => el('tr', {}, el('td', {}, deviceLink(d.id, d.device)), el('td', {class: 'spark'}, spark(d.days, 120, 24, draw)), num(bytes(d.sent), d.sent), num(Math.round(d.sent / u.total * 100) + '%', d.sent)))]
    : [el('tr', {}, el('td', {class: 'empty'}, 'Nothing sent in this range.'))]));
  sortable($('#uploads'), 'uploads');
}

const nameOf = d => d.label || d.name || d.ip || d.key;
function drawDevices() {
  const q = $('#find').value.trim().toLowerCase();
  const list = devs.filter(d => !q || [d.label, d.name, d.ip, d.mac].some(x => x && x.toLowerCase().includes(q)));
  $('#devices').replaceChildren(
    el('tr', {}, ...['Device', 'IP', 'MAC', 'First seen', 'Last seen'].map(h => el('th', {}, h)), ...['Alerts', 'Sessions', 'Denied', 'Sent', 'Received'].map(h => el('th', {class: 'n'}, h))),
    ...(list.length ? list.map(d => el('tr', {},
      el('td', {key: nameOf(d)}, el('button', {class: 'link', onclick: () => openDevice(d.id)}, nameOf(d)), d.arrival === 'new' ? el('span', {class: 'tag fresh'}, 'new') : d.arrival ? el('span', {class: 'tag'}, 'new, approved') : null),
      el('td', {}, d.ip || ''), el('td', {key: macKey(d.mac)}, d.mac || 'unknown', d.randomized ? el('span', {class: 'tag'}, 'randomized') : null),
      time(d.first_seen, day), time(d.last_seen, ago), num(full(d.alerts), d.alerts), num(full(d.sessions), d.sessions), num(full(d.denies), d.denies), num(bytes(d.sent), d.sent), num(bytes(d.rcvd), d.rcvd)))
      : [el('tr', {}, el('td', {colspan: 10, class: 'empty'}, 'No devices match.'))]));
  sortable($('#devices'), 'devices');
}

function drawReview(list) {
  const act = (ids, action) => async () => { await api('/api/review', {ids, action}); load(true); };
  $('#review').replaceChildren(...(list.length ? [
    el('tr', {}, ...['From', 'To', 'Port', 'Last seen'].map(h => el('th', {}, h)), el('th', {class: 'n'}, 'Days seen'), el('th', {class: 'n'}, 'Sessions'), el('th', {})),
    ...list.map(f => el('tr', {}, el('td', {}, el('button', {class: 'link', onclick: () => openDevice(f.device_id)}, f.device)), el('td', {}, f.dst), el('td', {}, f.port_label), time(f.last_seen, day),
      num(full(f.days), f.days), num(full(f.sessions), f.sessions),
      el('td', {}, el('button', {onclick: act([f.id], 'approve')}, 'Approve'), ' ', el('button', {onclick: act([f.id], 'flag')}, 'Flag'))))]
    : [el('tr', {}, el('td', {class: 'empty'}, 'Nothing left to review.'))]));
  sortable($('#review'), 'review');
}

function drawMutes(list) {
  $('#mutecard').hidden = !list.length;
  $('#mutes').replaceChildren(...list.map(m => el('li', {}, `${m.device}: ${m.kind.replaceAll('_', ' ')} `,
    el('button', {class: 'link', onclick: async () => { await api('/api/mutes/remove', {kind: m.kind, device_id: m.device_id}); load(true); }}, 'Unmute'))));
}

async function openDevice(id) {
  const {device: d, flows} = await api('/api/devices/' + id), box = $('#drawer');
  const input = el('input', {value: d.label || '', maxlength: 80, placeholder: d.name || 'Friendly name', 'aria-label': 'Friendly name'});
  const table = (title, rows, head) => rows.length ? [el('h3', {}, title), el('div', {class: 'scroll'}, sortable(el('table', {},
    el('tr', {}, ...head.map(h => el('th', {}, h)), ...['Sessions', 'Denied'].map(h => el('th', {class: 'n'}, h)), el('th', {}, 'First seen')),
    ...rows.map(f => el('tr', {}, el('td', {}, f.dst), el('td', {}, f.port_label), head.length > 2 ? el('td', {}, f.app) : null,
      num(full(f.n), f.n), num(full(f.nd), f.nd), el('td', {key: f.first_seen}, day(f.first_seen), f.status === 'new' ? el('span', {class: 'tag'}, 'new') : null)))), title))] : [];
  const facts = {IP: d.ip, MAC: d.mac, Reported: d.name, System: d.os, Type: d.vendor, Interface: d.intf, 'First seen': d.first_seen ? day(d.first_seen) : null, 'Last seen': d.last_seen ? when(d.last_seen) : null};
  const by = s => flows.filter(f => f.scope === s);
  box.replaceChildren(el('div', {class: 'head'}, el('h2', {}, nameOf(d)), el('button', {onclick: () => box.close()}, 'Close')),
    d.key === 'internet' ? '' : el('div', {class: 'tools'}, input, el('button', {onclick: async () => { await api('/api/devices/' + id, {label: input.value}); box.close(); load(true); }}, 'Save name')),
    el('dl', {class: 'facts'}, ...Object.entries(facts).filter(e => e[1]).flatMap(([k, v]) => [el('dt', {}, k), el('dd', {}, v)])),
    ...table('Reached from the internet', by('inbound'), ['Host', 'Port']),
    ...table('Internal destinations', by('internal'), ['Host', 'Port']),
    ...table('Internet destinations', by('external'), ['Country', 'Port', 'App']),
    flows.length ? '' : el('p', {class: 'empty'}, 'No connections in this range.'));
  if (!box.open) box.showModal();
}

// Redraw a section only when its data changed (or the minute, where it says "5 min ago"), and never under someone's pointer:
// rows that shift just before a click would approve or mute the wrong thing.
const drawn = {}, AGES = ['#devices', '#risky', '#exposed', '#paths'];
let lastInput = 0;
for (const t of ['pointermove', 'pointerdown', 'keydown', 'wheel']) addEventListener(t, () => { lastInput = Date.now(); }, {passive: true, capture: true});
function paint(id, data, force, draw) {
  const box = $(id), sig = JSON.stringify(data) + (AGES.includes(id) ? Math.floor(Date.now() / 60000) : '');
  if (!force && (drawn[id] === sig || (Date.now() - lastInput < 8000 && (box.matches(':hover') || box.contains(document.activeElement))))) return;
  drawn[id] = sig;
  draw(data);
}

const EVERY = 20000;
let run = 0, timer = 0, updated = 0, failed = false;
// force: the user asked, so redraw everything. draw: also play the drawing animation.
async function load(force = false, draw = false) {
  const mine = ++run, began = Date.now(), dim = draw && updated ? setTimeout(() => $('main').classList.add('busy'), 200) : 0;
  clearTimeout(timer);
  try {
    const [s, se, sec, ev, dv, rv, mu] = await Promise.all([api('/api/summary'), api('/api/series'), api('/api/security'),
      api(`/api/events?status=${$('#state').value}&min=${$('#min').value}`), api('/api/devices'), api('/api/review'), api('/api/mutes')]);
    if (mine !== run) return;                       // a newer request has taken over
    drawSummary(s);
    last = {...se, uploads: sec.uploads.days};
    drawSparks(last, draw);
    for (const id in CHARTS) paint('#' + id, last, force, () => CHARTS[id](last, {draw}));
    paint('#events', ev, force, drawEvents);
    paint('#risky', sec.risky, force, drawRisky);
    paint('#exposed', sec.exposed, force, drawExposed);
    paint('#paths', sec.paths, force, drawPaths);
    paint('#uploads', sec.uploads, force, u => drawUploads(u, draw));
    paint('#devices', dv, force, d => { devs = d; drawDevices(); });
    paint('#review', rv, force, drawReview);
    paint('#mutes', mu, force, drawMutes);
    updated = Date.now(); failed = false;
  } catch (e) {
    if (mine !== run) return;
    failed = true; $('#banner').hidden = false; setText($('#banner'), `Could not refresh: ${e.message}`);
  } finally {
    clearTimeout(dim);
    if (mine === run) {
      $('main').classList.remove('busy');
      showAge();
      // Back off when the server is slow, so an open tab never takes more than about a tenth of its time.
      timer = setTimeout(() => { if (!document.hidden) load(); }, Math.max(EVERY, (Date.now() - began) * 10));
    }
  }
}
function showAge() {
  const s = Math.round((Date.now() - updated) / 1000);
  $('#live').className = failed ? 'bad' : updated ? 'ok' : '';
  setText($('#live'), !updated ? (failed ? 'Offline' : 'Loading') : s < 3 ? 'Updated just now' : s < 90 ? `Updated ${s} s ago` : `Updated ${Math.round(s / 60)} min ago`);
}

$('#range').addEventListener('click', e => { if (!e.target.dataset.v) return; range = e.target.dataset.v;
  for (const b of $('#range').children) b.setAttribute('aria-pressed', b === e.target); load(true, true); });
for (const id of ['#min', '#state']) $(id).addEventListener('change', () => load(true));
$('#find').addEventListener('input', drawDevices);
// The card counts open alerts, so don't land on the closed ones.
$('#tiles').addEventListener('click', e => { if (!e.target.closest('a[href="#alerts"]') || $('#state').value === 'open') return; $('#state').value = 'open'; load(true); });
$('#signout').addEventListener('click', async () => { await api('/api/logout', {}); location.replace('/login'); });
document.querySelectorAll('[data-table]').forEach(b => b.addEventListener('click', () => { const c = $('#' + b.dataset.table);
  c.dataset.table = c.dataset.table === '1' ? '' : '1'; b.textContent = c.dataset.table ? 'Chart' : 'Table'; drawCharts(); }));
const showTop = () => { $('#totop').hidden = scrollY < innerHeight / 2; };
addEventListener('scroll', showTop, {passive: true}); showTop();
$('#totop').addEventListener('click', () => scrollTo({top: 0}));
let rz; addEventListener('resize', () => { clearTimeout(rz); rz = setTimeout(() => drawCharts(), 150); });
document.addEventListener('visibilitychange', () => { if (!document.hidden && Date.now() - updated > 5000) load(); });
setInterval(showAge, 1000);
load(true, true);

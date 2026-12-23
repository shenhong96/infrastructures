{
const { h, render } = preact;
const { useState, useEffect, useRef } = preactHooks;
const html = htm.bind(h);

/* ---------- dates ---------- */
const MON = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
const DOW = ['Sun','Mon','Tue','Wed','Thu','Fri','Sat'];
const MON_LONG = ['January','February','March','April','May','June','July','August','September','October','November','December'];
const pad = n => String(n).padStart(2, '0');
const dayId = (d = new Date()) => d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate());
const fromId = id => { const [y, m, d] = id.split('-').map(Number); return new Date(y, m - 1, d); };
const short = id => { const d = fromId(id); return d.getDate() + ' ' + MON[d.getMonth()] + (d.getFullYear() !== new Date().getFullYear() ? ' ' + d.getFullYear() : ''); };
const long = id => DOW[fromId(id).getDay()] + ' ' + short(id);
const mmss = s => Math.floor(s / 60) + ':' + pad(s % 60);

/* ---------- parsing their one-line format ---------- */
const NUMG = /^\d+(\.\d+)?(\/(\d+(\.\d+)?)?)*$/;   // 13/13/13, 10/, 42
const DROPG = /^\d+(\.\d+)?(>\d+(\.\d+)?)+$/;      // 15>10>5
const SEP = /^(x|×|-)$/i;
function canon(n) {
  n = n.trim().replace(/\s+/g, ' ').replace(/^oh\b/i, 'Overhead');
  return n.charAt(0).toUpperCase() + n.slice(1);
}
const key = n => canon(n).replace(/\s*\(.*?\)\s*/g, ' ').trim().toLowerCase();

function parseLine(line) {
  const t = line.trim().replace(/[–—]/g, '-');
  if (!t) return null;
  let m;
  if ((m = t.match(/^not doing\s+(.+)$/i))) return { n: canon(m[1]), skip: true, drop: false, note: '', sets: [] };
  if ((m = t.match(/^(.*?)\s+not (?:done|doing)\b\s*(.*)$/i))) return { n: canon(m[1]), skip: true, drop: false, note: m[2].trim(), sets: [] };
  const tok = t.split(/\s+/);
  let i = tok.findIndex((x, k) => k > 0 && /^\d/.test(x));
  if (i < 0) return { n: canon(t), skip: false, drop: false, note: '', sets: [], plain: true };
  const n = canon(tok.slice(0, i).join(' '));
  let wt = [], wtext = null, drop = false;
  if (DROPG.test(tok[i])) { wt = tok[i].split('>'); drop = true; i++; }
  else if (NUMG.test(tok[i]) && tok[i].includes('/')) { wt = tok[i].split('/').filter(Boolean); i++; }
  else {
    const parts = [tok[i++]];
    while (i < tok.length && !SEP.test(tok[i]) && !NUMG.test(tok[i])) parts.push(tok[i++]);
    wtext = parts.join(' ');
  }
  while (i < tok.length && SEP.test(tok[i])) i++;
  let reps = null;
  if (i < tok.length && NUMG.test(tok[i]) && (tok[i].includes('/') || wtext !== null || wt.length === 1)) {
    reps = tok[i].split('/'); if (reps[reps.length - 1] === '') reps.pop(); i++;
  }
  const note = tok.slice(i).join(' ');
  if (!drop && !reps && wt.length > 1) drop = true;
  let sets;
  if (drop) sets = [{ st: wt.map((w, j) => ({ w, r: (reps && reps[j]) || '' })), done: true }];
  else {
    const count = Math.max(wt.length, reps ? reps.length : 0, 1);
    sets = Array.from({ length: count }, (_, k) => ({
      w: wtext !== null ? wtext : (wt[k] ?? wt[wt.length - 1] ?? ''),
      r: (reps && reps[k]) || '', done: true,
    }));
  }
  return { n, skip: false, drop, note, sets };
}

function fmt(it) {
  if (it.skip) return 'Not doing ' + it.n + (it.note ? ' ' + it.note : '');
  const ds = it.sets.filter(s => s.done);
  if (!ds.length) return '';
  let body;
  if (it.drop) {
    body = ds.map(s => s.st.some(g => g.r)
      ? s.st.map(g => g.w || '?').join('>') + ' x ' + s.st.map(g => g.r || '?').join('/')
      : s.st.map(g => g.w || '?').join('/')).join(' + ');
  } else {
    const ws = ds.map(s => s.w || '?'), rs = ds.map(s => s.r || '?');
    if (rs.every(r => r === '?')) body = ws.join('/');
    else if (ws.every(w => w === ws[0]) && !/^[\d.]+$/.test(ws[0])) body = ws[0] + ' x ' + rs.join('/');
    else body = ws.join('/') + ' ' + rs.join('/');
  }
  return it.n + ' ' + body + (it.note ? ' ' + it.note : '');
}

/* "25 Oct: a; b" lines, or a date line followed by one exercise per line */
const DATE_RE = /^(\d{1,2})\s+([A-Za-z]{3})[a-z]*\.?(?:\s+(\d{4}))?\s*[:\-]?\s*(.*)$/;
const ISO_RE = /^(\d{4})-(\d{2})-(\d{2})\s*[:\-]?\s*(.*)$/;
function parseLog(text, fallbackId) {
  const out = {}, now = new Date();
  let cur = null;
  const add = (id, chunk) => chunk.split(';').map(parseLine).filter(Boolean).forEach(it => (out[id] = out[id] || []).push(it));
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim(); if (!line) continue;
    let m = line.match(ISO_RE), id = null, rest = '';
    if (m) { id = m[1] + '-' + m[2] + '-' + m[3]; rest = m[4]; }
    else if ((m = line.match(DATE_RE)) && MON.some(x => x.toLowerCase() === m[2].toLowerCase())) {
      const mi = MON.findIndex(x => x.toLowerCase() === m[2].toLowerCase());
      let y = m[3] ? +m[3] : now.getFullYear();
      if (!m[3] && new Date(y, mi, +m[1]) > new Date(now.getTime() + 864e5)) y--;
      id = dayId(new Date(y, mi, +m[1])); rest = m[4];
    }
    if (id) { cur = id; if (rest) add(cur, rest); }
    else add(cur || fallbackId, line);
  }
  return out;
}

/* ---------- local store ---------- */
const LS = {
  get(k, f) { try { const v = localStorage.getItem(k); return v ? JSON.parse(v) : f; } catch (e) { return f; } },
  set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) {} },
};
const S = {
  sessions: LS.get('gl.sessions', {}),
  settings: Object.assign({ rest: 90, sound: true }, LS.get('gl.settings', {})),
  timer: LS.get('gl.timer', null),
  tab: 'log', view: dayId(), prog: null, open: null, toast: null,
};
const clone = o => JSON.parse(JSON.stringify(o));
let bump = () => {}, ver = 0, liveCache = null, liveVer = -1;
const changed = () => { ver++; bump(); };
const live = () => {
  if (liveVer !== ver) { liveCache = Object.values(S.sessions).filter(s => !s.del).sort((a, b) => a.id < b.id ? 1 : -1); liveVer = ver; }
  return liveCache;
};
const saveLocal = () => LS.set('gl.sessions', S.sessions);
const saveSettings = () => LS.set('gl.settings', S.settings);

function lastFor(name, beforeId) {
  const k = key(name);
  for (const s of live()) {
    if (s.id >= beforeId) continue;
    const it = s.items.find(x => key(x.n) === k && x.sets.some(z => z.done));
    if (it) return { it, id: s.id };
  }
  return null;
}
function templateFor(id) {
  const prev = live().find(s => s.id < id && s.items.some(x => x.sets.some(z => z.done)));
  if (!prev) return { items: [], from: null };
  const items = prev.items.map(x => {
    const last = lastFor(x.n, id);
    const src = last ? last.it : x;
    const n = Math.max(src.sets.length, 1);
    return {
      n: x.n, drop: src.drop, skip: false, note: '',
      sets: Array.from({ length: n }, (_, k) => src.drop
        ? { st: (src.sets[k] || src.sets[0] || { st: [{}, {}, {}] }).st.map(() => ({ w: '', r: '' })), done: false }
        : { w: '', r: '', done: false }),
    };
  });
  return { items, from: prev.id };
}
function sessionView(id) {
  const s = S.sessions[id];
  if (s && !s.del) return { s, virtual: false };
  const t = templateFor(id);
  return { s: { id, items: t.items }, virtual: true, from: t.from };
}

let undoStep = null;
function commitMany(ids, fn, undoText) {
  const step = undoText ? ids.map(id => ({ id, prev: S.sessions[id] ? clone(S.sessions[id]) : null })) : null;
  for (const id of ids) {
    const cur = S.sessions[id];
    const next = cur && !cur.del ? clone(cur) : { id, items: templateFor(id).items };
    fn(next, id);
    delete next.del;
    next.u = Date.now();
    S.sessions[id] = next;
    queuePush(id);
  }
  saveLocal();
  if (step) { undoStep = step; toast(undoText, { label: 'Undo', run: doUndo }); }
  changed();
}
const commit = (id, fn, undoText) => commitMany([id], fn, undoText);
function doUndo() {
  const step = undoStep; undoStep = null; if (!step) return;
  for (const { id, prev } of step) {
    S.sessions[id] = prev ? Object.assign(clone(prev), { u: Date.now() }) : { id, items: [], del: true, u: Date.now() };
    queuePush(id);
  }
  saveLocal(); toast('Undone');
}
let toastT;
function toast(text, action) {
  S.toast = { text, action }; clearTimeout(toastT);
  toastT = setTimeout(() => { S.toast = null; if (action && action.run === doUndo) undoStep = null; changed(); }, action ? 6000 : 3000);
  changed();
}

/* ---------- rest timer ---------- */
let actx = null; const tones = [];
function schedBeep() {
  tones.forEach(o => { try { o.stop(); } catch (e) {} }); tones.length = 0;
  if (!S.settings.sound || !S.timer) return;
  try {
    actx = actx || new (window.AudioContext || window.webkitAudioContext)();
    actx.resume();
    const t = actx.currentTime + Math.max(0.05, (S.timer.end - Date.now()) / 1000);
    for (const k of [0, 0.28, 0.56]) {
      const o = actx.createOscillator(), g = actx.createGain();
      o.frequency.value = 880;
      g.gain.setValueAtTime(0, t + k);
      g.gain.linearRampToValueAtTime(0.35, t + k + 0.02);
      g.gain.linearRampToValueAtTime(0, t + k + 0.2);
      o.connect(g); g.connect(actx.destination);
      o.start(t + k); o.stop(t + k + 0.22); tones.push(o);
    }
  } catch (e) {}
}
function startTimer(sec) { S.timer = { end: Date.now() + sec * 1000, dur: sec }; LS.set('gl.timer', S.timer); schedBeep(); changed(); }
function adjustTimer(d) {
  if (!S.timer) return;
  S.timer.end = Math.max(Date.now() + 1000, S.timer.end + d * 1000);
  S.timer.dur = Math.max(1, S.timer.dur + d); S.timer.buzzed = false;
  LS.set('gl.timer', S.timer); schedBeep(); changed();
}
function stopTimer() { S.timer = null; LS.set('gl.timer', null); schedBeep(); changed(); }
const RESTS = [60, 90, 120, 150, 180];

/* ---------- sync with the server ---------- */
function queuePush(id) { HOME.dirty.add(id); LS.set('gl.dirty', [...HOME.dirty]); clearTimeout(HOME.t); HOME.t = setTimeout(homeSync, 1500); }
const HOME = { dirty: new Set(LS.get('gl.dirty', [])), since: LS.get('gl.since', 0), last: LS.get('gl.last', 0),
  token: LS.get('gl.token', ''), state: 'idle', busy: false, again: false, t: 0 };
async function api(method, path, body) {
  const ctl = new AbortController(), to = setTimeout(() => ctl.abort(), 8000);
  try {
    const res = await fetch(path, { method, signal: ctl.signal, cache: 'no-store',
      headers: Object.assign({ 'Content-Type': 'application/json' }, HOME.token ? { Authorization: 'Bearer ' + HOME.token } : {}),
      body: body ? JSON.stringify(body) : undefined });
    if (res.status === 401) throw Object.assign(new Error('auth'), { auth: true });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    return await res.json();
  } finally { clearTimeout(to); }
}
async function homeSync() {
  if (HOME.busy) { HOME.again = true; return; }
  HOME.busy = true; changed();
  try {
    const r = await api('GET', 'api/sessions?since=' + HOME.since);
    const m = GLMerge.mergeRemote(S.sessions, r.docs);
    m.localNewer.forEach(id => HOME.dirty.add(id));
    if (!HOME.since) { const there = new Set(r.docs.map(d => d.id)); for (const id in S.sessions) if (!there.has(id)) HOME.dirty.add(id); }
    if (m.taken.length) { saveLocal(); ver++; }
    HOME.since = r.now; LS.set('gl.since', HOME.since);
    if (HOME.dirty.size) {
      const sent = [...HOME.dirty].map(id => S.sessions[id]).filter(Boolean).map(clone);
      const p = await api('POST', 'api/sessions', { docs: sent });
      for (const x of p.results) {
        if (x.doc && GLMerge.newer(x.doc, S.sessions[x.id])) { S.sessions[x.id] = x.doc; saveLocal(); ver++; }
        const was = sent.find(d => d.id === x.id);
        // keep it queued if you edited it again while this push was in flight
        if (!S.sessions[x.id] || GLMerge.stamp(S.sessions[x.id]) <= GLMerge.stamp(was)) HOME.dirty.delete(x.id);
      }
      sent.forEach(d => { if (!S.sessions[d.id]) HOME.dirty.delete(d.id); });
    }
    LS.set('gl.dirty', [...HOME.dirty]);
    HOME.state = 'ok'; HOME.last = Date.now(); LS.set('gl.last', HOME.last);
  } catch (e) { HOME.state = e && e.auth ? 'auth' : 'away'; }
  finally { HOME.busy = false; changed(); if (HOME.again) { HOME.again = false; setTimeout(homeSync, 300); } }
}
const ago = t => { const m = Math.round((Date.now() - t) / 60000); return m < 1 ? 'just now' : m < 60 ? m + ' min ago' : m < 1440 ? Math.round(m / 60) + ' h ago' : Math.round(m / 1440) + ' days ago'; };
function syncLabel() {
  const n = HOME.dirty.size, days = n === 1 ? '1 day' : n + ' days';
  if (HOME.busy) return 'Syncing with home…';
  if (HOME.state === 'auth') return 'Sync key needed, see Settings';
  if (HOME.state === 'away') return n ? 'Away from home, ' + days + ' waiting to sync' : 'Away from home, all synced';
  if (HOME.state === 'ok' && !n) return 'Synced with home ' + ago(HOME.last);
  return n ? days + ' waiting to sync' : 'Saved on this device';
}

/* ---------- actions ---------- */
function setField(id, ii, si, f, v, j) {
  commit(id, s => { const set = s.items[ii].sets[si]; if (j == null) set[f] = v; else set.st[j][f] = v; });
}
function placeholders(id, it) {
  const last = lastFor(it.n, id);
  return { last, get(si) { if (!last) return null; const ls = last.it.sets.filter(z => z.done); return ls[si] || ls[ls.length - 1] || null; } };
}
function toggle(id, ii, si) {
  const it = sessionView(id).s.items[ii];
  const set = it.sets[si];
  if (set.done) { commit(id, s => { s.items[ii].sets[si].done = false; }); return; }
  const ph = placeholders(id, it).get(si);
  const fill = z => {
    if (it.drop) z.st.forEach((g, j) => { const p = ph && ph.st ? ph.st[j] : null; if (!g.w && p && p.w) g.w = p.w; if (!g.r && p && p.r) g.r = p.r; });
    else { if (!z.w && ph && ph.w) z.w = ph.w; if (!z.r && ph && ph.r) z.r = ph.r; }
    return it.drop ? z.st.some(g => g.w || g.r) : !!(z.w || z.r);
  };
  if (!fill(clone(set))) { toast('Type the weight or reps first'); return; }
  commit(id, s => { const z = s.items[ii].sets[si]; fill(z); z.done = true; s.items[ii].skip = false; });
  startTimer(S.settings.rest);
}
function addSet(id, ii) {
  commit(id, s => {
    const it = s.items[ii], lastSet = it.sets[it.sets.length - 1];
    it.sets.push(it.drop ? { st: (lastSet ? lastSet.st : [{}, {}, {}]).map(() => ({ w: '', r: '' })), done: false } : { w: '', r: '', done: false });
  });
}
function removeSet(id, ii, si) { commit(id, s => { s.items[ii].sets.splice(si, 1); }, 'Set removed'); }
function addStage(id, ii) { commit(id, s => { s.items[ii].sets.forEach(z => z.st.push({ w: '', r: '' })); }); }
function setDrop(id, ii, on) {
  commit(id, s => {
    const it = s.items[ii]; it.drop = on;
    it.sets = on ? [{ st: [{ w: '', r: '' }, { w: '', r: '' }, { w: '', r: '' }], done: false }] : [0, 1, 2].map(() => ({ w: '', r: '', done: false }));
  }, on ? 'Now a drop set' : 'Now normal sets');
}
function addFromInput(id, text) {
  const t = text.trim(); if (!t) return false;
  const lines = t.split(';').map(parseLine).filter(Boolean);
  commit(id, s => {
    for (const it of lines) {
      if (it.plain) {
        const last = lastFor(it.n, id);
        const src = last ? last.it : null;
        const n = src ? src.sets.length : 3;
        s.items.push({ n: src ? src.n : it.n, drop: !!(src && src.drop), skip: false, note: '',
          sets: Array.from({ length: n }, (_, k) => src && src.drop ? { st: src.sets[k].st.map(() => ({ w: '', r: '' })), done: false } : { w: '', r: '', done: false }) });
      } else { delete it.plain; s.items.push(it); }
    }
  });
  if (lines.some(x => !x.plain && x.sets.length)) startTimer(S.settings.rest);
  return true;
}
function moveItem(id, ii, d) { commit(id, s => { const j = ii + d; if (j < 0 || j >= s.items.length) return; [s.items[ii], s.items[j]] = [s.items[j], s.items[ii]]; }); S.open = id + ':' + (ii + d); }
function removeItem(id, ii) { S.open = null; commit(id, s => { s.items.splice(ii, 1); }, 'Exercise removed'); }
function deleteSession(id) {
  undoStep = [{ id, prev: clone(S.sessions[id]) }];
  S.sessions[id] = { id, items: [], del: true, u: Date.now() }; queuePush(id); saveLocal();
  toast('Day deleted', { label: 'Undo', run: doUndo });
}

async function copyText(text) {
  try { await navigator.clipboard.writeText(text); toast('Copied'); }
  catch (e) { S.copyBox = text; changed(); }
}
const sessionText = s => long(s.id) + '\n' + s.items.map(fmt).filter(Boolean).join('\n');

/* ---------- stats ---------- */
const num = v => { const x = parseFloat(v); return isFinite(x) ? x : null; };
function statOf(it) {
  const ds = it.sets.filter(z => z.done);
  let top = null, topR = null, reps = 0;
  for (const z of ds) {
    const gs = it.drop ? z.st : [z];
    for (const g of gs) {
      const w = num(g.w), r = parseInt(g.r) || 0; reps += r;
      if (w != null && (top == null || w > top || (w === top && r > (topR || 0)))) { top = w; topR = r || null; }
    }
  }
  return { top, topR, reps, sets: ds.length };
}
function historyOf(k) {
  const rows = [];
  for (const s of live()) for (const it of s.items) if (key(it.n) === k && it.sets.some(z => z.done)) rows.push({ id: s.id, it, st: statOf(it) });
  return rows.reverse();
}
function exerciseList() {
  const seen = new Map();
  for (const s of live()) for (const it of s.items) { const k = key(it.n); if (!seen.has(k) && it.sets.some(z => z.done)) seen.set(k, { k, n: it.n, last: s.id }); }
  return [...seen.values()];
}

/* ---------- components ---------- */
const P = {
  check: 'M5 12.5l4.5 4.5L19 7.5',
  log: 'M6.5 8v8M17.5 8v8M3.5 10v4M20.5 10v4M6.5 12h11',
  prog: 'M3 17l6-6 4 4 7-8M15 7h5v5',
  hist: 'M3.5 12a8.5 8.5 0 1 0 2.5-6M3.5 4v4h4M12 7.5V12l3 2',
  gear: 'M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM19.4 15a1.6 1.6 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.6 1.6 0 0 0-2.7 1.1V21a2 2 0 1 1-4 0v-.1a1.6 1.6 0 0 0-2.7-1.1l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1A1.6 1.6 0 0 0 3.6 15H3a2 2 0 1 1 0-4h.1a1.6 1.6 0 0 0 1.1-2.7l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1A1.6 1.6 0 0 0 9.7 4V3a2 2 0 1 1 4 0v.1a1.6 1.6 0 0 0 2.7 1.1l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.6 1.6 0 0 0 1.1 2.7H21a2 2 0 1 1 0 4h-.1a1.6 1.6 0 0 0-1.5 1.3z',
  more: 'M5 12h.01M12 12h.01M19 12h.01',
  plus: 'M12 5v14M5 12h14',
  right: 'M9 6l6 6-6 6', down: 'M6 9l6 6 6-6', up: 'M6 15l6-6 6 6',
  search: 'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4',
  timer: 'M12 8v5l3 2M9 2h6M12 22a8 8 0 1 0 0-16 8 8 0 0 0 0 16z',
  trophy: 'M8 4h8v5a4 4 0 0 1-8 0V4zM8 6H4.5a3.5 3.5 0 0 0 4 4M16 6h3.5a3.5 3.5 0 0 1-4 4M12 13v4M8.5 20h7M10 17h4',
  arrowUp: 'M12 19V5M6 11l6-6 6 6',
};
const Icon = ({ d, size = 22, w = 2 }) => html`<svg viewBox="0 0 24 24" width=${size} height=${size} aria-hidden="true" fill="none" stroke="currentColor" stroke-width=${w} stroke-linecap="round" stroke-linejoin="round"><path d=${d}/></svg>`;
// Two simple drawings: a cable machine for station exercises, a dumbbell for the rest.
const MACHINE = /pulldown|pushdown|cable|machine|press|fly|leg|row|extension|curl machine/i;
const Equip = ({ n, big }) => html`<span class=${'equip' + (big ? ' big' : '')} aria-hidden="true">${MACHINE.test(n)
  ? html`<svg viewBox="0 0 40 40" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M9 35V6h16v4M9 6h-2M25 10v12M21 22h8M9 26h14v4H9M6 35h20"/><path class="acc" d="M13 26h9" stroke-width="4"/></svg>`
  : html`<svg viewBox="0 0 40 40" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M12 20h16"/><rect class="accf" x="6" y="13" width="6" height="14" rx="2"/><rect class="accf" x="28" y="13" width="6" height="14" rx="2"/><path d="M3.5 17v6M36.5 17v6"/></svg>`}</span>`;

function beats(it, set, ph) {
  if (!ph) return false;
  const a = it.drop ? set.st[0] : set, b = it.drop ? ph.st && ph.st[0] : ph;
  if (!a || !b) return false;
  const w = num(a.w), pw = num(b.w), r = parseInt(a.r) || 0, pr = parseInt(b.r) || 0;
  return w != null && pw != null && (w > pw || (w === pw && r > pr));
}
const setText = (it, z) => it.drop
  ? z.st.map(g => (g.w || '–') + (g.r ? ' × ' + g.r : '')).join(' → ')
  : (z.w || '–') + (z.r ? ' × ' + z.r : '');
const doneSets = it => it.sets.filter(z => z.done);
const lineOf = it => it.skip ? 'Not doing' + (it.note ? ' · ' + it.note : '')
  : (it.drop ? 'Drop set  ' : '') + doneSets(it).map(z => setText(it, z)).join('  ·  ') + (it.note ? '  ·  ' + it.note : '');
const longD = id => DOW[fromId(id).getDay()] + ', ' + short(id);
const firstPending = it => it.sets.findIndex(z => !z.done);
const complete = it => it.skip || (it.sets.length > 0 && it.sets.every(z => z.done));

function pickCurrent(items) {
  if (S.curFor === S.view && items[S.cur]) return S.cur;
  const i = items.findIndex(it => !complete(it));
  return i < 0 ? 0 : i;
}
function choose(ii, si) { S.curFor = S.view; S.cur = ii; S.act = si == null ? null : { ii, si }; S.open = null; changed(); }

function Sheet({ title, children }) {
  return html`<div class="sheet" role="dialog" aria-modal="true" aria-label=${title}>
    <div class="sheethead"><h2>${title}</h2><button class="link" onClick=${() => { S.sheet = null; changed(); }}>Done</button></div>
    <div class="sheetbody">${children}</div></div>`;
}

function Settings() {
  return html`<${Sheet} title="Settings">
    <h3>Rest timer</h3>
    <div class="seg" role="group" aria-label="Rest time">${RESTS.map(r => html`<button aria-pressed=${S.settings.rest === r} class=${S.settings.rest === r ? 'on' : ''} onClick=${() => { S.settings.rest = r; saveSettings(); changed(); }}>${mmss(r)}</button>`)}</div>
    <label class="tog"><input id="sound" type="checkbox" checked=${S.settings.sound} onChange=${e => { S.settings.sound = e.currentTarget.checked; saveSettings(); changed(); }}/> Beep when rest is over</label>
    <h3>Sync</h3>
    <p class="muted">${syncLabel()}</p>
    ${html`<form class="arow" onSubmit=${e => { e.preventDefault(); HOME.token = e.currentTarget.querySelector('input').value.trim(); LS.set('gl.token', HOME.token); HOME.state = 'idle'; homeSync(); toast('Sync key saved'); }}>
      <label class="nl">Sync key, only if the server asks for one<input id="synckey" type="password" autocomplete="off" value=${HOME.token} onInput=${e => { HOME.token = e.currentTarget.value; }}/></label>
      <button type="submit">Save</button></form>`}
  </${Sheet}>`;
}

function ImportSheet() {
  const [v, setV] = useState('');
  const parsed = v.trim() ? parseLog(v, dayId()) : {};
  const ids = Object.keys(parsed).sort();
  const clash = ids.filter(id => S.sessions[id] && !S.sessions[id].del).length;
  const go = () => {
    S.sheet = null; setV('');
    commitMany(ids, (s, id) => { s.items = parsed[id].map(it => { delete it.plain; return it; }); }, ids.length + (ids.length === 1 ? ' session' : ' sessions') + ' imported');
  };
  return html`<${Sheet} title="Import a written log">
    <p class="muted">Paste lines like <b>25 Oct: Lat pulldown 14/14/13 9/7/6; Lateral raise 15/10/5</b>. Load comes first, then reps. Several loads with no reps become one drop set. Anything after the reps is kept as a note.</p>
    <textarea id="importtext" rows="7" value=${v} onInput=${e => setV(e.currentTarget.value)} placeholder="25 Oct: Lat pulldown 14/14/13 9/7/6; Hammer curl 35/30/30 6/8/7"></textarea>
    ${ids.length > 0 && html`<p class="muted">${ids.length} ${ids.length === 1 ? 'day' : 'days'} found, ${short(ids[0])} to ${short(ids[ids.length - 1])}.${clash ? ` ${clash} of them already have a session here, and the import replaces those.` : ''}</p>`}
    <button class="primary wide" disabled=${!ids.length} onClick=${go}>Import</button>
  </${Sheet}>`;
}

function DaySheet() {
  const [day, setDay] = useState('');
  return html`<${Sheet} title="Log an earlier day">
    <form class="arow" onSubmit=${e => { e.preventDefault(); if (day) { S.view = day; S.tab = 'log'; S.sheet = null; changed(); scrollTo(0, 0); } }}>
      <label class="nl">Day<input id="pastday" type="date" value=${day} max=${dayId()} onInput=${e => setDay(e.currentTarget.value)}/></label>
      <button class="primary" type="submit" disabled=${!day}>Open</button>
    </form></${Sheet}>`;
}

function SetRow({ id, ii, si, it, set, ph, active }) {
  const done = set.done;
  const prev = ph ? setText(it, ph) : '–';
  const up = beats(it, set, ph);
  const status = html`<button class=${'st' + (done ? ' done' : '')} aria-pressed=${done} aria-label=${done ? `Set ${si + 1} logged, tap to undo` : `Log set ${si + 1}`} onClick=${e => { e.stopPropagation(); logOne(id, ii, si); }}>
    ${done ? html`<${Icon} d=${P.check} size=${16} w=${3}/>` : ''}</button>`;
  if (!active) {
    return html`<div class=${'row' + (done ? ' isdone' : '')} role="button" tabindex="0" aria-label=${`Edit set ${si + 1}`}
      onClick=${() => choose(ii, si)} onKeyDown=${e => { if (e.target === e.currentTarget && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); choose(ii, si); } }}>
      <span class="c-set">${si + 1}</span><span class="c-prev">${prev}</span>
      ${it.drop
        ? html`<span class="c-drop">${done ? setText(it, set) : html`<span class="ghost">${prev}</span>`}</span>`
        : html`<span class="c-load">${set.w || html`<span class="ghost">${ph ? ph.w : '–'}</span>`}</span><span class="c-reps">${set.r || html`<span class="ghost">${ph && ph.r ? ph.r : '–'}</span>`}${up ? html`<span class="up" aria-label="More than last time">▲</span>` : ''}</span>`}
      ${status}</div>`;
  }
  const inp = (f, j, label, mode) => {
    const g = j == null ? set : set.st[j], p = j == null ? ph : ph && ph.st && ph.st[j];
    return html`<input id=${`${f}-${id}-${ii}-${si}${j == null ? '' : '-' + j}`} aria-label=${label} inputmode=${mode} autocomplete="off"
      value=${g[f]} placeholder=${(p && p[f]) || (f === 'r' && j != null ? 'reps' : '–')} onInput=${e => setField(id, ii, si, f, e.currentTarget.value, j)}/>`;
  };
  return html`<div class="row active">
    <span class="c-set">${si + 1}</span><span class="c-prev">${prev}</span>
    ${it.drop
      ? html`<span class="c-drop stages">${set.st.map((g, j) => html`${j > 0 && html`<span class="arr" aria-hidden="true">→</span>`}<span class="stage">${inp('w', j, `Drop ${j + 1} load`, 'decimal')}${inp('r', j, `Drop ${j + 1} reps`, 'numeric')}</span>`)}</span>`
      : html`<span class="c-load">${inp('w', null, `Set ${si + 1} load`, 'decimal')}</span><span class="c-reps">${inp('r', null, `Set ${si + 1} reps`, 'numeric')}${up ? html`<span class="up" aria-label="More than last time">▲</span>` : ''}</span>`}
    ${status}</div>`;
}

function logOne(id, ii, si) {
  const it = sessionView(id).s.items[ii];
  const was = it.sets[si].done;
  toggle(id, ii, si);
  const after = sessionView(id).s.items[ii];
  if (was || !after.sets[si].done) return;
  S.act = null;
  if (complete(after)) {           // move on to the next unfinished exercise
    const items = sessionView(id).s.items;
    const next = items.findIndex((x, k) => k !== ii && !complete(x));
    if (next >= 0) { S.curFor = S.view; S.cur = next; }
  }
  changed();
}

function Current({ id, ii, it, count }) {
  const Pl = placeholders(id, it);
  const editing = S.open === id + ':' + ii;
  const pend = firstPending(it);
  const actSi = S.act && S.act.ii === ii && it.sets[S.act.si] ? S.act.si : pend;
  const target = actSi >= 0 && it.sets[actSi] && !it.sets[actSi].done ? actSi : pend;
  const toggleMenu = () => { S.open = editing ? null : id + ':' + ii; changed(); };
  return html`<section class="cur">
    <div class="curhead"><${Equip} n=${it.n} big=${true}/>
      <div class="grow"><h2>${it.n}</h2><p class="muted">${it.skip ? 'Not doing today' : Pl.last ? 'Last time · ' + short(Pl.last.id) : 'First time logging this'}${it.drop ? ' · drop set' : ''}</p></div>
      <button class="iconbtn" aria-expanded=${editing} aria-label=${'Options for ' + it.n} onClick=${toggleMenu}><${Icon} d=${P.more} w=${3}/></button></div>
    ${editing && html`<div class="menu">
      <label class="nl">Note<input value=${it.note} placeholder="Anything to remember" onInput=${e => commit(id, s => { s.items[ii].note = e.currentTarget.value; }, false)}/></label>
      <div class="mrow">
        <button onClick=${() => setDrop(id, ii, !it.drop)}>${it.drop ? 'Make normal sets' : 'Make it a drop set'}</button>
        ${it.drop && html`<button onClick=${() => addStage(id, ii)}>Add a drop</button>`}
        <button onClick=${() => { commit(id, s => { s.items[ii].skip = !s.items[ii].skip; }); S.open = null; changed(); }}>${it.skip ? 'Do it after all' : 'Not doing today'}</button>
        ${it.sets.length > 0 && html`<button onClick=${() => removeSet(id, ii, it.sets.length - 1)}>Remove last set</button>`}
        <button disabled=${ii === 0} onClick=${() => { moveItem(id, ii, -1); S.cur = ii - 1; }}>Move up</button>
        <button disabled=${ii === count - 1} onClick=${() => { moveItem(id, ii, 1); S.cur = ii + 1; }}>Move down</button>
        <button class="danger" onClick=${() => { removeItem(id, ii); S.cur = 0; S.curFor = null; }}>Remove exercise</button>
      </div></div>`}
    ${!it.skip && html`
      <div class="row head" aria-hidden="true"><span class="c-set">Set</span><span class="c-prev">Previous</span>
        ${it.drop ? html`<span class="c-drop">Each drop: load, reps</span>` : html`<span class="c-load">Load</span><span class="c-reps">Reps</span>`}<span class="st blank"></span></div>
      ${it.sets.map((set, si) => html`<${SetRow} id=${id} ii=${ii} si=${si} it=${it} set=${set} ph=${Pl.get(si)} active=${si === actSi}/>`)}
      ${target >= 0
        ? html`<button class="primary big" onClick=${() => logOne(id, ii, target)}><${Icon} d=${P.check} w=${3}/> Log set ${target + 1}</button>`
        : html`<p class="alldone"><${Icon} d=${P.check} w=${3}/> All ${it.sets.length} sets logged</p>`}
      <button class="link" onClick=${() => addSet(id, ii)}>Add a set</button>`}
  </section>`;
}

function AddBox({ id, items }) {
  const [v, setV] = useState('');
  const here = new Set(items.map(x => key(x.n)));
  const others = exerciseList().filter(x => !here.has(x.k)).slice(0, 8);
  const submit = e => { e.preventDefault(); const val = e.currentTarget.querySelector('input').value; if (addFromInput(id, val)) { setV(''); S.adding = false; S.curFor = S.view; S.cur = items.length; S.act = null; changed(); } };
  const pick = n => { addFromInput(id, n); S.adding = false; S.curFor = S.view; S.cur = items.length; S.act = null; changed(); };
  return html`<section class="add">
    <form onSubmit=${submit}>
      <label for="addline">Add an exercise, or type a whole line</label>
      <div class="arow"><input id="addline" list="exnames" autocomplete="off" autocapitalize="sentences" value=${v} onInput=${e => setV(e.currentTarget.value)} placeholder="Lat pulldown 13/13/13 9/8/6"/>
      <button class="primary" type="submit">Add</button></div>
      <datalist id="exnames">${exerciseList().map(x => html`<option value=${x.n}/>`)}</datalist>
    </form>
    ${others.length > 0 && html`<div class="chips">${others.map(x => html`<button class="chip" onClick=${() => pick(x.n)}>${x.n}</button>`)}</div>`}
  </section>`;
}

function Log() {
  const id = S.view, today = dayId();
  const { s, virtual } = sessionView(id);
  const items = s.items, cur = pickCurrent(items);
  const live_ = items.filter(x => !x.skip);
  const total = live_.reduce((a, it) => a + it.sets.length, 0);
  const done = live_.reduce((a, it) => a + doneSets(it).length, 0);
  return html`<div class="wrap page">
    <header class="ph"><div class="grow"><h1>${id === today ? 'Today' : 'Earlier day'}</h1>
      <p class="sub">${longD(id)}${id !== today ? html` · <button class="link inline" onClick=${() => { S.view = today; changed(); }}>Back to today</button>` : ''}</p></div>
      <button class="iconbtn" aria-label="Settings" onClick=${() => { S.sheet = 'settings'; changed(); }}><${Icon} d=${P.gear}/></button></header>
    <div class="meter" role="progressbar" aria-valuemin="0" aria-valuemax=${total} aria-valuenow=${done} aria-label="Sets logged"><span style=${{ width: (total ? done / total * 100 : 0) + '%' }}></span></div>
    <div class="meterlab"><span>${done} ${done === 1 ? 'set' : 'sets'} logged</span><span>${live_.length} ${live_.length === 1 ? 'exercise' : 'exercises'}</span></div>
    ${items.length === 0 && html`<p class="muted empty">Add your first exercise below. A written log can go in from History, under the ⋯ menu.</p>`}
    ${items[cur] && html`<${Current} key=${id + cur} id=${id} ii=${cur} it=${items[cur]} count=${items.length}/>`}
    <div class="sechead"><h2>${items.length > 1 ? 'Up next' : 'Exercises'}</h2>
      <button class="iconbtn pri" aria-label="Add an exercise" aria-expanded=${!!S.adding} onClick=${() => { S.adding = !S.adding; changed(); }}><${Icon} d=${P.plus} w=${2.5}/></button></div>
    ${S.adding && html`<${AddBox} id=${id} items=${items}/>`}
    <ul class="list">${items.map((it, ii) => ii === cur ? null : html`<li><button class="item" onClick=${() => { choose(ii); scrollTo(0, 0); }}>
      <${Equip} n=${it.n}/><span class="grow">${it.n}</span>
      <span class=${'tail' + (complete(it) && !it.skip ? ' ok' : '')}>${it.skip ? 'Not doing' : complete(it) ? 'Done' : doneSets(it).length ? doneSets(it).length + ' of ' + it.sets.length : ''}</span>
      <${Icon} d=${P.right}/></button></li>`)}</ul>
    <p class="foot muted">${syncLabel()}${!virtual ? html` · <button class="link inline danger" onClick=${() => deleteSession(id)}>Delete this day</button>` : ''}</p>
  </div>`;
}

function Chart({ rows, pick, label, bars }) {
  const ref = useRef(null);
  const [w, setW] = useState(320);
  useEffect(() => {
    const el = ref.current; if (!el) return;
    const ro = new ResizeObserver(() => setW(el.clientWidth || 320)); ro.observe(el);
    return () => ro.disconnect();
  }, []);
  const pts = rows.map(r => pick(r)).map((v, i) => ({ v, i })).filter(p => p.v != null);
  const H = 150, L = 34, R = 12, T = 14, B = 24;
  if (!pts.length) return html`<div ref=${ref}></div>`;
  const lo = 0, hi = Math.max(...pts.map(p => p.v)) || 1;   // axis from zero so small changes aren't exaggerated
  const n = rows.length, iw = Math.max(1, w - L - R);
  const X = i => L + (n === 1 ? iw / 2 : (i / (n - 1)) * iw);
  const Y = v => T + (1 - (v - lo) / (hi - lo)) * (H - T - B);
  const bw = Math.max(3, Math.min(18, iw / n * 0.6));
  const last = pts[pts.length - 1];
  return html`<figure class="chart" ref=${ref}>
    <figcaption>${label}</figcaption>
    <svg width=${w} height=${H} role="img" aria-label=${label}>
      <line x1=${L} x2=${w - R} y1=${Y(lo)} y2=${Y(lo)} class="axis"/>
      <text x=${L - 6} y=${Y(hi) + 4} text-anchor="end" class="tl">${hi}</text>
      <text x=${L - 6} y=${Y(lo) + 4} text-anchor="end" class="tl">0</text>
      <text x=${L} y=${H - 6} class="tl">${short(rows[0].id)}</text>
      ${n > 1 && html`<text x=${w - R} y=${H - 6} text-anchor="end" class="tl">${short(rows[n - 1].id)}</text>`}
      ${bars
        ? pts.map(p => html`<rect x=${X(p.i) - bw / 2} y=${Y(p.v)} width=${bw} height=${Y(lo) - Y(p.v)} rx="2" class=${p === last ? 'bar hot' : 'bar'}/>`)
        : html`<polyline fill="none" class="ln" points=${pts.map(p => X(p.i) + ',' + Y(p.v)).join(' ')}/>
               ${pts.map(p => html`<circle cx=${X(p.i)} cy=${Y(p.v)} r=${p === last ? 5 : 3} class=${p === last ? 'dot hot' : 'dot'}/>`)}`}
      <text x=${Math.min(X(last.i), w - R - 4)} y=${Y(last.v) - 9} text-anchor="end" class="tv">${last.v}</text>
    </svg></figure>`;
}

const sign = d => d > 0 ? '+' + (+d.toFixed(2)) : d < 0 ? '−' + (+(-d).toFixed(2)) : '—';
function compareSets(a, b, drop) {   // a: previous item, b: latest item
  const A = drop ? (doneSets(a)[0] || { st: [] }).st : doneSets(a), Bz = drop ? (doneSets(b)[0] || { st: [] }).st : doneSets(b);
  return Array.from({ length: Math.max(A.length, Bz.length) }, (_, k) => {
    const x = A[k], y = Bz[k];
    let ch = '', cls = '';
    if (x && y) {
      const dw = (num(y.w) || 0) - (num(x.w) || 0), dr = (parseInt(y.r) || 0) - (parseInt(x.r) || 0);
      ch = dw ? sign(dw) + ' load' : sign(dr);
      cls = (dw || dr) > 0 ? 'pos' : (dw || dr) < 0 ? 'neg' : '';
    }
    const t = z => z ? (z.w || '–') + (z.r ? ' × ' + z.r : '') : '–';
    return { k: k + 1, a: t(x), b: t(y), ch, cls };
  });
}

function Progress() {
  const list = exerciseList();
  if (!list.length) return html`<div class="wrap page"><header class="ph"><h1>Progress</h1></header><p class="muted">Log a few sessions and each exercise gets its own progress here.</p></div>`;
  const k = list.some(x => x.k === S.prog) ? S.prog : list[0].k;
  const ex = list.find(x => x.k === k);
  const rows = historyOf(k);
  const latest = rows[rows.length - 1], prev = rows[rows.length - 2];
  const best = rows.reduce((b, r) => (r.st.top != null && (!b || r.st.top > b.st.top || (r.st.top === b.st.top && (r.st.topR || 0) > (b.st.topR || 0)))) ? r : b, null);
  const dReps = prev ? latest.st.reps - prev.st.reps : null;
  const dLoad = prev && latest.st.top != null && prev.st.top != null ? latest.st.top - prev.st.top : null;
  const hasReps = rows.some(r => r.st.reps);
  const q = (S.pq || '').toLowerCase();
  return html`<div class="wrap page">
    <header class="ph"><h1>Progress</h1></header>
    <button class="picker" aria-expanded=${!!S.pick} onClick=${() => { S.pick = !S.pick; S.pq = ''; changed(); }}>
      <${Equip} n=${ex.n} big=${true}/><span class="grow">${ex.n}</span><${Icon} d=${S.pick ? P.up : P.down}/></button>
    ${S.pick && html`<div class="pickbox">
      <label class="searchbar"><${Icon} d=${P.search} size=${18}/><input id="exsearch" placeholder="Search exercises" value=${S.pq || ''} onInput=${e => { S.pq = e.currentTarget.value; changed(); }} aria-label="Search exercises"/></label>
      <ul class="list">${list.filter(x => !q || x.n.toLowerCase().includes(q)).map(x => html`<li><button class="item" onClick=${() => { S.prog = x.k; S.pick = false; S.detail = false; changed(); }}>
        <${Equip} n=${x.n}/><span class="grow">${x.n}</span><span class="tail">${short(x.last)}</span></button></li>`)}</ul></div>`}
    <section class="hero">
      <p class="muted">Latest session · ${short(latest.id)}</p>
      ${hasReps
        ? html`<p class="huge">${latest.st.reps} reps${dReps ? html` <span class=${dReps > 0 ? 'delta pos' : 'delta neg'}><${Icon} d=${P.arrowUp} size=${18} w=${2.6}/>${Math.abs(dReps)} ${Math.abs(dReps) === 1 ? 'rep' : 'reps'}</span>` : ''}</p>`
        : html`<p class="huge">${setText(latest.it, doneSets(latest.it)[0])}</p>`}
      <p class="muted">${!prev ? 'First time you logged this' : dLoad == null ? 'Compared with ' + short(prev.id)
        : dLoad === 0 ? 'Same load as ' + short(prev.id) : (dLoad > 0 ? 'Top load up ' : 'Top load down ') + Math.abs(+dLoad.toFixed(2)) + ' from ' + short(prev.id)}</p>
    </section>
    ${prev && html`<h2 class="h2">Set comparison</h2>
      <table class="cmp"><thead><tr><th>${latest.it.drop ? 'Drop' : 'Set'}</th><th>${short(prev.id)}</th><th>${short(latest.id)}</th><th>Change</th></tr></thead>
      <tbody>${compareSets(prev.it, latest.it, latest.it.drop).map(r => html`<tr><td>${r.k}</td><td class="muted">${r.a}</td><td><b>${r.b}</b></td><td class=${r.cls}>${r.ch}</td></tr>`)}</tbody></table>`}
    ${best && html`<section class="pb"><p class="pbh"><${Icon} d=${P.trophy}/> Personal best</p>
      <div class="pbrow"><b class="huge">${best.st.top}${best.st.topR ? ' × ' + best.st.topR : ''}</b><span class="muted">${short(best.id)}</span></div></section>`}
    <button class="more" aria-expanded=${!!S.detail} onClick=${() => { S.detail = !S.detail; changed(); }}>
      <span class="grow">${S.detail ? 'Hide the history' : `View all ${rows.length} ${rows.length === 1 ? 'session' : 'sessions'}`}</span><${Icon} d=${S.detail ? P.up : P.right}/></button>
    ${S.detail && html`<div>
      <${Chart} key=${k + 'w'} rows=${rows} pick=${r => r.st.top} label="Heaviest load each session"/>
      ${hasReps && html`<${Chart} key=${k + 'r'} rows=${rows} pick=${r => r.st.reps || null} label="Total reps each session" bars=${true}/>`}
      <ul class="hist">${rows.slice().reverse().map(r => html`<li><span class="d">${short(r.id)}</span><span>${lineOf(r.it)}</span></li>`)}</ul></div>`}
  </div>`;
}

function History() {
  const q = (S.q || '').trim().toLowerCase();
  const L = live().filter(s => s.items.some(it => it.skip || it.sets.some(z => z.done)));
  const shown = L.map(s => ({ s, items: s.items.filter(it => (it.skip || doneSets(it).length) && (!q || it.n.toLowerCase().includes(q))) })).filter(x => x.items.length);
  const all = L.map(sessionText).join('\n\n');
  if (!S.histOpen) S.histOpen = new Set(L[0] ? [L[0].id] : []);
  const open = id => q || S.histOpen.has(id);
  const flip = id => { S.histOpen.has(id) ? S.histOpen.delete(id) : S.histOpen.add(id); changed(); };
  const months = [];
  for (const x of shown) { const d = fromId(x.s.id), m = MON_LONG[d.getMonth()] + (d.getFullYear() !== new Date().getFullYear() ? ' ' + d.getFullYear() : ''); if (!months.length || months[months.length - 1].m !== m) months.push({ m, list: [] }); months[months.length - 1].list.push(x); }
  return html`<div class="wrap page">
    <header class="ph"><div class="grow"><h1>History</h1><p class="sub">${L.length} ${L.length === 1 ? 'session' : 'sessions'}${L.length ? ' since ' + short(L[L.length - 1].id) : ''}</p></div>
      <button class="iconbtn round" aria-label="More options" aria-expanded=${!!S.hmenu} onClick=${() => { S.hmenu = !S.hmenu; changed(); }}><${Icon} d=${P.more} w=${3}/></button></header>
    ${S.hmenu && html`<div class="popmenu" role="menu">
      <button role="menuitem" disabled=${!L.length} onClick=${() => { S.hmenu = false; copyText(all); }}>Export, copy all as text</button>
      <button role="menuitem" onClick=${() => { S.hmenu = false; S.sheet = 'import'; changed(); }}>Import a written log</button>
      <button role="menuitem" onClick=${() => { S.hmenu = false; S.sheet = 'day'; changed(); }}>Log an earlier day</button>
      <button role="menuitem" onClick=${() => { S.hmenu = false; S.sheet = 'settings'; changed(); }}>Settings</button></div>`}
    ${S.copyBox && html`<div class="copybox"><p class="muted">Copying was blocked here, so select this text and copy it.</p><textarea readonly rows="6" value=${S.copyBox}></textarea><button class="link" onClick=${() => { S.copyBox = null; changed(); }}>Close</button></div>`}
    <label class="searchbar"><${Icon} d=${P.search} size=${18}/><input id="histsearch" placeholder="Search exercises" value=${S.q || ''} onInput=${e => { S.q = e.currentTarget.value; changed(); }} aria-label="Search exercises"/></label>
    ${q && !shown.length && html`<p class="muted">No sessions with “${S.q}”.</p>`}
    <div id="hist">${months.map(g => html`<h2 class="month">${g.m}</h2>
      ${g.list.map(({ s, items }) => html`<section class="day">
        <div class="dayh"><button class="dayt" aria-expanded=${open(s.id)} onClick=${() => flip(s.id)}><b>${longD(s.id)}</b>
          ${!open(s.id) && html`<span class="muted">${items.length} ${items.length === 1 ? 'exercise' : 'exercises'}</span>`}</button>
          ${open(s.id) && html`<button class="link" onClick=${() => { S.view = s.id; S.tab = 'log'; S.curFor = null; changed(); scrollTo(0, 0); }}>Edit</button>`}
          <button class="iconbtn chev" aria-label=${open(s.id) ? 'Collapse' : 'Expand'} onClick=${() => flip(s.id)}><${Icon} d=${open(s.id) ? P.up : P.down}/></button></div>
        ${open(s.id) && items.map(it => html`<div class="hitem"><b>${it.n}</b><p class="muted">${lineOf(it)}</p></div>`)}
      </section>`)}`)}</div>
  </div>`;
}

function Timer() {
  const [, tick] = useState(0);
  const on = !!S.timer;
  useEffect(() => { if (!on) return; const iv = setInterval(() => tick(x => x + 1), 250); return () => clearInterval(iv); }, [on]);
  const tm = S.timer; if (!tm) return null;
  const left = Math.ceil((tm.end - Date.now()) / 1000);
  if (left <= -10) { setTimeout(stopTimer, 0); return null; }
  if (left <= 0 && !tm.buzzed) { tm.buzzed = true; try { navigator.vibrate && navigator.vibrate([200, 100, 200]); } catch (e) {} }
  const pct = Math.max(0, Math.min(100, (1 - (tm.end - Date.now()) / (tm.dur * 1000)) * 100));
  return html`<div class=${'timer' + (left <= 0 ? ' over' : '')} role="timer" aria-live="off">
    <div class="tbar" style=${{ width: pct + '%' }}></div>
    <${Icon} d=${P.timer}/><span class="tl2">${left > 0 ? 'Rest' : 'Rest over'}</span><span class="tt">${left > 0 ? mmss(left) : ''}</span>
    <button class="link" onClick=${() => adjustTimer(15)} aria-label="15 seconds more">+15s</button>
    <button class="link" onClick=${stopTimer}>${left > 0 ? 'Skip' : 'Close'}</button>
  </div>`;
}

function App() {
  const [, setV] = useState(0);
  useEffect(() => { bump = () => setV(v => v + 1); }, []);
  const tabs = [['log', 'Log', P.log], ['prog', 'Progress', P.prog], ['hist', 'History', P.hist]];
  return html`<div class="app">
    <main>${S.tab === 'log' ? html`<${Log}/>` : S.tab === 'prog' ? html`<${Progress}/>` : html`<${History}/>`}</main>
    ${S.sheet === 'settings' && html`<${Settings}/>`}${S.sheet === 'import' && html`<${ImportSheet}/>`}${S.sheet === 'day' && html`<${DaySheet}/>`}
    ${S.toast && html`<div class="toast" role="status"><span>${S.toast.text}</span>${S.toast.action && html`<button onClick=${() => { const a = S.toast.action; S.toast = null; a.run(); changed(); }}>${S.toast.action.label}</button>`}</div>`}
    <${Timer}/>
    <nav class="tabs">${tabs.map(([k, l, d]) => html`<button class=${S.tab === k ? 'on' : ''} aria-current=${S.tab === k ? 'page' : null} onClick=${() => { S.tab = k; S.open = null; S.hmenu = false; S.sheet = null; changed(); scrollTo(0, 0); }}><${Icon} d=${d}/><span>${l}</span></button>`)}</nav>
  </div>`;
}

function start() {
  if (S.timer && S.timer.end < Date.now() - 10000) S.timer = null;
  const root = document.getElementById('root');
  root.textContent = '';
  render(html`<${App}/>`, root);
  homeSync();
  setInterval(() => { if (document.visibilityState === 'visible') homeSync(); }, 60000);
  if ('serviceWorker' in navigator) {
    const had = !!navigator.serviceWorker.controller;
    navigator.serviceWorker.addEventListener('controllerchange', () => { if (had) toast('A new version is ready', { label: 'Reload', run: () => location.reload() }); });
    navigator.serviceWorker.register('sw.js').catch(() => {});
  }
  if (navigator.storage && navigator.storage.persist) navigator.storage.persist().catch(() => {});
  addEventListener('online', homeSync);
  addEventListener('keydown', e => { if (e.key === 'Escape' && (S.sheet || S.hmenu || S.open || S.pick)) { S.sheet = null; S.hmenu = false; S.open = null; S.pick = false; changed(); } });
  document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') { if (S.timer) schedBeep(); homeSync(); bump(); } });
}
start();
}

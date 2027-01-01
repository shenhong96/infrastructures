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
// The year only when it's more than ~10 months back: on 1 Jan, "28 Dec" is clear enough.
const short = id => { const d = fromId(id); return d.getDate() + ' ' + MON[d.getMonth()] + (Math.abs(Date.now() - d) > 300 * 864e5 ? ' ' + d.getFullYear() : ''); };
const long = id => { const d = fromId(id); return DOW[d.getDay()] + ' ' + d.getDate() + ' ' + MON[d.getMonth()] + ' ' + d.getFullYear(); };   // exports keep the year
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
  set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); return true; } catch (e) { return false; } },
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
// The log and its sync queue come first: if storage is full, drop the heart rate copy (the server has it) and try again.
const keep = (k, v) => { if (!LS.set(k, v)) { try { localStorage.removeItem('gl.heart'); } catch (e) {} LS.set(k, v); } };
const saveLocal = () => keep('gl.sessions', S.sessions);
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
const trainedBefore = id => live().filter(s => s.id < id && s.items.some(x => x.sets.some(z => z.done)));   // newest first
const namesOf = s => new Set(s.items.filter(x => !x.skip && x.sets.some(z => z.done)).map(x => key(x.n)));
function overlap(a, b) { const A = namesOf(a), B = namesOf(b); let n = 0; for (const x of A) if (B.has(x)) n++; return n / Math.max(1, new Set([...A, ...B]).size); }
const SAME = 0.6;   // share of exercises two sessions need in common to count as the same workout
// If you rotate workouts, today's is whatever followed the last time you did the previous one.
function nextRoutine(id) {
  const past = trainedBefore(id), prev = past[0];
  if (!prev) return null;
  for (let i = 1; i < Math.min(past.length, 30); i++) {
    if (overlap(past[i], prev) >= SAME) { const after = past[i - 1]; return after !== prev && overlap(after, prev) < SAME ? after : prev; }
  }
  return prev;
}
const within = (a, b) => { const B = namesOf(b); return [...namesOf(a)].every(x => B.has(x)); };
const sameWorkout = (a, b) => overlap(a, b) >= SAME || within(a, b) || within(b, a);   // a cut-short day is still that workout
function routines(id) {   // the different workouts among recent sessions, newest first
  const out = [];
  for (const s of trainedBefore(id).slice(0, 20)) if (!out.some(r => sameWorkout(r, s))) out.push(s);
  return out.slice(0, 4);
}
function templateFor(id) {
  const chosen = S.tpl && S.tpl[id] && S.sessions[S.tpl[id]];
  const prev = chosen || nextRoutine(id);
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
  if (!S.settings.sound || !S.timer || S.timer.end <= Date.now()) return;   // rest already over: don't beep again on every unlock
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
function queuePush(id) { HOME.dirty.add(id); keep('gl.dirty', [...HOME.dirty]); clearTimeout(HOME.t); HOME.t = setTimeout(homeSync, 1500); }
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
    await heartSync();
  } catch (e) { HOME.state = e && e.auth ? 'auth' : 'away'; }
  finally { HOME.busy = false; changed(); if (HOME.again) { HOME.again = false; setTimeout(homeSync, 300); } }
}
// Workouts from the Watch, newest 120 days. Its own try: trouble here must not look like a failed sync of the log.
const HR = Object.assign({ v: '', key: '', w: [] }, LS.get('gl.heart', {}));
async function heartSync() {
  try {
    const r = await api('GET', 'api/heart?v=' + HR.v);
    HR.key = r.key || '';
    if (r.workouts) { HR.v = r.v; HR.w = r.workouts; }
    LS.set('gl.heart', HR);
  } catch (e) {}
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
// When a set was logged, to match it with heart rate. Ticking an older set again is a correction, so it keeps its time.
// A day filled in later gets no times; a session that runs past midnight still does.
function stampSet(s, z) {
  const now = Date.now(), ats = s.items.flatMap(it => it.sets).filter(x => x !== z && x.done && x.at).map(x => x.at);
  if (s.id !== dayId() && !ats.some(t => now - t < 36e5)) return;
  if (!z.at || (now - z.at < 6e5 && !ats.some(t => t > z.at))) z.at = now;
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
  commit(id, s => { const z = s.items[ii].sets[si]; fill(z); z.done = true; stampSet(s, z); s.items[ii].skip = false; });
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
// Point the card at the moved exercise before the commit re-renders, or it jumps to the wrong one.
function moveItem(id, ii, d) { const j = ii + d; S.curFor = S.view; S.cur = j; S.open = id + ':' + j; commit(id, s => { if (j < 0 || j >= s.items.length) return; [s.items[ii], s.items[j]] = [s.items[j], s.items[ii]]; }); }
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

/* ---------- numbers behind the pictures ---------- */
// Muscle group from the exercise name; order matters ("Lateral raise" is shoulders, not lats).
const GROUPS = [
  ['shoulders', 'Shoulders', /shoulder|overhead|lateral|raise|delt|military|face pull|arnold|upright/i],
  ['legs', 'Legs', /squat|\bleg|lunge|calf|hamstring|quad|glute|\bhip|deadlift|\brdl|step.?up/i],
  ['back', 'Back', /pull|row|\blat|chin|back|shrug/i],
  ['chest', 'Chest', /bench|chest|fly|pec|push.?up|\bdip/i],
  ['arms', 'Arms', /curl|tricep|pushdown|extension|skull|hammer|bicep/i],
  ['core', 'Core', /\bab|crunch|plank|core|oblique/i],
];
const groupOf = n => { for (const [k, l, re] of GROUPS) if (re.test(n)) return { k, l }; return { k: 'other', l: 'Other' }; };
const Dot = ({ n, k }) => html`<span class=${'gdot g-' + (k || groupOf(n).k)} aria-hidden="true"></span>`;

const round1 = x => Math.round(x * 10) / 10;
const stagesOf = (it, z) => it.drop ? z.st : [z];
const doneSets = it => it.sets.filter(z => z.done);
const complete = it => it.skip || (it.sets.length > 0 && it.sets.every(z => z.done));
// Estimated one-rep max (Epley), so a heavier set of 6 and a lighter set of 12 compare fairly. Only the trend uses it.
const e1 = (w, r) => { w = num(w); r = parseInt(r) || 0; return w == null || !r ? null : w * (1 + Math.min(r, 12) / 30); };   // Epley overestimates past ~12 reps, so reps beyond that don't count
function bestSet(it) {   // the set with the highest estimated max (or load, with no reps): { w, r, e, t }
  let b = null;
  for (const z of doneSets(it)) for (const g of stagesOf(it, z)) {
    const r = parseInt(g.r) || 0, e = e1(g.w, g.r) ?? num(g.w) ?? (r ? r / 1000 : null);   // no load (bodyweight): most reps wins
    if (e != null && (!b || e > b.e)) b = { w: g.w, r: g.r, e, t: (g.w || 'BW') + (g.r ? ' × ' + g.r : '') };
  }
  return b;
}
const bestE1 = it => { const b = bestSet(it); return b ? e1(b.w, b.r) : null; };
const topSet = it => { const b = bestSet(it); return b ? b.t : ''; };
const setsDay = (s, only) => s.items.reduce((a, it) => a + (it.skip || (only && !only(it)) ? 0 : doneSets(it).length), 0);
const trained = () => live().filter(s => s.items.some(it => doneSets(it).length));
const mondayOf = d => { const x = new Date(d); x.setHours(0, 0, 0, 0); x.setDate(x.getDate() - (x.getDay() + 6) % 7); return x; };
const daysAgo = id => Math.round((new Date().setHours(0, 0, 0, 0) - fromId(id)) / 864e5);
const agoText = n => n === 0 ? 'today' : n === 1 ? 'yesterday' : n + ' days ago';
// Sessions of one exercise, oldest first. Today's counts only once that exercise is finished, so a half-done day can't drag a trend down.
const doneHistory = k => historyOf(k).filter(r => r.id !== dayId() || complete(r.it));
function weeks(n) {   // sets per week and per muscle group, oldest week first
  const w0 = mondayOf(new Date()), out = [], at = {};
  for (let k = n - 1; k >= 0; k--) { const s = new Date(w0); s.setDate(w0.getDate() - 7 * k); const o = { id: dayId(s), s, sets: 0, n: 0, g: {} }; out.push(o); at[o.id] = o; }
  for (const s of trained()) {
    const o = at[dayId(mondayOf(fromId(s.id)))]; if (!o) continue;
    o.n++;
    for (const it of s.items) if (!it.skip) { const c = doneSets(it).length, g = groupOf(it.n).k; o.sets += c; o.g[g] = (o.g[g] || 0) + c; }
  }
  return out;
}
function streak() {   // weeks in a row with a session; this week counts once you train, and doesn't break it before then
  const ws = weeks(104); let i = ws.length - 1, c = 0;
  if (!ws[i].n) i--;
  while (i >= 0 && ws[i].n) { c++; i--; }
  return c;
}
function stepFor(n) {   // the smallest load jump you've made on this exercise
  const k = key(n), ws = new Set();
  for (const s of live()) for (const it of s.items) if (key(it.n) === k) for (const z of doneSets(it)) for (const g of stagesOf(it, z)) { const w = num(g.w); if (w != null) ws.add(w); }
  const v = [...ws].sort((a, b) => a - b), count = {};
  for (let i = 1; i < v.length; i++) { const d = round1(v[i] - v[i - 1]); count[d] = (count[d] || 0) + 1; }
  // the most common jump, so one typo (55 vs 55.5) can't set the step for good
  const st = Object.keys(count).map(Number).sort((a, b) => count[b] - count[a] || a - b)[0];
  return st || (v.length && v[v.length - 1] >= 20 ? 2.5 : 1);
}
function allTimeBest(n, beforeId) {
  let b = null;
  for (const r of historyOf(key(n))) if (r.id < beforeId) { const v = bestE1(r.it); if (v != null && (b == null || v > b)) b = v; }
  return b;
}
function useWidth(def = 340) {
  const ref = useRef(null); const [w, setW] = useState(def);
  useEffect(() => { const el = ref.current; if (!el) return; const ro = new ResizeObserver(() => setW(el.clientWidth || def)); ro.observe(el); return () => ro.disconnect(); }, []);
  return [ref, w];
}

/* ---------- small pictures ---------- */
const P = {
  check: 'M5 12.5l4.5 4.5L19 7.5',
  log: 'M6.5 8v8M17.5 8v8M3.5 10v4M20.5 10v4M6.5 12h11',
  prog: 'M3 17l6-6 4 4 7-8M15 7h5v5',
  hist: 'M3.5 12a8.5 8.5 0 1 0 2.5-6M3.5 4v4h4M12 7.5V12l3 2',
  gear: 'M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM19.4 15a1.6 1.6 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.6 1.6 0 0 0-2.7 1.1V21a2 2 0 1 1-4 0v-.1a1.6 1.6 0 0 0-2.7-1.1l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1A1.6 1.6 0 0 0 3.6 15H3a2 2 0 1 1 0-4h.1a1.6 1.6 0 0 0 1.1-2.7l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1A1.6 1.6 0 0 0 9.7 4V3a2 2 0 1 1 4 0v.1a1.6 1.6 0 0 0 2.7 1.1l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.6 1.6 0 0 0 1.1 2.7H21a2 2 0 1 1 0 4h-.1a1.6 1.6 0 0 0-1.5 1.3z',
  more: 'M5 12h.01M12 12h.01M19 12h.01',
  plus: 'M12 5v14M5 12h14', minus: 'M5 12h14',
  right: 'M9 6l6 6-6 6', left: 'M15 6l-6 6 6 6', down: 'M6 9l6 6 6-6', up: 'M6 15l6-6 6 6',
  search: 'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4',
  timer: 'M12 8v5l3 2M9 2h6M12 22a8 8 0 1 0 0-16 8 8 0 0 0 0 16z',
  trophy: 'M8 4h8v5a4 4 0 0 1-8 0V4zM8 6H4.5a3.5 3.5 0 0 0 4 4M16 6h3.5a3.5 3.5 0 0 1-4 4M12 13v4M8.5 20h7M10 17h4',
  target: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM12 12h.01',
  note: 'M5 4h10l4 4v12H5zM14 4v5h5M8 13h8M8 17h5',
  arrowUp: 'M12 19V5M6 11l6-6 6 6',
};
const Icon = ({ d, size = 22, w = 2 }) => html`<svg viewBox="0 0 24 24" width=${size} height=${size} aria-hidden="true" fill="none" stroke="currentColor" stroke-width=${w} stroke-linecap="round" stroke-linejoin="round"><path d=${d}/></svg>`;

function Spark({ vals, w = 56, h = 28, s }) {
  const v = vals.filter(x => x != null);
  if (v.length < 2) return html`<span class="spark none" aria-hidden="true"></span>`;
  const lo = Math.min(...v), hi = Math.max(...v), span = hi - lo || 1;
  const pts = v.map((x, i) => [3 + i / (v.length - 1) * (w - 6), h - 4 - (x - lo) / span * (h - 8)]);
  const end = pts[pts.length - 1];
  return html`<svg class=${'spark ' + (s ? 'st s-' + s : v[v.length - 1] > v[0] ? 'pos' : v[v.length - 1] < v[0] ? 'neg' : 'flat')} width=${w} height=${h} aria-hidden="true">
    <polyline points=${pts.map(p => p.join(',')).join(' ')}/><circle cx=${end[0]} cy=${end[1]} r="3"/></svg>`;
}

// Training calendar: one square per day, darker for more sets.
function Heat({ n = 18 }) {
  const [ref, w] = useWidth();
  const byDay = new Map(trained().map(s => [s.id, setsDay(s) || 1]));
  const max = Math.max(1, ...byDay.values());
  const today = new Date(); today.setHours(0, 0, 0, 0);
  const start = mondayOf(today); start.setDate(start.getDate() - 7 * (n - 1));
  const L = 22, T = 16, gap = 3;
  const cell = Math.max(8, Math.min(24, Math.floor((w - L - gap * (n - 1)) / n)));
  const H = T + 7 * cell + 6 * gap;
  const cells = [], months = [];
  for (let c = 0; c < n; c++) for (let r = 0; r < 7; r++) {
    const d = new Date(start); d.setDate(start.getDate() + c * 7 + r);
    if (d > today) continue;
    const x = L + c * (cell + gap), y = T + r * (cell + gap);
    if (d.getDate() <= 7 && r === 0 && (!months.length || x - months[months.length - 1].x > 3 * cell)) months.push({ x, t: MON[d.getMonth()] });
    const v = byDay.get(dayId(d)) || 0, lvl = v ? 1 + Math.min(3, Math.floor(v / max * 4)) : 0;
    cells.push(html`<rect x=${x} y=${y} width=${cell} height=${cell} rx="3" class=${'hc l' + lvl + (d.getTime() === today.getTime() ? ' now' : '')}><title>${short(dayId(d))}${v ? ' · ' + v + ' sets' : ''}</title></rect>`);
  }
  return html`<div class="heat" ref=${ref}>
    <svg width=${w} height=${H} role="img" aria-label=${`Training days, last ${n} weeks`}>
      ${months.map(m => html`<text x=${m.x} y="10" class="tl">${m.t}</text>`)}
      ${['M', 'W', 'F'].map((t, i) => html`<text x="0" y=${T + (i * 2) * (cell + gap) + cell - 2} class="tl">${t}</text>`)}
      ${cells}
    </svg>
    <div class="legend" aria-hidden="true"><span>Fewer sets</span>${[0, 1, 2, 3, 4].map(l => html`<i class=${'hc l' + l}></i>`)}<span>More</span></div>
  </div>`;
}

// Sets per week, stacked by muscle group.
function WeekStack({ ws, order }) {
  const [ref, w] = useWidth();
  const H = 130, T = 6, B = 20, n = ws.length, gap = 5, bw = Math.max(4, (w - gap * (n - 1)) / n);
  const hi = Math.max(1, ...ws.map(x => x.sets)), sc = (H - T - B) / hi;
  return html`<div ref=${ref}><svg width=${w} height=${H} role="img" aria-label="Sets each week by muscle group">
    ${ws.map((x, i) => {
      let y = H - B; const parts = [];
      for (const g of order) { const c = x.g[g] || 0; if (!c) continue; const h = c * sc; y -= h; parts.push(html`<rect x=${i * (bw + gap)} y=${y + 0.5} width=${bw} height=${Math.max(0, h - 1)} class=${'sk g-' + g + (i === n - 1 ? '' : ' past')}/>`); }
      return parts.length ? parts : html`<rect x=${i * (bw + gap)} y=${H - B - 2} width=${bw} height="2" rx="1" class="bar zero"/>`;
    })}
    <line x1="0" x2=${w} y1=${H - B} y2=${H - B} class="axis"/>
    ${ws.map((x, i) => (n - 1 - i) % 4 === 0 && html`<text x=${i === n - 1 ? w : i * (bw + gap) + bw / 2} y=${H - 5} text-anchor=${i === n - 1 ? 'end' : 'middle'} class="tl">${i === n - 1 ? 'This week' : x.s.getDate() + ' ' + MON[x.s.getMonth()]}</text>`)}
  </svg></div>`;
}

// Line over real dates, so a ten-day gap looks like one. Gold dots are new bests.
function Trend({ rows, vals, label, fit }) {
  const [ref, w] = useWidth();
  const pts = vals.map((v, i) => ({ v, i, t: fromId(rows[i].id).getTime() })).filter(p => p.v != null);
  if (pts.length < 2) return html`<div ref=${ref}></div>`;
  const H = 180, L = 36, R = 16, T = 22, B = 26, iw = Math.max(1, w - L - R);
  const t0 = pts[0].t, t1 = pts[pts.length - 1].t || t0 + 1;
  const mn = Math.min(...pts.map(p => p.v)), mx = Math.max(...pts.map(p => p.v)), pad = (mx - mn) || mx * 0.1 || 1;
  const lo = Math.max(0, Math.floor(mn - pad * 0.4)), hi = Math.ceil(mx + pad * 0.2);
  const X = t => L + (t1 === t0 ? iw / 2 : (t - t0) / (t1 - t0) * iw), Y = v => T + (1 - (v - lo) / (hi - lo || 1)) * (H - T - B);
  let run = -Infinity; const pb = new Set();
  for (const p of pts) if (p.v > run) { run = p.v; pb.add(p.i); }
  const last = pts[pts.length - 1];
  const area = `M${X(pts[0].t)},${Y(lo)} ` + pts.map(p => `L${X(p.t)},${Y(p.v)}`).join(' ') + ` L${X(last.t)},${Y(lo)} Z`;
  return html`<figure class="chart" ref=${ref}><figcaption>${label}</figcaption>
    <svg width=${w} height=${H} role="img" aria-label=${label}>
      <line x1=${L} x2=${w - R} y1=${Y(hi)} y2=${Y(hi)} class="grid"/>
      <line x1=${L} x2=${w - R} y1=${Y((hi + lo) / 2)} y2=${Y((hi + lo) / 2)} class="grid"/>
      <line x1=${L} x2=${w - R} y1=${Y(lo)} y2=${Y(lo)} class="axis"/>
      <text x=${L - 6} y=${Y(hi) + 4} text-anchor="end" class="tl">${hi}</text>
      <text x=${L - 6} y=${Y(lo) + 4} text-anchor="end" class="tl">${lo}</text>
      <text x=${L} y=${H - 6} class="tl">${short(rows[pts[0].i].id)}</text>
      <text x=${w - R} y=${H - 6} text-anchor="end" class="tl">${short(rows[last.i].id)}</text>
      <path d=${area} class="area"/>
      <polyline fill="none" class="ln" points=${pts.map(p => X(p.t) + ',' + Y(p.v)).join(' ')}/>
      ${fit && (() => { const f = fit.fit, at = d => Math.exp(f.a + f.b * (d - f.t0)), ms = d => fromId(fit.idAt(d)).getTime();
        return html`<line x1=${X(ms(fit.from))} y1=${Y(at(fit.from))} x2=${X(ms(fit.to))} y2=${Y(at(fit.to))} class=${'fitl s-' + fit.state}/>`; })()}
      ${pts.map(p => html`<circle cx=${X(p.t)} cy=${Y(p.v)} r=${p === last ? 5.5 : pb.has(p.i) ? 4 : 2.5} class=${'dot' + (pb.has(p.i) ? ' pb' : '') + (p === last ? ' last' : '')}/>`)}
      <text x=${Math.min(X(last.t), w - R - 2)} y=${Y(last.v) - 11} text-anchor="end" class="tv">${round1(last.v)}</text>
    </svg>
    <p class="key"><i class="k-pb"></i> New best <i class="k-dot"></i> Session${fit ? html` <i class=${'k-fit s-' + fit.state}></i> Trend` : ''}</p></figure>`;
}

/* ---------- heart rate: the Watch's workout matched to the day's sets; the maths is in heart.js ---------- */
let heartCache = null, heartVer = -1;
function heartOf(s) {   // null when no workout belongs to that day
  if (heartVer !== ver) { heartCache = new Map(); heartVer = ver; }
  if (!heartCache.has(s.id)) {
    const sets = s.items.flatMap((it, ii) => it.skip ? [] : it.sets.map((z, si) => ({ at: z.at, ii, si, done: z.done })).filter(z => z.done && z.at));
    const d = GLHeart.analyse(GLHeart.match(HR.w, sets, t => dayId(new Date(t)) === s.id), sets);
    heartCache.set(s.id, d && (d.pts.length || d.avg) ? d : null);
  }
  return heartCache.get(s.id);
}
const clock = t => { const d = new Date(t); return d.getHours() + ':' + pad(d.getMinutes()); };
const dropT = d => d == null ? '–' : d > 0 ? '−' + d : d < 0 ? '+' + -d : '0';

// The whole workout: the heart rate line, a dot at each set's peak, and a lane below showing which exercise was when.
function HeartLine({ d, items, sel }) {
  const [ref, w] = useWidth();
  const H = 196, L = 30, R = 10, T = 14, B = 44, vs = d.pts.map(p => p.v);
  const lo = Math.floor((Math.min(...vs) - 4) / 10) * 10, hi = Math.ceil((Math.max(...vs) + 4) / 10) * 10, mid = Math.round((lo + hi) / 20) * 10;
  const t1 = Math.max(d.to, d.pts[d.pts.length - 1].t);
  const X = t => L + Math.min(1, (t - d.from) / (t1 - d.from)) * (w - L - R), Y = v => T + (1 - (v - lo) / (hi - lo)) * (H - T - B);
  const col = ii => 'g-' + groupOf(items[ii].n).k, off = z => sel != null && z.ii !== sel;
  const spans = [], dots = d.sets.filter(z => z.peak != null);
  for (const z of dots) { const q = spans[spans.length - 1]; if (q && q.ii === z.ii) q.b = z.at; else spans.push({ ii: z.ii, a: z.at - 4e4, b: z.at }); }
  return html`<div ref=${ref}><svg class="hr" width=${w} height=${H} role="img" aria-label=${`Heart rate from ${clock(d.from)} to ${clock(d.to)}, average ${d.avg}, highest ${d.max}`}>
    ${[hi, mid, lo].map(v => html`<line x1=${L} x2=${w - R} y1=${Y(v)} y2=${Y(v)} class=${v === lo ? 'axis' : 'grid'}/><text x=${L - 6} y=${Y(v) + 4} text-anchor="end" class="tl">${v}</text>`)}
    ${spans.filter(q => q.ii === sel).map(q => html`<rect x=${X(Math.max(d.from, q.a))} y=${T} width=${Math.max(4, X(q.b) - X(Math.max(d.from, q.a)))} height=${H - T - B} class=${'hspan ' + col(q.ii)}/>`)}
    ${GLHeart.lines(d.pts).map(l => html`<polyline class="hrl" points=${l.map(p => X(p.t) + ',' + Y(p.v)).join(' ')}/>`)}
    ${dots.map(z => html`<circle cx=${X(z.peakT)} cy=${Y(z.peak)} r=${sel === z.ii ? 5.5 : 4} class=${'hdot ' + col(z.ii) + (off(z) ? ' off' : '')}/>`)}
    ${dots.filter(z => z.ii === sel).sort((a, b) => b.peak - a.peak).slice(0, 1).map(z => html`<text x=${X(z.peakT)} y=${Y(z.peak) - 9} text-anchor="middle" class="tv">${z.peak}</text>`)}
    ${spans.map(q => html`<rect x=${X(Math.max(d.from, q.a))} y=${H - B + 10} width=${Math.max(4, X(q.b) - X(Math.max(d.from, q.a)) - 2)} height="8" rx="3" class=${'hlane ' + col(q.ii) + (off(q) ? ' off' : '')}/>`)}
    <text x=${L} y=${H - 6} class="tl">${clock(d.from)}</text><text x=${w - R} y=${H - 6} text-anchor="end" class="tl">${clock(d.to)}</text>
  </svg></div>`;
}

// On Log just the picture; in History (`full`) each exercise with its sets, tap one to find it on the line.
function HeartDay({ d, s, full }) {
  const [sel, setSel] = useState(null);
  const marked = d.sets.some(x => x.peak != null);
  const rows = !full ? [] : s.items.map((it, ii) => { const z = d.sets.filter(x => x.ii === ii); return { it, ii, z: z.filter(x => x.peak != null), once: z.length > 0 && z.every(x => x.together) }; })
    .filter(r => r.it.skip || doneSets(r.it).length);
  const fact = [d.guess ? 'about ' + d.mins + ' min, from your sets' : d.mins + ' min', d.kcal && d.kcal + ' kcal', d.pace && 'about ' + mmss(Math.round(d.pace / 1000)) + ' from set to set'].filter(Boolean).join(' · ');
  return html`<section class="heart"><h2 class="h2">Heart rate</h2><p class="muted small cap">${fact}</p>
    <div class="stats">
      <div><b>${d.avg ?? '–'}</b><span>average bpm</span></div><div><b>${d.max ?? '–'}</b><span>highest bpm</span></div>
      ${d.drop != null && html`<div><b>${dropT(d.drop)}</b><span>1 min after a set, typically</span></div>`}</div>
    ${d.pts.length > 1 && html`<${HeartLine} d=${d} items=${s.items} sel=${sel}/>`}
    ${!marked && html`<p class="muted small">Tap Log as you finish each set and it will be marked on this line.</p>`}
    ${!full && marked && html`<button class="link hmore" onClick=${() => { S.tab = 'hist'; S.q = ''; S.histOpen = new Set([s.id]); changed(); scrollTo(0, 0); }}>See each exercise</button>`}
    ${full && html`<ul class="hrows">${marked && html`<li class="hh" aria-hidden="true"><span class="grow">Hardest set</span><span class="hp a">Peak</span><span class="hp">1 min later</span><span class="hc2"></span></li>`}
      ${rows.map(({ it, ii, z, once }) => {
        const top = GLHeart.hardest(z), on = sel === ii;
        const name = html`<${Dot} n=${it.n}/><span class="grow"><span class="hn">${it.n}</span><span class="hl">${lineOf(it).replace(/ × /g, '×').split('  ·  ').map((t, i) => html`${i > 0 && ' · '}<span class=${/^[^ ]+$/.test(t) ? 'nb' : ''}>${t}</span>`)}</span>${once && html`<span class="hl faint2">Sets ticked together, so no heart rate for each</span>`}</span>`;
        return html`<li class=${on ? 'on' : ''}>${!top ? html`<div class="hrow">${name}</div>` : html`<button class="hrow" aria-expanded=${on} onClick=${() => setSel(on ? null : ii)}>${name}
          <span class="hp a"><b>${top.peak}</b></span><span class="hp">${dropT(top.drop)}</span><span class="hc2"><${Icon} d=${on ? P.up : P.down} size=${16}/></span></button>`}
        ${on && html`<table class="hsets"><tbody>${z.map(x => html`<tr><td>${setText(it, it.sets[x.si])}</td><td><b>${x.peak}</b></td><td>${dropT(x.drop)}</td></tr>`)}</tbody></table>`}</li>`; })}</ul>`}
  </section>`;
}

// One exercise across sessions: each bar runs from the hardest set's peak down to where it was a minute later.
// Per exercise, because legs push it higher than arms and a whole workout would only show which day it was.
function HeartSets({ k, n }) {
  const all = trained().map(s => {
    const d = heartOf(s), top = d && GLHeart.hardest(d.sets.filter(x => key(s.items[x.ii].n) === k));
    return top && { id: s.id, peak: top.peak, drop: top.drop, t: setText(s.items[top.ii], s.items[top.ii].sets[top.si]) };
  }).filter(Boolean).slice(0, 12).reverse();
  return all.length > 1 ? html`<${HeartBars} all=${all} n=${n}/>` : null;
}
function HeartBars({ all, n }) {
  const [ref, w] = useWidth();
  const low = x => x.peak - Math.max(0, x.drop || 0), last = all[all.length - 1];
  const H = 150, L = 30, T = 20, B = 22, c = all.length, lo = Math.floor((Math.min(...all.map(low)) - 5) / 10) * 10, hi = Math.ceil((Math.max(...all.map(x => x.peak)) + 2) / 10) * 10;
  const X = i => L + (i + 0.5) * (w - L) / c, Y = v => T + (1 - (v - lo) / (hi - lo)) * (H - T - B);
  return html`<section class="card"><h2 class="h2">Heart rate on your hardest set</h2>
    <p class="muted small cap">${short(last.id)}, ${last.t}: peak <b class="ink">${last.peak}</b>${last.drop != null ? html`, <b class="ink">${last.peak - last.drop}</b> a minute later` : ''}. Heavier sets push it higher.</p>
    <div ref=${ref}><svg width=${w} height=${H} role="img" aria-label=${`Peak heart rate on ${n}, last ${c} sessions, from ${all[0].peak} to ${last.peak}`}>
      ${[hi, lo].map(v => html`<line x1=${L} x2=${w} y1=${Y(v)} y2=${Y(v)} class=${v === lo ? 'axis' : 'grid'}/><text x=${L - 6} y=${Y(v) + 4} text-anchor="end" class="tl">${v}</text>`)}
      ${all.map((x, i) => html`${x.drop > 0 && html`<rect x=${X(i) - 4} y=${Y(x.peak)} width="8" height=${Y(low(x)) - Y(x.peak)} rx="4" class="hbar"/>`}<circle cx=${X(i)} cy=${Y(x.peak)} r="4.5" class="havg"/>`)}
      ${[0, c - 1].map(i => html`<text x=${X(i)} y=${Y(all[i].peak) - 9} text-anchor="middle" class="tv">${all[i].peak}</text>`)}
      <text x=${L} y=${H - 5} class="tl">${short(all[0].id)}</text><text x=${w} y=${H - 5} text-anchor="end" class="tl">${short(last.id)}</text>
    </svg></div><p class="key"><i class="k-avg"></i> Peak <i class="k-max"></i> Fall in the next minute</p></section>`;
}

/* ---------- sheets ---------- */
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
    <form class="arow" onSubmit=${e => { e.preventDefault(); HOME.token = e.currentTarget.querySelector('input').value.trim(); LS.set('gl.token', HOME.token); HOME.state = 'idle'; homeSync(); toast('Sync key saved'); }}>
      <label class="nl">Sync key, only if the server asks for one<input id="synckey" type="password" autocomplete="off" value=${HOME.token} onInput=${e => { HOME.token = e.currentTarget.value; }}/></label>
      <button type="submit">Save</button></form>
    <h3>Heart rate from Apple Health</h3>
    <p class="muted">${HR.w.length ? 'Latest workout: ' + short(dayId(new Date(HR.w[HR.w.length - 1].s))) + ', ' + clock(HR.w[HR.w.length - 1].s) + '.' : 'Nothing received yet.'} A browser app can't read Apple Health, so an app or Shortcut on your iPhone sends it here. Give it these:</p>
    ${HR.v ? html`<dl class="give">${[['Address', location.origin + '/api/heart'], HR.key && ['Header', 'Authorization'], HR.key && ['Header value', 'Bearer ' + HR.key]].filter(Boolean).map(([k, v]) => html`<div><dt>${k}</dt><dd>${v}</dd><button onClick=${() => copyText(v)} aria-label=${'Copy ' + k.toLowerCase()}>Copy</button></div>`)}</dl>
      ${HR.key && html`<p class="muted small">This key can only add heart rate and workouts. It can't read or change your log.</p>`}` : html`<p class="muted small">They show up here after the first sync with home.</p>`}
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

function Head({ title, sub, menu, children }) {
  return html`<header class="ph"><div class="grow"><h1>${title}</h1>${sub && html`<p class="sub">${sub}</p>`}</div>
    ${children}
    ${menu && html`<button class="iconbtn" aria-label="More options" aria-expanded=${!!S.hmenu} onClick=${() => { S.hmenu = !S.hmenu; S.confirmDel = false; changed(); }}><${Icon} d=${P.more} w=${3}/></button>`}
    <button class="iconbtn" aria-label="Settings" onClick=${() => { S.sheet = 'settings'; S.hmenu = false; changed(); }}><${Icon} d=${P.gear}/></button></header>
    ${menu && S.hmenu && html`<div class="popmenu" role="menu">${menu}</div>`}`;
}

/* ---------- Log ---------- */
const loadText = g => g.w || (g.r ? 'BW' : '–');   // reps with no load read as bodyweight
const setText = (it, z) => it.drop
  ? z.st.map(g => loadText(g) + (g.r ? ' × ' + g.r : '')).join(' → ')
  : loadText(z) + (z.r ? ' × ' + z.r : '');
const lineOf = it => it.skip ? 'Not doing' + (it.note ? ' · ' + it.note : '')
  : (it.drop ? 'Drop set  ' : '') + doneSets(it).map(z => setText(it, z)).join('  ·  ') + (it.note ? '  ·  ' + it.note : '');
const longD = id => DOW[fromId(id).getDay()] + ', ' + short(id);
const firstPending = it => it.sets.findIndex(z => !z.done);

function pickCurrent(items) {
  if (S.curFor === S.view && items[S.cur]) return S.cur;
  const i = items.findIndex(it => !complete(it));
  return i < 0 ? 0 : i;
}
function choose(ii, si) { S.curFor = S.view; S.cur = ii; S.act = si == null ? null : { ii, si }; S.open = null; changed(); }

// Change against the same set last time, shown under the number that moved.
function moved(it, set, ph, f) {
  if (!ph || !set.done) return null;
  const a = it.drop ? set.st[0] : set, b = it.drop ? ph.st && ph.st[0] : ph;
  if (!a || !b) return null;
  const x = f === 'w' ? num(a.w) : parseInt(a.r), y = f === 'w' ? num(b.w) : parseInt(b.r);
  if (x == null || y == null || isNaN(x) || isNaN(y) || x === y) return null;
  return html`<span class=${'dl ' + (x > y ? 'pos' : 'neg')}>${(x > y ? '+' : '−') + round1(Math.abs(x - y))}</span>`;
}

function nudge(id, ii, si, f, d, ph) {
  const it = sessionView(id).s.items[ii], z = it.sets[si];
  const base = num(z[f]) ?? num(ph && ph[f]) ?? 0;
  setField(id, ii, si, f, String(Math.max(0, round1(base + d))));
}

function SetRow({ id, ii, si, it, set, ph, active, pb }) {
  const done = set.done;
  const prev = ph ? setText(it, ph) : '–';
  const undo = html`<button class="st done" aria-pressed="true" aria-label=${`Set ${si + 1} logged, tap to undo`} onClick=${e => { e.stopPropagation(); logOne(id, ii, si); }}><${Icon} d=${P.check} size=${16} w=${3}/></button>`;
  const dash = html`<span class="faint">—</span>`;
  if (!active) {
    return html`<div class=${'row' + (done ? ' isdone' : '')} role="button" tabindex="0" aria-label=${`Edit set ${si + 1}`}
      onClick=${() => choose(ii, si)} onKeyDown=${e => { if (e.target === e.currentTarget && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); choose(ii, si); } }}>
      <span class="c-set">${si + 1}</span><span class="c-prev">${prev}</span>
      ${it.drop
        ? html`<span class="c-drop">${done ? setText(it, set) : dash}</span>`
        : html`<span class="c-load"><span class="v">${done ? set.w || '–' : set.w || dash}</span>${moved(it, set, ph, 'w')}</span>
               <span class="c-reps"><span class="v">${done ? set.r || '–' : set.r || dash}</span>${moved(it, set, ph, 'r')}</span>`}
      ${done ? html`${pb && html`<span class="pbmark" title="New best"><${Icon} d=${P.trophy} size=${15}/></span>`}${undo}` : html`<span class="st blank2" aria-hidden="true"></span>`}</div>`;
  }
  const inp = (f, j, label, mode) => {
    const g = j == null ? set : set.st[j], p = j == null ? ph : ph && ph.st && ph.st[j];
    return html`<input id=${`${f}-${id}-${ii}-${si}${j == null ? '' : '-' + j}`} aria-label=${label} inputmode=${mode} autocomplete="off"
      value=${g[f]} placeholder=${(p && p[f]) || (f === 'r' && j != null ? 'reps' : '–')} onInput=${e => setField(id, ii, si, f, e.currentTarget.value, j)}/>`;
  };
  const step = stepFor(it.n);
  return html`<div class="row active">
    <span class="c-set">${si + 1}</span><span class="c-prev">${prev}</span>
    ${it.drop
      ? html`<span class="c-drop stages">${set.st.map((g, j) => html`${j > 0 && html`<span class="arr" aria-hidden="true">→</span>`}<span class="stage">${inp('w', j, `Drop ${j + 1} load`, 'decimal')}${inp('r', j, `Drop ${j + 1} reps`, 'numeric')}</span>`)}</span>`
      : html`<span class="c-load">${inp('w', null, `Set ${si + 1} load`, 'decimal')}</span><span class="c-reps">${inp('r', null, `Set ${si + 1} reps`, 'numeric')}</span>`}
    ${done ? undo : html`<span class="st blank2" aria-hidden="true"></span>`}</div>
    ${!it.drop && !done && html`<div class="steppers">
      <span class="stp"><button aria-label=${`Load minus ${step}`} onClick=${() => nudge(id, ii, si, 'w', -step, ph)}><${Icon} d=${P.minus}/></button><span>Load ±${step}</span><button aria-label=${`Load plus ${step}`} onClick=${() => nudge(id, ii, si, 'w', step, ph)}><${Icon} d=${P.plus}/></button></span>
      <span class="stp"><button aria-label="One rep fewer" onClick=${() => nudge(id, ii, si, 'r', -1, ph)}><${Icon} d=${P.minus}/></button><span>Reps</span><button aria-label="One rep more" onClick=${() => nudge(id, ii, si, 'r', 1, ph)}><${Icon} d=${P.plus}/></button></span>
    </div>`}`;
}

function logOne(id, ii, si) {
  const it = sessionView(id).s.items[ii];
  const was = it.sets[si].done;
  const today = doneSets(it).map(z => bestSet({ drop: it.drop, sets: [z] })).filter(b => b && b.r).map(b => b.e);
  const best = Math.max(allTimeBest(it.n, id) ?? Infinity, ...today);   // must beat earlier days and today's other sets
  toggle(id, ii, si);
  const after = sessionView(id).s.items[ii];
  if (was || !after.sets[si].done) return;
  S.act = null;
  const b = bestSet({ drop: after.drop, sets: [after.sets[si]] });
  if (isFinite(best) && b && b.r && b.e > best) toast('New best on ' + after.n + ': ' + b.t);
  if (complete(after)) {           // move on to the next unfinished exercise
    const items = sessionView(id).s.items;
    const next = items.findIndex((x, k) => k !== ii && !complete(x));
    if (next >= 0) { S.curFor = S.view; S.cur = next; }
  }
  changed();
}

// The smallest step that beats last time's best set: one more rep, or the next load up for the same reps.
function targetFor(it, last) {
  const b = last && bestSet(last.it);
  if (!b || !parseInt(b.r)) return null;
  if (num(b.w) == null) return [(b.w || 'BW') + ' × ' + (parseInt(b.r) + 1)];   // bodyweight: one more rep
  const st = stepFor(it.n);
  const heavier = round1(num(b.w) + st) + ' × ' + b.r;
  return parseInt(b.r) >= 12 ? [heavier] : [b.w + ' × ' + (parseInt(b.r) + 1), heavier];   // past 12 reps the estimate stops counting reps
}

function Current({ id, ii, it, count }) {
  const Pl = placeholders(id, it);
  const editing = S.open === id + ':' + ii;
  const pend = firstPending(it);
  const actSi = S.act && S.act.ii === ii && it.sets[S.act.si] ? S.act.si : pend;
  const target = actSi >= 0 && it.sets[actSi] && !it.sets[actSi].done ? actSi : pend;
  const toggleMenu = () => { S.open = editing ? null : id + ':' + ii; changed(); };
  const g = groupOf(it.n), tg = !it.drop && targetFor(it, Pl.last), note = it.note || (Pl.last && Pl.last.it.note);
  const prior = allTimeBest(it.n, id);
  let topSi = -1, topE = -Infinity;   // today's single best set gets the trophy, if it beats every earlier day
  it.sets.forEach((z, si) => { if (!z.done) return; const b = bestSet({ drop: it.drop, sets: [z] }); if (b && b.r && b.e > topE) { topE = b.e; topSi = si; } });
  const pbSi = prior != null && topE > prior ? topSi : -1;
  let preview = '';
  if (target >= 0 && !it.drop) {
    const z = it.sets[target], p = Pl.get(target) || {};
    const w = z.w || p.w, r = z.r || p.r;
    if (w || r) preview = (w || '–') + ' × ' + (r || '–');
  }
  return html`<section class="card cur">
    <div class="curhead"><${Dot} n=${it.n}/>
      <div class="grow"><p class="eyebrow">Exercise ${ii + 1} of ${count} · ${g.l}</p><h2>${it.n}</h2></div>
      <button class="iconbtn" aria-expanded=${editing} aria-label=${'Options for ' + it.n} onClick=${toggleMenu}><${Icon} d=${P.more} w=${3}/></button></div>
    <div class="facts">
      ${it.skip ? html`<p class="muted small">Not doing today</p>` : !Pl.last ? html`<p class="muted small">First time logging this</p>` : !tg ? html`<p class="muted small">Last time ${short(Pl.last.id)} · best <b class="ink">${topSet(Pl.last.it)}</b></p>` : ''}
      ${tg && !it.skip && html`<p class="target"><${Icon} d=${P.target} size=${16}/> Beat ${short(Pl.last.id)}: <b>${tg[0]}</b>${tg[1] && html` or <b>${tg[1]}</b>`}</p>`}
      ${note && html`<p class="note"><${Icon} d=${P.note} size=${16}/> ${note}${!it.note ? html` <span class="faint">· ${short(Pl.last.id)}</span>` : ''}</p>`}
    </div>
    ${editing && html`<div class="menu">
      <label class="nl">Note<input value=${it.note} placeholder="Seat height, pin, cue…" onInput=${e => commit(id, s => { s.items[ii].note = e.currentTarget.value; }, false)}/></label>
      <div class="mrow">
        <button onClick=${() => setDrop(id, ii, !it.drop)}>${it.drop ? 'Make normal sets' : 'Make it a drop set'}</button>
        ${it.drop && html`<button onClick=${() => addStage(id, ii)}>Add a drop</button>`}
        <button onClick=${() => { commit(id, s => { s.items[ii].skip = !s.items[ii].skip; }); S.open = null; changed(); }}>${it.skip ? 'Do it after all' : 'Not doing today'}</button>
        <button onClick=${() => { addSet(id, ii); S.open = null; changed(); }}>Add a set</button>
        ${it.sets.length > 0 && html`<button onClick=${() => removeSet(id, ii, it.sets.length - 1)}>Remove last set</button>`}
        <button disabled=${ii === 0} onClick=${() => moveItem(id, ii, -1)}>Move up</button>
        <button disabled=${ii === count - 1} onClick=${() => moveItem(id, ii, 1)}>Move down</button>
        <button class="danger" onClick=${() => { removeItem(id, ii); S.cur = 0; S.curFor = null; }}>Remove exercise</button>
      </div></div>`}
    ${!it.skip && html`
      <div class="row head" aria-hidden="true"><span class="c-set">Set</span><span class="c-prev">Last</span>
        ${it.drop ? html`<span class="c-drop">Each drop: load, reps</span>` : html`<span class="c-load">Load</span><span class="c-reps">Reps</span>`}<span class="st blank"></span></div>
      ${it.sets.map((set, si) => html`<${SetRow} id=${id} ii=${ii} si=${si} it=${it} set=${set} ph=${Pl.get(si)} active=${si === actSi} pb=${si === pbSi}/>`)}
      ${target >= 0
        ? html`<button class="primary big" onClick=${() => logOne(id, ii, target)}><${Icon} d=${P.check} w=${3}/> Log set ${target + 1}${preview && html`<span class="pv">${preview}</span>`}</button>`
        : html`<div class="alldone"><${Icon} d=${P.check} w=${3}/> All ${it.sets.length} sets logged<button class="link" onClick=${() => addSet(id, ii)}>Add a set</button></div>`}`}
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
    ${others.length > 0 && html`<div class="chips">${others.map(x => html`<button class="chip" onClick=${() => pick(x.n)}><${Dot} n=${x.n}/>${x.n}</button>`)}</div>`}
  </section>`;
}

const groupsIn = s => [...new Map(s.items.filter(it => !it.skip).map(it => { const x = groupOf(it.n); return [x.k, x]; })).values()];

// One segment per exercise, sized by its sets and filled as you log them.
function Strip({ items, cur, done, total }) {
  return html`<section class="strip" aria-label=${`${done} of ${total} sets logged`}>
    <p class="stripn"><b>${done}</b> of ${total} sets<span class="muted"> · ${items.filter(x => !x.skip).length} exercises</span></p>
    <div class="segs">${items.map((it, i) => it.skip ? null : html`<span class=${'segx' + (i === cur ? ' here' : '')} style=${{ flexGrow: Math.max(1, it.sets.length) }}>
      <i class=${'g-' + groupOf(it.n).k} style=${{ width: (it.sets.length ? doneSets(it).length / it.sets.length * 100 : 0) + '%' }}></i></span>`)}</div>
  </section>`;
}

function Pips({ it }) {
  if (it.skip || !it.sets.length) return null;
  return html`<span class="pips" aria-hidden="true">${it.sets.slice(0, 6).map(z => html`<i class=${z.done ? 'on' : ''}></i>`)}</span>`;
}

function Log() {
  const id = S.view, today = dayId();
  const { s, virtual, from } = sessionView(id);
  const items = s.items, cur = pickCurrent(items);
  const live_ = items.filter(x => !x.skip);
  const total = live_.reduce((a, it) => a + it.sets.length, 0);
  const done = live_.reduce((a, it) => a + doneSets(it).length, 0);
  const adding = S.adding || items.length === 0;
  const isFrom = r => !!from && (r.id === from || (S.sessions[from] && sameWorkout(r, S.sessions[from])));
  const rts = virtual ? routines(id).sort((a, b) => isFrom(b) - isFrom(a)) : [];
  const menu = html`
    <button role="menuitem" onClick=${() => { S.hmenu = false; S.sheet = 'day'; changed(); }}>Log an earlier day</button>
    ${!virtual && (S.confirmDel
      ? html`<button role="menuitem" class="danger strong" onClick=${() => { S.hmenu = false; S.confirmDel = false; deleteSession(id); }}>Tap again to delete ${id === today ? 'today' : short(id)}</button>`
      : html`<button role="menuitem" class="danger" onClick=${() => { S.confirmDel = true; changed(); }}>Delete this day…</button>`)}`;
  return html`<div class="wrap page">
    <${Head} title=${id === today ? 'Today' : 'Earlier day'} menu=${menu} sub=${html`${longD(id)}${id !== today ? html` · <button class="link inline" onClick=${() => { S.view = today; changed(); }}>Back to today</button>` : ''}`}/>
    ${rts.length > 1 && html`<section class="routines"><p class="eyebrow">Next in your rotation</p>
      <div class=${'rchips' + (rts.length === 2 ? ' two' : '')}>${rts.map(r => html`<button class=${'rchip' + (isFrom(r) ? ' on' : '')} aria-pressed=${isFrom(r)} onClick=${() => { S.tpl = Object.assign({}, S.tpl, { [id]: r.id }); S.curFor = null; S.act = null; S.open = null; changed(); }}>
        <span class="rdots">${groupsIn(r).map(x => html`<${Dot} k=${x.k}/>`)}</span><span>${groupsIn(r).map(x => x.l).slice(0, 3).join(' · ')}</span><small>${short(r.id)}</small></button>`)}</div></section>`}
    ${items.length > 0 && html`<${Strip} items=${items} cur=${cur} done=${done} total=${total}/>`}
    ${items.length === 0 && html`<p class="muted empty">Add your first exercise below. A written log can go in from History, under the ⋯ menu.</p>`}
    ${items[cur] && html`<${Current} key=${id + cur} id=${id} ii=${cur} it=${items[cur]} count=${items.length}/>`}
    <div class="sechead"><h2>${items.length > 1 ? 'Up next' : 'Exercises'}</h2>
      <button class="iconbtn pri" aria-label="Add an exercise" aria-expanded=${adding} onClick=${() => { S.adding = !S.adding; changed(); }}><${Icon} d=${P.plus} w=${2.5}/></button></div>
    ${adding && html`<${AddBox} id=${id} items=${items}/>`}
    <ul class="list">${items.map((it, ii) => ({ it, ii })).sort((a, b) => complete(a.it) - complete(b.it)).map(({ it, ii }) => {
      if (ii === cur) return null;
      const last = lastFor(it.n, id), fin = complete(it) && !it.skip;
      const sub = it.skip ? 'Not doing today' : fin ? lineOf(it) : (it.sets.length + ' sets') + (last ? ' · last best ' + topSet(last.it) : '');
      return html`<li><button class=${'item' + (fin ? ' fin' : '')} onClick=${() => { choose(ii); scrollTo(0, 0); }}>
        <${Dot} n=${it.n}/><span class="grow"><span class="iname">${it.n}</span><span class="isub">${sub}</span></span>
        ${fin ? html`<span class="okmark"><${Icon} d=${P.check} size=${16} w=${3}/></span>` : html`<${Pips} it=${it}/>`}<${Icon} d=${P.right} size=${18}/></button></li>`;
    })}</ul>
    ${!virtual && heartOf(s) && html`<div class="card below"><${HeartDay} d=${heartOf(s)} s=${s}/></div>`}
    <p class="foot muted">${syncLabel()}</p>
  </div>`;
}

/* ---------- Progress ---------- */
const sign = d => d > 0 ? '+' + (+d.toFixed(2)) : d < 0 ? '−' + (+(-d).toFixed(2)) : '';
function compareSets(a, b, drop) {   // a: previous item, b: latest item
  const A = drop ? (doneSets(a)[0] || { st: [] }).st : doneSets(a), Bz = drop ? (doneSets(b)[0] || { st: [] }).st : doneSets(b);
  return Array.from({ length: Math.max(A.length, Bz.length) }, (_, k) => {
    const x = A[k], y = Bz[k];
    let ch = '', cls = '';
    if (x && y) {
      const dw = (num(y.w) || 0) - (num(x.w) || 0), dr = (parseInt(y.r) || 0) - (parseInt(x.r) || 0);
      ch = [dw && sign(dw) + ' load', dr && sign(dr) + (Math.abs(dr) === 1 ? ' rep' : ' reps')].filter(Boolean).join(', ') || 'Same';
      const ex = bestE1({ drop: false, sets: [Object.assign({}, x, { done: true })] }), ey = bestE1({ drop: false, sets: [Object.assign({}, y, { done: true })] });
      const s = ex != null && ey != null ? ey - ex : dw || dr;   // mixed change (+load, −reps): judge it by the estimated max
      cls = s > 0.05 ? 'pos' : s < -0.05 ? 'neg' : '';
    }
    const t = z => z ? loadText(z) + (z.r ? ' × ' + z.r : '') : '–';
    return { k: k + 1, a: t(x), b: t(y), ch, cls };
  });
}
function metricFor(rows) {
  const load = rows.some(r => r.st.top != null), reps = rows.some(r => r.st.reps);
  if (!load && reps) return { f: r => { const b = bestSet(r.it); return b && parseInt(b.r) || null; }, label: 'Most reps in a set', short: 'Reps' };   // bodyweight
  return reps ? { f: r => bestE1(r.it), label: 'Estimated 1-rep max', short: 'Est. max' } : { f: r => r.st.top, label: 'Top load', short: 'Top' };
}

// For each muscle group: sets in the last 7 days against the 4 weeks before, and how long since you trained it.
function Balance() {
  const now = new Date().setHours(0, 0, 0, 0), G = {};
  for (const s of trained()) {
    const age = Math.round((now - fromId(s.id)) / 864e5);
    for (const it of s.items) {
      if (it.skip || !doneSets(it).length) continue;
      const g = groupOf(it.n), o = G[g.k] = G[g.k] || { g, wk: 0, prior: 0, last: null };
      if (age < 7) o.wk += doneSets(it).length; else if (age < 35) o.prior += doneSets(it).length;
      if (o.last == null || age < o.last) o.last = age;
    }
  }
  const rows = Object.values(G).sort((a, b) => a.last - b.last);
  if (!rows.length) return null;
  const hi = Math.max(1, ...rows.map(r => Math.max(r.wk, r.prior / 4)));
  return html`<section class="card"><h2 class="h2">Muscle groups</h2><p class="muted small cap">Sets in the last 7 days. The tick is your weekly average over the 4 weeks before.</p>
    <ul class="bal">${rows.map(r => html`<li>
      <span class="bname"><${Dot} k=${r.g.k}/>${r.g.l}</span>
      <span class="btrack"><i class=${'g-' + r.g.k} style=${{ width: r.wk / hi * 100 + '%' }}></i>${r.prior > 0 && html`<b class="tick" style=${{ left: r.prior / 4 / hi * 100 + '%' }}></b>`}</span>
      <span class="bnum">${r.wk}</span>
      <span class=${'bago' + (r.last >= 7 ? ' stale' : '')}>${agoText(r.last)}</span></li>`)}</ul></section>`;
}


/* ---------- improving, plateau or slipping: the maths is in trend.js ---------- */
const dayN = id => Math.round(fromId(id).getTime() / 864e5);
let trendCache = null, trendVer = -1;
function trendOf(k) {
  if (trendVer !== ver) { trendCache = new Map(); trendVer = ver; }
  if (!trendCache.has(k)) {
    const rows = doneHistory(k), m = metricFor(rows), ids = new Map();
    const pts = rows.map(r => { ids.set(dayN(r.id), r.id); return { t: dayN(r.id), v: m.f(r) }; }).filter(p => p.v != null);
    const r = GLTrend.classify(pts, dayN(dayId()), { reps: m.short === 'Reps' });
    // this exercise's own frequency, last 4 weeks against the 4 before: the most common visible cause of a stall
    r.freq = GLTrend.frequency(pts.map(p => p.t), pts.length ? pts[pts.length - 1].t + 1 : dayN(dayId()));   // the 4 weeks up to the last session
    trendCache.set(k, Object.assign(r, { m, rows, idAt: t => ids.get(t) }));
  }
  return trendCache.get(k);
}
const STATES = {
  slipping: { l: 'Slipping', o: 0 }, plateau: { l: 'Plateau', o: 1 }, returning: { l: 'Returning', o: 2 },
  holding: { l: 'Steady', o: 3 }, improving: { l: 'Improving', o: 4 }, early: { l: 'Too early', o: 5 }, paused: { l: 'Paused', o: 6 },
};
const JUDGED = ['slipping', 'plateau', 'returning', 'holding', 'improving'];
const pctS = x => (x > 0.05 ? '+' : x < -0.05 ? '−' : '±') + Math.abs(round1(x)) + '%';
const spanT = d => d < 14 ? d + ' days' : Math.round(d / 7) + ' weeks';
const perWk = x => (Math.round(x * 10) / 10) + '×';
const times = n => n === 0 ? 'not at all' : n === 1 ? 'once' : n === 2 ? 'twice' : n + ' times';
function reasonOf(r) {
  const at = t => r.idAt(t) ? short(r.idAt(t)) : '';
  switch (r.state) {
    case 'improving': return `Up about ${round1(Math.abs(r.rate))}% a week over the last ${spanT(r.to - r.from)}.`;
    case 'slipping': return r.why === 'level'
      ? `Your last sessions are ${Math.abs(Math.round(r.off))}% under your best level, reached ${at(r.bestT)}.`
      : `Down about ${round1(Math.abs(r.rate))}% a week over the last ${spanT(r.to - r.from)}, and your last few sessions are all under your usual.`;
    case 'plateau': return `No clear new best for ${spanT(r.daysSinceBest)} (${r.sinceBest} sessions): your best sessions have all landed about level.`;
    case 'holding': return `No clear change yet: the ups and downs are still within normal session-to-session variation.`;
    case 'returning': return `Back after a ${spanT(r.returned.days)} break. A dip is normal; give it a few sessions.`;
    case 'paused': return `Not done for ${spanT(r.sinceLast)}.`;
    default: return r.n < GLTrend.O.minN ? `${GLTrend.O.minN - r.n} more ${GLTrend.O.minN - r.n === 1 ? 'session' : 'sessions'} and it can tell.` : 'Needs sessions spread over 3 weeks or more.';
  }
}
// What else the data shows that could explain a stall or a slide.
function causeOf(r) {
  if (!['plateau', 'slipping'].includes(r.state)) return [];
  const f = r.freq, out = [];
  if (f.before > 0 && f.now < f.before * 0.75) out.push(`In the 4 weeks to your last session you did it ${times(f.now * 4)}, against ${times(f.before * 4)} in the 4 weeks before.`);
  if (r.sinceLast >= 10) out.push(`Last done ${spanT(r.sinceLast)} ago.`);
  if (r.state === 'slipping') out.push('If that was a planned light week, ignore this. Otherwise tiredness, sleep or food are common causes: see if it holds for another week.');
  return out;
}
const Chip = ({ s }) => html`<span class=${'chipst s-' + s}>${STATES[s].l}</span>`;

// The likely weekly change as a band around its estimate, with zero marked: wide band = not sure yet.
function Range({ r }) {
  const [ref, w] = useWidth();
  const m = Math.max(1.5, Math.ceil(Math.max(Math.abs(r.lo), Math.abs(r.hi)))), H = 40, L = 8, R = 8;
  const X = v => L + (Math.max(-m, Math.min(m, v)) + m) / (2 * m) * (w - L - R);
  return html`<figure class="range" ref=${ref}><figcaption>Change per week: <b>${pctS(r.rate)}</b> <span class="muted">· could be anywhere from ${pctS(r.lo)} to ${pctS(r.hi)}</span></figcaption>
    <svg width=${w} height=${H} role="img" aria-label=${`Weekly change ${pctS(r.rate)}, likely between ${pctS(r.lo)} and ${pctS(r.hi)}`}>
      <line x1=${L} x2=${w - R} y1="14" y2="14" class="axis"/>
      <rect x=${X(r.lo)} y="8" width=${Math.max(2, X(r.hi) - X(r.lo))} height="12" rx="6" class=${'band s-' + r.state}/>
      <line x1=${X(0)} x2=${X(0)} y1="4" y2="24" class="zero"/>
      <circle cx=${X(r.rate)} cy="14" r="5" class=${'est s-' + r.state}/>
      <text x=${L} y="38" class="tl">${pctS(-m)}</text><text x=${X(0)} y="38" text-anchor="middle" class="tl">0</text><text x=${w - R} y="38" text-anchor="end" class="tl">${pctS(m)}</text>
    </svg></figure>`;
}

function Verdict({ r }) {
  const judged = r.rate != null && JUDGED.includes(r.state), c = causeOf(r);
  return html`<section class=${'card verdict v-' + r.state}>
    <div class="vrow"><${Chip} s=${r.state}/>${judged && html`<span class="muted small">last ${spanT(r.to - r.from)} · ${r.window} sessions</span>`}</div>
    <p class="vwhy">${reasonOf(r)}</p>
    ${c.length > 0 && html`<div class="vcause">${c.map(x => html`<p>${x}</p>`)}</div>`}
    ${judged && r.state !== 'returning' && html`<${Range} r=${r}/>`}
  </section>`;
}

function Trends({ list }) {
  const rs = list.map(x => trendOf(x.k)), c = {};
  for (const r of rs) c[r.state] = (c[r.state] || 0) + 1;
  const shown = JUDGED.filter(s => c[s]), total = shown.reduce((a, s) => a + c[s], 0);
  if (!total) return html`<section class="card"><h2 class="h2">How your lifts are trending</h2><p class="muted small">Each exercise needs about 5 sessions over 3 weeks before it can tell. ${c.early || 0} ${c.early === 1 ? 'is' : 'are'} on the way.</p></section>`;
  const f = GLTrend.frequency(trained().map(s => dayN(s.id)), dayN(dayId()));
  const bad = (c.plateau || 0) + (c.slipping || 0);
  const head = shown
    .map(s => `${c[s]} ${({ improving: 'improving', slipping: 'slipping', plateau: 'on a plateau', returning: 'returning', holding: 'steady' })[s]}`).join(', ');
  return html`<section class="card"><h2 class="h2">How your lifts are trending</h2>
    <p class="thead">${head}</p>
    <div class="tbarx" role="img" aria-label=${head}>${shown.map(s => html`<i class=${'s-' + s} style=${{ flexGrow: c[s] }}></i>`)}</div>
    <div class="glegend">${shown.map(s => html`<span><i class=${'sw s-' + s}></i>${STATES[s].l} ${c[s]}</span>`)}${c.early ? html`<span class="faint">${c.early} too early</span>` : ''}${c.paused ? html`<span class="faint">${c.paused} paused</span>` : ''}</div>
    ${bad > 0 && f.before > 0 && f.now < f.before * 0.75 && html`<p class="vcause">You've trained ${perWk(f.now)} a week for the last 4 weeks, down from ${perWk(f.before)}. That alone often stalls progress.</p>`}
  </section>`;
}

function Overview() {
  const list = exerciseList();
  const ws = weeks(12), all = trained();
  const month = all.filter(s => daysAgo(s.id) < 30).length;
  const full = ws.slice(-9, -1), avg = round1(full.reduce((a, w) => a + w.n, 0) / full.length);   // the 8 finished weeks
  const order = GROUPS.map(g => g[0]).concat('other').filter(g => ws.some(w => w.g[g]));
  const st = streak();
  return html`<div class="wrap page">
    <${Head} title="Progress"/>
    <${Trends} list=${list}/>
    <section class="card">
      <div class="stats">
        <div><b>${month}</b><span>sessions in the last 30 days</span></div>
        <div><b>${st}</b><span>${st === 1 ? 'week' : 'weeks'} in a row</span></div>
        <div><b>${avg}</b><span>a week, last 8 weeks</span></div>
      </div>
      <${Heat}/>
    </section>
    <section class="card"><div class="caph"><h2 class="h2">Sets each week</h2><span class="muted small">This week <b class="ink">${ws[ws.length - 1].sets}</b></span></div>
      <${WeekStack} ws=${ws} order=${order}/>
      <div class="glegend">${order.map(g => html`<span><${Dot} k=${g}/>${g === 'other' ? 'Other' : GROUPS.find(x => x[0] === g)[1]}</span>`)}</div>
    </section>
    <${Balance}/>
    <div class="sechead"><h2>Exercises</h2><span class="muted small">needs attention first</span></div>
    <ul class="list">${list.slice().sort((a, b) => STATES[trendOf(a.k).state].o - STATES[trendOf(b.k).state].o).map(x => {
      const rows = doneHistory(x.k); if (!rows.length) return null;
      const m = metricFor(rows), tail = rows.slice(-8).map(m.f).filter(v => v != null), tr = trendOf(x.k);
      const best = rows.reduce((b, r) => (m.f(r) ?? -1) > (m.f(b) ?? -1) ? r : b, rows[0]);
      return html`<li><button class="item" onClick=${() => { S.prog = x.k; changed(); scrollTo(0, 0); }}>
        <${Dot} n=${x.n}/><span class="grow"><span class="iname">${x.n}</span><span class="isub"><${Chip} s=${tr.state}/> ${topSet(best.it).replace(/ × /g, '×')} · ${(n => n === 0 ? 'today' : n + 'd ago')(daysAgo(rows[rows.length - 1].id))}</span></span>
        <${Spark} vals=${tail} s=${tr.state}/><${Icon} d=${P.right} size=${18}/></button></li>`;
    })}</ul>
  </div>`;
}

function Detail({ k }) {
  const ex = exerciseList().find(x => x.k === k);
  const rows = doneHistory(k), inprog = historyOf(k).find(r => r.id === dayId() && !complete(r.it));
  if (!rows.length) return html`<div class="wrap page"><header class="ph"><button class="link back" onClick=${() => { S.prog = null; changed(); }}><${Icon} d=${P.left} size=${20}/> Progress</button></header><p class="muted">Finish today's sets of ${ex.n} to see its progress.</p></div>`;
  const m = metricFor(rows), vals = rows.map(m.f);
  const latest = rows[rows.length - 1], prev = rows[rows.length - 2];
  const lv = vals[vals.length - 1], pv = prev ? vals[vals.length - 2] : null;
  const earlier = vals.slice(0, -1).filter(v => v != null);
  const valid = vals.filter(v => v != null), bestV = valid.length ? Math.max(...valid) : null, bestI = bestV == null ? rows.length - 1 : vals.indexOf(bestV);   // no loads (bodyweight): fall back to the latest
  const isPB = lv != null && earlier.length > 0 && lv > Math.max(...earlier);
  const d = lv != null && pv != null ? lv - pv : null;
  const tg = targetFor({ n: ex.n }, { it: latest.it });
  const bs = bestSet(latest.it), tr = trendOf(k);
  return html`<div class="wrap page">
    <header class="ph"><button class="link back" onClick=${() => { S.prog = null; changed(); scrollTo(0, 0); }}><${Icon} d=${P.left} size=${20}/> Progress</button></header>
    <div class="dethead"><h1 class="h1s">${ex.n}</h1><span class="gtag"><${Dot} n=${ex.n}/>${groupOf(ex.n).l} · ${rows.length} ${rows.length === 1 ? 'session' : 'sessions'} since ${short(rows[0].id)}</span></div>
    <section class="card hero">
      <p class="eyebrow">Top set · ${short(latest.id)}</p>
      <p class="huge">${bs ? bs.t : '–'}${isPB && html`<span class="badge pb"><${Icon} d=${P.trophy} size=${15}/> New best</span>`}</p>
      <p class="heromet">${m.short} <b>${lv == null ? '–' : round1(lv)}</b>
        ${d != null && d !== 0 ? html`<span class=${'delta ' + (d > 0 ? 'pos' : 'neg')}><${Icon} d=${P.arrowUp} size=${16} w=${2.6}/>${round1(Math.abs(d))}</span><span class="muted"> vs ${short(prev.id)}</span>`
          : prev ? html`<span class="muted"> · same as ${short(prev.id)}</span>` : html`<span class="muted"> · first time</span>`}</p>
      ${inprog && html`<p class="muted small">Today's sets count here once you've logged all of them.</p>`}
      <div class="tiles">
        <div><span>Best ever</span><b>${topSet(rows[bestI].it)}</b><small>${short(rows[bestI].id)}</small></div>
        <div class="tgt"><span>Next target</span><b>${tg ? tg[0] : '–'}</b><small>${tg && tg[1] ? 'or ' + tg[1] : ''}</small></div>
      </div>
    </section>
    <${Verdict} r=${tr}/>
    ${vals.filter(v => v != null).length > 1 && html`<section class="card"><${Trend} key=${k + 'e'} rows=${rows} vals=${vals} fit=${tr.fit && JUDGED.includes(tr.state) ? tr : null} label=${m.label + ', each session'}/></section>`}
    <${HeartSets} k=${k} n=${ex.n}/>
    ${prev && html`<section class="card"><h2 class="h2">Sets vs last time</h2>
      <table class="cmp"><thead><tr><th>${latest.it.drop ? 'Drop' : 'Set'}</th><th>${short(prev.id)}</th><th>${short(latest.id)}</th><th>Change</th></tr></thead>
      <tbody>${compareSets(prev.it, latest.it, latest.it.drop).map(r => html`<tr><td>${r.k}</td><td class="muted">${r.a}</td><td><b>${r.b}</b></td><td class=${r.cls}>${r.ch}</td></tr>`)}</tbody></table></section>`}
    <section class="card"><h2 class="h2">Every session</h2>
      <ul class="hist"><li class="hh"><span class="d">Date</span><span class="grow">Sets</span><span class="e">${m.short}</span></li>
      ${rows.slice().reverse().map((r, i) => { const v = vals[rows.length - 1 - i]; return html`<li><span class="d">${short(r.id)}</span><span class="grow sets">${lineOf(r.it).replace(/ × /g, '×').replace(/  ·  /g, '  ')}</span><span class=${'e' + (rows.length - 1 - i === bestI ? ' best' : '')}>${v == null ? '' : round1(v)}</span></li>`; })}</ul></section>
  </div>`;
}

function Progress() {
  const list = exerciseList();
  if (!list.length) return html`<div class="wrap page"><${Head} title="Progress"/><p class="muted">Log a few sessions and each exercise gets its own progress here.</p></div>`;
  return S.prog && list.some(x => x.k === S.prog) ? html`<${Detail} k=${S.prog}/>` : html`<${Overview}/>`;
}

/* ---------- History ---------- */
function History() {
  const q = (S.q || '').trim().toLowerCase();
  const match = it => !q || it.n.toLowerCase().includes(q);
  const L = live().filter(s => s.items.some(it => it.skip || it.sets.some(z => z.done)));
  const shown = L.map(s => ({ s, items: s.items.filter(it => (it.skip || doneSets(it).length) && match(it)) })).filter(x => x.items.length);
  const all = L.map(sessionText).join('\n\n');
  if (!S.histOpen) S.histOpen = new Set(L[0] ? [L[0].id] : []);
  const open = id => !!q || S.histOpen.has(id);
  const flip = id => { S.histOpen.has(id) ? S.histOpen.delete(id) : S.histOpen.add(id); changed(); };
  const months = [];
  for (const x of shown) { const d = fromId(x.s.id), m = MON_LONG[d.getMonth()] + ' ' + d.getFullYear(); if (!months.length || months[months.length - 1].m !== m) months.push({ m, list: [] }); months[months.length - 1].list.push(x); }
  const menu = html`
    <button role="menuitem" disabled=${!L.length} onClick=${() => { S.hmenu = false; copyText(all); }}>Export, copy all as text</button>
    <button role="menuitem" onClick=${() => { S.hmenu = false; S.sheet = 'import'; changed(); }}>Import a written log</button>
    <button role="menuitem" onClick=${() => { S.hmenu = false; S.sheet = 'day'; changed(); }}>Log an earlier day</button>`;
  return html`<div class="wrap page">
    <${Head} title="History" menu=${menu} sub=${`${L.length} ${L.length === 1 ? 'session' : 'sessions'}${L.length ? ' since ' + short(L[L.length - 1].id) : ''}`}/>
    ${S.copyBox && html`<div class="copybox"><p class="muted">Copying was blocked here, so select this text and copy it.</p><textarea readonly rows="6" value=${S.copyBox}></textarea><button class="link" onClick=${() => { S.copyBox = null; changed(); }}>Close</button></div>`}
    <label class="searchbar"><${Icon} d=${P.search} size=${18}/><input id="histsearch" placeholder="Search exercises" value=${S.q || ''} onInput=${e => { S.q = e.currentTarget.value; changed(); }} aria-label="Search exercises"/></label>
    ${q && !shown.length && html`<p class="muted">No sessions with “${S.q}”.</p>`}
    <div id="hist">${months.map(g => html`<div class="monthh"><h2 class="month">${g.m}</h2><span class="muted small">${g.list.length} ${g.list.length === 1 ? 'session' : 'sessions'}</span></div>
      ${g.list.map(({ s, items }) => {
        const n = setsDay(s, match), o = open(s.id);
        return html`<section class=${'card day' + (o ? ' open' : '')}>
          <button class="dayt" aria-expanded=${o} onClick=${() => { if (!q) flip(s.id); }}>
            <span class="grow"><b>${longD(s.id)}</b>
              ${!o && html`<span class="exline">${items.map(it => html`<span class="ex"><${Dot} n=${it.n}/>${it.n}</span>`)}</span>`}</span>
            <span class="dstat"><b>${n}</b><span>${n === 1 ? 'set' : 'sets'}</span></span>
            ${!q && html`<span class="chev"><${Icon} d=${o ? P.up : P.down} size=${20}/></span>`}</button>
          ${o && html`<div class="dbody">
            ${!q && heartOf(s) ? html`<${HeartDay} d=${heartOf(s)} s=${s} full=${true}/>` : items.map(it => html`<div class="hitem"><${Dot} n=${it.n}/><div class="grow"><b>${it.n}</b><p class="muted">${lineOf(it)}</p></div></div>`)}
            <div class="dfoot"><span></span><button class="link" onClick=${() => { S.view = s.id; S.tab = 'log'; S.curFor = null; changed(); scrollTo(0, 0); }}>Edit this day</button></div></div>`}
        </section>`;
      })}`)}</div>
  </div>`;
}

/* ---------- shell ---------- */
function Timer() {
  const [, tick] = useState(0);
  const on = !!S.timer;
  useEffect(() => { if (!on) return; const iv = setInterval(() => tick(x => x + 1), 250); return () => clearInterval(iv); }, [on]);
  const tm = S.timer; if (!tm) return null;
  const left = Math.ceil((tm.end - Date.now()) / 1000);
  if (left <= -300) { setTimeout(stopTimer, 0); return null; }   // you've clearly moved on
  if (left <= 0 && !tm.buzzed) { tm.buzzed = true; try { navigator.vibrate && navigator.vibrate([200, 100, 200]); } catch (e) {} }
  const pc = Math.max(0, Math.min(100, (1 - (tm.end - Date.now()) / (tm.dur * 1000)) * 100));
  return html`<div class=${'timer' + (left <= 0 ? ' over' : '')} role="timer" aria-live="off">
    <div class="tbar" style=${{ width: pc + '%' }}></div>
    <${Icon} d=${left > 0 ? P.timer : P.check} size=${22}/>
    <span class="tcol"><span class="tl2">${left > 0 ? 'Rest' : 'Rest over, since'}</span><span class="tt">${left > 0 ? mmss(left) : '+' + mmss(-left)}</span></span>
    ${left > 0 && html`<button class="tbtn" onClick=${() => adjustTimer(15)} aria-label="15 seconds more">+15s</button>`}
    <button class="tbtn" onClick=${stopTimer}>${left > 0 ? 'Skip' : 'Close'}</button>
  </div>`;
}

function App() {
  const [, setV] = useState(0);
  useEffect(() => { bump = () => setV(v => v + 1); bump(); }, []);   // once now: a quick first sync can finish before this runs
  const tabs = [['log', 'Log', P.log], ['prog', 'Progress', P.prog], ['hist', 'History', P.hist]];
  return html`<div class="app">
    <main>${S.tab === 'log' ? html`<${Log}/>` : S.tab === 'prog' ? html`<${Progress}/>` : html`<${History}/>`}</main>
    ${S.sheet === 'settings' && html`<${Settings}/>`}${S.sheet === 'import' && html`<${ImportSheet}/>`}${S.sheet === 'day' && html`<${DaySheet}/>`}
    ${S.toast && html`<div class="toast" role="status"><span>${S.toast.text}</span>${S.toast.action && html`<button onClick=${() => { const a = S.toast.action; S.toast = null; a.run(); changed(); }}>${S.toast.action.label}</button>`}</div>`}
    <${Timer}/>
    <nav class="tabs">${tabs.map(([k, l, d]) => html`<button class=${S.tab === k ? 'on' : ''} aria-current=${S.tab === k ? 'page' : null} onClick=${() => { if (k === 'prog' && S.tab === 'prog') S.prog = null; S.tab = k; S.open = null; S.hmenu = false; S.confirmDel = false; S.sheet = null; changed(); scrollTo(0, 0); }}><span class="tico"><${Icon} d=${d}/></span><span>${l}</span></button>`)}</nav>
  </div>`;
}

function start() {
  if (S.timer && S.timer.end < Date.now() - 300000) S.timer = null;   // same window the count-up shows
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
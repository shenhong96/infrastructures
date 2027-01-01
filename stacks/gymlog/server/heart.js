// Heart rate and workouts from Apple Health, sent by an app or a Shortcut on the iPhone.
// Readings are kept as { epoch second: bpm }, one file per UTC day; workouts in one file by id. Times go out as epoch ms,
// so the phone decides which local day a workout belongs to.
const fs = require('fs'), path = require('path'), crypto = require('crypto');

const DAY = 864e5;
const KEEP = 120;    // days of workouts the phone gets; the files keep everything
const STEP = 10;     // seconds per point sent to the phone (a Watch reads about every 5 s in a workout)
const TAIL = 120;    // seconds after the end, so the last set's recovery is there too

// Needs a UTC offset: a time without one could be any hour. Takes ISO 8601 and "2026-12-14 18:02:11 +0800".
function time(v) {
  if (typeof v !== 'string') return null;
  const s = v.trim().replace(/ ?([+-]\d\d):?(\d\d)$/, '$1:$2').replace(' ', 'T');
  if (!/T.*(Z|[+-]\d\d:\d\d)$/.test(s)) return null;
  const t = Date.parse(s);
  return t > 946684800000 && t < Date.now() + DAY ? t : null;
}
const number = v => { const n = typeof v === 'string' ? parseFloat(v) : v; return typeof n === 'number' && isFinite(n) ? n : null; };
const bpm = v => { const n = number(v); return n != null && n >= 25 && n <= 250 ? Math.round(n) : null; };
const list = v => Array.isArray(v) ? v : [];

// One body, three shapes: { workouts, metrics } (Actually Free Health Data), the same inside `data` with the readings on
// each workout (Health Auto Export), or { dates, values } as lines of text (Apple Shortcuts).
function parse(body) {
  const b = body && typeof body.data === 'object' && body.data ? body.data : body || {};
  const out = { readings: [], workouts: [], gone: [], skipped: 0 };
  const reading = (d, v) => { const t = time(d), n = bpm(v); if (t && n) out.readings.push([Math.floor(t / 1000), n]); else out.skipped++; };
  const readings = a => list(a).forEach(x => x && typeof x === 'object' ? reading(x.date, x.qty ?? x.Avg) : out.skipped++);

  list(b.metrics).filter(m => m && m.name === 'heart_rate').forEach(m => readings(m.data));
  for (const w of list(b.workouts)) {
    const s = time(w && w.start), e = time(w && w.end);
    if (!s || !e || e <= s || e - s > DAY) { out.skipped++; continue; }
    const en = w.activeEnergyBurned || {}, kcal = number(w.activeKcal) ?? (number(en.qty) == null ? null : en.units === 'kJ' ? en.qty / 4.184 : number(en.qty));
    out.workouts.push({ id: String(w.id || s).slice(0, 80), type: String(w.type || w.name || 'Workout').slice(0, 60), s, e,
      kcal: kcal == null ? null : Math.round(kcal),
      avg: bpm(w.avgHr ?? (w.avgHeartRate || {}).qty), max: bpm(w.maxHr ?? (w.maxHeartRate || {}).qty) });
    readings(w.heartRateData); readings(w.heartRateRecovery);
  }
  if (typeof b.dates === 'string' && typeof b.values === 'string') {
    const d = b.dates.trim().split(/\r?\n/), v = b.values.trim().split(/\r?\n/);
    if (d.length === v.length) d.forEach((x, i) => reading(x, v[i])); else out.skipped += Math.max(d.length, v.length);
  }
  out.gone = list(b.deleted).filter(x => x && x.type === 'workouts').map(x => String(x.id));
  return out;
}

// `sessions()` returns the day logs, `save(file, value)` writes JSON without ever leaving half a file.
module.exports = function heart({ dir, sessions, save }) {
  const HR = path.join(dir, 'hr'), WO = path.join(dir, 'workouts.json');
  fs.mkdirSync(HR, { recursive: true });
  const read = f => { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch (e) { if (e.code === 'ENOENT') return {}; throw e; } };
  const dayFile = sec => path.join(HR, new Date(sec * 1000).toISOString().slice(0, 10) + '.json');
  let cache = null;

  function ingest(body) {
    const p = parse(body), days = new Map();
    for (const r of p.readings) { const f = dayFile(r[0]); if (!days.has(f)) days.set(f, []); days.get(f).push(r); }
    for (const [f, rs] of days) { const d = read(f); for (const [t, v] of rs) d[t] = v; save(f, d); }
    if (p.workouts.length || p.gone.length) {
      const w = read(WO);
      for (const x of p.workouts) w[x.id] = x;
      for (const id of p.gone) delete w[id];
      save(WO, w);
    }
    cache = null;
    return { readings: p.readings.length, workouts: p.workouts.length, deleted: p.gone.length, skipped: p.skipped };
  }

  function curve(s, e) {   // highest bpm per STEP seconds from s (so a set's peak survives), 0 where there's no reading
    const a = Math.floor(s / 1000), z = Math.ceil(e / 1000) + TAIL, top = [];
    let count = 0, sum = 0, max = null;
    for (let d = Math.floor(s / DAY) * DAY; d / 1000 <= z; d += DAY) {
      const day = read(dayFile(d / 1000));
      for (const t in day) if (t >= a && t < z) {
        const i = Math.floor((t - a) / STEP), v = day[t];
        top[i] = Math.max(top[i] || 0, v);
        if (t * 1000 <= e) { count++; sum += v; max = Math.max(max, v); }
      }
    }
    return { hr: Array.from(top, x => x || 0), count, avg: count ? Math.round(sum / count) : null, max };
  }

  function build() {
    const from = Date.now() - KEEP * DAY;
    const out = Object.values(read(WO)).filter(w => w.s >= from).map(w => { const c = curve(w.s, w.e); return Object.assign({}, w, { hr: c.hr, avg: w.avg || c.avg, max: w.max || c.max }); });
    // Readings but no workout (a Shortcut can't send one): use the time the day's sets cover, if the readings are close enough together.
    for (const s of sessions()) {
      const at = s.del ? [] : s.items.flatMap(it => it && !it.skip ? list(it.sets) : []).filter(z => z && z.done && z.at >= from).map(z => z.at);
      if (at.length < 2) continue;
      const a = Math.min(...at) - 3e5, e = Math.max(...at) + 6e4;
      if (e - a > DAY / 4 || out.some(w => w.s < e && w.e > a)) continue;
      const c = curve(a, e);
      if (c.count >= (e - a) / 6e4) out.push({ id: 'sets-' + s.id, type: '', s: a, e, kcal: null, avg: c.avg, max: c.max, hr: c.hr });
    }
    out.sort((x, y) => x.s - y.s);
    return { v: crypto.createHash('sha256').update(JSON.stringify(out)).digest('hex').slice(0, 12), workouts: out };
  }

  return { ingest, all: () => cache || (cache = build()), stale: () => { cache = null; } };
};
module.exports.parse = parse;

// Heart rate around each set. Pure functions, shared by the app and the self-check.
// A set's `at` is when you tapped Log, so it marks the end of the set; the start isn't known.
(function (root, f) { if (typeof module === 'object' && module.exports) module.exports = f(); else root.GLHeart = f(); })(this, function () {
  const O = {
    step: 10e3,      // one point per 10 s, set in server/heart.js
    before: 60e3,    // a set's peak is looked for from 60 s before the tap ...
    after: 30e3,     // ... to 30 s after it, since heart rate lags the effort
    together: 20e3,  // sets tapped closer than this were logged in one go, so their times say nothing
    rest: 60e3,      // the drop is measured one minute after the peak
    clear: 30e3,     // ... if the next tap is at least this much later; before that the next set is already pushing it up
    gap: 90e3,       // no reading for this long breaks the line
  };
  const median = a => { if (!a.length) return null; const s = a.slice().sort((x, y) => x - y), m = s.length >> 1; return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; };

  // Which workouts belong to a day: the ones its sets were logged in, else that day's strength workouts.
  const LIFT = /strength|functional|core|cross|hiit|interval|^other$|^workout$/i;
  function match(workouts, sets, isDay) {
    const hit = workouts.filter(w => sets.some(z => z.at >= w.s && z.at <= w.e + 6e5));
    return hit.length ? hit : workouts.filter(w => (isDay(w.s) || isDay(w.e)) && LIFT.test(w.type));
  }

  function analyse(ws, sets) {
    if (!ws.length) return null;
    ws = ws.slice().sort((a, b) => a.s - b.s);
    const pts = [];
    for (const w of ws) w.hr.forEach((v, i) => { const t = w.s + (i + 0.5) * O.step; if (v && (!pts.length || t > pts[pts.length - 1].t)) pts.push({ t, v }); });
    const from = ws[0].s, to = Math.max(...ws.map(w => w.e));
    const long = ws.filter(w => w.avg), secs = long.reduce((s, w) => s + w.e - w.s, 0);
    const z = sets.filter(x => x.at >= from && x.at <= to + 6e5).sort((a, b) => a.at - b.at);
    const out = z.map((x, i) => {
      const prev = z[i - 1], next = z[i + 1], r = Object.assign({}, x, { peak: null, peakT: null, drop: null });
      if ((prev && x.at - prev.at < O.together) || (next && next.at - x.at < O.together)) return Object.assign(r, { together: true });
      const a = Math.max(x.at - O.before, prev ? prev.at + Math.min(O.after, (x.at - prev.at) / 2) : 0), b = Math.min(x.at + O.after, next ? next.at : Infinity);
      for (const p of pts) if (p.t >= a && p.t <= b && (r.peak == null || p.v > r.peak)) { r.peak = p.v; r.peakT = p.t; }
      if (r.peak == null) return r;
      const at = r.peakT + O.rest;
      if (next && next.at - at < O.clear) return r;
      const near = pts.filter(p => Math.abs(p.t - at) <= O.step).map(p => p.v);
      if (near.length) r.drop = Math.round(r.peak - near.reduce((s, v) => s + v, 0) / near.length);
      return r;
    });
    const gaps = [];   // from one set to the next of the same exercise
    for (let i = 1; i < out.length; i++) if (out[i].ii === out[i - 1].ii && !out[i].together && !out[i - 1].together) gaps.push(out[i].at - out[i - 1].at);
    return {
      from, to, pts, sets: out, guess: ws.every(w => !w.type),   // no workout from the Watch: times come from the sets
      mins: Math.round(ws.reduce((s, w) => s + w.e - w.s, 0) / 6e4),
      kcal: ws.some(w => w.kcal) ? ws.reduce((s, w) => s + (w.kcal || 0), 0) : null,
      avg: secs ? Math.round(long.reduce((s, w) => s + w.avg * (w.e - w.s), 0) / secs) : null,
      max: ws.some(w => w.max) ? Math.max(...ws.map(w => w.max || 0)) : null,
      drop: drops(out), pace: median(gaps),
    };
  }
  const drops = sets => { const d = sets.map(x => x.drop).filter(x => x != null); return d.length ? Math.round(median(d)) : null; };

  const hardest = sets => sets.reduce((b, x) => x.peak != null && (!b || x.peak > b.peak) ? x : b, null);

  // The line, cut where readings are missing.
  function lines(pts) {
    const out = [];
    pts.forEach((p, i) => { if (!i || p.t - pts[i - 1].t > O.gap) out.push([]); out[out.length - 1].push(p); });
    return out;
  }
  return { O, median, match, analyse, drops, hardest, lines };
});

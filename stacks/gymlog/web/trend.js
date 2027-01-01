// Is an exercise improving, on a plateau or slipping? Pure functions, shared by the app and the self-check.
// Input: one point per finished session, oldest first: { t: day number, v: performance (estimated 1-rep max, or reps for bodyweight) }.
// Thresholds are set with test/trend-sim.js; re-run it after changing any of them.
(function (root, f) { if (typeof module === 'object' && module.exports) module.exports = f(); else root.GLTrend = f(); })(this, function () {
  const O = {
    minN: 5,          // sessions needed before calling anything
    minSpan: 21,      // days those sessions must cover
    windowDays: 56,   // the trend looks at the last 8 weeks ...
    windowMin: 5,     // ... but always at least this many sessions
    paused: 28,       // days without this exercise before we stop judging it
    breakDays: 14,    // a gap this long, and 3x your usual spacing, is a break; for 3 weeks after it a dip is 'returning'
    rho: 0.3,         // autocorrelation assumed at least (estimates from ~10 residuals run low)
    noiseFloor: 0.02, // day-to-day noise is never taken as less than 2%: a short, lucky-smooth log mustn't look certain
    move: 0.25,       // %/week: slower than this is not a change worth naming
    slip: 0.07,       // a level this far (or 2.5x the noise) under the recent best, with a falling trend, is slipping
    bestDays: 70,     // "recent best" looks back 10 weeks
    plateauN: 4,      // a plateau needs this many sessions ...
    plateauDays: 28,  // ... and this many days without a new best
    lastDays: 12,     // a slide must span this many days, longer than a deload week (10 / 12 / 14 compared in trend-sim.js)
  };
  const median = a => { const s = a.slice().sort((x, y) => x - y), m = s.length >> 1; return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; };
  // Two-sided 95% t quantiles by degrees of freedom: small logs get wide intervals.
  const T95 = [0, 12.71, 4.30, 3.18, 2.78, 2.57, 2.45, 2.36, 2.31, 2.26, 2.23, 2.20, 2.18, 2.16, 2.14, 2.13, 2.12, 2.11, 2.10, 2.09, 2.09];
  const tq = df => T95[Math.min(df, T95.length - 1)] || 2.0;

  // Theil-Sen slope: the median of all pairwise slopes, so a single bad day or a deload barely moves it (Sen 1968).
  function sen(pts) {
    const s = [];
    for (let i = 0; i < pts.length; i++) for (let j = i + 1; j < pts.length; j++) if (pts[j].t !== pts[i].t) s.push((pts[j].y - pts[i].y) / (pts[j].t - pts[i].t));
    return s.length ? median(s) : 0;
  }

  // A robust line through log(performance), so the slope is a % change and noise is a % too.
  // Interval: residual spread by MAD (floored), widened for lag-1 autocorrelation (fatigue comes in runs), t quantile by df.
  function line(w, floor, rho) {
    const p = w.map(x => ({ t: x.t, y: Math.log(x.v) })), t0 = p[0].t, b = sen(p);
    const a = median(p.map(x => x.y - b * (x.t - t0)));
    const r = p.map(x => x.y - a - b * (x.t - t0));
    const sd = Math.max(1.4826 * median(r.map(Math.abs)), floor);
    let num = 0, den = 0; for (let i = 0; i < r.length; i++) { den += r[i] * r[i]; if (i) num += r[i] * r[i - 1]; }
    const r1 = Math.min(0.6, Math.max(rho, den ? num / den : 0));
    const tm = p.reduce((s, x) => s + x.t, 0) / p.length, sxx = p.reduce((s, x) => s + (x.t - tm) ** 2, 0);
    const se = sd / Math.sqrt(sxx || 1) * Math.sqrt((1 + r1) / (1 - r1));
    const q = tq(p.length - 2), wk = x => (Math.exp(x * 7) - 1) * 100;   // per day in log units -> % per week
    return { sd, r1, a, b, t0, rate: wk(b), lo: wk(b - q * se), hi: wk(b + q * se) };
  }

  // Level: median of each 3 sessions in a row, so one great or awful day doesn't count as a best or a slide.
  const levels = p => p.map((x, i) => i < 2 ? null : { t: x.t, v: median([p[i - 2].v, p[i - 1].v, x.v]) }).filter(Boolean);

  function classify(points, today, opt) {
    const o = Object.assign({}, O, opt);
    const p = points.filter(x => x && isFinite(x.v) && x.v > 0);
    const out = { state: 'early', n: p.length };
    if (!p.length) return out;
    const last = p[p.length - 1];
    out.sinceLast = today - last.t;
    if (p.length < o.minN || last.t - p[0].t < o.minSpan) return out;
    if (out.sinceLast > o.paused) return Object.assign(out, { state: 'paused' });

    // trend over the recent window
    let w = p.filter(x => last.t - x.t <= o.windowDays);
    if (w.length < o.windowMin) w = p.slice(-o.windowMin);
    const level = median(w.map(x => x.v));
    // counted reps (bodyweight; opt.reps) can't be measured finer than one rep
    const floor = Math.max(o.noiseFloor, o.reps ? 1 / level : 0);
    const f = line(w, floor, o.rho);
    Object.assign(out, { window: w.length, from: w[0].t, to: last.t, level, noise: f.sd * 100, rate: f.rate, lo: f.lo, hi: f.hi,
      fit: { t0: f.t0, t1: last.t, a: f.a, b: f.b } });   // the app draws exp(a + b·(t - t0))

    // best smoothed level in the recent past, and when you first got within noise of it (walking back from it,
    // so returning to an old best doesn't read as a long plateau)
    const L = levels(p).filter(x => last.t - x.t <= o.bestDays);
    let top = 0; L.forEach((x, i) => { if (x.v >= L[top].v) top = i; });
    const band = L[top].v * Math.exp(-f.sd);   // within one noise-width of the best counts as reaching it
    let bi = top; while (bi > 0 && L[bi - 1].v >= band) bi--;
    const best = L[top], now = L[L.length - 1];
    Object.assign(out, { best: best.v, bestT: best.t, sinceBest: L.length - 1 - bi, daysSinceBest: last.t - L[bi].t, off: (now.v - best.v) / best.v * 100 });

    // the last 4 weeks on their own, for telling a stall from slow growth; at once a week that's too few sessions,
    // so take the last 4 sessions instead, as long as they fit in 6 weeks
    let r4 = p.filter(x => last.t - x.t <= 28);
    if (r4.length < 4 && p.length >= 4 && last.t - p[p.length - 4].t <= 42) r4 = p.slice(-4);
    const f4 = r4.length >= 4 && last.t - r4[0].t >= 14 ? line(r4, floor, o.rho) : null;
    out.recent = f4 && f4.rate;

    const up = f.lo > 0 && f.rate >= o.move;
    // A slide has to last, so one light week or one bad session never counts:
    // - a falling trend needs the latest 3+ sessions in a row under the window's usual level, over 2+ weeks;
    // - a big drop from the best needs 3 of the last 4 sessions that far down (one good day can't hide it).
    let k = p.length; while (k > 0 && p[k - 1].v < level) k--;
    const run = p.length - k >= 3 && last.t - p[k].t >= o.lastDays;
    const down = f.hi < 0 && f.rate <= -o.move && run;
    const slipBy = Math.max(o.slip, 2.5 * f.sd);
    const l4 = p.slice(-4), low = best.v * (1 - slipBy);
    const dropped = l4.length === 4 && l4.filter(x => x.v < low).length >= 3 && last.t - l4[0].t >= o.lastDays && now.v < low && f.rate < 0;
    let brk = null;   // the latest long gap, if you came back from it recently
    const gaps = p.slice(1).map((x, i) => x.t - p[i].t), usual = median(gaps), gapMin = Math.max(o.breakDays, 3 * usual);
    for (let i = p.length - 1; i > 0; i--) if (p[i].t - p[i - 1].t >= gapMin) { brk = { days: p[i].t - p[i - 1].t, back: p[i].t }; break; }
    if (brk && last.t - brk.back <= 21) out.returned = brk; else brk = null;
    // A best that only clears the old level by less than the noise doesn't end a plateau: the app words it as
    // "no clear new best", not "no new best".
    const stale = !!f4 && f4.rate < o.move && out.sinceBest >= o.plateauN && out.daysSinceBest >= o.plateauDays;
    const rising = up && (!f4 || f4.rate >= o.move);   // growing over 8 weeks and still growing lately
    out.why = down ? 'trend' : dropped ? 'level' : '';
    if (brk && !rising) out.state = 'returning';   // within 3 weeks of a break, a dip or a stall is expected: give it a few sessions
    else if (out.why) out.state = 'slipping';
    else if (rising) out.state = 'improving';
    else if (stale) out.state = 'plateau';     // grew for weeks, then flat for a month: that's a stall, whatever the 8-week line says
    else if (up) out.state = 'improving';
    else out.state = 'holding';   // no clear change: within normal day-to-day swing
    return out;
  }

  // Training frequency, last 4 weeks against the 4 before: a common, visible cause of a plateau or a slide.
  function frequency(days, today) {
    const a = days.filter(t => today - t < 28).length, b = days.filter(t => today - t >= 28 && today - t < 56).length;
    return { now: a / 4, before: b / 4 };
  }

  return { O, sen, line, levels, classify, frequency, median };
});
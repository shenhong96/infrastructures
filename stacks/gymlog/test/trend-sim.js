// Accuracy of trend.js on simulated training logs. Not part of CI: run `node test/trend-sim.js` after changing thresholds.
// Noise model, per session: AR(1) fatigue (rho 0.4), left skew (some bad days, few great ones), 2% mislogged
// sessions, and loads rounded to machine steps. The harsh model is the point: thresholds must hold up under it.
const T = require('../web/trend.js');
let seed = 1; const rnd = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
const gauss = () => { let u = 0, v = 0; while (!u) u = rnd(); while (!v) v = rnd(); return Math.sqrt(-2 * Math.log(u)) * Math.cos(2 * Math.PI * v); };

function series({ weeks = 8, rate = 0, noise = 3, base = 100, every = [3, 5], shape, deload, gap, step = 0, reps = false, rho = 0.4 }) {
  const pts = []; let t = 0, ar = 0;
  while (t <= weeks * 7) {
    let v = shape ? shape(t, base, weeks) : base * Math.pow(1 + rate / 100, t / 7);
    ar = rho * ar + Math.sqrt(1 - rho * rho) * gauss();
    let e = noise / 100 * ar;
    if (rnd() < 0.15) e -= noise / 100 * 1.5 * rnd();           // a bad day
    v *= Math.exp(e);
    if (deload && t >= deload[0] && t < deload[1]) v *= 0.88;   // light week(s)
    if (rnd() < 0.02) v *= rnd() < 0.5 ? 0.7 : 1.25;             // mislogged
    if (step) v = Math.round(v / step) * step;
    if (reps) v = Math.max(1, Math.round(v));
    pts.push({ t, v });
    t += every[0] + Math.floor(rnd() * (every[1] - every[0] + 1));
    if (gap && t > gap[0] && t < gap[0] + gap[1]) t = gap[0] + gap[1];
  }
  return pts;
}
const runs = 2000;
function rate(cfg, want) {
  const c = {};
  for (let i = 0; i < runs; i++) { const p = series(cfg), r = T.classify(p, p[p.length - 1].t, { reps: !!cfg.reps }), s = r.state + (r.why ? ':' + r.why : ''); c[s] = (c[s] || 0) + 1; }
  const pc = s => Math.round((c[s] || 0) / runs * 100);
  const ok = Math.round(Object.keys(c).filter(k => want.includes(k.split(':')[0])).reduce((a, k) => a + c[k], 0) / runs * 100);
  const slip = Math.round(Object.keys(c).filter(k => k.startsWith('slipping')).reduce((a, k) => a + c[k], 0) / runs * 100);
  return { ok, slip, all: Object.fromEntries(Object.keys(c).sort().map(k => [k, pc(k)])) };
}
const W = 8 * 7;
const cases = {
  // [config, acceptable answers]
  'flat': [{}, ['plateau', 'holding']],
  'flat, 5% noise': [{ noise: 5 }, ['plateau', 'holding']],
  'flat, 12 weeks': [{ weeks: 12 }, ['plateau', 'holding']],
  'flat, 1x a week': [{ every: [6, 8], weeks: 10 }, ['plateau', 'holding']],
  'flat, short log (5 wks)': [{ weeks: 5 }, ['plateau', 'holding', 'early']],
  'flat, 5-unit machine steps': [{ step: 5 }, ['plateau', 'holding']],
  'flat, bodyweight reps ~10': [{ base: 10, reps: true, noise: 6 }, ['plateau', 'holding']],
  'flat, light dumbbell ~15': [{ base: 15, step: 1 }, ['plateau', 'holding']],
  '-2%/wk, light dumbbell': [{ base: 15, step: 0.5, rate: -2 }, ['slipping']],
  '-1.5%/wk, 1x a week, missed wk': [{ rate: -1.5, every: [7, 7], weeks: 10, gap: [49, 14] }, ['slipping']],
  'flat, deload last week': [{ deload: [W - 7, W + 1] }, ['plateau', 'holding']],
  'flat, 3-week break, back': [{ weeks: 10, gap: [42, 21], shape: (t, b) => t >= 63 && t < 70 ? b * 0.94 : b }, ['plateau', 'holding', 'returning']],
  '+0.5%/wk': [{ rate: 0.5 }, ['improving', 'holding']],
  '+1%/wk': [{ rate: 1 }, ['improving']],
  '+1%/wk, deload mid': [{ rate: 1, deload: [25, 32] }, ['improving']],
  '+1%/wk, 1x a week': [{ rate: 1, every: [6, 8], weeks: 10 }, ['improving']],
  '+2%/wk': [{ rate: 2 }, ['improving']],
  '-1%/wk': [{ rate: -1 }, ['slipping']],
  '-2%/wk': [{ rate: -2 }, ['slipping']],
  'grew, then stalled 5 wks': [{ weeks: 11, shape: (t, b) => b * Math.pow(1.015, Math.min(t, 42) / 7) }, ['plateau', 'holding']],
  'grew, then dropped 10%': [{ weeks: 10, shape: (t, b) => b * (t < 49 ? Math.pow(1.01, t / 7) : 0.97) }, ['slipping']],
};
console.log('case'.padEnd(28), 'right', 'slip', ' detail');
for (const [name, [cfg, want]] of Object.entries(cases)) {
  const r = rate(cfg, want);
  console.log(name.padEnd(28), (r.ok + '%').padStart(5), (r.slip + '%').padStart(4), ' ' + JSON.stringify(r.all));
}

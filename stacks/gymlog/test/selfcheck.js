// Self-check for the merge rule and the sync server. Run: node test/selfcheck.js
const assert = require('assert'), { spawn } = require('child_process'), fs = require('fs'), os = require('os'), path = require('path');
const M = require('../web/merge.js');

const doc = (id, u, extra) => Object.assign({ id, u, items: [] }, extra);
// merge rule
assert.ok(M.newer(doc('2026-12-21', 2), doc('2026-12-21', 1)), 'later edit wins');
assert.ok(!M.newer(doc('2026-12-21', 1), doc('2026-12-21', 2)), 'older edit loses');
assert.ok(!M.newer(doc('2026-12-21', 2), doc('2026-12-21', 2)), 'tie keeps what is there');
assert.ok(M.newer(doc('2026-12-21', 1), null), 'new day is taken');
assert.ok(!M.newer({ id: '../etc', u: 9, items: [] }, null), 'bad id rejected');
assert.ok(!M.newer({ id: '2026-12-21', u: 9 }, null), 'doc without items rejected');
assert.ok(M.newer({ id: '2026-12-21', u: 9, del: true }, doc('2026-12-21', 1)), 'newer delete wins');
const local = { '2026-12-20': doc('2026-12-20', 5), '2026-12-21': doc('2026-12-21', 1) };
const r = M.mergeRemote(local, [doc('2026-12-20', 3), doc('2026-12-21', 4), doc('2026-12-22', 1), { junk: 1 }]);
assert.deepStrictEqual(r, { taken: ['2026-12-21', '2026-12-22'], localNewer: ['2026-12-20'] });
assert.strictEqual(local['2026-12-20'].u, 5);
assert.strictEqual(local['2026-12-21'].u, 4);

// trend: fixed series, so CI catches a threshold change that flips an obvious case
const T = require('../web/trend.js');
const wig = [0, 1.5, -1, 0.5, -1.5, 1, -0.5, 0.8, -0.8, 0.3, -1.2, 1.1, -0.3, 0.6, -0.9, 0.4, -0.6, 1.3];   // a fixed ±1.5% wiggle
const mk = (n, f, gap = 3.5) => Array.from({ length: n }, (_, i) => ({ t: Math.round(i * gap), v: f(i * gap) * (1 + wig[i % wig.length] / 100) }));
const st = p => T.classify(p, p[p.length - 1].t).state;
assert.strictEqual(st(mk(17, t => 100 * Math.pow(1.02, t / 7))), 'improving', '+2%/week is improving');
assert.ok(['holding', 'plateau'].includes(st(mk(17, () => 100))), 'flat is holding or plateau');
assert.strictEqual(st(mk(17, t => 100 * Math.pow(0.975, t / 7))), 'slipping', '-2.5%/week is slipping');
const bad = mk(16, () => 100); bad.push({ t: 56, v: 85 });
assert.ok(!['slipping'].includes(st(bad)), 'one bad session is not a slide');
assert.strictEqual(st(mk(4, () => 100)), 'early', 'four sessions are too few');
const old = mk(17, () => 100); assert.strictEqual(T.classify(old, old[old.length - 1].t + 30).state, 'paused', 'a month off pauses it');
assert.strictEqual(st(mk(22, t => 100 * Math.pow(1.02, Math.min(t, 35) / 7))), 'plateau', 'grew, then flat for 6 weeks');
const brk = mk(12, () => 100).concat([60, 63, 66, 70].map((t, i) => ({ t, v: [90, 89, 91, 88][i] })));
assert.strictEqual(st(brk), 'returning', 'a dip right after a 3-week break is returning');
assert.ok(Math.abs(T.sen([{ t: 0, y: 0 }, { t: 1, y: 1 }, { t: 2, y: 2 }, { t: 3, y: 50 }, { t: 4, y: 4 }]) - 1) < 1e-9, 'one outlier barely moves the slope');
const bw = mk(17, t => 10 + t / 14).map(x => ({ t: x.t, v: Math.round(x.v) }));
assert.strictEqual(T.classify(bw, bw[bw.length - 1].t, { reps: true }).state, 'improving', 'bodyweight reps climbing one every two weeks');
const db = [13, 13.7, 14, 15, 15, 15.4, 16.4, 16, 15.4, 14.7, 13.7, 12.6].map((v, i) => ({ t: [0, 5, 12, 19, 26, 37, 45, 52, 65, 71, 78, 92][i], v }));
assert.strictEqual(st(db), 'slipping', 'a 12 kg curl sliding 23% over 6 weeks, with one missed week');

// heart rate around sets: a made-up workout, one reading per 10 s, rising to a peak 10 s after each set and falling 30 bpm in the next minute
const G = require('../web/heart.js'), parse = require('../server/heart.js').parse;
const S0 = Date.UTC(2026, 11, 21, 23, 40), min = 6e4;   // runs past midnight UTC
const taps = [5, 8, 11, 20].map((m, i) => ({ at: S0 + m * min, ii: i < 3 ? 0 : 1, si: i % 3 }));
const bpmAt = (t, ts) => { let v = 100; for (const z of ts) { const d = (t - z.at - 10e3) / 1000; if (d > -50 && d <= 0) v = Math.max(v, 150 + d); else if (d > 0 && d < 100) v = Math.max(v, 150 - d / 2); } return Math.round(v); };
const watch = (ts, o) => Object.assign({ id: 'w', type: 'Traditional Strength Training', s: S0, e: S0 + 30 * min, kcal: 200, avg: 110, max: 150, hr: Array.from({ length: 192 }, (_, i) => bpmAt(S0 + (i + 0.5) * 10e3, ts)) }, o);
let a = G.analyse([watch(taps)], taps);
assert.ok(a.sets.every(x => x.peak >= 145 && x.peak <= 150), 'each set gets its own peak');
assert.ok(a.sets.every(x => x.drop >= 25 && x.drop <= 33), 'about 30 down a minute later');
assert.strictEqual(a.pace, 3 * min, 'set to set, same exercise only');
const quick = [taps[0], { at: taps[0].at + 80e3, ii: 0, si: 1 }];
assert.strictEqual(G.analyse([watch(quick)], quick).sets[0].drop, null, 'no drop when the next set is already under way');
const once = [0, 2, 4].map((s, i) => ({ at: S0 + 9 * min + s * 1000, ii: 0, si: i }));
assert.ok(G.analyse([watch(once)], once).sets.every(x => x.together && x.peak == null), 'sets ticked in one go get no heart rate');
const close = [taps[0], { at: taps[0].at + 25e3, ii: 0, si: 1 }];
assert.ok(G.analyse([watch(close)], close).sets[1].peakT >= taps[0].at, 'sets 25 s apart still look around their own tap');
const holes = watch(taps); holes.hr.fill(0, 42, 60);
a = G.analyse([holes], taps);
assert.strictEqual(a.sets[1].peak, null, 'no reading, no number'); assert.strictEqual(G.lines(a.pts).length, 2, 'and the line breaks');
const run = watch([], { id: 'r', type: 'Running', s: S0 - 90 * min, e: S0 - 50 * min });
assert.deepStrictEqual(G.match([run, watch(taps)], taps, () => true).map(w => w.id), ['w'], 'a run the same day is left out');
assert.deepStrictEqual(G.match([run, watch([])], [], () => true).map(w => w.id), ['w'], 'also when no set has a time');
assert.strictEqual(G.match([watch([])], [], t => t === S0 + 30 * min).length, 1, 'past midnight, it belongs to the day it ended too');
assert.strictEqual(G.analyse([], taps), null);

// what each sender posts
const iso = t => new Date(t).toISOString(), at8 = t => iso(t + 480 * min).slice(0, 19).replace('T', ' ') + ' +0800';
let q = parse({ data: { workouts: [{ id: 'h', name: 'Traditional Strength Training', start: at8(S0), end: at8(S0 + 30 * min), activeEnergyBurned: { qty: 836.8, units: 'kJ' }, heartRateData: [{ date: at8(S0), Min: 90, Avg: 95.4, Max: 99 }] }] } });
assert.strictEqual(q.workouts[0].s, S0, 'an offset is honoured'); assert.strictEqual(q.workouts[0].kcal, 200, 'kJ to kcal'); assert.deepStrictEqual(q.readings, [[S0 / 1000, 95]]);
q = parse({ dates: iso(S0) + '\n' + iso(S0 + 5000), values: '101\n102.6' }); assert.deepStrictEqual(q.readings.map(x => x[1]), [101, 103], 'Shortcuts text');
q = parse({ metrics: [{ name: 'heart_rate', data: [{ date: '2026-12-21 18:00:00', qty: 90 }, { date: iso(S0), qty: 900 }, null] }, { name: 'step_count', data: [{ date: iso(S0), qty: 90 }] }] });
assert.deepStrictEqual([q.readings.length, q.skipped], [0, 3], 'no offset, impossible values and junk are skipped; other metrics are ignored');
for (const junk of [null, [], 'x', 5, { data: null }, { workouts: [null, 3] }, { metrics: [null] }, { dates: 'a', values: 'b\nc' }]) assert.strictEqual(parse(junk).readings.length, 0);

// server
(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gymlog-'));
  const port = 18000 + Math.floor(Math.random() * 1000);
  const srv = spawn(process.execPath, [path.join(__dirname, '..', 'server', 'server.js')],
    { env: Object.assign({}, process.env, { PORT: port, DATA_DIR: dir, GYMLOG_TOKEN: 'k' }), stdio: 'pipe' });
  try {
    await new Promise((ok, bad) => { srv.stdout.once('data', ok); srv.once('exit', bad); });
    const base = `http://127.0.0.1:${port}`, H = { Authorization: 'Bearer k', 'Content-Type': 'application/json' };
    const post = docs => fetch(base + '/api/sessions', { method: 'POST', headers: H, body: JSON.stringify({ docs }) }).then(r => r.json());
    const get = since => fetch(base + '/api/sessions?since=' + since, { headers: H }).then(r => r.json());

    assert.strictEqual((await fetch(base + '/api/sessions')).status, 401, 'key required');
    assert.strictEqual((await fetch(base + '/')).status, 200, 'app served');
    assert.strictEqual((await fetch(base + '/sw.js')).headers.get('content-type'), 'text/javascript; charset=utf-8');
    assert.strictEqual((await fetch(base + '/..%2fserver%2fserver.js')).status, 404, 'no path escape');
    assert.strictEqual((await fetch(base + '/%E0%A4%A')).status, 400, 'bad escape does not crash the server');
    assert.match(await (await fetch(base + '/sw.js')).text(), /const CACHE = 'gymlog-[0-9a-f]{12}';/, 'cache name follows the files');
    assert.match((await fetch(base + '/')).headers.get('content-security-policy'), /default-src 'self'/);

    let p = await post([doc('2026-12-21', 10), { id: 'x/../y', u: 1, items: [] }]);
    assert.deepStrictEqual(p.results.map(x => x.kept), ['yours', 'rejected']);
    p = await post([doc('2026-12-21', 5)]);
    assert.strictEqual(p.results[0].kept, 'server', 'older phone copy loses');
    assert.strictEqual(p.results[0].doc.u, 10, 'and gets the newer copy back');
    const first = await get(0);
    assert.strictEqual(first.docs.length, 1);
    await new Promise(r => setTimeout(r, 5));
    assert.strictEqual((await get(first.now + 1)).docs.length, 0, 'since= skips what you already have');
    await post([doc('2026-12-21', 11)]);
    assert.strictEqual((await get(first.now)).docs[0].u, 11, 'since= returns later changes');
    assert.ok(fs.existsSync(path.join(dir, 'sessions', '2026-12-21.json')));

    // heart rate: its own write-only key, pages in any order, safe to send twice
    const mine = await (await fetch(base + '/api/heart', { headers: H })).json(), K = Object.assign({}, H, { Authorization: 'Bearer ' + mine.key });
    const send = (body, h = K) => fetch(base + '/api/heart', { method: 'POST', headers: h, body: JSON.stringify(body) });
    const workouts = async () => (await (await fetch(base + '/api/heart', { headers: H })).json()).workouts;
    assert.ok(mine.key.length === 40 && mine.workouts.length === 0);
    assert.strictEqual((await fetch(base + '/api/heart')).status, 401);
    for (const u of ['/api/heart', '/api/sessions']) assert.strictEqual((await fetch(base + u, { headers: K })).status, 401, 'the sending key cannot read ' + u);
    assert.strictEqual((await fetch(base + '/api/sessions', { method: 'POST', headers: K, body: '{"docs":[]}' })).status, 401, 'nor write the log');
    assert.strictEqual((await send({ workouts: [] }, { 'Content-Type': 'application/json' })).status, 401);
    const mid = Math.floor(Date.now() / 864e5) * 864e5 - 2 * 864e5, t0 = mid - 10 * min;   // across midnight UTC
    const page = { metrics: [{ name: 'heart_rate', data: Array.from({ length: 240 }, (_, i) => ({ date: iso(t0 + i * 5e3), qty: 100 + i % 7 })) }] };
    const wo = { workouts: [{ id: 'A', type: 'Traditional Strength Training', start: iso(t0), end: iso(t0 + 20 * min), activeKcal: 150 }] };
    for (const b of [page, wo, page, wo]) assert.strictEqual((await send(b)).status, 200);
    let ws = await workouts();
    assert.strictEqual(ws.length, 1, 'sending twice adds nothing');
    assert.ok(ws[0].hr.length === 120 && ws[0].hr.every(v => v >= 100 && v <= 106), 'whole line, over midnight');
    assert.deepStrictEqual([ws[0].max, ws[0].kcal], [106, 150]);
    const v = (await (await fetch(base + '/api/heart', { headers: H })).json()).v;
    assert.strictEqual((await (await fetch(base + '/api/heart?v=' + v, { headers: H })).json()).workouts, undefined, 'unchanged data is not sent again');
    assert.strictEqual((await send({ metrics: [{ name: 'heart_rate', data: [{ date: '21 Dec', qty: 90 }] }] })).status, 422, 'nothing usable is an error the sender shows');
    assert.strictEqual((await send({ test: true, workouts: [], metrics: [] })).status, 200, "the app's Send test");
    // no workout record: the day's own set times stand in for it, until the real one arrives
    assert.strictEqual((await send({ deleted: [{ type: 'workouts', id: 'A' }] })).status, 200);
    assert.strictEqual((await workouts()).length, 0);
    await post([{ id: iso(t0).slice(0, 10), u: 20, items: [{ n: 'Squat', sets: [7, 10, 13].map(m => ({ w: '80', r: '5', done: true, at: t0 + m * min })) }] }]);
    ws = await workouts(); assert.deepStrictEqual([ws.length, ws[0].type], [1, '']);
    await post([{ id: iso(t0).slice(0, 10), u: 21, items: [{ n: 'Squat', skip: true, sets: [7, 10, 13].map(m => ({ w: '80', r: '5', done: true, at: t0 + m * min })) }] }]);
    assert.strictEqual((await workouts()).length, 0, 'sets of a skipped exercise do not count');
    await send(wo); ws = await workouts(); assert.deepStrictEqual(ws.map(x => x.id), ['A']);
    console.log('selfcheck ok');
  } finally { srv.kill(); }
})().catch(e => { console.error(e); process.exit(1); });

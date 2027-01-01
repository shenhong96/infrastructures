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
    console.log('selfcheck ok');
  } finally { srv.kill(); }
})().catch(e => { console.error(e); process.exit(1); });

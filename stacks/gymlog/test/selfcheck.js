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

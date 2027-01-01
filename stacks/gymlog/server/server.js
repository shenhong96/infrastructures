// Gym logbook: serves the app and keeps one JSON file per day. Node 20+, no dependencies.
// Env: PORT (8080), DATA_DIR (../data), GYMLOG_TOKEN (optional sync key).
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const { valid, newer } = require('../web/merge.js');
const makeHeart = require('./heart.js');

const PORT = +process.env.PORT || 8080;
const ROOT = path.resolve(process.env.DATA_DIR || path.join(__dirname, '..', 'data'));
const DATA = path.join(ROOT, 'sessions');
const WEB = path.join(__dirname, '..', 'web');
const TOKEN = process.env.GYMLOG_TOKEN || '';
const MAX_BODY = 4 << 20, MAX_HEART = 16 << 20;   // a first Apple Health export can be large
// The phone app that sends heart rate gets its own key, which can add readings but not read or change anything.
const SEND_KEY = TOKEN && crypto.createHmac('sha256', TOKEN).update('gymlog heart rate').digest('hex').slice(0, 40);
fs.mkdirSync(DATA, { recursive: true });

// ponytail: hashed once at start, since a change to web/ restarts the container.
const VERSION = (() => {
  const h = crypto.createHash('sha256');
  for (const f of fs.readdirSync(WEB, { recursive: true }).sort()) {
    const p = path.join(WEB, f);
    if (fs.statSync(p).isFile()) h.update(f).update(fs.readFileSync(p));
  }
  return h.digest('hex').slice(0, 12);
})();

const file = id => path.join(DATA, id + '.json');
function read(id) { try { return JSON.parse(fs.readFileSync(file(id), 'utf8')); } catch (e) { return null; } }
function save(f, value) { // write then rename, so a crash never leaves half a file
  const tmp = f + '.' + crypto.randomBytes(4).toString('hex') + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(value));
  fs.renameSync(tmp, f);
}
const all = () => fs.readdirSync(DATA).filter(f => /^\d{4}-\d{2}-\d{2}\.json$/.test(f)).map(f => read(f.slice(0, -5))).filter(Boolean);
const heart = makeHeart({ dir: path.join(ROOT, 'heart'), sessions: all, save });
// `_t` is the server's receive time, for ?since= pulls. Sync fs calls, so requests never interleave.
function put(doc) {
  const cur = read(doc.id);
  if (!newer(doc, cur)) return { id: doc.id, kept: 'server', doc: cur };
  save(file(doc.id), Object.assign({}, doc, { _t: Date.now() }));
  heart.stale();
  return { id: doc.id, kept: 'yours' };
}

const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.png': 'image/png', '.webmanifest': 'application/manifest+json', '.json': 'application/json' };
const HEADERS = {
  'Cache-Control': 'no-cache',
  'X-Content-Type-Options': 'nosniff',
  'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
};
const send = (res, code, body, type = 'application/json') => {
  res.writeHead(code, Object.assign({ 'Content-Type': type }, HEADERS));
  res.end(typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body));
};
const authed = (req, key = TOKEN) => {
  if (!key) return true;
  const a = Buffer.from(req.headers.authorization || ''), b = Buffer.from('Bearer ' + key);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
};
function readJson(req, res, max, done) {
  let size = 0; const chunks = [];
  req.on('data', c => { if (res.writableEnded) return; size += c.length; if (size > max) { send(res, 413, { error: 'too large' }); req.destroy(); } else chunks.push(c); });
  req.on('end', () => {
    if (res.writableEnded) return;
    let body;
    try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch (e) { return send(res, 400, { error: 'bad json' }); }
    try { done(body); } catch (e) { console.error(e); send(res, 500, { error: 'could not save' }); }
  });
}

function api(req, res, url) {
  if (!authed(req)) return send(res, 401, { error: 'sync key needed' });
  if (req.method === 'GET') {
    const now = Date.now(), since = +url.searchParams.get('since') || 0;
    // >=: an edit stored in the same millisecond as the last pull must not be skipped.
    return send(res, 200, { now, docs: all().filter(d => (d._t || 0) >= since) });
  }
  if (req.method !== 'POST') return send(res, 405, { error: 'method' });
  readJson(req, res, MAX_BODY, body => {
    const docs = Array.isArray(body && body.docs) ? body.docs : [];
    send(res, 200, { now: Date.now(), results: docs.map(d => valid(d) ? put(d) : { id: d && d.id, kept: 'rejected' }) });
  });
}

function heartApi(req, res, url) {
  if (req.method === 'POST') {
    if (!authed(req, SEND_KEY)) return send(res, 401, { error: 'heart rate key needed' });
    return readJson(req, res, MAX_HEART, body => {
      const r = heart.ingest(body);
      // Nothing usable in it: fail, so the sending app shows it instead of reporting success.
      send(res, r.skipped && !r.readings && !r.workouts && !r.deleted ? 422 : 200, r);
    });
  }
  if (!authed(req)) return send(res, 401, { error: 'sync key needed' });
  if (req.method !== 'GET') return send(res, 405, { error: 'method' });
  const { v, workouts } = heart.all();
  send(res, 200, Object.assign({ v, key: SEND_KEY }, v === url.searchParams.get('v') ? {} : { workouts }));
}

function serveFile(req, res, url) {
  if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, { error: 'method' });
  let rel;
  try { rel = url.pathname === '/' ? 'index.html' : decodeURIComponent(url.pathname).replace(/^\/+/, ''); }
  catch (e) { return send(res, 400, 'bad path', 'text/plain'); }
  const p = path.join(WEB, rel);
  if (!p.startsWith(WEB + path.sep)) return send(res, 404, 'not found', 'text/plain');
  fs.readFile(p, (err, buf) => {
    if (err) return send(res, 404, 'not found', 'text/plain');
    if (rel === 'sw.js') buf = buf.toString('utf8').replace("const CACHE = 'gymlog-dev'", `const CACHE = 'gymlog-${VERSION}'`);
    send(res, 200, buf, TYPES[path.extname(p)] || 'application/octet-stream');
  });
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://x');
  if (url.pathname === '/api/health') return send(res, 200, { ok: true });
  if (url.pathname === '/api/sessions') return api(req, res, url);
  if (url.pathname === '/api/heart') return heartApi(req, res, url);
  serveFile(req, res, url);
});
server.listen(PORT, () => console.log(`gym logbook ${VERSION} on :${PORT}, data in ${DATA}${TOKEN ? ', sync key required' : ''}`));

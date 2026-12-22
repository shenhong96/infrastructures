"""logdoor: Hermes' read-only door to the systemd journal in Loki, with secrets scrubbed.

GET /logs/v1/units?host=H[&since=6h]                   units that logged on H, with line counts
GET /logs/v1/lines?host=H&unit=U[&since=6h][&limit=200][&level=err]

Hermes never sends LogQL: a free-text line filter is a yes/no oracle over hidden text, so the door
builds the query from checked values only. Every line passes four layers before it leaves:
known secret shapes (the same as Alloy's loki.process "scrub", in case a line predates it),
URL cleanup, diag's entropy mask, then a tripwire that drops the whole line. Not a guarantee:
the bar is diag's (owner, 2026-12-22), tested with canaries in tests/test_logdoor.py.
Journal only to start (the most useful source: failed units, sanoid, SnapRAID, PVE daemons).
ponytail: containers are the next source, add job="integrations/docker" when wanted.
Stdlib only. Holds no credentials (Loki needs none inside the stack).
"""
import json
import math
import os
import re
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOKI = os.environ.get('LOKI_URL', 'http://loki:3100')
MAX_RESPONSE = 262144
MAX_SINCE = 24 * 3600
MAX_LIMIT = 500
NAME = re.compile(r'[A-Za-z0-9@._:-]{1,128}')  # no quote, backslash or brace: nothing can escape the selector
LEVELS = ('emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug')
SINCE = re.compile(r'(\d{1,5})([smhd])')
UNITS = {'s': 1, 'm': 60, 'h': 3600, 'd': 86400}

R = '[REDACTED]'
SHAPES = [re.compile(p) for p in (
    r'(?i)\b(?:bearer|basic)\s+([A-Za-z0-9._~+/=-]{8,})',
    r'''(?i)(?:pass(?:word|wd|phrase|key)?|pwd|secret|token|api[_-]?key|auth(?:orization)?|credentials?|cookie|session[_-]?id)["']?\s*[:=]\s*["']?([^\s"'&,;}]+)''',
    r'://[^/\s:@]+:([^/\s@]+)@',
    r'''(?i)[?&][a-z_]*(?:key|token|sig|signature|secret|pass)[a-z_]*=([^&\s"']+)''',
)]
URL = re.compile(r'''\b([a-z][a-z0-9+.-]*://)([^/\s?#"'<>]+)([^\s"'<>]*)''', re.I)
TOKEN = re.compile(r'[A-Za-z0-9+=]{16,}')  # diag's TOKEN_RE
HASH = re.compile(r'[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64}')  # git and image digests
TRIPWIRES = [(name, re.compile(p)) for name, p in (
    ('github', r'gh[pousr]_[A-Za-z0-9]{36}|github_pat_\w{22,}'),
    ('telegram', r'\b\d{8,10}:[A-Za-z0-9_-]{35}\b'),
    ('jwt', r'eyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}'),
    ('private-key', r'-----BEGIN [A-Z ]*PRIVATE KEY-----'),
    ('aws', r'AKIA[0-9A-Z]{16}'),
    ('slack', r'xox[baprs]-[A-Za-z0-9-]{10,}'),
    ('hex-key', r'\b[a-f0-9]{32}\b'),
)]


def looks_random(token):
    """diag's shape check: 16+ chars with letters and digits and >= 3.3 bits/char. Hashes exempt.
    ponytail: heuristic; a long random-looking file or image name is masked too."""
    if HASH.fullmatch(token) or not (re.search(r'[0-9]', token) and re.search(r'[A-Za-z]', token)):
        return False
    counts = [token.count(c) for c in set(token)]
    return -sum(n / len(token) * math.log2(n / len(token)) for n in counts) >= 3.3


def scrub(line, counts):
    """The line with secrets masked, or None when a tripwire fires on the raw or the masked line
    (the whole line is dropped: a known token shape means the line is not worth the risk)."""
    if any(regex.search(line) for _, regex in TRIPWIRES):
        counts['tripwire'] += 1
        return None
    for shape in SHAPES:
        def mask(m):
            counts['shape'] += 1
            return m.group(0)[:m.start(1) - m.start(0)] + R + m.group(0)[m.end(1) - m.start(0):]
        line = shape.sub(mask, line)

    def url(m):
        host = m.group(2).rsplit('@', 1)[-1]
        if m.group(3) in ('', '/') and '@' not in m.group(2):
            return m.group(0)
        counts['url'] += 1
        return m.group(1) + host + '/[path removed]'
    line = URL.sub(url, line)

    def entropy(m):
        if not looks_random(m.group(0)):
            return m.group(0)
        counts['entropy'] += 1
        return '[REDACTED:entropy]'
    line = TOKEN.sub(entropy, line)

    for name, regex in TRIPWIRES:
        if regex.search(line):
            counts['tripwire'] += 1
            return None
    return line


class BadRequest(ValueError):
    pass


def name(params, key, required=True):
    value = params.get(key, [''])[0]
    if not value and not required:
        return None
    if not NAME.fullmatch(value):
        raise BadRequest(f'{key}: 1-128 of [A-Za-z0-9@._:-]')
    return value


def since(params):
    m = SINCE.fullmatch(params.get('since', ['6h'])[0])
    seconds = m and int(m.group(1)) * UNITS[m.group(2)]
    if not seconds or seconds > MAX_SINCE:
        raise BadRequest('since: like 30m, 6h or 1d, at most 24h')
    return seconds


def loki(path, query):
    with urllib.request.urlopen(LOKI + path + '?' + urllib.parse.urlencode(query), timeout=20) as r:
        return json.load(r)


def units(params):
    host, window = name(params, 'host'), since(params)
    data = loki('/loki/api/v1/query', {
        'query': f'sum by (unit) (count_over_time({{job="integrations/journal",host="{host}",unit=~".+"}}[{window}s]))',
        'time': str(time.time())})
    rows = {r['metric'].get('unit', ''): int(float(r['value'][1])) for r in data['data']['result']}
    return {'host': host, 'since_seconds': window, 'units': dict(sorted(rows.items()))}


def lines(params):
    host, unit, window = name(params, 'host'), name(params, 'unit'), since(params)
    level = params.get('level', [''])[0]
    if level and level not in LEVELS:
        raise BadRequest('level: one of ' + ', '.join(LEVELS))
    try:
        limit = int(params.get('limit', ['200'])[0])
    except ValueError:
        raise BadRequest('limit: a number') from None
    if not 1 <= limit <= MAX_LIMIT:
        raise BadRequest(f'limit: 1-{MAX_LIMIT}')
    selector = f'job="integrations/journal",host="{host}",unit="{unit}"' + (f',level="{level}"' if level else '')
    now = time.time()
    data = loki('/loki/api/v1/query_range', {
        'query': '{' + selector + '}', 'start': str(int((now - window) * 1e9)), 'end': str(int(now * 1e9)),
        'limit': str(limit), 'direction': 'backward'})
    counts = {'shape': 0, 'url': 0, 'entropy': 0, 'tripwire': 0}
    out = []
    for stream in data['data']['result']:
        lvl = stream['stream'].get('level', '')
        for ts, text in stream['values']:
            clean = scrub(text, counts)
            if clean is not None:
                out.append({'ts': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(int(ts) / 1e9)), 'level': lvl, 'line': clean})
    out.sort(key=lambda r: r['ts'])
    return {'host': host, 'unit': unit, 'redacted': counts, 'untrusted_data': out}


ROUTES = {'/logs/v1/units': units, '/logs/v1/lines': lines}


def render(body):
    """JSON under the reply cap: oldest lines go first, so the newest (the failure) survive."""
    data = json.dumps(body).encode()
    rows = body.get('untrusted_data')
    while len(data) > MAX_RESPONSE and rows:
        del rows[:max(1, len(rows) // 10)]
        body['truncated'] = True
        data = json.dumps(body).encode()
    return data


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # paths and queries are never logged
        pass

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        route = ROUTES.get(url.path.rstrip('/'))
        if url.path == '/healthz':
            status, body = 200, {'ok': True}
        elif route is None:
            status, body = 404, {'error': 'routes: ' + ', '.join(ROUTES)}
        else:
            try:
                status, body = 200, route(urllib.parse.parse_qs(url.query))
            except BadRequest as e:
                status, body = 400, {'error': str(e)}
            except Exception:
                status, body = 502, {'error': 'loki unavailable'}
        data = render(body)
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == '__main__':
    ThreadingHTTPServer(('0.0.0.0', 3110), Handler).serve_forever()

"""Scrubbed read-only door to Loki. Never accept LogQL or search text: a filter is a yes/no oracle over hidden text."""
import ipaddress
import json
import math
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOKI = os.environ.get('LOKI_URL', 'http://loki:3100')
LOKI_ORACLE = os.environ.get('LOKI_ORACLE_URL', 'http://192.168.9.162:3101')
MAX_RESPONSE = 262144
MAX_UPSTREAM = 16 * 1024 * 1024
MAX_LINE = 4096  # longer lines are cut before any regex runs
MAX_INFLIGHT = 4
MAX_SINCE = 24 * 3600
MAX_LIMIT = 500
NAME = re.compile(r'[A-Za-z0-9@._:-]{1,128}')  # no quote, backslash or brace: nothing can escape the selector
LEVELS = ('emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug')
APP_LEVELS = {
    'err': r'(?i)\b(?:level|lvl|severity)"?\s*[=:]\s*"?(?:emerg|alert|crit|critical|fatal|panic|err|error)\b',
    'warning': r'(?i)\b(?:level|lvl|severity)"?\s*[=:]\s*"?(?:emerg|alert|crit|critical|fatal|panic|err|error|warn|warning)\b',
}
JOURNAL_ERR = 'emerg|alert|crit|err'
CONTAINER_LEVELS = {'err': 'error|fatal|critical', 'warning': 'error|fatal|critical|warn'}
# Security: default deny. Add a container only after reading its lines (no identities, paths, DNS or secrets).
CONTAINERS = {host: frozenset(names.split()) for host, names in (
    ('apps', 'monitoring-alloy-1 speedtest aio-influxdb-1 gotify uptime-kuma traefik-traefik-1 traefik-certs-1 '
             'immich_redis immich_machine_learning komodo-core'),
    ('monitoring', 'prometheus alertmanager blackbox grafana scrutiny-influxdb pve-exporter'),
    ('vpn', 'monitoring-alloy-1 sonarr radarr prowlarr bazarr sabnzbd qui jackett flaresolverr'),
    ('proxy', 'monitoring-alloy-1 caddy'),
    ('gitlab', 'monitoring-alloy-1 gitlab-runner'),
    ('fileserver', 'monitoring-alloy-1'),
    ('media', 'monitoring-alloy-1'),
    ('nextcloud', 'monitoring-alloy-1'),
)}
MAX_SCAN = 5000  # Loki's default per-query cap
LINES_BUDGET = MAX_RESPONSE - 16384  # headroom so render() never cuts a lines reply
SINCE = re.compile(r'(\d{1,5})([smhd])')
UNITS = {'s': 1, 'm': 60, 'h': 3600, 'd': 86400}

R = '[REDACTED]'
ANSI = re.compile(r'\x1b\[[0-9;?]*[ -/]*[@-~]')  # colour codes split key=value shapes
KEYS = (r'pass(?:word|wd|phrase|key)?|pwd|secret|client[_-]?secret|token|api[_-]?key|access[_-]?key|'
        r'private[_-]?key|signing[_-]?key|(?:rss|auth)[_-]?key|jwt|csrf|auth(?:orization)?|credentials?|session[_-]?id')
VALUE = r'''("[^"]*"|'[^']*'|\S+)'''
# The closing quote is optional: MAX_LINE may have cut it off.
STRING = r'''"(?:[^"\\]|\\.)*"?|'(?:[^'\\]|\\.)*'?'''
SHAPES = [re.compile(p) for p in (
    r'''(?i)\b(?:proxy-)?(?:authorization|cookie|set-cookie)["']?\s*[:=]\s*(.+)$''',
    r'''(?i)\b(?:bearer|basic|token|digest|negotiate|pveapitoken)[\s=+]+["']?([A-Za-z0-9._~+/=!@:-]{8,})''',
    r'''(?i)(?:''' + KEYS + r''')["']?\s*[:=]\s*"([^"]*)"''',
    r"(?i)(?:" + KEYS + r")[\"']?\s*[:=]\s*'([^']*)'",
    r'''(?i)(?:''' + KEYS + r''')["']?\s*[:=]\s*([^\s"'&,;}]+)''',
    r'(?i)--(?:' + KEYS + r')(?:[\s=]+)' + VALUE,
    r'(?i)\b(?:temporary|initial|default|generated|admin(?:istrator)?)\s+(?:password|passwd)\b[^:\n]{0,60}:\s*' + VALUE,
    r'(?i)\b(?:password|passwd)\b[^:\n]{0,60}\bfor this session:\s*' + VALUE,
    r'(?i)\b(?:password|passwd)\s+is\b\s*(?::\s*)?' + VALUE,
    r'://[^/\s:@]+:([^/\s@]+)@',
    r'''(?i)[?&][a-z0-9_-]*(?:key|token|sig|signature|secret|pass)[a-z0-9_-]*=([^&\s"']+)''',
    r'''(?i)(?:''' + KEYS + r''')\\+["']\s*[:=]\s*\\+["']((?:[^\\"]|\\+[^\\"])+)''',
    # uptime-kuma: WireGuard monitor names are people.
    r"""Monitor #\d+ 'WG - (.*?)'(?=[:\s]|$)""",
    # prowlarr: search terms are private.
    r'for Term: \[([^\]].*?)\](?=, Offset| for Season| \| ID\(s\))',
    # flaresolverr: a request's cookies and form data.
    r'''["'](?:cookies|postData)["']\s*:\s*(\[(?:[^\]"']|''' + STRING + r''')*\]?|''' + STRING + r''')''',
)]
# Trace and span ids are 16 or 32 hex: the hex-key tripwire would drop every traced line.
TRACE_ID = re.compile(r'(?i)\b((?:trace|span)_?id=)[0-9a-f]{16,32}\b')
URL = re.compile(r'''\b([a-z][a-z0-9+.-]*://)([^/\s?#"'<>]+)([^\s"'<>]*)''', re.I)
# The path stops before =/ or '/ (a later match starts there), so hostile lines stay linear.
QUERY = re.compile(r'''((?:^|[\s"'=])/(?:[^\s"'=?]|['=](?!/))*)\?(?!\[query removed\])[^\s"']+''')
# Keep domains and systemd units (user@1000.service); the lookbehind keeps long runs linear.
EMAIL = re.compile(r'(?<![\w.%+-])[\w.%+-]+(?=@(?![\w.\\-]*\.(?:service|timer|socket|scope|mount|slice|target|'
                   r'path|device|swap|automount)(?!\.?[\w-]))[A-Za-z0-9.-]+\.[A-Za-z]{2,})')
TOKEN = re.compile(r'[A-Za-z0-9+=/_-]{20,}')
# Hex is exempt only after a digest or commit marker: a bare 40/64-hex string may be a key.
HASH_CONTEXT = re.compile(r'(?i)(?:sha(?:1|256|512)?[:=]|digest[:= ]|commit |@)$')
TRIPWIRES = [(name, re.compile(p)) for name, p in (
    ('github', r'gh[pousr]_[A-Za-z0-9]{36}|github_pat_\w{22,}'),
    ('telegram', r'\b\d{8,10}:[A-Za-z0-9_-]{35}\b'),
    ('jwt', r'eyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}'),
    ('private-key', r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----'),
    ('pem-body', r'^\s*[A-Za-z0-9+/]{32,}={0,2}\s*$'),
    ('aws', r'(?:AKIA|ASIA)[0-9A-Z]{16}'),
    ('age', r'AGE-SECRET-KEY-1[A-Z0-9]{58}'),
    ('slack', r'xox[baprs]-[A-Za-z0-9-]{10,}'),
    ('hex-key', r'(?i)\b[a-f0-9]{32}\b'),
)]


def looks_random(token, before=''):
    """ponytail: heuristic; a long random-looking file or image name is masked too."""
    if re.fullmatch(r'[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64}', token) and HASH_CONTEXT.search(before):
        return False
    if re.search(r'\d{4}-\d{2}-\d{2}', token):  # snapshot and file names carry dates; keys don't
        return False
    value = re.sub(r'^[A-Za-z_]+=', '', token)  # delays=0.1/0/30/0: the letters are only the key
    if not (re.search(r'[0-9]', value) and re.search(r'[A-Za-z]', value)):
        return False
    counts = [token.count(c) for c in set(token)]
    return -sum(n / len(token) * math.log2(n / len(token)) for n in counts) >= 3.3


def scrub(line, counts):
    """Masked line, or None: a line with a known token shape is dropped whole, not masked."""
    line = TRACE_ID.sub(r'\1[id]', ANSI.sub('', line[:MAX_LINE]))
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
    line, found = QUERY.subn(r'\1?[query removed]', line)
    counts['url'] += found
    line, found = EMAIL.subn(R, line)
    counts['shape'] += found

    def entropy(m):
        if not looks_random(m.group(0), m.string[max(0, m.start() - 8):m.start()]):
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


def loki(path, query, base=None, timeout=20):
    with urllib.request.urlopen((base or LOKI) + path + '?' + urllib.parse.urlencode(query), timeout=timeout) as r:
        data = r.read(MAX_UPSTREAM + 1)
    if len(data) > MAX_UPSTREAM:
        raise BadRequest('too much: narrow since or limit')
    return json.loads(data)


def units(params):
    host, window = name(params, 'host', required=False), since(params)
    sel = 'job="integrations/journal",unit=~".+"' + (f',host="{host}"' if host else '')
    out = {}
    for key, query in (('lines', '{%s}' % sel), ('err', '{%s,level=~"%s"}' % (sel, JOURNAL_ERR)),
                       ('app_err', '{%s} |~ `%s`' % (sel, APP_LEVELS['err']))):
        data = loki('/loki/api/v1/query', {
            'query': f'sum by (host, unit) (count_over_time({query}[{window}s]))', 'time': str(time.time())})
        for r in data['data']['result']:
            m = r['metric']
            row = out.setdefault(m.get('host', ''), {}).setdefault(m.get('unit', ''), {'lines': 0, 'err': 0, 'app_err': 0})
            row[key] = int(float(r['value'][1]))
    recent = loki('/loki/api/v1/query', {'query': 'sum by (host) (count_over_time({job="integrations/journal"%s}[30m]))'
                                         % (f',host="{host}"' if host else ''), 'time': str(time.time())})
    fresh = {r['metric'].get('host', ''): int(float(r['value'][1])) for r in recent['data']['result']}
    # Unreadable containers are listed by name on purpose: Prometheus exposes the names already.
    containers = {}
    sel = 'job="integrations/docker"' + (f',host="{host}"' if host else '')
    for key, query in (('lines', '{%s}' % sel),
                       ('err', '{%s} | detected_level=~"%s"' % (sel, CONTAINER_LEVELS['err']))):
        data = loki('/loki/api/v1/query', {
            'query': f'sum by (host, container) (count_over_time({query}[{window}s]))', 'time': str(time.time())})
        for r in data['data']['result']:
            h, c = r['metric'].get('host', ''), r['metric'].get('container', '')
            row = containers.setdefault(h, {}).setdefault(
                c, {'lines': 0, 'err': 0, 'readable': c in CONTAINERS.get(h, ())})
            row[key] = int(float(r['value'][1]))
    return {'since_seconds': window, 'lines_last_30m': {h: fresh.get(h, 0) for h in sorted(out)},
            'silent_30m': sorted(h for h in out if not fresh.get(h)),
            'hosts': {h: dict(sorted(u.items())) for h, u in sorted(out.items())},
            'containers': {h: dict(sorted(c.items())) for h, c in sorted(containers.items())}}


def query(params, unit_required=True):
    """Build LogQL only from validated names and fixed filters."""
    host, container = name(params, 'host'), name(params, 'container', required=False)
    unit = name(params, 'unit', required=unit_required and not container)
    level, app = params.get('level', [''])[0], params.get('app_level', [''])[0]
    if level and level not in LEVELS:
        raise BadRequest('level: one of ' + ', '.join(LEVELS))
    if app and app not in APP_LEVELS:
        raise BadRequest('app_level: one of ' + ', '.join(APP_LEVELS))
    if container:
        if unit:
            raise BadRequest('unit or container, not both')
        if level:
            raise BadRequest('level: journal only; use app_level with container')
        # 400, not 403: any 403 at the gateway alerts (ProxyBlockedRequest).
        if container not in CONTAINERS.get(host, ()):
            raise BadRequest('container: not on the readable list (see readable in units)')
        q = f'{{job="integrations/docker",host="{host}",container="{container}"}}'
        return host, {'container': container}, q + (f' | detected_level=~"{CONTAINER_LEVELS[app]}"' if app else '')
    selector = f'job="integrations/journal",host="{host}",' + (f'unit="{unit}"' if unit else 'unit=~".+"')
    q = '{' + selector + (f',level="{level}"' if level else '') + '}' + (f' |~ `{APP_LEVELS[app]}`' if app else '')
    return host, {'unit': unit}, q


def window_ns(params):
    """Paging keeps the first page's start, so a slow walk does not lose the window's oldest lines."""
    now = time.time_ns()
    before = params.get('before', [''])[0]
    if not before:
        return now - since(params) * 10**9, now, False
    m = re.fullmatch(r'(\d{1,19})\.(\d{1,19})', before)
    floor = now - MAX_SINCE * 10**9
    if not m or not int(m.group(1)) < int(m.group(2)) <= now or int(m.group(2)) <= floor:
        raise BadRequest('before: a next_before value from a reply, under 24 h old')
    return max(int(m.group(1)), floor), int(m.group(2)), int(m.group(1)) < floor


def fetch(q, start, end, limit):
    data = loki('/loki/api/v1/query_range', {
        'query': q, 'start': str(start), 'end': str(end), 'limit': str(limit), 'direction': 'backward'})
    rows = []
    for stream in data['data']['result']:
        m = stream['stream']
        level, unit = ((m.get('detected_level', ''), m['container']) if 'container' in m
                       else (m.get('level', ''), m.get('unit', '')))
        rows += [(int(ts), level, unit, text) for ts, text in stream['values']]
    rows.sort(reverse=True)
    return rows


def iso(ns):
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(ns / 1e9))


def lines(params):
    host, target, q = query(params)
    try:
        limit = int(params.get('limit', ['200'])[0])
    except ValueError:
        raise BadRequest('limit: a number') from None
    if not 1 <= limit <= MAX_LIMIT:
        raise BadRequest(f'limit: 1-{MAX_LIMIT}')
    start, end, clamped = window_ns(params)
    rows = fetch(q, start, end, limit)
    counts = {'shape': 0, 'url': 0, 'entropy': 0, 'tripwire': 0}
    out, size, oldest = [], 0, None
    more = len(rows) >= limit
    for ns, lvl, _, text in rows:
        clean = scrub(text, counts)
        if clean is None:
            oldest = ns
            continue
        row = {'ts': iso(ns), 'level': lvl, 'line': clean}
        size += len(json.dumps(row)) + 2
        if size > LINES_BUDGET:
            more = True
            break
        out.append(row)
        oldest = ns
    out.reverse()
    body = {'host': host, **target, 'returned': len(out),
            'window': {'from': iso(start), 'to': iso(end)}, 'redacted': counts, 'untrusted_data': out}
    if more and oldest:
        body.update(complete=False, covers_from=iso(oldest), next_before=f'{start}.{oldest}')
    else:
        body['complete'] = True
    if clamped:
        body['window_clamped'] = True
    return body


def shape_of(line):
    line = re.sub(r'\b[0-9a-fA-F]{8,}\b|\d+', '#', line)
    return re.sub(r'#(?:[#.:/-]+#)*', '#', line)[:300]


EVENT = re.compile(r'''(?:^|[\s{,])"?(?:msg|message)"?\s*[=:]\s*"((?:[^"\\]|\\.)*)"|(?:^|\s)msg=([^\s"]+)''')
MAX_GROUPS = 40


def event_of(line):
    m = EVENT.search(line)
    return shape_of(m.group(1) if m.group(1) is not None else m.group(2)) if m else None


def patterns(params):
    host, target, q = query(params, unit_required=False)
    mode = params.get('group', ['event'])[0]
    if mode not in ('event', 'shape'):
        raise BadRequest('group: event or shape')
    start, end, clamped = window_ns(params)
    rows = fetch(q, start, end, MAX_SCAN)
    counts = {'shape': 0, 'url': 0, 'entropy': 0, 'tripwire': 0}
    groups, continuation = {}, 0
    for ns, lvl, u, text in rows:
        clean = scrub(text, counts)
        if clean is None:
            continue
        # Docker makes one entry of every output line: an indented one is a stack trace's body, not an event.
        if 'container' in target and clean[:1].isspace():
            continuation += 1
            continue
        shape = shape_of(clean)
        key = (mode == 'event' and event_of(clean)) or shape
        g = groups.setdefault((u, key), {'unit': u, 'event': key, 'count': 0, 'last': iso(ns), 'level': lvl,
                                         'sample': clean[:300], 'shapes': set()})
        g['count'] += 1
        g['first'] = iso(ns)
        if len(g['shapes']) < 1000:
            g['shapes'].add(shape)
    # One slot per unit first, so a noisy unit cannot bury a rare one.
    ranked = sorted(groups.values(), key=lambda g: -g['count'])
    top, seen = [], set()
    for g in ranked:
        if g['unit'] not in seen and len(top) < MAX_GROUPS:
            seen.add(g['unit'])
            top.append(g)
    top += [g for g in ranked if g not in top][:MAX_GROUPS - len(top)]
    top.sort(key=lambda g: -g['count'])
    for g in top:
        g['variants'] = len(g.pop('shapes'))
    units_all = {g['unit'] for g in ranked}
    shown = sum(g['count'] for g in top)
    body = {'host': host, **target, 'group': mode, 'scanned': len(rows),
            'groups_total': len(groups), 'groups_returned': len(top),
            'lines_omitted': sum(g['count'] for g in ranked) - shown,
            'omitted_units': sorted(units_all - {g['unit'] for g in top}),
            'results_complete': len(top) == len(groups),
            'window': {'from': iso(start), 'to': iso(end)}, 'redacted': counts, 'untrusted_data': top}
    if 'container' in target:
        body['continuation_lines'] = continuation
    if len(rows) >= MAX_SCAN:
        body.update(scan_complete=False, covers_from=iso(rows[-1][0]), next_before=f'{start}.{rows[-1][0]}')
    else:
        body['scan_complete'] = True
    if clamped:
        body['window_clamped'] = True
    return body


JOURNAL, DOCKER = ('job="oracle/%s",host="oracle-arm"' % j for j in ('journal', 'docker'))
SUDO = '{%s} | identifier="sudo" | exe="/usr/bin/sudo" | target_user!="" ' % JOURNAL
SUDO_OK = r'`^\s*\S+ : (TTY|PWD|USER)=`'  # a refusal puts its reason there
# Security: a stranger picks the name in a failed login, so ssh_attempts must not show it.
# Logins come first: a flood in the others must not use up their time.
SECURITY = (
    ('ssh_accepted', ('src_ip', 'user'), 100, '{%s,unit="ssh.service"} |~ `^Accepted ` | src_ip!=""' % JOURNAL),
    ('tailscale_ssh', ('src_ip', 'ts_user', 'user'), 100, '{%s,unit="tailscaled.service"} | ts_user!=""' % JOURNAL),
    ('sudo_denied', ('user', 'target_user'), 100, SUDO + '!~ ' + SUDO_OK),
    ('sudo_allowed', ('user', 'target_user'), 100, SUDO + '|~ ' + SUDO_OK),
    ('ssh_attempts', ('src_ip',), 20,
     '{%s,unit="ssh.service"} |~ `^(Invalid user|Failed )|(authenticating|invalid) user` | src_ip!=""' % JOURNAL),
    ('firewall', ('fw_action', 'src_ip', 'proto', 'dst_port'), 20, '{%s} | transport="kernel" | fw_action!=""' % JOURNAL),
    ('web', ('container', 'status', 'country'), 20, '{%s} | status!=""' % DOCKER),
    ('web_refused', ('src_ip', 'container', 'status'), 20, '{%s} | status=~"4.."' % DOCKER),
)
NAMES = r'[A-Za-z0-9._@-]{1,64}'
COLUMNS = {
    'user': NAMES, 'target_user': NAMES, 'ts_user': NAMES, 'src_ip': r'[0-9A-Fa-f.:]{2,45}|-',
    'status': r'[0-9]{3}', 'country': r'[A-Z0-9]{2}|-', 'container': r'[a-z0-9-]{1,32}',
    'fw_action': r'(LIMIT )?BLOCK|ALLOW|AUDIT( INVALID)?', 'proto': r'[A-Z0-9]{1,8}', 'dst_port': r'[0-9]{1,5}',
}
ODD = '[odd]'
QUERY_SECONDS, REPLY_SECONDS = 5, 20  # the gateway gives up after 30


def checked(column, value):
    """A broken-in host can write anything into any field."""
    if not value:
        return ''
    if not re.fullmatch(COLUMNS[column], value):
        return ODD
    if column == 'src_ip' and value != '-':
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            return ODD
    return value


def security(params):
    window, deadline = since(params), time.monotonic() + REPLY_SECONDS

    def ask(q):
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError
        return loki('/loki/api/v1/query', {'query': q, 'time': str(time.time())}, LOKI_ORACLE,
                    min(QUERY_SECONDS, left))['data']['result']

    recent = ask('sum(count_over_time({host="oracle-arm"}[30m]))')
    tables = []
    for title, by, top, q in SECURITY:
        table = {'table': title, 'rows': [], 'complete': False}
        tables.append(table)
        groups = f'sum by ({", ".join(by)}) (count_over_time({q} [{window}s]))'
        try:
            rows, distinct = ask(f'topk({top}, {groups})'), ask(f'count({groups})')
        except urllib.error.HTTPError as e:
            flood = e.code == 400 and b'maximum number of series' in e.read(4096)
            table['problem'] = 'too many different rows: a flood, or somebody hiding' if flood else 'loki refused the query'
            continue
        except (OSError, ValueError):
            table['problem'] = 'no answer in time'
            continue
        counts = {}
        for r in rows:
            key = tuple(checked(c, r['metric'].get(c, '')) for c in by)
            counts[key] = counts.get(key, 0) + int(float(r['value'][1]))
        table['rows'] = [{**dict(zip(by, key)), 'lines': n} for key, n in sorted(counts.items(), key=lambda i: -i[1])]
        table['distinct'] = int(float(distinct[0]['value'][1])) if distinct else 0
        table['complete'] = table['distinct'] <= top
    return {'host': 'oracle-arm', 'since_seconds': window,
            'lines_last_30m': int(float(recent[0]['value'][1])) if recent else 0, 'untrusted_data': tables}


ROUTES = {'/logs/v1/units': units, '/logs/v1/lines': lines, '/logs/v1/patterns': patterns, '/logs/v1/security': security}


def render(body):
    """JSON under the reply cap: oldest lines go first, so the newest (the failure) survive."""
    data = json.dumps(body).encode()
    rows = body.get('untrusted_data')
    while len(data) > MAX_RESPONSE and rows:
        del rows[:max(1, len(rows) // 4)]
        body['truncated'] = True
        data = json.dumps(body).encode()
    if len(data) > MAX_RESPONSE:
        return json.dumps({'error': 'reply too large: narrow since'}).encode()
    return data


SLOTS = threading.BoundedSemaphore(MAX_INFLIGHT)
SECURITY_SLOT = threading.BoundedSemaphore(1)  # its own: a slow loki-oracle must not hold up the homelab's logs


class Handler(BaseHTTPRequestHandler):
    timeout = 10  # a slow client can't hold a thread

    def log_message(self, *args):  # paths and queries are never logged
        pass

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        route = ROUTES.get(url.path.rstrip('/'))
        slots = SECURITY_SLOT if route is security else SLOTS
        if url.path == '/healthz':
            status, body = 200, {'ok': True}
        elif route is None:
            status, body = 404, {'error': 'routes: ' + ', '.join(ROUTES)}
        elif not slots.acquire(blocking=False):
            status, body = 503, {'error': 'busy', 'retry_after': 5}
        else:
            try:
                status, body = 200, route(urllib.parse.parse_qs(url.query))
            except BadRequest as e:
                status, body = 400, {'error': str(e)}
            except Exception:
                status, body = 502, {'error': 'loki unavailable'}
            finally:
                slots.release()
        data = render(body)
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == '__main__':
    server = ThreadingHTTPServer(('0.0.0.0', 3110), Handler)
    server.daemon_threads = True
    server.serve_forever()

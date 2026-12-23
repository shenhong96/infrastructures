"""komodo-exporter: Komodo's deploys, stacks and servers as Prometheus numbers, for Hermes and the alerts.

A loop asks Komodo Core's read API every 60 s; GET /metrics serves the last answer. Its key (Komodo
user `metrics`, Read only) can also read stack config and deploy logs, so no port is published, and
only names, states, hashes, ids and fixed words leave: no environment, file contents, deployed
config, log text, error text, address or image name. Names that aren't plain become "other".
"""
import json
import os
import re
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

URL = os.environ.get('KOMODO_URL', 'http://192.168.9.151:9120')
KEY_FILE = os.environ.get('KOMODO_KEY_FILE', '/creds/key.json')  # reread each poll: it may arrive later
INTERVAL = 60
# Every request this program can make. All are reads.
READS = frozenset({'ListServers', 'ListStacks', 'ListFullStacks', 'ListStackServices', 'ListUpdates',
                   'GetUpdate', 'ListResourceSyncs', 'ListProcedures', 'ListAlerts'})
ALERT_PAGES = 5  # 100 open alerts each
UPDATE_PAGES = 10  # 100 deploys and restarts each, newest first

NAME = re.compile(r'[a-z0-9][a-z0-9-]{0,39}')
HASH = re.compile(r'[0-9a-f]{7,40}')
ID = re.compile(r'[0-9a-f]{24}')
VERSION = re.compile(r'\d{1,4}\.\d{1,4}\.\d{1,4}(-[a-z0-9.]{1,20})?')

STACK_STATES = {'deploying', 'running', 'paused', 'stopped', 'created', 'restarting', 'dead', 'removing',
                'unhealthy', 'down', 'unknown'}
SYNC_STATES = {'syncing', 'pending', 'ok', 'failed', 'unknown'}
LEVELS = {'ok', 'warning', 'critical'}
ALERT_TYPES = {
    'None', 'Test', 'SwarmUnhealthy', 'ServerUnreachable', 'ServerCpu', 'ServerMem', 'ServerDisk',
    'ServerVersionMismatch', 'ContainerStateChange', 'DeploymentImageUpdateAvailable', 'DeploymentAutoUpdated',
    'StackStateChange', 'StackImageUpdateAvailable', 'StackAutoUpdated', 'AwsBuilderTerminationFailed',
    'ResourceSyncPendingUpdates', 'BuildFailed', 'RepoBuildFailed', 'ProcedureFailed', 'ActionFailed',
    'ScheduleRun', 'Custom',
}
DEPLOYS = ('DeployStack', 'DeployStackService', 'RestartStack', 'RestartStackService')
# The stage names Komodo 2.2 gives a deploy's or restart's logs.
GIT_STAGES = {'Clone Repo', 'Set Git Remote', 'Git Fetch', 'Checkout branch', 'Git pull'}
STAGES = GIT_STAGES | {
    'Pre Deploy', 'Write Stack', 'Write Compose File', 'Validate Files', 'Read Compose File', 'Login to Registry',
    'Compose Config', 'Compose Build', 'Compose Pull', 'Compose Down', 'Compose Up', 'Post Deploy', 'Task Error',
}
# Why a stage failed, from its output. First match wins. The output itself is never served.
REASONS = [(reason, re.compile(pattern, re.I | re.M)) for reason, pattern in (
    ('decrypt_failed', r'komodo-decrypt-(env|files): (cannot decrypt|the lab key is missing)'
                       r'|failed to get the data key'),
    # A file the stack needs on the machine isn't there yet (a new secret file, before its Ansible run).
    ('bind_source_missing', r"bind source path does not exist|env file \S+ not found|couldn't find env file"),
    ('image_pull', r'manifest unknown|manifest for \S+ not found|pull access denied|failed to resolve reference'
                   r'|error pulling image|toomanyrequests'),
    ('port_in_use', r'port is already allocated|address already in use'),
    ('name_conflict', r'container name \S+ is already in use'),
    ('unhealthy', r'is unhealthy|dependency failed to start'),
    ('disk_full', r'no space left on device'),
    ('apparmor', r'unable to apply apparmor|apparmor failed|apparmor_parser|docker-default profile could not'),
    ('git', r'^fatal: |could not resolve host: github\.com'),
    ('compose_invalid', r'yaml: |additional propert\S+ .*not allowed|cannot unmarshal|invalid interpolation format'
                        r'|required variable .+ is missing a value|mapping values are not allowed'),
)]

HELP = {
    'komodo_up': 'The last poll of Komodo Core succeeded.',
    'komodo_last_success_timestamp_seconds': 'When Komodo Core was last read in full.',
    'komodo_server_up': 'Komodo reaches the periphery agent (disabled servers have no series).',
    'komodo_server_info': 'The periphery agent version.',
    'komodo_stack_info': "The stack's machine and Komodo's short hashes: deployed and latest.",
    'komodo_stack_state': "Komodo's state of the stack.",
    'komodo_stack_pending': 'DeployStackIfChanged would deploy or restart it: live differs from git.',
    'komodo_stack_missing_files': 'Files the stack names that are not in git.',
    'komodo_stack_project_missing': 'Its compose project is not on the machine.',
    'komodo_stack_unhealthy_services': 'Services whose Docker health check fails.',
    'komodo_stack_last_deploy_timestamp_seconds': 'Start of the newest finished deploy or restart.',
    'komodo_stack_last_deploy_success': 'Whether that deploy or restart succeeded.',
    'komodo_stack_last_deploy_failure_info': 'Where and why it failed; update is its Komodo log id.',
    'komodo_procedure_last_run_success': 'Whether the last run of the procedure succeeded.',
    'komodo_procedure_last_run_timestamp_seconds': 'Start of the last finished run of the procedure.',
    'komodo_sync_state': "Komodo's state of the resource sync.",
    'komodo_alerts_open': 'Unresolved alerts in Komodo.',
}


def read(request, body=None):
    """One of READS, as the reporter does it (ansible/roles/semaphore/files/reporter.py)."""
    if request not in READS:
        raise ValueError('not an allowed read')
    try:
        with open(KEY_FILE, encoding='utf-8') as fh:
            key = json.load(fh)
        req = urllib.request.Request(
            f'{URL}/read/{request}', data=json.dumps(body or {}).encode(),
            headers={'Content-Type': 'application/json', 'x-api-key': key['key'], 'x-api-secret': key['secret']})
        with urllib.request.urlopen(req, timeout=15) as answer:
            return json.load(answer)
    except Exception as e:
        # The class and HTTP status only: a message can carry what was asked or answered.
        print(f'{request}: {type(e).__name__} {getattr(e, "code", "")}'.rstrip(), file=sys.stderr, flush=True)
        raise


def plain(value, pattern=NAME):
    return value if isinstance(value, str) and pattern.fullmatch(value) else 'other'


def one_of(value, allowed):
    return value if value in allowed else 'other'


def oid(value):
    """A Mongo id: a string, or {"$oid": "..."} on a whole resource."""
    return value['$oid'] if isinstance(value, dict) else value


def pending(info):
    """reporter.pending, the same test (tests/test_komodo_exporter.py holds them together): never
    deployed, a new file, or a changed one whose requires isn't None."""
    deployed, remote = info.get('deployed_contents'), info.get('remote_contents')
    if deployed is None:
        return True
    was = {f['path']: f['contents'] for f in deployed}
    return any(f['path'] not in was or (f['contents'] != was[f['path']] and f.get('requires', 'None') != 'None')
               for f in remote or [])


def classify(logs):
    """(stage, reason) of the first failed log, both fixed words."""
    failed = next((x for x in logs if not x.get('success')), None)
    if failed is None:
        return 'other', 'other'
    stage = one_of(failed.get('stage'), STAGES)
    if stage in GIT_STAGES:
        return stage, 'git'
    text = f"{failed.get('stdout') or ''}\n{failed.get('stderr') or ''}"
    return stage, next((reason for reason, rx in REASONS if rx.search(text)), 'other')


def collect(cache):
    """[(metric, labels, value)] from one full read. cache keeps a failed update's (stage, reason) by
    its id, so its log is fetched once."""
    out = []

    def add(metric, value, **labels):
        out.append((metric, tuple(labels.items()), value))

    names = {}  # id -> name, for alert targets
    hosts = {}
    for server in read('ListServers'):
        host = plain(server['name'])
        hosts[server['id']] = names[server['id']] = host
        info = server['info']
        if info['state'] != 'Disabled':
            add('komodo_server_up', int(info['state'] == 'Ok'), host=host)
        if info.get('version'):
            add('komodo_server_info', 1, host=host, version=plain(info['version'], VERSION))

    # One query for deploys only: the reconcile procedure's runs would fill the pages. A stack that
    # seldom changes has its last deploy pages back; one never deployed costs all UPDATE_PAGES.
    stacks = read('ListStacks')
    wanted = {item['id'] for item in stacks}
    last = {}  # stack id -> its newest finished deploy or restart
    page = 0
    while page is not None and page < UPDATE_PAGES and not wanted.issubset(last):
        answer = read('ListUpdates', {'query': {'operation': {'$in': list(DEPLOYS)}}, 'page': page})
        for u in answer['updates']:
            if u['status'] == 'Complete' and u['target']['type'] == 'Stack':
                stack = u['target']['id']
                if stack not in last or u['start_ts'] > last[stack]['start_ts']:
                    last[stack] = u
        page = answer.get('next_page')

    full = {oid(s['_id']): s['info'] for s in read('ListFullStacks')}
    failed_ids = set()
    for item in stacks:
        sid, stack, info = item['id'], plain(item['name']), item['info']
        names[sid] = stack
        host = hosts.get(info.get('server_id'), 'other')
        hashes = {k: plain(info[f'{k}_hash'], HASH) if info.get(f'{k}_hash') else '' for k in ('deployed', 'latest')}
        add('komodo_stack_info', 1, stack=stack, host=host, **hashes)
        add('komodo_stack_state', 1, stack=stack, host=host, state=one_of(info['state'], STACK_STATES))
        add('komodo_stack_missing_files', len(info.get('missing_files') or []), stack=stack)
        add('komodo_stack_project_missing', int(bool(info.get('project_missing'))), stack=stack)
        if sid in full:
            add('komodo_stack_pending', int(pending(full[sid])), stack=stack)
        services = read('ListStackServices', {'stack': sid})
        add('komodo_stack_unhealthy_services',
            sum('(unhealthy)' in ((s.get('container') or {}).get('status') or '') for s in services), stack=stack)
        deploy = last.get(sid)
        if deploy is None:
            continue
        add('komodo_stack_last_deploy_timestamp_seconds', deploy['start_ts'] / 1000, stack=stack,
            operation=one_of(deploy['operation'], DEPLOYS))
        add('komodo_stack_last_deploy_success', int(bool(deploy['success'])), stack=stack)
        if not deploy['success']:
            uid = deploy['id']
            failed_ids.add(uid)
            if uid not in cache:
                cache[uid] = classify(read('GetUpdate', {'id': uid})['logs'])
            stage, reason = cache[uid]
            add('komodo_stack_last_deploy_failure_info', 1, stack=stack, stage=stage, reason=reason,
                update=plain(uid, ID))
    for uid in set(cache) - failed_ids:
        del cache[uid]

    for p in read('ListProcedures'):
        name, info = plain(p['name']), p['info']
        names[p['id']] = name
        if info['state'] in ('Ok', 'Failed'):  # Running or never read: no sample this time
            add('komodo_procedure_last_run_success', int(info['state'] == 'Ok'), procedure=name)
        if info.get('last_run_at'):
            add('komodo_procedure_last_run_timestamp_seconds', info['last_run_at'] / 1000, procedure=name)

    for s in read('ListResourceSyncs'):
        name = plain(s['name'])
        names[s['id']] = name
        add('komodo_sync_state', 1, sync=name, state=one_of(str(s['info']['state']).lower(), SYNC_STATES))

    opened, page = {}, 0
    while page is not None and page < ALERT_PAGES:
        answer = read('ListAlerts', {'query': {'resolved': False}, 'page': page})
        for a in answer['alerts']:
            key = (one_of(a['data']['type'], ALERT_TYPES), one_of(str(a['level']).lower(), LEVELS),
                   names.get(a['target']['id'], 'other'))
            opened[key] = opened.get(key, 0) + 1
        page = answer.get('next_page')
    for (kind, level, target), count in opened.items():
        add('komodo_alerts_open', count, type=kind, level=level, target=target)
    return out


def render(samples):
    """The Prometheus text format. Every label value is from a fixed set or pattern: nothing to escape.
    Two resources that both became "other" would repeat a series, which fails the whole scrape: keep one."""
    series = {(metric, labels): value for metric, labels, value in samples}
    out = []
    for metric, help_text in HELP.items():
        rows = sorted((labels, value) for (name, labels), value in series.items() if name == metric)
        if rows:
            out += [f'# HELP {metric} {help_text}', f'# TYPE {metric} gauge']
        for labels, value in rows:
            inner = ','.join(f'{k}="{v}"' for k, v in labels)
            out.append(f'{metric}{{{inner}}} {value}' if inner else f'{metric} {value}')
    return '\n'.join(out) + '\n'


class Exporter:
    def __init__(self):
        self.cache = {}
        self.last_success = None
        self.text = render([('komodo_up', (), 0)])

    def poll(self):
        try:
            samples = collect(self.cache) + [('komodo_up', (), 1)]
            self.last_success = time.time()
        except Exception as e:  # Core down, a refused key, a new answer shape: serve nothing stale
            print(f'poll failed: {type(e).__name__}', file=sys.stderr, flush=True)
            samples = [('komodo_up', (), 0)]
        if self.last_success is not None:
            samples.append(('komodo_last_success_timestamp_seconds', (), self.last_success))
        self.text = render(samples)

    def loop(self):
        while True:
            self.poll()
            time.sleep(INTERVAL)


class Handler(BaseHTTPRequestHandler):
    timeout = 10
    exporter = None

    def log_message(self, *args):
        pass

    def do_GET(self):
        found = self.path == '/metrics'
        body = self.exporter.text.encode() if found else b'not found\n'
        self.send_response(200 if found else 404)
        self.send_header('Content-Type', 'text/plain; version=0.0.4; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == '__main__':
    Handler.exporter = Exporter()
    threading.Thread(target=Handler.exporter.loop, daemon=True).start()
    server = ThreadingHTTPServer(('0.0.0.0', 9105), Handler)
    server.daemon_threads = True
    server.serve_forever()

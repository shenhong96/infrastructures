#!/usr/bin/python3
"""Numeric textfiles for the v0.5 runner. As a CLI, inspect only: never run sync or scrub."""
import fcntl
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

ROOT = Path('/var/lib/node_exporter/textfile')
PHASES = {'config', 'touch', 'diff', 'sync', 'scrub', 'complete'}
REASONS = {'invalid_config', 'missing_config', 'missing_executable', 'logging_failed',
           'running', 'command_failed', 'delete_limit', 'unexpected', 'ok'}
CHANGES = {'add': 'added', 'remove': 'removed', 'move': 'moved', 'update': 'updated'}
ERRORS = {'error_io', 'error_file', 'error_data'}
values = {}
phase = 'config'
reason = None


def publish(name, samples):
    # A failed publication must not change the runner's decision or return status.
    try:
        with tempfile.NamedTemporaryFile(dir=ROOT, mode='w', delete=False) as stream:
            for key, number in samples.items():
                stream.write(f'snapraid_{key} {number}\n')
            os.fchmod(stream.fileno(), 0o644)
        os.replace(stream.name, ROOT / f'snapraid-{name}.prom')
        return True
    except OSError:
        print('SnapRAID metric publication failed', file=sys.stderr)
        return False


def report(stage, outcome):
    global phase, reason
    start = os.environ.get('SNAPRAID_JOB_START', '')
    if stage not in PHASES or outcome not in REASONS or not re.fullmatch(r'[0-9]{1,12}\.[0-9]{1,9}', start):
        return
    phase, reason = stage, outcome
    publish('run', {'run_start_timestamp_seconds': start,
                    'observed_timestamp_seconds': int(time.time()),
                    f'run_info{{phase="{phase}",reason="{reason}"}}': 1, **values})


def unexpected():
    if reason != 'command_failed':
        report(phase, 'unexpected')


def threshold(limit):
    if type(limit) is int and -1 <= limit <= 2**53:
        values['delete_threshold'] = limit


def changes(counts):
    for action in CHANGES:
        values[f'diff_files{{action="{action}"}}'] = counts[action]


def summary(lines, keys):
    # Machine summary only. Unknown/missing or duplicate fields are not zero.
    result = {}
    for line in lines:
        match = re.fullmatch(r'summary:([a-z_]+):([0-9]{1,15})', line.rstrip('\r\n'))
        if match and match[1] in keys:
            if match[1] in result:
                return {}
            result[match[1]] = int(match[2])
    return result


def scrub(lines):
    for key, count in summary(lines, ERRORS).items():
        values[f'scrub_errors{{kind="{key[6:]}"}}'] = count


def completed(stage):
    # A subsequent scrub failure must not erase the time of a successful sync.
    if stage in ('sync', 'scrub'):
        publish(stage, {f'last_{stage}_success_timestamp_seconds': int(time.time())})


def inspect():
    """Separate, owner-triggered snapshot. Never attribute it to a historical run."""
    result = {'inspect_start_timestamp_seconds': int(time.time())}
    if not publish('inspect', result):
        return 1
    for command in ('status', 'diff'):
        result[f'inspect_{command}_ok'] = 0
        try:
            # Stream potentially millions of paths; retain only bounded numeric summaries.
            with subprocess.Popen(['/usr/bin/timeout', '-k', '10s', '1800s', '/usr/bin/snapraid', command,
                                   '--conf', '/etc/snapraid.conf', '--log', '/dev/stdout'],
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors='replace') as proc:
                lines = []
                for line in proc.stdout:
                    if len(lines) < 32 and re.fullmatch(r'summary:(?:has_bad|has_unsynced|has_unscrubbed|added|removed|updated|moved):[0-9:]{1,64}', line.strip()):
                        lines.append(line.strip())
        except OSError:
            continue
        if len(lines) == 32:
            continue
        if command == 'status' and proc.returncode == 0:
            fields = summary(lines, {'has_unsynced', 'has_unscrubbed'})
            bad = [m[1] for line in lines if (m := re.fullmatch(r'summary:has_bad:([0-9]{1,15}):[0-9]+:[0-9]+', line))]
            if len(fields) == 2 and len(bad) == 1:
                result['inspect_bad_blocks'] = int(bad[0])
                result['inspect_unsynced_blocks'] = fields['has_unsynced']
                result['inspect_unscrubbed_blocks'] = fields['has_unscrubbed']
                result['inspect_status_ok'] = 1
        elif command == 'diff' and proc.returncode in (0, 2):
            counts = summary(lines, set(CHANGES.values()))
            if len(counts) == len(CHANGES):
                for key, field in CHANGES.items():
                    result[f'inspect_diff_files{{action="{key}"}}'] = counts[field]
                result['inspect_diff_ok'] = 1
    result['inspect_completion_timestamp_seconds'] = int(time.time())
    return 0 if publish('inspect', result) and result['inspect_status_ok'] and result['inspect_diff_ok'] else 1


if __name__ == '__main__':
    with (ROOT / '.job-snapraid.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            sys.exit('SnapRAID job in progress; inspection skipped')
        sys.exit(inspect())

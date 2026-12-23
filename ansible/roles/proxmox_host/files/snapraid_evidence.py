#!/usr/bin/python3
"""Numeric textfiles for the v0.5 runner. As a CLI, inspect only: never run sync or scrub."""
from collections import Counter
import fcntl
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

ROOT = Path('/var/lib/node_exporter/textfile')
PARITY = Path('/mnt/parity1/snapraid.parity')  # the `parity` line of snapraid.conf
RUN = Path('/run')
REVIEW = Path('/root/snapraid-diff-review.txt')
SNAPRAID = ['/usr/bin/timeout', '-k', '10s', '1800s', '/usr/bin/snapraid']
CONF = ['--conf', '/etc/snapraid.conf']
PHASES = {'config', 'touch', 'diff', 'sync', 'scrub', 'complete'}
REASONS = {'invalid_config', 'missing_config', 'missing_executable', 'logging_failed',
           'running', 'command_failed', 'delete_limit', 'unexpected', 'ok'}
CHANGES = {'add': 'added', 'remove': 'removed', 'move': 'moved', 'update': 'updated'}
ERRORS = {'error_io', 'error_file', 'error_data'}
# Paths carry titles and names: these constants are the only category labels, all else is "other".
CATEGORIES = {'data/media/Books': 'books', 'data/media/Movies': 'movies', 'data/media/TV_Shows': 'tv',
              'data/media/Music': 'music', 'data/media/KodeKloud': 'courses', 'data/downloads': 'downloads',
              'appdata': 'appdata', 'backups': 'backups', 'samba-share': 'share', 'nextcloud': 'nextcloud'}
SUMMARY = {'added': 'add', 'removed': 'remove', 'updated': 'update', 'moved': 'move', 'copied': 'copy'}
REVIEW_ORDER = ('unaccounted', 'same_name', 'same_path', 'copied', 'update', 'move', 'copy', 'add')
values = {}
phase = 'config'
reason = None


def publish(name, samples):
    # A failed publication must not change the runner's decision or return status.
    try:
        with tempfile.NamedTemporaryFile(dir=ROOT, mode='w', delete=False) as stream:
            # The text format wants each metric's lines together.
            for key, number in sorted(samples.items(), key=lambda item: item[0].partition('{')):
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
    samples = {'run_start_timestamp_seconds': start,
               'observed_timestamp_seconds': int(time.time()),
               f'run_info{{phase="{phase}",reason="{reason}"}}': 1, **values}
    try:
        samples['parity_mtime_seconds'] = int(PARITY.stat().st_mtime)
    except OSError:
        pass
    publish('run', samples)


def unexpected():
    if reason != 'command_failed':
        report(phase, 'unexpected')


def threshold(limit):
    if type(limit) is int and -1 <= limit <= 2**53:
        values['delete_threshold'] = limit


def scrub_configured(enabled, percentage):
    # The runner's own reading of `[scrub]`. A missing `percentage` reads as 0: a scrub of no blocks.
    values['scrub_configured'] = int(enabled is True and percentage > 0)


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


def category(path):
    return next((name for prefix, name in CATEGORIES.items() if path.startswith(prefix + '/')), 'other')


def classify(lines):
    """Pure. (summary counts, metric samples, review rows) from the tags of `snapraid diff --log`.
    Samples are None unless every change the summary counts was parsed."""
    found, summaries = [], []
    for line in lines:
        line = line.rstrip('\n')
        if line.startswith('summary:'):
            summaries.append(line)
            continue
        parts = line.split(':')  # snapraid writes a ':' inside a path as \d
        if parts[0] != 'scan' or len(parts) < 4:
            continue
        action, fields = parts[1], parts[2:]
        if action in ('add', 'remove', 'update'):  # an update may go on with sizes and times
            found.append((action, fields[0], fields[1], None))
        elif action == 'move' and len(fields) == 3:
            found.append((action, fields[0], fields[2], (fields[0], fields[1])))
        elif action == 'copy' and len(fields) == 4:
            found.append((action, fields[2], fields[3], (fields[0], fields[1])))

    totals = summary(summaries, set(SUMMARY))
    seen = Counter(change[0] for change in found)
    if len(totals) != len(SUMMARY) or any(totals[key] != seen[action] for key, action in SUMMARY.items()):
        return totals, None, []

    copies, paths, names = {}, {}, {}
    for action, disk, path, source in found:
        if action == 'copy':
            copies[source] = (disk, path)
        if action in ('add', 'move', 'copy'):
            paths[path] = names[path.rpartition('/')[2]] = (disk, path)
    samples, rows = Counter(), []
    for action, disk, path, source in found:
        label = disk if re.fullmatch(r'd[0-9]{1,2}', disk) else 'other'
        labels = f'disk="{label}",category="{category(path)}"'
        origin = f',from="{category(source[1])}"' if source else ''
        samples[f'diff_group_files{{action="{action}",{labels}{origin}}}'] += 1
        if action != 'remove':
            rows.append((action, disk, path, source))
            continue
        # First match wins. Only "copied" says anything about content.
        if other := copies.get((disk, path)):
            outcome = 'copied'
        elif other := paths.get(path):
            outcome = 'same_path'
        elif other := names.get(path.rpartition('/')[2]):
            outcome = 'same_name'
        else:
            outcome = 'unaccounted'
        samples[f'diff_removed_files{{{labels},outcome="{outcome}"}}'] += 1
        rows.append((outcome, disk, path, other))
    return totals, dict(samples), rows


def write_review(rows):
    """The only place file names go: root-only, replaced on every diff."""
    def plain(text):  # \n and \r stay escaped, so that a name cannot forge a line
        return re.sub(r'\\([d\\])', lambda match: ':' if match[1] == 'd' else '\\', text)

    with tempfile.NamedTemporaryFile(dir=REVIEW.parent, mode='w', encoding='utf-8',
                                     errors='surrogateescape', delete=False) as stream:  # mode 0600
        stream.write(f'# SnapRAID diff, {time.strftime("%Y-%m-%d %H:%M %z")}. Disk dN is /mnt/diskN.\n'
                     '# outcome (removed) or action, disk, path, other end. same_path is not same content.\n')
        for kind, disk, path, other in sorted(rows, key=lambda row: (REVIEW_ORDER.index(row[0]), row[1], row[2])):
            end = f'\t{"from" if kind in ("move", "copy") else "now"} {other[0]} {plain(other[1])}' if other else ''
            stream.write(f'{kind}\t{disk}\t{plain(path)}{end}\n')
    os.replace(stream.name, REVIEW)


def diff():
    """One `snapraid diff`: (summary counts, breakdown samples). Never raises. Its log is full of
    file names, so it is 0600 in /run and deleted at once."""
    totals, samples = {}, {'diff_breakdown_ok': 0}
    try:
        REVIEW.unlink(missing_ok=True)  # an older list must not pass for this diff's
        with tempfile.NamedTemporaryFile(dir=RUN, prefix='snapraid-diff-') as log:
            code = subprocess.run([*SNAPRAID, 'diff', *CONF, '--log', log.name],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode
            if code not in (0, 2):
                raise OSError
            with open(log.name, encoding='utf-8', errors='surrogateescape', newline='\n') as stream:
                totals, groups, rows = classify(stream)
        if groups is not None:
            samples = {**groups, 'diff_breakdown_ok': 1}
            write_review(rows)
    except Exception:  # the runner's abort and the evidence already published must survive
        print('SnapRAID diff breakdown failed', file=sys.stderr)
    return totals, samples


def breakdown():
    """For the runner, after delete_limit: republish its evidence with what the diff would change."""
    values.update(diff()[1])
    report(phase, reason)


def inspect():
    """Separate, owner-triggered snapshot. Never attribute it to a historical run."""
    result = {'inspect_start_timestamp_seconds': int(time.time())}
    if not publish('inspect', result):
        return 1
    result['inspect_status_ok'] = result['inspect_diff_ok'] = 0
    lines, oldest = [], None
    try:
        # Stream potentially millions of lines; retain only bounded numeric summaries.
        with subprocess.Popen([*SNAPRAID, 'status', *CONF, '--log', '/dev/stdout'],
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors='replace') as proc:
            for line in proc.stdout:
                if match := re.search(r'The oldest block was scrubbed ([0-9]{1,6}) days ago', line):
                    oldest = int(match[1])
                if len(lines) < 32 and re.fullmatch(r'summary:(?:has_bad|has_unsynced|has_unscrubbed):[0-9:]{1,64}', line.strip()):
                    lines.append(line.strip())
    except OSError:
        pass
    else:
        fields = summary(lines, {'has_unsynced', 'has_unscrubbed'})
        bad = [m[1] for line in lines if (m := re.fullmatch(r'summary:has_bad:([0-9]{1,15}):[0-9]+:[0-9]+', line))]
        if proc.returncode == 0 and len(lines) < 32 and len(fields) == 2 and len(bad) == 1:
            result['inspect_bad_blocks'] = int(bad[0])
            result['inspect_unsynced_blocks'] = fields['has_unsynced']
            result['inspect_unscrubbed_blocks'] = fields['has_unscrubbed']
            result['inspect_status_ok'] = 1
            if oldest is not None:
                result['oldest_scrub_age_days'] = oldest
    totals, samples = diff()
    result.update({f'inspect_{key}': number for key, number in samples.items()})
    if set(CHANGES.values()) <= totals.keys():
        for key, field in CHANGES.items():
            result[f'inspect_diff_files{{action="{key}"}}'] = totals[field]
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

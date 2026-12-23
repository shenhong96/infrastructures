#!/usr/bin/python3
"""ZFS pool health as numbers for node-exporter's textfile collector (zfs-textfile.timer). Read only.
A run that can't read the pools exits non-zero and keeps the old file. No free text from ZFS leaves the host:
no status or action messages, paths or guids, and a vdev is named by its place in the tree, not its serial."""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

OUTPUT = Path('/var/lib/node_exporter/textfile/zfs-pool.prom')
FUNCTIONS = {'scrub', 'resilver', 'none'}
STATES = {'scanning', 'finished', 'canceled', 'none'}
VDEV_TYPES = {'disk', 'file', 'mirror', 'raidz', 'draid', 'spare', 'replacing'}
CLASSES = ('logs', 'l2cache', 'spares', 'special', 'dedup')
LAST_SCRUB = re.compile(r'(zfs_pool_last_scrub_\w+)\{pool="(.*)"\} (\d+)')


def run(*argv):
    return subprocess.run(argv, capture_output=True, text=True, errors='replace', timeout=60, check=True).stdout


def escape(value):
    return str(value).replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n')


def tree(children, prefix):
    """(label, vdev) by position: disk0, mirror1/disk0, logs/disk0."""
    for index, vdev in enumerate(children.values()):
        kind = vdev.get('vdev_type')
        label = f'{prefix}{kind if kind in VDEV_TYPES else "other"}{index}'
        yield label, vdev
        yield from tree(vdev.get('vdevs', {}), f'{label}/')


def samples(pools, sizes, previous):
    for name, pool in pools.items():
        labels = {'pool': name}
        for metric, text, scale in zip(('size_bytes', 'allocated_bytes', 'free_bytes', 'capacity_ratio',
                                        'fragmentation_ratio'), sizes.get(name, ()), (1, 1, 1, 100, 100)):
            if text.isdigit():  # "-" when ZFS has no figure
                yield f'zfs_pool_{metric}', labels, int(text) if scale == 1 else int(text) / scale
        if 'error_count' in pool:  # zpool leaves it out when it can't tell, as on a broken pool
            yield 'zfs_pool_data_errors', labels, int(pool['error_count'])

        scan = pool.get('scan_stats', {})
        function, state = scan.get('function', 'NONE').lower(), scan.get('state', 'NONE').lower()
        yield 'zfs_pool_scan_info', {**labels, 'function': function if function in FUNCTIONS else 'other',
                                     'state': state if state in STATES else 'other'}, 1
        # ZFS keeps only the latest scan: a running or canceled scrub, or a resilver, hides the last result.
        if (function, state) == ('scrub', 'finished'):
            end = int(scan['end_time'])
            last = {'timestamp_seconds': end, 'duration_seconds': end - int(scan['start_time']),
                    'repaired_bytes': int(scan['processed']), 'errors': int(scan['errors'])}
            for key, value in last.items():
                yield f'zfs_pool_last_scrub_{key}', labels, value
        else:
            for metric, value in previous.get(escape(name), []):
                yield metric, labels, value

        root, = pool['vdevs'].values()
        vdevs = [('root', root, True), *((*item, True) for item in tree(root.get('vdevs', {}), ''))]
        for group in CLASSES:  # spares carry no error counters
            vdevs += [(*item, group != 'spares') for item in tree(pool.get(group, {}), f'{group}/')]
        for label, vdev, counted in vdevs:
            where = {**labels, 'vdev': label}
            if counted:
                for kind in ('read', 'write', 'checksum'):
                    yield 'zfs_vdev_errors', {**where, 'type': kind}, int(vdev[f'{kind}_errors'])
            if 'slow_ios' in vdev:  # leaves only
                yield 'zfs_vdev_slow_ios', where, int(vdev['slow_ios'])
            yield 'zfs_vdev_online', where, int(vdev['state'] in ('ONLINE', 'AVAIL', 'INUSE'))


def main():
    pools = json.loads(run('zpool', 'status', '-j', '-p'))['pools']
    if not pools:
        raise SystemExit('zpool status listed no pool')
    rows = run('zpool', 'list', '-Hp', '-o', 'name,size,alloc,free,cap,frag').splitlines()
    sizes = {row.split('\t')[0]: row.split('\t')[1:] for row in rows}
    previous = {}
    try:
        for line in OUTPUT.read_text().splitlines():
            if match := LAST_SCRUB.fullmatch(line):
                previous.setdefault(match[2], []).append((match[1], int(match[3])))
    except OSError:
        pass
    lines = []
    for metric, labels, value in sorted(samples(pools, sizes, previous), key=lambda sample: sample[0]):
        inner = ','.join(f'{key}="{escape(text)}"' for key, text in labels.items())
        lines.append(f'{metric}{{{inner}}} {value}\n')
    # The temporary name doesn't end in .prom, so node-exporter never reads a half-written file.
    with tempfile.NamedTemporaryFile(dir=OUTPUT.parent, mode='w', delete=False) as stream:
        stream.write(''.join(lines))
        os.fchmod(stream.fileno(), 0o644)
    os.replace(stream.name, OUTPUT)


if __name__ == '__main__':
    main()

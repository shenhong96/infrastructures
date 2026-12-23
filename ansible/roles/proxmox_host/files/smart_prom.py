#!/usr/bin/python3
"""Per-disk SMART as numbers for node-exporter's textfile collector (smart-prom.timer), with each disk's role.
Read only: no self-test is ever started, and -n standby leaves a spun-down disk asleep. Of a disk's identity
only the model and the last four serial characters leave the host."""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

TEXTFILE = Path('/var/lib/node_exporter/textfile/smart.prom')
STATE = Path('/var/lib/node_exporter/smart-state.json')
SNAPRAID_CONF = Path('/etc/snapraid.conf')
MOUNTS = {'/mnt/cache': ('cache', 'cache'), '/mnt/ext_WD_My_Passport': ('passport', 'backup-usb')}
# Only the attributes the drive reports are exported; vendor-packed ones (1, 188) are left out.
ATA = {5: 'reallocated_sectors', 187: 'reported_uncorrect', 197: 'pending_sectors',
       198: 'offline_uncorrectable', 199: 'udma_crc_errors'}
NVME = {'critical_warning': 'nvme_critical_warning', 'media_errors': 'nvme_media_errors',
        'percentage_used': 'nvme_percentage_used', 'available_spare': 'nvme_available_spare_percent'}


def run(*argv, check=True):
    return subprocess.run(argv, capture_output=True, text=True, errors='replace', timeout=60, check=check).stdout


def disks():
    def walk(node):
        yield node
        for child in node.get('children', []):
            yield from walk(child)

    found = []
    for disk in json.loads(run('lsblk', '-J', '-o', 'NAME,TYPE,MODEL,SERIAL,MOUNTPOINTS'))['blockdevices']:
        if disk['type'] == 'disk' and disk['name'].startswith(('sd', 'nvme')):
            nodes = list(walk(disk))
            found.append({'name': disk['name'], 'model': disk['model'] or '', 'serial': disk['serial'] or '',
                          'names': {n['name'] for n in nodes},
                          'mounts': {m for n in nodes for m in n['mountpoints'] if m}})
    return found


def roles(found):
    """{device: (disk label, role, mountpoint)}, derived afresh each run: sdX names move across reboots."""
    mounted = {mount: disk['name'] for disk in found for mount in disk['mounts']}
    result = {}

    def claim(path, label, role):
        # The deepest mount holding path. Never "/": it would take over the folder of an unmounted disk.
        mount = max((m for m in mounted if m != '/' and (path == m or path.startswith(m + '/'))),
                    key=len, default=None)
        if mount:
            result.setdefault(mounted[mount], (label, role, mount))

    for line in SNAPRAID_CONF.read_text().splitlines():
        if data := re.fullmatch(r'\s*(?:data|disk)\s+(\S+)\s+(\S+)\s*', line):
            claim(data[2].rstrip('/'), data[1], 'snapraid-data')
        elif parity := re.fullmatch(r'\s*(?:([2-6])-|(z)-)?parity\s+(\S+)\s*', line):
            level = parity[1] or ('3' if parity[2] else '1')
            claim(parity[3].split(',')[0], f'parity{level}', 'snapraid-parity')
    for mount, (label, role) in MOUNTS.items():
        claim(mount, label, role)

    def leaves(node):
        if isinstance(node, dict):
            if 'vdev_type' in node and 'vdevs' not in node and 'path' in node:
                yield node['path']
            else:
                for child in node.values():
                    yield from leaves(child)

    for name, pool in json.loads(run('zpool', 'status', '-j', '-P'))['pools'].items():
        members = []
        for path in leaves(pool):
            nodes = {os.path.basename(path), os.path.basename(os.path.realpath(path))}
            members += [d['name'] for d in found if d['names'] & nodes and d['name'] not in members]
        for number, device in enumerate(members, 1):
            label = name.lower() if number == 1 else f'{name.lower()}-{number}'
            result.setdefault(device, (label, 'zfs', ''))
    for disk in found:
        result.setdefault(disk['name'], (disk['name'], 'unassigned', ''))
    return result


def read(device):
    """(status, values). status: ok (full reading), standby (left asleep) or failed."""
    kind = 'nvme' if device.startswith('nvme') else 'sat'
    try:
        # smartctl's exit status carries health flags (bits 3-7), so only its JSON decides.
        data = json.loads(run('smartctl', '--json', '-n', 'standby,0', '-i', '-H', '-A', '-d', kind,
                              f'/dev/{device}', check=False))
    except (OSError, subprocess.SubprocessError, ValueError):
        return 'failed', {}
    table = data.get('ata_smart_attributes', {}).get('table')
    log = data.get('nvme_smart_health_information_log')
    values = {}
    if 'passed' in data.get('smart_status', {}):
        values['healthy'] = int(data['smart_status']['passed'])
    for key, value in (('temperature_celsius', data.get('temperature', {}).get('current')),
                       ('power_on_hours', data.get('power_on_time', {}).get('hours'))):
        if value is not None:
            values[key] = value
    for row in table or []:
        if row['id'] in ATA:
            values[ATA[row['id']]] = row['raw']['value']
    for key, name in NVME.items():
        if key in (log or {}):
            values[name] = log[key]
    if table is not None or log is not None:
        return 'ok', values
    messages = data.get('smartctl', {}).get('messages', [])
    asleep = any(m.get('string', '').startswith('Device is in STANDBY') for m in messages)
    return ('standby' if asleep and not values else 'failed'), values


def publish(path, text, mode):
    with tempfile.NamedTemporaryFile(dir=path.parent, mode='w', delete=False) as stream:
        stream.write(text)
        os.fchmod(stream.fileno(), mode)
    os.replace(stream.name, path)


def escape(value):
    return str(value).replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n')


def main():
    found = disks()
    assigned = roles(found)
    try:
        state = json.loads(STATE.read_text())
    except (OSError, ValueError):
        state = {}
    now = int(time.time())
    samples = [('collector_last_run_timestamp_seconds', {}, now)]
    for disk in found:
        label, role, mount = assigned[disk['name']]
        tail = disk['serial'][-4:]
        # A replaced disk has another serial, so it never inherits the old one's values.
        previous = state.get(f'{label}:{tail}', {})
        status, values = read(disk['name'])
        if status == 'ok':
            entry = {'values': values, 'last_read': now}
        else:
            entry = {**previous, 'values': {**previous.get('values', {}), **values}}
            if 'last_read' not in entry:
                entry.setdefault('first_seen', now)
        state[f'{label}:{tail}'] = entry
        samples.append(('disk_info', {'disk': label, 'device': disk['name'], 'role': role, 'mount': mount,
                                      'model': disk['model'], 'serial_tail': tail}, 1))
        current = {**entry['values'], 'collect_success': int(status != 'failed'), 'standby': int(status == 'standby')}
        if 'last_read' in entry:
            current['last_read_timestamp_seconds'] = entry['last_read']
        else:  # asleep or unreadable at every run so far: the age SmartDiskUnread goes by
            current['first_seen_timestamp_seconds'] = entry['first_seen']
        samples += [(name, {'disk': label}, value) for name, value in current.items()]
    lines = []
    for name, labels, value in sorted(samples, key=lambda sample: sample[0]):
        inner = ','.join(f'{key}="{escape(text)}"' for key, text in labels.items())
        lines.append(f'smart_{name}{{{inner}}} {int(value)}\n' if labels else f'smart_{name} {int(value)}\n')
    publish(STATE, json.dumps(state), 0o600)
    publish(TEXTFILE, ''.join(lines), 0o644)


if __name__ == '__main__':
    main()

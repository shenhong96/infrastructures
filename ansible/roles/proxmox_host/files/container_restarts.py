#!/usr/bin/python3
"""Reads only; guest output is untrusted."""
import os
from pathlib import Path
import re
import sys
import tempfile

from apt_evidence import capture

ROOT = Path('/var/lib/node_exporter/textfile')
NAMES = {'101': 'fileserver', '104': 'proxy', '110': 'media', '111': 'apps', '112': 'nextcloud',
         '116': 'gitlab', '118': 'vpn', '120': 'control', '122': 'monitoring'}
NAME = re.compile(r'[A-Za-z0-9@._:-]{1,128}')  # nothing that can break out of a label
STATES = {'created', 'restarting', 'running', 'removing', 'paused', 'exited', 'dead'}
MAX_CONTAINERS = 200  # per guest, so a hostile one can't flood Prometheus with series
# Fails when `docker ps` does, not only inspect. A guest without Docker has nothing to say.
INSPECT = ('command -v docker >/dev/null || exit 0; ids=$(docker ps -aq) && echo "$ids" | '
           'xargs -r docker inspect -f "{{.Name}} {{.RestartCount}} {{.State.Status}}"')


def run(args):
    return capture(args, 30)


def containers(output):
    found = {}
    for line in output.splitlines():
        fields = line.split()
        if len(fields) != 3 or len(found) >= MAX_CONTAINERS:
            continue
        name = fields[0].removeprefix('/')
        if NAME.fullmatch(name) and re.fullmatch(r'[0-9]{1,12}', fields[1]) and fields[2] in STATES:
            found[name] = (int(fields[1]), fields[2])  # keyed: a repeated series would break the scrape
    return found


def publish(text):
    with tempfile.NamedTemporaryFile(dir=ROOT, mode='w', delete=False) as stream:
        stream.write(text)
        os.fchmod(stream.fileno(), 0o644)
    os.replace(stream.name, ROOT / 'container-restarts.prom')


def main():
    restarts, states, collected, failed = [], [], [], False
    listed = run(['pct', 'list'])
    for line in (listed[1] if listed else '').splitlines():
        fields = line.split()
        if len(fields) < 2 or not fields[0].isdigit() or fields[1] != 'running':
            continue
        done = run(['pct', 'exec', fields[0], '--', 'sh', '-c', INSPECT])
        found = containers(done[1]) if done else {}
        # A failed status with containers listed is one removed between ps and inspect, not a failed read.
        read = bool(done) and (done[0] == 0 or bool(found))
        failed |= not read
        host = NAMES.get(fields[0], f'ct{fields[0]}')
        collected.append(f'homelab_container_collect_success{{host="{host}"}} {int(read)}\n')
        for name, (count, state) in found.items():
            labels = f'host="{host}",container="{name}"'
            restarts.append(f'homelab_container_restarts{{{labels}}} {count}\n')
            states.append(f'homelab_container_state{{{labels},state="{state}"}} 1\n')
    publish(''.join(restarts + states + collected))
    # Every guest with Docker runs Alloy, so no container at all means the collection failed.
    return 1 if failed or not restarts else 0


if __name__ == '__main__':
    sys.exit(main())

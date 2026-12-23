#!/usr/bin/python3
"""Pending OS updates and reboot state of the Proxmox host and its running containers, as a
node-exporter textfile (apt.prom), daily from apt-evidence.timer. Installs and upgrades nothing:
in a container it refreshes the package lists, everywhere it only simulates a dist-upgrade.

Hermes reads these metrics and has public egress, and a list of unpatched packages is an attack
map: only NOTABLE packages are named, the rest are counts. Container output is untrusted."""
import functools
import os
from pathlib import Path
import re
import select
import subprocess
import sys
import tempfile
import time

ROOT = Path('/var/lib/node_exporter/textfile')
BOOT = Path('/boot')
# In the order proxmox-boot-tool reads them: a one-time pin beats the permanent one.
PINS = (Path('/etc/kernel/next-boot-pin'), Path('/etc/kernel/proxmox-boot-pin'))
# The `host` label of the guest's other metrics and log lines (stacks/host-monitoring/lxc-cpu/metrics.sh).
NAMES = {'101': 'fileserver', '104': 'proxy', '110': 'media', '111': 'apps', '112': 'nextcloud',
         '116': 'gitlab', '118': 'vpn', '120': 'control', '122': 'monitoring'}
NOTABLE = re.compile(r'pve-manager|proxmox-kernel-[0-9]+\.[0-9]+|pve-container|lxc-pve|qemu-server|zfsutils-linux|'
                     r'openssh-server|openssl|libc6|systemd|sudo|docker-ce|containerd\.io|runc|gitlab-ce|'
                     r'jellyfin-server|nginx|samba|mariadb-server|php[0-9]+\.[0-9]+-fpm|alloy')
MAX_NAMED = 40  # per machine, so a hostile container can't flood Prometheus with series
VERSION = re.compile(r'[A-Za-z0-9.+:~-]{1,64}')
# "Inst name [installed] (candidate origin, origin [arch])". A new install has no [installed].
UPGRADE = re.compile(r'Inst (\S+) \[([^\]]*)\] \((\S+) ([^)]*)\)')
KERNEL = re.compile(r'[0-9]+\.[0-9]+\.[0-9]+-[0-9]+-pve')
NEW_KERNEL = re.compile(r'^Inst proxmox-kernel-([0-9]+\.[0-9]+\.[0-9]+-[0-9]+-pve)(?:-signed)? ', re.M)
FLAGS = ('[ -x /usr/bin/unattended-upgrade ] && apt-config dump APT::Periodic::Unattended-Upgrade; '
         '[ -e /run/reboot-required ] && echo reboot-required; true')
# Seconds. Every container at its limit must still fit the unit's TimeoutStartSec.
UPDATE, SIMULATE, PROBE = 120, 60, 20
MAX_OUTPUT = 4 * 1024 * 1024  # bytes of one command's output held in memory; a guest writes it


def capture(args, limit, env=None):
    """(exit status, stdout), or None if the command could not run, ran past limit seconds or wrote more
    than MAX_OUTPUT bytes. A guest's output is never buffered whole; stderr is dropped.
    container_restarts.py uses it too."""
    deadline = time.monotonic() + limit
    try:
        process = subprocess.Popen(args, bufsize=0, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
    except OSError:
        return None
    out = bytearray()
    with process:
        try:
            while len(out) <= MAX_OUTPUT:
                left = deadline - time.monotonic()
                if left <= 0 or not select.select([process.stdout], [], [], left)[0]:
                    break
                chunk = process.stdout.read(65536)
                if not chunk:
                    process.wait(max(0, deadline - time.monotonic()))
                    return process.returncode, out.decode(errors='replace')
                out += chunk
        except subprocess.TimeoutExpired:
            pass
        finally:
            process.kill()  # does nothing once it has been waited for
    return None


def run(args, limit):
    """The command's stdout, or None if it failed, ran past limit seconds or wrote too much."""
    done = capture(args, limit, {**os.environ, 'LC_ALL': 'C'})
    return done[1] if done and done[0] == 0 else None


def guest(vmid, command, limit):
    """run() inside a container. The inner timeout stops a command that hangs there."""
    return run(['pct', 'exec', vmid, '--', 'env', 'LC_ALL=C', 'timeout', '-k', '5', str(limit), *command],
               limit + 15)


def sample(name, value, **labels):
    text = ','.join(f'{key}="{label}"' for key, label in labels.items())
    return f'{name}{{{text}}} {value}'


def collect(machine, execute):
    """One machine's samples, plus the raw outputs. execute(command, seconds) returns stdout or None."""
    simulated = execute(['apt-get', '-s', 'dist-upgrade'], SIMULATE)
    flags = execute(['sh', '-c', FLAGS], PROBE)
    samples = [
        sample('homelab_apt_collect_success', int(simulated is not None and flags is not None), machine=machine),
        sample('homelab_apt_collect_timestamp_seconds', int(time.time()), machine=machine)]
    if simulated is not None:  # unknown is not zero: a failed simulation publishes no counts
        upgrades = [match.groups() for line in simulated.splitlines() if (match := UPGRADE.match(line))]
        security = ['security' in origin.lower() for *_, origin in upgrades]
        samples.append(sample('homelab_apt_upgrades_pending', len(upgrades), machine=machine))
        samples.append(sample('homelab_apt_security_upgrades_pending', sum(security), machine=machine))
        named = {}
        for (package, installed, candidate, _), is_security in zip(upgrades, security):
            if NOTABLE.fullmatch(package) and VERSION.fullmatch(installed) and VERSION.fullmatch(candidate):
                named[package] = sample('homelab_apt_upgrade_info', 1, machine=machine, package=package,
                                        installed=installed, candidate=candidate,
                                        security='true' if is_security else 'false')
        samples += list(named.values())[:MAX_NAMED]
    if flags is not None:
        auto = re.search(r'^APT::Periodic::Unattended-Upgrade "(?!0?")', flags, re.M)
        samples.append(sample('homelab_apt_auto_upgrade_enabled', int(bool(auto)), machine=machine))
    return samples, simulated, flags


def version_key(version):
    return [int(number) for number in re.findall(r'[0-9]+', version)]


def first_line(path):
    try:
        return path.read_text().split('\n', 1)[0].strip()
    except FileNotFoundError:
        return ''


def next_boot_kernel():
    """The pinned kernel, else the newest one installed. None if neither can be told."""
    pinned = next(filter(None, map(first_line, PINS)), None)
    installed = (path.name.removeprefix('vmlinuz-') for path in BOOT.glob('vmlinuz-*'))
    kernel = pinned or max(filter(KERNEL.fullmatch, installed), key=version_key, default=None)
    return kernel if kernel and VERSION.fullmatch(kernel) else None


def host():
    """The host's samples and whether all of it was read. Its lists are pve-daily-update's job."""
    samples, simulated, flags = collect('proxmox', run)
    running, next_boot = os.uname().release, next_boot_kernel()
    if next_boot and VERSION.fullmatch(running):
        candidate = 'unknown'
        if simulated is not None:
            candidate = max(NEW_KERNEL.findall(simulated), key=version_key, default='none')
        samples.append(sample('homelab_kernel_info', 1, machine='proxmox', running=running,
                              next_boot=next_boot, candidate=candidate))
        flagged = 'reboot-required' in (flags or '').splitlines()
        samples.append(sample('homelab_reboot_required', int(flagged or next_boot != running), machine='proxmox'))
    return samples, simulated is not None and flags is not None and next_boot is not None


def container(vmid):
    """A container's samples and whether its packages could be read."""
    machine = NAMES.get(vmid, f'ct{vmid}')
    execute = functools.partial(guest, vmid)
    # Lists only. Without it a container with no apt timer is counted against lists from months ago.
    updated = execute(['apt-get', 'update', '-q', '-o', 'APT::Update::Error-Mode=any'], UPDATE) is not None
    samples, simulated, flags = collect(machine, execute)
    samples.append(sample('homelab_apt_update_success', int(updated), machine=machine))
    # A container has no kernel of its own and may never write the flag, so no 0 here.
    if 'reboot-required' in (flags or '').splitlines():
        samples.append(sample('homelab_reboot_required', 1, machine=machine))
    return samples, simulated is not None


def publish(samples):
    with tempfile.NamedTemporaryFile(dir=ROOT, mode='w', delete=False) as stream:
        stream.write(''.join(f'{line}\n' for line in sorted(samples)))  # sorted: one block per metric
        os.fchmod(stream.fileno(), 0o644)
    os.replace(stream.name, ROOT / 'apt.prom')


def main():
    samples, host_read = host()
    containers_read = 0
    for line in (run(['pct', 'list'], 60) or '').splitlines():
        fields = line.split()  # VMID Status [Lock] Name
        if len(fields) > 1 and fields[0].isdigit() and fields[1] == 'running':
            found, read = container(fields[0])
            samples += found
            containers_read += read
    publish(samples)
    return 0 if host_read and containers_read else 1


if __name__ == '__main__':
    sys.exit(main())

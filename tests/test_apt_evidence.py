"""No Proxmox host, container or apt required: every command is faked."""
import importlib.util
import os
import re
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'ansible/roles/proxmox_host/files/apt_evidence.py'

# Made-up versions: this repository is public, and real ones would say what is unpatched.
SIMULATE = '''Reading package lists...
The following packages have been kept back:
  alloy
Inst libc6 [9.1-1] (9.1-1+deb99u1 Debian-Security:99/stable-security [amd64])
Inst openssl [9.0.1-0ubuntu1] (9.0.1-0ubuntu1.2 Ubuntu:99.04/x-updates, Ubuntu:99.04/x-security [amd64]) []
Inst docker-ce [5:99.0.0-1~x] (5:99.1.0-1~x Docker CE:x [amd64])
Inst base-files [99ubuntu1] (99ubuntu1.1 Ubuntu:99.04/x-updates [amd64]) [libc6:amd64 ]
Inst kpartx (9.9.9-1 Debian:99.1/stable [amd64])
Inst proxmox-kernel-8.1.13-21-pve-signed (8.1.13-21 Proxmox Debian Repository:stable [amd64])
Inst proxmox-kernel-8.1.2-9-pve-signed (8.1.2-9 Proxmox Debian Repository:stable [amd64])
Inst proxmox-kernel-8.1 [8.1.2-1] (8.1.13-21 Proxmox Debian Repository:stable [amd64])
Conf libc6 (9.1-1+deb99u1 Debian-Security:99/stable-security [amd64])
Remv libgone [1.0-1]
'''


class AptEvidence(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location('apt_evidence', SOURCE)
        module = self.a = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        module.ROOT = module.BOOT = self.dir
        module.PINS = (self.dir / 'next-boot-pin', self.dir / 'proxmox-boot-pin')
        for version in ('8.1.2-1-pve', '8.0.11-4-pve', '7.9.13-6-pve'):
            (self.dir / f'vmlinuz-{version}').touch()
        uname = patch.object(module.os, 'uname', return_value=SimpleNamespace(release='8.1.2-1-pve'))
        uname.start()
        self.addCleanup(uname.stop)
        module.run = self.fake_run
        self.commands = []
        self.pct_list = 'VMID       Status     Lock         Name\n101        running                 File-Server\n' \
                        '104        running    backup       Proxy\n121        stopped                 diag\n' \
                        '123        running                 new\n'
        # (machine, command) -> stdout, None for a failed command. 'host' is the host, else the vmid.
        self.answers = {}

    def fake_run(self, args, limit):
        if args == ['pct', 'list']:
            return self.pct_list
        where, command = 'host', args
        if args[0] == 'pct':
            where, command = args[2], args[args.index('timeout') + 4:]
        self.commands.append((where, command))
        key = {'apt-get': 'update' if command[1] == 'update' else 'simulate', 'sh': 'flags'}[command[0]]
        return self.answers.get((where, key), {'update': '', 'simulate': SIMULATE, 'flags': ''}[key])

    def published(self, status=0):
        self.assertEqual(self.a.main(), status)
        return (self.dir / 'apt.prom').read_text().splitlines()

    def value(self, lines, metric, machine):
        found = [line.rsplit(' ', 1)[1] for line in lines if line.startswith(f'{metric}{{machine="{machine}"')]
        self.assertLessEqual(len(found), 1, found)
        return float(found[0]) if found else None

    def info(self, lines, machine):
        return dict(re.findall(rf'^homelab_apt_upgrade_info{{machine="{machine}",package="([^"]+)",(.*)}} 1$',
                               '\n'.join(lines), re.M))

    def test_upgrades_need_an_old_version_and_security_comes_from_the_origin(self):
        lines = self.published()
        for machine in ('proxmox', 'fileserver', 'proxy', 'ct123'):
            self.assertEqual(self.value(lines, 'homelab_apt_upgrades_pending', machine), 5, machine)
            self.assertEqual(self.value(lines, 'homelab_apt_security_upgrades_pending', machine), 2, machine)
            self.assertEqual(self.value(lines, 'homelab_apt_collect_success', machine), 1, machine)
            self.assertIsNotNone(self.value(lines, 'homelab_apt_collect_timestamp_seconds', machine))
        self.assertEqual(self.info(lines, 'proxy'), {
            'libc6': 'installed="9.1-1",candidate="9.1-1+deb99u1",security="true"',
            'openssl': 'installed="9.0.1-0ubuntu1",candidate="9.0.1-0ubuntu1.2",security="true"',
            'docker-ce': 'installed="5:99.0.0-1~x",candidate="5:99.1.0-1~x",security="false"',
            'proxmox-kernel-8.1': 'installed="8.1.2-1",candidate="8.1.13-21",security="false"'})
        self.assertEqual(len(lines), len(set(lines)))
        self.assertNotIn('121', ''.join(command[0] for command in self.commands))

    def test_nothing_is_installed_and_only_containers_refresh_their_lists(self):
        self.published()
        apt = [(where, command[1:]) for where, command in self.commands if command[0] == 'apt-get']
        self.assertEqual({tuple(command) for _, command in apt},
                         {('-s', 'dist-upgrade'), ('update', '-q', '-o', 'APT::Update::Error-Mode=any')})
        self.assertEqual({where for where, command in apt if command[0] == 'update'}, {'101', '104', '123'})

    def test_kernels_sort_by_number_and_a_newer_one_means_reboot(self):
        lines = self.published()
        self.assertIn('homelab_kernel_info{machine="proxmox",running="8.1.2-1-pve",next_boot="8.1.2-1-pve",'
                      'candidate="8.1.13-21-pve"} 1', lines)
        self.assertEqual(self.value(lines, 'homelab_reboot_required', 'proxmox'), 0)
        (self.dir / 'vmlinuz-8.1.13-21-pve').touch()
        lines = self.published()
        self.assertIn('next_boot="8.1.13-21-pve"', '\n'.join(lines))
        self.assertEqual(self.value(lines, 'homelab_reboot_required', 'proxmox'), 1)

    def test_a_pin_decides_the_next_boot_and_a_one_time_pin_beats_it(self):
        (self.dir / 'vmlinuz-8.1.13-21-pve').touch()
        (self.dir / 'proxmox-boot-pin').write_text('8.1.2-1-pve\n')
        lines = self.published()
        self.assertIn('next_boot="8.1.2-1-pve"', '\n'.join(lines))
        self.assertEqual(self.value(lines, 'homelab_reboot_required', 'proxmox'), 0)
        (self.dir / 'next-boot-pin').write_text('8.0.11-4-pve\n')
        self.assertIn('next_boot="8.0.11-4-pve"', '\n'.join(self.published()))

    def test_reboot_flag_and_auto_upgrades(self):
        self.answers[('host', 'flags')] = 'reboot-required\n'
        self.answers[('101', 'flags')] = 'APT::Periodic::Unattended-Upgrade "1";\nreboot-required\n'
        self.answers[('104', 'flags')] = 'APT::Periodic::Unattended-Upgrade "0";\n'
        lines = self.published()
        self.assertEqual(self.value(lines, 'homelab_reboot_required', 'proxmox'), 1)
        self.assertEqual(self.value(lines, 'homelab_reboot_required', 'fileserver'), 1)
        self.assertIsNone(self.value(lines, 'homelab_reboot_required', 'proxy'))  # unknown, not 0
        self.assertEqual(self.value(lines, 'homelab_apt_auto_upgrade_enabled', 'fileserver'), 1)
        self.assertEqual(self.value(lines, 'homelab_apt_auto_upgrade_enabled', 'proxy'), 0)
        self.assertEqual(self.value(lines, 'homelab_apt_auto_upgrade_enabled', 'ct123'), 0)

    def test_container_output_cannot_add_names_labels_or_endless_series(self):
        self.answers[('101', 'simulate')] = (
            'Inst evil-package [1] (2 Ubuntu:99.04/x [amd64])\n'
            'Inst opensslx [1] (2 Ubuntu:99.04/x [amd64])\n'
            'Inst openssl [1",secret="x] (2 Ubuntu:99.04/x [amd64])\n'
            f'Inst sudo [1] ({"9" * 65} Ubuntu:99.04/x [amd64])\n'
            + ''.join(f'Inst php{n}.0-fpm [1] (2 Ubuntu:99.04/x [amd64])\n' for n in range(500)))
        lines = self.published()
        self.assertEqual(self.value(lines, 'homelab_apt_upgrades_pending', 'fileserver'), 504)
        named = self.info(lines, 'fileserver')
        self.assertEqual(len(named), self.a.MAX_NAMED)
        self.assertTrue(all(re.fullmatch(r'php\d+\.0-fpm', package) for package in named))
        self.assertNotIn('secret', '\n'.join(lines))

    def test_a_failed_container_is_unknown_not_clean_and_does_not_fail_the_job(self):
        self.answers[('101', 'update')] = None
        self.answers[('104', 'update')] = self.answers[('104', 'simulate')] = self.answers[('104', 'flags')] = None
        lines = self.published()
        self.assertEqual(self.value(lines, 'homelab_apt_update_success', 'fileserver'), 0)
        self.assertEqual(self.value(lines, 'homelab_apt_upgrades_pending', 'fileserver'), 5)
        self.assertEqual(self.value(lines, 'homelab_apt_collect_success', 'proxy'), 0)
        self.assertIsNone(self.value(lines, 'homelab_apt_upgrades_pending', 'proxy'))
        self.assertIsNone(self.value(lines, 'homelab_apt_security_upgrades_pending', 'proxy'))
        self.assertEqual(self.value(lines, 'homelab_apt_update_success', 'ct123'), 1)
        self.assertIsNone(self.value(lines, 'homelab_apt_update_success', 'proxmox'))

    def test_the_job_fails_without_the_host_or_without_any_container(self):
        self.answers[('host', 'simulate')] = None
        lines = self.published(status=1)
        self.assertEqual(self.value(lines, 'homelab_apt_collect_success', 'proxmox'), 0)
        self.assertIn('candidate="unknown"', '\n'.join(lines))
        self.assertEqual(self.value(lines, 'homelab_apt_upgrades_pending', 'proxy'), 5)
        del self.answers[('host', 'simulate')]
        for vmid in ('101', '104', '123'):
            self.answers[(vmid, 'simulate')] = None
        self.published(status=1)
        self.pct_list = None
        self.published(status=1)

    def test_a_real_command_that_fails_or_hangs_is_none(self):
        spec = importlib.util.spec_from_file_location('apt_evidence_real', SOURCE)
        real = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(real)
        self.assertEqual(real.run(['sh', '-c', 'echo "$LC_ALL"'], 10), 'C\n')
        self.assertIsNone(real.run(['sh', '-c', 'echo partial; exit 100'], 10))
        self.assertIsNone(real.run(['sleep', '5'], 0.1))
        self.assertIsNone(real.run([os.devnull], 10))

    def test_a_command_that_writes_too_much_is_a_failure_not_a_buffer(self):
        spec = importlib.util.spec_from_file_location('apt_evidence_capped', SOURCE)
        real = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(real)
        real.MAX_OUTPUT = 100_000
        self.assertEqual(real.run(['head', '-c', '100000', '/dev/zero'], 10), '\0' * 100_000)
        self.assertIsNone(real.run(['head', '-c', '100001', '/dev/zero'], 10))
        started = time.monotonic()
        self.assertIsNone(real.run(['yes'], 30))  # endless: stopped at the cap, not at the limit
        self.assertLess(time.monotonic() - started, 10)

    def test_every_container_at_its_limit_still_fits_the_unit_timeout(self):
        unit = (SOURCE.parent / 'apt-evidence.service').read_text()
        minutes = int(re.search(r'^TimeoutStartSec=(\d+)min$', unit, re.M)[1])
        containers = 10  # nine today and room for one more
        worst = 60 + (self.a.SIMULATE + self.a.PROBE) + containers * (
            self.a.UPDATE + self.a.SIMULATE + self.a.PROBE + 3 * 15)
        self.assertLess(worst, minutes * 60)

    def test_machine_names_match_the_lxc_metrics(self):
        script = (ROOT / 'stacks/host-monitoring/lxc-cpu/metrics.sh').read_text()
        named = dict(re.findall(r'(\d+)=([\w-]+)', re.search(r'-v map="([^"]*)"', script)[1]))
        self.assertEqual(named, self.a.NAMES)


if __name__ == '__main__':
    unittest.main()

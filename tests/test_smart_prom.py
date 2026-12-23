"""No disks, root or network: lsblk, zpool, smartctl and the files are faked. Serials and WWNs are invented."""
import importlib.util
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / 'ansible/roles/proxmox_host/files/smart_prom.py'
BY_ID = '/dev/disk/by-id/nvme-CANARY_SN750_FAKESERIALN111-part1'
SNAPRAID = """parity /mnt/parity1/snapraid.parity
content /mnt/disk2/.snapraid.content
data d1 /mnt/disk1/
data d2 /mnt/disk2/
"""


def disk(name, serial, mount=None, child=None, model='FAKE MODEL'):
    children = [{'name': child or f'{name}1', 'mountpoints': [mount] if mount else []}]
    return {'name': name, 'type': 'disk', 'model': model, 'serial': serial, 'mountpoints': [], 'children': children}


def ata(attributes, passed=True):
    return {'wwn': {'naa': 5, 'id': 'CANARY-WWN'}, 'serial_number': 'CANARY-FULL', 'smart_status': {'passed': passed},
            'temperature': {'current': 44}, 'power_on_time': {'hours': 1000},
            'ata_smart_attributes': {'table': [{'id': i, 'raw': {'value': v}} for i, v in attributes.items()]}}


NVME = {'serial_number': 'CANARY-FULL', 'smart_status': {'passed': True}, 'temperature': {'current': 50},
        'power_on_time': {'hours': 16632},
        'nvme_smart_health_information_log': {'critical_warning': 0, 'media_errors': 0, 'percentage_used': 62,
                                              'available_spare': 100}}
ASLEEP = {'smartctl': {'messages': [{'string': 'Device is in STANDBY mode, exit(0)'}], 'exit_status': 0}}


class SmartProm(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location('smart_prom', SOURCE)
        module = self.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        module.TEXTFILE = Path(tmp.name, 'smart.prom')
        module.STATE = Path(tmp.name, 'smart-state.json')
        module.SNAPRAID_CONF = Path(tmp.name, 'snapraid.conf')
        module.SNAPRAID_CONF.write_text(SNAPRAID)
        self.disks = [
            disk('sda', 'FAKESERIALAAA1', '/mnt/disk1', child='12TB-luks-FAKESERIALAAA1'),
            disk('sdb', 'FAKESERIALBBB2', '/mnt/disk2'),
            disk('sdd', 'FAKESERIALPPP3', '/mnt/parity1', child='hc550-FAKESERIALPPP3'),
            disk('sdf', 'FAKESERIALUSB4', '/mnt/ext_WD_My_Passport'),
            disk('nvme2n1', 'FAKESERIALN111'),
            disk('sdg', 'FAKESERIALXXX5'),
        ]
        self.smart = {d['name']: ata({5: 0, 197: 0, 198: 0, 199: 2}) for d in self.disks}
        self.smart['nvme2n1'] = NVME
        self.vdevs = {'ZFS-DATA': {'vdev_type': 'root', 'vdevs': {
            'leaf': {'vdev_type': 'disk', 'path': BY_ID}}}}
        self.calls = []

        def run(*argv, check=True):
            self.calls.append(argv)
            if argv[0] == 'lsblk':
                return json.dumps({'blockdevices': [{'name': 'loop0', 'type': 'loop', 'mountpoints': []}, *self.disks]})
            if argv[0] == 'zpool':
                return json.dumps({'pools': {'ZFS-DATA': {'scan_stats': {}, 'vdevs': self.vdevs}}})
            answer = self.smart[argv[-1].removeprefix('/dev/')]
            return answer if isinstance(answer, str) else json.dumps(answer)

        module.run = run
        link = patch.object(module.os.path, 'realpath', lambda path: '/dev/nvme2n11' if path == BY_ID else path)
        link.start()
        self.addCleanup(link.stop)

    def collect(self, at=1000):
        with patch.object(self.m.time, 'time', lambda: at):
            self.m.main()
        return self.m.TEXTFILE.read_text()

    def value(self, text, metric, label):
        found = re.search(rf'^smart_{metric}\{{disk="{label}"\}} (\d+)$', text, re.M)
        return int(found[1]) if found else None

    def info(self, text):
        return {m[1]: (m[2], m[3], m[4]) for m in re.finditer(
            r'^smart_disk_info\{disk="([^"]+)",device="([^"]+)",role="([^"]+)",mount="([^"]*)"', text, re.M)}

    def test_roles_follow_the_mounts_through_luks_and_zfs(self):
        text = self.collect()
        self.assertEqual(self.info(text), {
            'd1': ('sda', 'snapraid-data', '/mnt/disk1'), 'd2': ('sdb', 'snapraid-data', '/mnt/disk2'),
            'parity1': ('sdd', 'snapraid-parity', '/mnt/parity1'),
            'passport': ('sdf', 'backup-usb', '/mnt/ext_WD_My_Passport'),
            'zfs-data': ('nvme2n1', 'zfs', ''), 'sdg': ('sdg', 'unassigned', '')})
        self.assertIn('model="FAKE MODEL",serial_tail="AAA1"} 1', text)

    def test_a_device_rename_keeps_the_disk_label(self):
        self.disks[0]['name'], self.disks[1]['name'] = 'sdb', 'sda'
        info = self.info(self.collect())
        self.assertEqual((info['d1'][0], info['d2'][0]), ('sdb', 'sda'))

    def test_an_unmounted_data_disk_is_not_given_another_disks_name(self):
        self.disks[0]['children'][0]['mountpoints'] = []
        self.disks[5]['children'][0]['mountpoints'] = ['/']
        info = self.info(self.collect())
        self.assertNotIn('d1', info)
        self.assertEqual(info['sda'], ('sda', 'unassigned', ''))

    def test_ata_and_nvme_values_and_what_the_drive_does_not_report(self):
        text = self.collect()
        self.assertEqual(self.value(text, 'udma_crc_errors', 'd1'), 2)
        self.assertEqual(self.value(text, 'temperature_celsius', 'd1'), 44)
        self.assertEqual(self.value(text, 'healthy', 'd1'), 1)
        self.assertIsNone(self.value(text, 'reported_uncorrect', 'd1'))
        self.assertEqual(self.value(text, 'nvme_percentage_used', 'zfs-data'), 62)
        self.assertEqual(self.value(text, 'nvme_available_spare_percent', 'zfs-data'), 100)
        self.assertIsNone(self.value(text, 'pending_sectors', 'zfs-data'))
        kinds = {argv[-1]: argv[argv.index('-d') + 1] for argv in self.calls if argv[0] == 'smartctl'}
        self.assertEqual((kinds['/dev/sda'], kinds['/dev/nvme2n1']), ('sat', 'nvme'))

    def test_never_wakes_a_disk_or_starts_a_test(self):
        self.collect()
        for argv in (a for a in self.calls if a[0] == 'smartctl'):
            self.assertEqual(argv[argv.index('-n') + 1], 'standby,0')
            self.assertFalse({'-t', '--test', '-x', '-a'} & set(argv))

    def test_a_sleeping_disk_keeps_its_last_reading(self):
        self.collect(at=1000)
        self.smart['sda'] = ASLEEP
        text = self.collect(at=5000)
        self.assertEqual(self.value(text, 'temperature_celsius', 'd1'), 44)
        self.assertEqual(self.value(text, 'standby', 'd1'), 1)
        self.assertEqual(self.value(text, 'collect_success', 'd1'), 1)
        self.assertEqual(self.value(text, 'last_read_timestamp_seconds', 'd1'), 1000)
        self.assertEqual(self.m.STATE.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.m.TEXTFILE.stat().st_mode & 0o777, 0o644)

    def test_a_disk_never_read_says_since_when_until_it_is_read(self):
        self.smart['sda'] = ASLEEP
        self.collect(at=1000)
        text = self.collect(at=5000)
        self.assertEqual(self.value(text, 'first_seen_timestamp_seconds', 'd1'), 1000)
        self.assertIsNone(self.value(text, 'last_read_timestamp_seconds', 'd1'))
        self.assertIsNone(self.value(text, 'first_seen_timestamp_seconds', 'd2'))  # read at once
        self.smart['sda'] = ata({})
        text = self.collect(at=9000)
        self.assertIsNone(self.value(text, 'first_seen_timestamp_seconds', 'd1'))
        self.assertEqual(self.value(text, 'last_read_timestamp_seconds', 'd1'), 9000)

    def test_a_replaced_disk_inherits_nothing(self):
        self.collect()
        self.disks[0]['serial'] = 'FAKESERIALNEW9'
        self.smart['sda'] = ASLEEP
        text = self.collect()
        self.assertIsNone(self.value(text, 'temperature_celsius', 'd1'))
        self.assertIsNone(self.value(text, 'last_read_timestamp_seconds', 'd1'))

    def test_an_unreadable_disk_is_a_failure_not_a_nap(self):
        self.collect(at=1000)
        for answer in ('', {'smartctl': {'messages': [{'string': 'Smartctl open device: /dev/sda failed'}]}}):
            self.smart['sda'] = answer
            text = self.collect(at=5000)
            self.assertEqual(self.value(text, 'collect_success', 'd1'), 0)
            self.assertEqual(self.value(text, 'standby', 'd1'), 0)
            self.assertEqual(self.value(text, 'udma_crc_errors', 'd1'), 2)
            self.assertEqual(self.value(text, 'last_read_timestamp_seconds', 'd1'), 1000)

    def test_a_failed_health_check_shows_even_without_attributes(self):
        self.collect()
        self.smart['sda'] = {'smart_status': {'passed': False}}
        text = self.collect()
        self.assertEqual(self.value(text, 'healthy', 'd1'), 0)
        self.assertEqual(self.value(text, 'collect_success', 'd1'), 0)
        self.assertEqual(self.value(text, 'udma_crc_errors', 'd1'), 2)

    def test_full_serials_wwns_and_paths_stay_on_the_host(self):
        text = self.collect()
        self.assertNotIn('CANARY', text)
        self.assertNotIn('FAKESERIAL', text)
        self.assertNotIn('by-id', text)

    def test_lines_of_one_metric_are_together(self):
        names = [line.split('{')[0].split(' ')[0] for line in self.collect().splitlines()]
        self.assertEqual(names, sorted(names))


if __name__ == '__main__':
    unittest.main()

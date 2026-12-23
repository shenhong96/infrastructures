"""No pools, root or network: zpool's JSON is faked in the layout of OpenZFS 2.3. Serials and guids are invented."""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / 'ansible/roles/proxmox_host/files/zfs_prom.py'
SCRUB = {'function': 'SCRUB', 'state': 'FINISHED', 'start_time': '1797092641', 'end_time': '1797093278',
         'processed': '0', 'errors': '0'}
LIST = 'ZFS-DATA\t996432412672\t679299726848\t317132685824\t68\t73\n'


def vdev(kind, children=None, state='ONLINE', leaf=True, counted=True, **extra):
    data = {'name': 'nvme-CANARY_SN750_FAKESERIAL', 'vdev_type': kind, 'guid': 'CANARY-GUID', 'state': state,
            'path': '/dev/disk/by-id/nvme-CANARY_SN750_FAKESERIAL-part1', **extra}
    if counted:
        data.update(read_errors='0', write_errors='0', checksum_errors='0')
    if children is not None:
        data['vdevs'] = {f'CANARY-{n}': child for n, child in enumerate(children)}
    elif leaf and counted:
        data.setdefault('slow_ios', '0')
    return data


class ZfsProm(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location('zfs_prom', SOURCE)
        module = self.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        module.OUTPUT = Path(tmp.name, 'zfs-pool.prom')
        self.pool = {'state': 'ONLINE', 'status': 'CANARY status text', 'action': 'CANARY action text',
                     'pool_guid': 'CANARY-GUID', 'error_count': '0', 'scan_stats': dict(SCRUB),
                     'vdevs': {'ZFS-DATA': vdev('root', [vdev('disk')])}}
        self.status = lambda: json.dumps({'pools': {'ZFS-DATA': self.pool}})
        module.run = lambda *argv: self.status() if argv[1] == 'status' else LIST

    def collect(self):
        self.m.main()
        text = self.m.OUTPUT.read_text()
        self.assertNotIn('CANARY', text)
        self.assertNotIn('FAKESERIAL', text)
        return dict(line.rsplit(' ', 1) for line in text.splitlines())

    def last_scrub(self, got):
        return {key: value for key, value in got.items() if key.startswith('zfs_pool_last_scrub_')}

    def test_capacity_errors_and_a_finished_scrub(self):
        got = self.collect()
        self.assertEqual(got['zfs_pool_capacity_ratio{pool="ZFS-DATA"}'], '0.68')
        self.assertEqual(got['zfs_pool_fragmentation_ratio{pool="ZFS-DATA"}'], '0.73')
        self.assertEqual(got['zfs_pool_free_bytes{pool="ZFS-DATA"}'], '317132685824')
        self.assertEqual(got['zfs_pool_data_errors{pool="ZFS-DATA"}'], '0')
        self.assertEqual(got['zfs_pool_scan_info{pool="ZFS-DATA",function="scrub",state="finished"}'], '1')
        self.assertEqual(got['zfs_pool_last_scrub_timestamp_seconds{pool="ZFS-DATA"}'], '1797093278')
        self.assertEqual(got['zfs_pool_last_scrub_duration_seconds{pool="ZFS-DATA"}'], '637')
        self.assertEqual(got['zfs_vdev_errors{pool="ZFS-DATA",vdev="root",type="checksum"}'], '0')
        self.assertEqual(got['zfs_vdev_online{pool="ZFS-DATA",vdev="disk0"}'], '1')
        self.assertEqual(got['zfs_vdev_slow_ios{pool="ZFS-DATA",vdev="disk0"}'], '0')
        self.assertNotIn('zfs_vdev_slow_ios{pool="ZFS-DATA",vdev="root"}', got)
        self.assertEqual(self.m.OUTPUT.stat().st_mode & 0o777, 0o644)

    def test_a_running_scrub_a_resilver_and_a_cancel_keep_the_last_result(self):
        kept = self.last_scrub(self.collect())
        for function, state in (('SCRUB', 'SCANNING'), ('RESILVER', 'FINISHED'), ('SCRUB', 'CANCELED')):
            self.pool['scan_stats'] = {**SCRUB, 'function': function, 'state': state, 'end_time': '0', 'errors': '9'}
            for _ in range(2):  # carried from its own output again and again
                got = self.collect()
                self.assertEqual(self.last_scrub(got), kept)
                self.assertEqual(got[f'zfs_pool_scan_info{{pool="ZFS-DATA",function="{function.lower()}",'
                                     f'state="{state.lower()}"}}'], '1')

    def test_never_scrubbed_has_no_scrub_series(self):
        del self.pool['scan_stats']
        got = self.collect()
        self.assertEqual(self.last_scrub(got), {})
        self.assertEqual(got['zfs_pool_scan_info{pool="ZFS-DATA",function="none",state="none"}'], '1')

    def test_a_pool_without_an_error_count_is_still_published(self):
        del self.pool['error_count']
        got = self.collect()
        self.assertNotIn('zfs_pool_data_errors{pool="ZFS-DATA"}', got)
        self.assertEqual(got['zfs_vdev_online{pool="ZFS-DATA",vdev="disk0"}'], '1')

    def test_unknown_words_become_other(self):
        self.pool['scan_stats'] = {**SCRUB, 'function': 'CANARY', 'state': 'CANARY'}
        self.pool['vdevs']['ZFS-DATA']['vdevs']['CANARY-0']['vdev_type'] = 'CANARY'
        got = self.collect()
        self.assertIn('zfs_pool_scan_info{pool="ZFS-DATA",function="other",state="other"}', got)
        self.assertIn('zfs_vdev_online{pool="ZFS-DATA",vdev="other0"}', got)

    def test_vdevs_are_named_by_position_including_the_extra_classes(self):
        mirror = lambda **bad: vdev('mirror', [vdev('disk'), vdev('disk', **bad)], leaf=False)
        self.pool['vdevs']['ZFS-DATA'] = vdev('root', [mirror(), mirror(state='FAULTED', checksum='1')])
        self.pool['vdevs']['ZFS-DATA']['vdevs']['CANARY-1']['vdevs']['CANARY-1']['checksum_errors'] = '4'
        self.pool['logs'] = {'CANARY': vdev('disk')}
        self.pool['spares'] = {'CANARY': vdev('disk', state='AVAIL', counted=False)}
        got = self.collect()
        self.assertEqual(got['zfs_vdev_errors{pool="ZFS-DATA",vdev="mirror1/disk1",type="checksum"}'], '4')
        self.assertEqual(got['zfs_vdev_online{pool="ZFS-DATA",vdev="mirror1/disk1"}'], '0')
        self.assertEqual(got['zfs_vdev_online{pool="ZFS-DATA",vdev="mirror0/disk0"}'], '1')
        self.assertEqual(got['zfs_vdev_online{pool="ZFS-DATA",vdev="logs/disk0"}'], '1')
        self.assertEqual(got['zfs_vdev_online{pool="ZFS-DATA",vdev="spares/disk0"}'], '1')
        self.assertNotIn('zfs_vdev_errors{pool="ZFS-DATA",vdev="spares/disk0",type="read"}', got)

    def test_a_failed_or_unreadable_run_keeps_the_old_file(self):
        self.collect()
        before = self.m.OUTPUT.read_text()
        for bad in ('not json', '{"pools": {}}', '{"pools": {"ZFS-DATA": {"vdevs": {}}}}'):
            self.status = lambda bad=bad: bad
            with self.assertRaises((ValueError, KeyError, SystemExit)):
                self.m.main()

        def fail():
            raise OSError('zpool did not run')

        self.status = fail
        with self.assertRaises(OSError):
            self.m.main()
        self.assertEqual(self.m.OUTPUT.read_text(), before)
        self.assertEqual(list(self.m.OUTPUT.parent.iterdir()), [self.m.OUTPUT])


if __name__ == '__main__':
    unittest.main()

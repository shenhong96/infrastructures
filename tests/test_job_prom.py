"""Exercise the installed shell wrapper against an isolated textfile directory."""
import subprocess
import tempfile
import unittest
from pathlib import Path


class JobPromTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        directory = Path(tmp.name)
        source = Path(__file__).resolve().parents[1] / 'ansible/roles/proxmox_host/files/job-prom'
        self.wrapper = directory / 'job-prom'
        self.wrapper.write_text(source.read_text().replace('/var/lib/node_exporter/textfile', tmp.name))
        self.file = directory / 'job-snapraid.prom'

    def metrics(self):
        return {line.split('{')[0]: float(line.split()[-1]) for line in self.file.read_text().splitlines()}

    def run_job(self, command, name='snapraid'):
        return subprocess.run(['sh', self.wrapper, name, 'sh', '-c', command], check=False).returncode

    def test_first_start_and_interruption_do_not_invent_a_result(self):
        self.assertLess(self.run_job('kill -TERM "$PPID"'), 0)
        metrics = self.metrics()
        self.assertGreater(metrics.pop('batch_job_last_start_timestamp_seconds'), 0)
        self.assertEqual(metrics, {'batch_job_last_completion_timestamp_seconds': 0, 'batch_job_reporter_version': 2})

    def test_legacy_seed_is_not_a_success(self):
        self.file.write_text('batch_job_last_success_timestamp_seconds{batch="snapraid"} 123\n'
                             'batch_job_last_exit_code{batch="snapraid"} 0\n')
        self.assertEqual(self.run_job('exit 1'), 1)
        self.assertNotIn('batch_job_last_success_timestamp_seconds', self.metrics())

    def test_success_failure_then_unfinished(self):
        self.assertEqual(self.run_job('exit 0'), 0)
        success = self.metrics()
        self.assertEqual(success['batch_job_last_exit_code'], 0)
        self.assertEqual(self.run_job('exit 37'), 37)
        failure = self.metrics()
        self.assertEqual(failure['batch_job_last_exit_code'], 37)
        self.assertEqual(failure['batch_job_last_success_timestamp_seconds'], success['batch_job_last_success_timestamp_seconds'])
        self.assertGreaterEqual(failure['batch_job_last_completion_timestamp_seconds'], failure['batch_job_last_start_timestamp_seconds'])
        self.assertLess(self.run_job('kill -TERM "$PPID"'), 0)
        unfinished = self.metrics()
        self.assertGreater(unfinished.pop('batch_job_last_start_timestamp_seconds'), failure['batch_job_last_completion_timestamp_seconds'])
        failure.pop('batch_job_last_start_timestamp_seconds')
        self.assertEqual(unfinished, failure)

    def test_sanoid_only_reports_result(self):
        self.assertEqual(self.run_job('exit 1', 'sanoid'), 1)
        self.file = self.file.with_name('job-sanoid.prom')
        self.assertEqual(self.metrics(), {'batch_job_last_exit_code': 1, 'batch_job_reporter_version': 2})

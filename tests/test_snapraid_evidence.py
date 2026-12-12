"""No production mounts, runner configuration or network access required."""
import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


SOURCE = Path(__file__).resolve().parents[1] / 'ansible/roles/proxmox_host/files/snapraid_evidence.py'


class SnapraidEvidence(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location('snapraid_evidence', SOURCE)
        module = self.e = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        module.ROOT = Path(tmp.name)
        self.run_file = module.ROOT / 'snapraid-run.prom'
        start = patch.dict(os.environ, SNAPRAID_JOB_START='123.456')
        start.start()
        self.addCleanup(start.stop)

    def test_threshold_abort_is_not_a_sync(self):
        self.e.threshold(40)
        self.e.changes(dict(add=1, move=0, remove=41, update=2, UntrustedMarker=3))
        self.e.report('diff', 'delete_limit')
        text = self.run_file.read_text()
        self.assertIn('snapraid_run_start_timestamp_seconds 123.456', text)
        self.assertIn('snapraid_run_info{phase="diff",reason="delete_limit"} 1', text)
        self.assertIn('snapraid_diff_files{action="remove"} 41', text)
        self.assertIn('snapraid_delete_threshold 40', text)
        self.assertNotIn('UntrustedMarker', text)
        self.assertFalse((self.e.ROOT / 'snapraid-sync.prom').exists())

    def test_failed_scrub_keeps_sync_and_omits_unknown_counts(self):
        self.e.completed('sync')
        self.e.scrub(['summary:error_io:3', 'summary:error_data:0', 'summary:error_file:bad',
                      'summary:UntrustedMarker:1', 'file:UntrustedMarker'])
        self.e.report('scrub', 'command_failed')
        text = self.run_file.read_text()
        self.assertIn('snapraid_scrub_errors{kind="io"} 3', text)
        self.assertIn('snapraid_scrub_errors{kind="data"} 0', text)
        self.assertNotIn('kind="file"', text)
        self.assertNotIn('UntrustedMarker', text)
        self.assertTrue((self.e.ROOT / 'snapraid-sync.prom').exists())
        self.assertFalse((self.e.ROOT / 'snapraid-scrub.prom').exists())

    def test_unknown_or_ambiguous_input_is_not_a_clean_bill_of_health(self):
        self.e.report('diff', 'UntrustedMarker')
        self.assertFalse(self.run_file.exists())
        self.assertEqual(self.e.summary(['summary:removed:1', 'summary:removed:0'], {'removed'}), {})
        self.assertEqual(self.e.summary(['summary:removed:UntrustedMarker'], {'removed'}), {})

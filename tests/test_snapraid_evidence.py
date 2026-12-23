"""No production mounts, runner configuration or network access required."""
import contextlib
import importlib.util
import io
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


SOURCE = Path(__file__).resolve().parents[1] / 'ansible/roles/proxmox_host/files/snapraid_evidence.py'


def diff_log(*tags, **counts):
    totals = dict(added=0, removed=0, updated=0, moved=0, copied=0) | counts
    summaries = [f'summary:{key}:{number}' for key, number in totals.items()]
    return ''.join(line + '\n' for line in ['version:12.4', 'argv:0:/usr/bin/snapraid', *tags,
                                            'summary:equal:9', *summaries, 'summary:exit:diff'])


# "Canary" sits in every position a name can take: folders, files, both ends of moves and copies.
BOOKS, INCOMING = 'data/media/Books/CanaryShelf', 'data/downloads/complete/CanaryShelf'
LOG = diff_log(
    f'scan:remove:d1:{BOOKS}/CanaryA.m4b',                       # overwritten by the move below
    f'scan:move:d1:{INCOMING}/CanaryA.m4b:{BOOKS}/CanaryA.m4b',
    'scan:remove:d2:appdata/CanaryApp/Canary\\dcolon.db',        # copied to d3
    'scan:copy:d2:appdata/CanaryApp/Canary\\dcolon.db:d3:backups/CanaryCopy.db',
    'scan:remove:d1:data/media/Movies/CanaryOld/CanaryName.srt',  # only the file name comes back
    'scan:add:d4:samba-share/CanaryNew/CanaryName.srt',
    'scan:remove:d4:CanaryPrivate/CanaryGone.jpg',               # unaccounted, unknown prefix
    'scan:remove:CanaryDisk:data/media/BooksCanary/CanaryLost',  # unknown disk, not the Books prefix
    'scan:update:d2:nextcloud/CanaryUser/Canary\\dnote.txt: 10 1700000000.5 -> 11 1700000001.6',
    'scan:update:d2:data/media/KodeKloud/CanaryLink',
    'msg:status: CanaryStatus',
    added=1, removed=5, updated=2, moved=1, copied=1)


class SnapraidEvidence(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location('snapraid_evidence', SOURCE)
        module = self.e = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        module.ROOT = module.RUN = Path(tmp.name)
        module.PARITY = module.ROOT / 'snapraid.parity'
        module.REVIEW = module.ROOT / 'review.txt'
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

    def fake_diff(self, log, code=2):
        def run(args, **kwargs):
            self.log_path = Path(args[args.index('--log') + 1])
            self.assertEqual(self.log_path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(args[args.index('/usr/bin/snapraid') + 1], 'diff')
            self.log_path.write_text(log)
            return subprocess.CompletedProcess(args, code)
        return patch.object(self.e.subprocess, 'run', run)

    def abort_and_break_down(self, log, code=2):
        self.e.threshold(40)
        self.e.report('diff', 'delete_limit')
        stderr = io.StringIO()
        with self.fake_diff(log, code), contextlib.redirect_stderr(stderr):
            self.e.breakdown()
        self.assertNotIn('Canary', stderr.getvalue())
        return self.run_file.read_text()

    def samples(self, text, name):
        return {line.split(' ')[0].removeprefix(f'snapraid_{name}'): int(line.split(' ')[1])
                for line in text.splitlines() if line.startswith(f'snapraid_{name}{{')}

    def test_every_removed_file_gets_one_outcome(self):
        text = self.abort_and_break_down(LOG)
        self.assertIn('snapraid_diff_breakdown_ok 1', text)
        self.assertEqual(self.samples(text, 'diff_removed_files'), {
            '{disk="d1",category="books",outcome="same_path"}': 1,
            '{disk="d2",category="appdata",outcome="copied"}': 1,
            '{disk="d1",category="movies",outcome="same_name"}': 1,
            '{disk="d4",category="other",outcome="unaccounted"}': 1,
            '{disk="other",category="other",outcome="unaccounted"}': 1})
        groups = self.samples(text, 'diff_group_files')
        self.assertEqual(groups['{action="move",disk="d1",category="books",from="downloads"}'], 1)
        self.assertEqual(groups['{action="copy",disk="d3",category="backups",from="appdata"}'], 1)
        self.assertEqual(groups['{action="add",disk="d4",category="share"}'], 1)
        self.assertEqual(groups['{action="update",disk="d2",category="nextcloud"}'], 1)
        self.assertEqual(groups['{action="update",disk="d2",category="courses"}'], 1)
        self.assertEqual(sum(groups.values()), 10)

    def test_names_reach_only_the_root_only_review_file(self):
        self.e.REVIEW.write_text('last week')
        text = self.abort_and_break_down(LOG)
        self.assertNotIn('Canary', text)
        self.assertNotIn('colon', text)
        self.assertFalse(self.log_path.exists())
        self.assertEqual(self.e.REVIEW.stat().st_mode & 0o777, 0o600)
        review = self.e.REVIEW.read_text()
        self.assertNotIn('last week', review)
        rows = [line.split('\t') for line in review.splitlines() if not line.startswith('#')]
        self.assertEqual([row[0] for row in rows], ['unaccounted', 'unaccounted', 'same_name', 'same_path',
                                                    'copied', 'update', 'update', 'move', 'copy', 'add'])
        self.assertIn(['copied', 'd2', 'appdata/CanaryApp/Canary:colon.db', 'now d3 backups/CanaryCopy.db'], rows)
        self.assertIn(['same_path', 'd1', f'{BOOKS}/CanaryA.m4b', f'now d1 {BOOKS}/CanaryA.m4b'], rows)
        self.assertEqual(list(self.e.ROOT.glob('tmp*')), [])

    def test_counts_that_disagree_with_the_summary_publish_no_breakdown(self):
        self.e.REVIEW.write_text('last week')
        for log in (LOG.replace('summary:removed:5', 'summary:removed:6'), LOG.replace('summary:copied:1\n', '')):
            text = self.abort_and_break_down(log)
            self.assertIn('snapraid_diff_breakdown_ok 0', text)
            self.assertNotIn('diff_group_files', text)
            self.assertNotIn('diff_removed_files', text)
            self.assertFalse(self.e.REVIEW.exists())

    def test_a_failed_diff_keeps_the_abort_evidence(self):
        self.e.changes(dict(add=1, move=0, remove=41, update=0))
        for failure in (self.fake_diff(LOG, code=1), patch.object(self.e.subprocess, 'run', side_effect=OSError('CanaryError'))):
            self.e.report('diff', 'delete_limit')
            with failure, contextlib.redirect_stderr(io.StringIO()) as stderr:
                self.e.breakdown()
            text = self.run_file.read_text()
            self.assertIn('snapraid_run_info{phase="diff",reason="delete_limit"} 1', text)
            self.assertIn('snapraid_diff_files{action="remove"} 41', text)
            self.assertIn('snapraid_diff_breakdown_ok 0', text)
            self.assertNotIn('Canary', stderr.getvalue() + text)
        self.assertFalse(self.log_path.exists())

    def test_a_failed_review_file_keeps_the_counts(self):
        self.e.REVIEW = self.e.ROOT / 'absent/review.txt'
        self.assertIn('snapraid_diff_breakdown_ok 1', self.abort_and_break_down(LOG))

    def test_parity_age_and_scrub_setting(self):
        self.e.report('config', 'running')
        self.assertNotIn('parity_mtime', self.run_file.read_text())
        self.e.PARITY.write_text('')
        os.utime(self.e.PARITY, (1000, 2000.9))
        for enabled, percentage, expected in ((False, 12, 0), ('enable', 12, 0), (True, 0, 0), (True, 12, 1)):
            self.e.scrub_configured(enabled, percentage)
            self.e.report('diff', 'running')
            self.assertIn(f'snapraid_scrub_configured {expected}\n', self.run_file.read_text())
        self.assertIn('snapraid_parity_mtime_seconds 2000\n', self.run_file.read_text())

    def test_each_metric_is_one_block_of_lines(self):
        self.e.changes(dict(add=1, move=1, remove=5, update=2))
        names = [re.match(r'[a-z_]+', line)[0] for line in self.abort_and_break_down(LOG).splitlines()]
        self.assertEqual(names, sorted(names))

    def inspect_with(self, status, log, code=2):
        class Status:
            returncode = 0
            stdout = io.StringIO(status)
            def __init__(self, *args, **kwargs):
                pass
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
        with patch.object(self.e.subprocess, 'Popen', Status), self.fake_diff(log, code), \
                contextlib.redirect_stderr(io.StringIO()):
            result = self.e.inspect()
        return result, (self.e.ROOT / 'snapraid-inspect.prom').read_text()

    def test_inspect_takes_totals_and_breakdown_from_one_diff(self):
        status = ('summary:has_unsynced:0\nsummary:has_unscrubbed:7\nsummary:has_rehash:0\nsummary:has_bad:0:0:0\n'
                  'The oldest block was scrubbed 59 days ago, the median 59, the newest 59.\n')
        result, text = self.inspect_with(status, LOG)
        self.assertEqual(result, 0)
        for line in ('inspect_status_ok 1', 'inspect_diff_ok 1', 'oldest_scrub_age_days 59', 'inspect_unscrubbed_blocks 7',
                     'inspect_diff_breakdown_ok 1', 'inspect_diff_files{action="remove"} 5'):
            self.assertIn(f'snapraid_{line}\n', text)
        self.assertEqual(sum(self.samples(text, 'inspect_diff_removed_files').values()), 5)
        self.assertNotIn('Canary', text)

        result, text = self.inspect_with('', LOG.replace('summary:removed:5', 'summary:removed:6'))
        self.assertEqual(result, 1)
        for line in ('inspect_status_ok 0', 'inspect_diff_ok 1', 'inspect_diff_breakdown_ok 0',
                     'inspect_diff_files{action="remove"} 6'):
            self.assertIn(f'snapraid_{line}\n', text)
        self.assertNotIn('oldest_scrub', text)

        result, text = self.inspect_with(status, LOG, code=1)
        self.assertEqual(result, 1)
        self.assertIn('snapraid_inspect_diff_ok 0\n', text)
        self.assertNotIn('inspect_diff_files', text)

    def test_the_runner_patch_calls_only_what_exists(self):
        added = (SOURCE.parent / 'snapraid-v0.5.patch').read_text()
        calls = set(re.findall(r'^\+.*?\bevidence\.(\w+)', added, re.M))
        self.assertLessEqual({'breakdown', 'scrub_configured', 'report'}, calls)
        self.assertEqual({name for name in calls if not hasattr(self.e, name)}, set())

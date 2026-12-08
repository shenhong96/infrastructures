import importlib.util, subprocess, sys, unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "ansible/roles/vpn/files/coverage"))
spec = importlib.util.spec_from_file_location("coverage_app", Path(sys.path[0]) / "coverage.py")
coverage_app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(coverage_app)

SCRIPT = Path(__file__).resolve().parent.parent / "ansible/roles/vpn/files/coverage/coverage.py"


class CoverageSelftest(unittest.TestCase):
    def test_api_key_never_in_process_arguments(self):
        canary = "test-canary-" + "x" * 20
        with patch.object(coverage_app, "_key", return_value=canary), \
             patch.object(coverage_app.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, '{}\n200', '')) as run:
            self.assertEqual(coverage_app.api("sonarr", 8989, "/api/v3/series"), {})
        args, kwargs = run.call_args
        self.assertNotIn(canary, repr(args))
        self.assertIn(canary, kwargs["input"])

    def test_post_key_never_in_process_arguments(self):
        canary = "test-canary-" + "y" * 20
        with patch.object(coverage_app, "_key", return_value=canary), \
             patch.object(coverage_app.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, '{}\n200', '')) as run:
            self.assertEqual(coverage_app.sonarr_post({"name": "test"}), {})
        args, kwargs = run.call_args
        self.assertNotIn(canary, repr(args))
        self.assertIn(canary, kwargs["input"])

    def test_selftest(self):
        r = subprocess.run([sys.executable, str(SCRIPT), "selftest"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()

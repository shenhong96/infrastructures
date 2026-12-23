import shutil
import subprocess
import unittest
from pathlib import Path

SELFCHECK = Path(__file__).resolve().parent.parent / "stacks/gymlog/test/selfcheck.js"


@unittest.skipUnless(shutil.which("node"), "needs node")
class Gymlog(unittest.TestCase):
    def test_selfcheck(self):
        run = subprocess.run(["node", str(SELFCHECK)], capture_output=True, text=True, timeout=60)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)


if __name__ == "__main__":
    unittest.main()

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "ansible/roles/periphery/files/komodo-fetch-env"
# Answers the login, then $ANSWER, and notes each call. DOWN=1 is an OpenBao that doesn't answer.
CURL = """#!/bin/bash
echo "$*" >> "$CALLS"
[ -z "$DOWN" ] || exit 7
case "$*" in
  *approle/login*) cat >/dev/null; echo '{"auth":{"client_token":"t0ken"}}' ;;
  *) cat "$ANSWER" ;;
esac
"""


class FetchEnv(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        for d in ("bin", "etc", "stack"):
            (self.tmp / d).mkdir()
        (self.tmp / "bin/curl").write_text(CURL)
        (self.tmp / "bin/curl").chmod(0o755)
        (self.tmp / "etc/role_id").write_text("stacks-nextcloud\n")
        (self.tmp / "etc/secret_id").write_text("sid\n")
        self.env = self.tmp / "stack/secrets.env"
        self.pin(1)
        self.answer({"A": "hunter2-one", "B": "x"}, 1)

    def pin(self, version, path="home/stacks/nextcloud/app", names=("A", "B")):
        (self.tmp / "stack/secrets.bao").write_text("\n".join([f"{path} {version}", *names]) + "\n")

    def answer(self, data, version):
        (self.tmp / "answer").write_text(json.dumps({"data": {"data": data, "metadata": {"version": version}}}))

    def fetch(self, *args, down=""):
        script = SCRIPT.read_text().replace("/etc/openbao-client", f"{self.tmp}/etc").replace(
            "export PATH=", f"export PATH={self.tmp}/bin:{Path(os.sys.executable).parent}:/opt/homebrew/bin:/sbin:")
        self.assertIn(f"{self.tmp}/etc", script)
        (self.tmp / "calls").write_text("")
        out = subprocess.run(["bash", "-c", script, "komodo-fetch-env", *(args or ("secrets.bao",))], cwd=self.tmp / "stack",
                             env={**os.environ, "CALLS": f"{self.tmp}/calls", "ANSWER": f"{self.tmp}/answer", "DOWN": down},
                             capture_output=True, text=True)
        self.calls = (self.tmp / "calls").read_text()
        for value in ("hunter2", "t0ken", "sid"):
            self.assertNotIn(value, out.stdout + out.stderr)
            self.assertNotIn(value, self.calls)
        self.assertEqual([p.name for p in (self.tmp / "stack").iterdir() if p.name.startswith(".fetch")], [])
        return out.returncode

    def test_writes_the_pinned_version_root_only(self):
        self.assertEqual(self.fetch(), 0)
        self.assertEqual(self.env.read_text(), "A='hunter2-one'\nB='x'\n")
        self.assertEqual(self.env.stat().st_mode & 0o777, 0o600)
        self.assertIn("/v1/kv/data/home/stacks/nextcloud/app?version=1", self.calls)

    def test_the_same_version_needs_no_openbao(self):
        self.fetch()
        self.assertEqual(self.fetch(down="1"), 0)
        self.assertEqual(self.calls, "")

    def test_a_changed_or_missing_file_is_fetched_again(self):
        for spoil in (lambda: self.env.write_text("A='other'\n"), self.env.unlink):
            self.fetch()
            spoil()
            self.assertNotEqual(self.fetch(down="1"), 0)
            self.assertEqual(self.fetch(), 0)
            self.assertIn("hunter2-one", self.env.read_text())

    def test_a_new_version_replaces_it(self):
        self.fetch()
        self.pin(2)
        self.answer({"A": "hunter2-two", "B": "x"}, 2)
        self.assertEqual(self.fetch(), 0)
        self.assertIn("hunter2-two", self.env.read_text())

    def test_any_failure_keeps_the_old_file(self):
        self.fetch()
        old = self.env.read_text()
        self.pin(2)
        for name, data, version, down in (
            ("down", {"A": "a", "B": "b"}, 2, "1"),
            ("wrong version", {"A": "a", "B": "b"}, 1, ""),
            ("deleted version", None, 2, ""),
            ("missing name", {"A": "a"}, 2, ""),
            ("name not in the repo", {"A": "a", "B": "b", "C": "c"}, 2, ""),
            ("empty value", {"A": "a", "B": ""}, 2, ""),
            ("number", {"A": "a", "B": 5}, 2, ""),
            ("line break", {"A": "a", "B": "b\nX=1"}, 2, ""),
            ("quote", {"A": "a", "B": "b'c"}, 2, ""),
            ("backslash at the end", {"A": "a", "B": "b\\"}, 2, ""),
        ):
            with self.subTest(name):
                self.answer(data, version)
                self.assertNotEqual(self.fetch(down=down), 0)
                self.assertEqual(self.env.read_text(), old)

    def test_refuses_what_is_not_this_machines(self):
        for path in ("home/stacks/apps/app", "home/stacks/nextcloud/../apps/app", "home/stacks/nextcloud/", "home/stacks/nextcloudx/app"):
            with self.subTest(path):
                self.pin(1, path)
                self.assertNotEqual(self.fetch(), 0)
                self.assertEqual(self.calls, "")

    def test_refuses_a_bad_pin_or_argument(self):
        for version in ("", "0", "latest", "1&x=1", "1 2"):
            self.pin(version)
            self.assertNotEqual(self.fetch(), 0)
        self.pin(1, names=())
        self.assertNotEqual(self.fetch(), 0)
        self.pin(1, names=("A", "B; id"))
        self.assertNotEqual(self.fetch(), 0)
        self.pin(1)
        for args in (("../secrets.bao",), ("secrets.env",), ("secrets.bao", "x.bao")):
            self.assertNotEqual(self.fetch(*args), 0)
        self.assertFalse(self.env.exists())


if __name__ == "__main__":
    unittest.main()

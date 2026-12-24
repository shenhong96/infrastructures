"""roles/pki_identity: its script's decisions with a fake `step`, and that it is off until the root exists.
mtls_gateway_lab.py runs the same script against a real step-ca."""
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

try:
    import yaml
    from jinja2 import Environment
except ImportError:  # ci always has both
    yaml = None

ROOT = Path(__file__).resolve().parent.parent
ROLE = ROOT / "ansible/roles/pki_identity"
STACK = ROOT / "stacks/host-monitoring"

# "Certificates" are a word (fresh, due, or anything else for not valid), then the key they are for.
STEP = r"""#!/bin/sh
echo "$1 $2" >> "$LAB/calls"
case "$1 $2" in
  "certificate verify") [ ! -e "$LAB/hang" ] || { touch "$LAB/hanging"; sleep 2; }; grep -qxE 'fresh|due' "$3" ;;
  "certificate needs-renewal") grep -qx due "$3" ;;
  "certificate key") sed -n 2p "$3" ;;
  "crypto key") cat "$4" ;;
  "ca renew") [ ! -e "$LAB/down" ] && { echo fresh; cat "$7"; } > "$5" ;;
  "ca token") [ ! -e "$LAB/down" ] && echo t0ken ;;
  "ca certificate") case "$*" in *t0ken*) exit 9 ;; esac; [ "$STEP_TOKEN" = t0ken ] && printf '%s\nnewkey\n' "${MINTS:-fresh}" > "$9" && echo newkey > "${10}" ;;
esac
"""


def readme_identity(name="gateway"):
    """An identity's entry, from the README the owner follows."""
    entry = re.search(rf"^( *)- name: {name}\n(?:\1  .*\n)+", (ROLE / "README.md").read_text(), re.M).group(0)
    return yaml.safe_load(entry)[0]


def render_conf(item, ca_url):
    env = Environment()
    env.filters["quote"] = shlex.quote
    return env.from_string((ROLE / "templates/identity.conf.j2").read_text()).render(item=item, pki_identity_ca_url=ca_url) + "\n"


@unittest.skipIf(yaml is None, "needs PyYAML and Jinja2")
class Script(unittest.TestCase):
    def setUp(self):
        self.lab = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.lab)
        self.base = self.lab / "pki"
        (self.base / "gateway").mkdir(parents=True)
        (self.lab / "bin").mkdir()
        step = self.lab / "bin/step"
        step.write_text(STEP)
        step.chmod(0o755)
        self.script = self.lab / "pki-identity"
        self.script.write_text((ROLE / "files/pki-identity").read_text().replace("base=/etc/pki-identity", f"base={self.base}"))
        item = {**readme_identity(), "owner": str(os.getuid()), "group": str(os.getgid()),
                "check": f'[ ! -e "{self.lab}/consumer-off" ]',
                "reload": f'[ ! -e "{self.lab}/consumer-down" ] && echo "it\'s reloaded" >> "{self.lab}/reloads"'}
        (self.base / "gateway.conf").write_text(render_conf(item, "https://ca.invalid"))

    def have(self, crt, key="oldkey", crt_key="oldkey"):
        (self.base / "gateway/tls.crt").write_text(f"{crt}\n{crt_key}\n" if crt else "")
        (self.base / "gateway/tls.key").write_text(key + "\n")

    def run_it(self, **env):
        (self.lab / "calls").write_text("")
        r = subprocess.run(["sh", str(self.script), "gateway"], capture_output=True, text=True,
                           env={"PATH": f"{self.lab}/bin:{os.environ['PATH']}", "LAB": str(self.lab), **env})
        self.assertEqual([p.name for p in self.base.iterdir() if p.name.startswith(".")], [], "leftover temporary folder")
        return r.returncode

    def files(self):
        return tuple((p.read_text().splitlines() or [""])[0] if p.exists() else None for p in (self.base / "gateway/tls.crt", self.base / "gateway/tls.key"))

    def reloads(self):
        f = self.lab / "reloads"
        return len(f.read_text().splitlines()) if f.exists() else 0

    def test_missing_or_expired_is_minted(self):
        for state in (None, "expired"):
            with self.subTest(state):
                if state:
                    self.have(state)
                before = self.reloads()
                self.assertEqual(self.run_it(), 0)
                self.assertEqual(self.files(), ("fresh", "newkey"))
                self.assertEqual(self.reloads(), before + 1)
        self.assertEqual((self.base / "gateway/tls.key").stat().st_mode & 0o777, 0o600)

    def test_fresh_is_left_alone(self):
        self.have("fresh")
        (self.lab / "down").touch()
        self.assertEqual(self.run_it(), 0)
        self.assertEqual((self.files(), self.reloads()), (("fresh", "oldkey"), 0))

    def test_due_is_renewed_with_its_own_key(self):
        self.have("due")
        self.assertEqual(self.run_it(), 0)
        self.assertEqual((self.files(), self.reloads()), (("fresh", "oldkey"), 1))
        self.assertNotIn("ca token", (self.lab / "calls").read_text())

    def test_ca_down_changes_nothing_and_fails(self):
        (self.lab / "down").touch()
        for state in ("due", "expired"):
            with self.subTest(state):
                self.have(state)
                self.assertNotEqual(self.run_it(), 0)
                self.assertEqual((self.files(), self.reloads()), ((state, "oldkey"), 0))

    def test_a_certificate_that_does_not_verify_is_not_installed(self):
        self.have("expired")
        self.assertNotEqual(self.run_it(MINTS="wrong-name"), 0)
        self.assertEqual((self.files(), self.reloads()), (("expired", "oldkey"), 0))

    def test_a_key_of_another_certificate_is_minted_anew(self):
        self.have("fresh", key="otherkey")
        self.assertEqual(self.run_it(), 0)
        self.assertEqual((self.files(), self.reloads()), (("fresh", "newkey"), 1))

    def test_a_failing_reload_does_not_hold_up_a_new_certificate(self):
        (self.lab / "consumer-down").touch()
        for state, key in (("due", "oldkey"), ("expired", "newkey"), ("", "newkey")):
            with self.subTest(state):
                self.have(state)
                (self.base / "gateway.reload-pending").touch()
                self.assertNotEqual(self.run_it(), 0)
                self.assertEqual(self.files(), ("fresh", key))
                self.assertTrue((self.base / "gateway.reload-pending").exists())

    @unittest.skipUnless(shutil.which("dash"), "needs dash, the hosts' sh")
    def test_a_stopped_run_leaves_no_temporary_folder(self):
        self.have("fresh")
        (self.lab / "hang").touch()
        run = subprocess.Popen(["dash", str(self.script), "gateway"], env={"PATH": f"{self.lab}/bin:{os.environ['PATH']}", "LAB": str(self.lab)})
        while not (self.lab / "hanging").exists():
            time.sleep(0.05)
        run.terminate()
        self.assertNotEqual(run.wait(10), 0)
        self.assertEqual([p.name for p in self.base.iterdir() if p.name.startswith(".")], [])

    def test_a_consumer_that_is_off_is_reloaded_though_nothing_is_due(self):
        self.have("fresh")
        (self.lab / "consumer-off").touch()
        (self.lab / "consumer-down").touch()
        self.assertNotEqual(self.run_it(), 0)
        self.assertNotEqual(self.run_it(), 0)
        (self.lab / "consumer-down").unlink()
        self.assertEqual(self.run_it(), 0)
        self.assertEqual(self.reloads(), 1)
        (self.lab / "consumer-off").unlink()
        self.assertEqual(self.run_it(), 0)
        self.assertEqual(self.reloads(), 1)

    def test_failed_reload_is_retried(self):
        self.have("due")
        (self.lab / "consumer-down").touch()
        self.assertNotEqual(self.run_it(), 0)
        self.assertNotEqual(self.run_it(), 0)
        (self.lab / "consumer-down").unlink()
        self.assertEqual(self.run_it(), 0)
        self.assertEqual(self.reloads(), 1)
        self.assertEqual(self.run_it(), 0)
        self.assertEqual(self.reloads(), 1)


@unittest.skipIf(yaml is None, "needs PyYAML and Jinja2")
class Role(unittest.TestCase):
    def test_off_by_default_and_on_no_host_without_the_root(self):
        defaults = yaml.safe_load((ROLE / "defaults/main.yml").read_text())
        self.assertEqual((defaults["pki_identity_list"], defaults["pki_identity_jwks"]), ([], {}))
        if not (ROLE / "files/root_ca.crt").exists():
            for f in (ROOT / "ansible").glob("*_vars/*/main.yml"):
                self.assertNotIn("pki_identity_list", f.read_text(), f)

    def test_the_gateway_identities_match_the_stack(self):
        compose = (STACK / "compose.yaml").read_text()
        for name, cn in (("gateway", "gateway.mtls.home.arpa"), ("gateway-client", "gateway.client.home.arpa")):
            item = readme_identity(name)
            self.assertEqual(item["cn"], cn)
            self.assertIn(f"- /etc/pki-identity/{name}:/etc/nginx/", compose)
            self.assertIn(f"/40-mtls.sh:{item['reload'].split()[3]}:ro", compose)
            self.assertEqual(item["check"], item["reload"].replace(" reload", " check"))

    def test_the_prometheus_identity_matches_its_stack(self):
        item = readme_identity("prometheus")
        svc = yaml.safe_load((ROOT / "stacks/monitoring-server/compose.yaml").read_text())["services"][item["reload"].split()[2]]
        self.assertIn("/etc/pki-identity/prometheus:/etc/nginx/pki:ro", svc["volumes"])
        self.assertIn(f"./prometheus-mtls/40-mtls.sh:{item['reload'].split()[3]}:ro", svc["volumes"])
        self.assertTrue(os.access(ROOT / "stacks/monitoring-server/prometheus-mtls/40-mtls.sh", os.X_OK))
        self.assertTrue(os.access(STACK / "readonly-proxy/40-mtls.sh", os.X_OK))

    def test_step_cli_is_the_ca_roles_package(self):
        pki = ROOT / "ansible/roles/pki/defaults/main.yml"
        if not pki.exists():
            self.skipTest("roles/pki is not merged yet")
        cli = next(d for d in yaml.safe_load(pki.read_text())["pki_debs"] if d["name"] == "step-cli")
        mine = yaml.safe_load((ROLE / "defaults/main.yml").read_text())
        self.assertEqual((mine["pki_identity_step_cli_url"], mine["pki_identity_step_cli_sha256"]), (cli["url"], cli["sha256"]))

    @unittest.skipUnless(shutil.which("ansible-playbook"), "needs Ansible")
    def test_refuses_to_run_without_the_root_or_a_key(self):
        """--check, on this machine: were an assertion to pass, nothing would be changed."""
        with tempfile.TemporaryDirectory() as tmp:
            play, root = Path(tmp, "play.yml"), Path(tmp, "root.crt")
            root.touch()
            identity = [{"name": "x", "cn": "x.mtls.home.arpa", "reload": "true"}]
            for vars, want in (
                ({}, "changed=0 .*failed=0"),
                ({"pki_identity_list": identity, "pki_identity_root": f"{tmp}/none.crt"}, "none.crt does not exist. Do the root ceremony"),
                ({"pki_identity_list": identity, "pki_identity_root": str(root)}, "pki_identity_jwks.x is missing"),
            ):
                play.write_text(yaml.safe_dump([{"hosts": "localhost", "connection": "local", "gather_facts": False,
                                                 "vars": vars, "roles": [str(ROLE)]}]))
                r = subprocess.run(["ansible-playbook", "--check", "-i", "localhost,", str(play)], capture_output=True, text=True, cwd=tmp,
                                   env={**os.environ, "ANSIBLE_LOCALHOST_WARNING": "0"})
                out = " ".join((r.stdout + r.stderr).split())
                with self.subTest(want):
                    self.assertRegex(out, want)
                    self.assertRegex(out, r"changed=0")
                    self.assertEqual(r.returncode == 0, not vars)


if __name__ == "__main__":
    unittest.main()

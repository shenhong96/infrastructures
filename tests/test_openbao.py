import io
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from hashlib import sha256
from pathlib import Path

try:
    import yaml
except ImportError:
    yaml = None

ROOT = Path(__file__).resolve().parent.parent


@unittest.skipIf(yaml is None, "needs PyYAML")
class Host(unittest.TestCase):
    def setUp(self):
        self.groups = yaml.safe_load((ROOT / "ansible/inventory.yml").read_text())["all"]["children"]

    def test_a_merge_never_runs_on_the_node(self):
        defaults = yaml.safe_load((ROOT / "ansible/roles/semaphore/defaults/main.yml").read_text())
        self.assertIn("!bao_pve", defaults["semaphore_apply_limit"].split(":"))

    def test_the_base_role_skips_it(self):
        """base would install Docker and the merge runner's SSH key."""
        self.assertIn("bao_pve", self.groups["skip_inside"]["hosts"])

    def test_the_container_is_unprivileged_and_firewalled(self):
        pct = self.groups["containers"]["hosts"]["bao_pve"]["pct"]
        self.assertEqual(pct["unprivileged"], "1")
        self.assertIn("firewall=1", pct["net0"].split(","))
        self.assertIn("ro=1", pct["mp0"].split(","))
        self.assertFalse([k for k in pct if k.startswith("lxc.")])


class Files(unittest.TestCase):
    def test_config_is_closed_by_default(self):
        config = (ROOT / "ansible/roles/openbao/files/bao.hcl").read_text()
        self.assertNotRegex(config, r"0\.0\.0\.0|tls_disable|\binitialize\b|disable_unauthed_generate_root_endpoints")
        listeners = {}
        for block in re.findall(r'^listener "tcp" \{\n(.*?)^\}', config, re.M | re.S):
            self.assertIn('tls_min_version = "tls13"', block)
            listeners[re.search(r'^\s*address\s*=\s*"([^"]+)"', block, re.M)[1]] = block
        self.assertEqual(sorted(listeners), ["127.0.0.1:8200", "192.168.9.164:8200", "192.168.9.164:8202"])
        self.assertEqual(config.count('listener "'), 3)
        for address, block in listeners.items():
            want = r"metrics_only\s*= true" if address.endswith(":8202") else r"disallow_metrics = true"
            self.assertRegex(block, want)

    def test_firewall_lets_in_only_the_known_clients(self):
        text = (ROOT / "ansible/roles/proxmox_host/files/124.fw").read_text()
        for line in ("enable: 1", "policy_in: DROP", "policy_out: DROP", "ipfilter: 1", "macfilter: 1"):
            self.assertIn(line, text.splitlines())
        rules = [r.removesuffix(" -log nolog") for r in text.split("[RULES]")[1].split("\n") if r.strip()]
        self.assertEqual([r for r in rules if not r.startswith("OUT ")], [
            "IN ACCEPT -source 192.168.9.152 -p tcp -dport 8200",
            "IN ACCEPT -source 192.168.9.151 -p tcp -dport 8200",
            "IN ACCEPT -source 192.168.9.157 -p tcp -dport 8200",
            "IN ACCEPT -source 192.168.9.2 -p tcp -dport 8200",  # the ARM, through the router
            "IN ACCEPT -source 192.168.9.161 -p tcp -dport 8200",  # the runner
            "IN ACCEPT -source 192.168.9.162 -p tcp -dport 8202",
        ])
        self.assertLess(rules.index("OUT DROP -dest 192.168.9.0/24"), rules.index("OUT ACCEPT -p tcp -dport 80,443"))

    def test_machine_logins_only_read_and_are_bound_to_an_address(self):
        files = ROOT / "ansible/roles/openbao/files"
        roles = dict(re.findall(r"^role (\S+) (\S+)$", (files / "configure.sh").read_text(), re.M))
        self.assertEqual({p.stem for p in (files / "policies").glob("*.hcl")} - {"owner"}, set(roles))
        for name, address in roles.items():
            self.assertRegex(address, r"^192\.168\.9\.\d+/32$")
            policy = (files / f"policies/{name}.hcl").read_text()
            self.assertEqual(set(re.findall(r"capabilities = (.*)", policy)), {'["read"]'})
            if name.startswith("stacks-"):
                self.assertEqual(re.findall(r'path "(.*)"', policy), [f"kv/data/home/stacks/{name.removeprefix('stacks-')}/*"])
            elif name == "semaphore":
                self.assertEqual(re.findall(r'path "(.*)"', policy), ["kv/data/home/ansible/shared/*"])
            elif name == "oracle-arm":
                self.assertEqual(re.findall(r'path "(.*)"', policy), ["kv/data/oracle/ansible", "kv/data/oracle/hermes/*"])
            else:
                self.assertNotRegex(policy, r"[*+]")

    def test_the_runner_reaches_only_hosts_whose_secrets_it_may_read(self):
        limit = yaml.safe_load((ROOT / "ansible/roles/semaphore/defaults/main.yml").read_text())["semaphore_apply_limit"].split(":")
        for path in (ROOT / "ansible/host_vars").glob("*/bao.yml"):
            shared = yaml.safe_load(path.read_text())["bao_path"] == f"home/ansible/shared/{path.parent.name}"
            self.assertEqual(shared, f"!{path.parent.name}" not in limit, path.parent.name)


def archive(state=b"data", said=None):
    """A snapshot as OpenBao writes it; `said` is the state whose checksum it carries."""
    sums = "".join(f"{sha256(b).hexdigest()}  {n}\n" for n, b in (("meta.json", b"{}"), ("state.bin", said or state)))
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        for name, body in (("meta.json", b"{}"), ("state.bin", state), ("SHA256SUMS", sums.encode())):
            info = tarfile.TarInfo(name)
            info.size = len(body)
            tar.addfile(info, io.BytesIO(body))
    return out.getvalue()


class Snapshot(unittest.TestCase):
    SCRIPT = ROOT / "ansible/roles/proxmox_host/files/openbao-snapshot"
    # curl: the login answers a token; the download writes $SNAP and exits $CURL_RC. age: a copy. ssh: $SSH_RC.
    FAKES = {
        "curl": """for a in "$@"; do case $a in *approle/login) cat >/dev/null; echo '{"auth":{"client_token":"t"}}'; exit;; esac; done
while [ $# -gt 0 ]; do [ "$1" = -o ] && cp "$SNAP" "$2"; shift; done; exit "$CURL_RC" """,
        "age": """while [ $# -gt 1 ]; do [ "$1" = -o ] && out=$2; shift; done; cp "$1" "$out" """,
        "ssh": """for sum; do :; done; [ "$(sha256sum | cut -d' ' -f1)" = "$sum" ] || exit 9; exit "$SSH_RC" """,
    }

    def run_job(self, body, curl_rc=0, ssh_rc=0):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            for d in ("bin", "etc", "backup"):
                (tmp / d).mkdir()
            for name, code in self.FAKES.items():
                (tmp / "bin" / name).write_text("#!/bin/bash\n" + code + "\n")
                (tmp / "bin" / name).chmod(0o755)
            (tmp / "etc/secret_id").write_text("s\n")
            (tmp / "snap").write_bytes(body)
            old = [f"openbao-202601{d:02}T000000Z.snap.age" for d in range(1, 32)]
            for name in old:
                (tmp / "backup" / name).write_text("old")
            script = self.SCRIPT.read_text().replace("/etc/openbao-snapshot", f"{tmp}/etc")
            script = script.replace("/rpool/openbao-backup", f"{tmp}/backup")
            env = {**os.environ, "PATH": f"{tmp}/bin:{os.environ['PATH']}", "SNAP": f"{tmp}/snap",
                   "CURL_RC": str(curl_rc), "SSH_RC": str(ssh_rc)}
            rc = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True).returncode
            left = sorted(p.name for p in (tmp / "backup").iterdir())
            return rc, left, old

    def test_a_good_snapshot_is_kept_and_the_oldest_go(self):
        rc, left, old = self.run_job(archive())
        self.assertEqual(rc, 0)
        self.assertEqual(len(left), 30)
        self.assertEqual(left[:-1], old[2:])

    def test_a_bad_snapshot_changes_nothing(self):
        for body, curl_rc in ((b"", 22), (archive(), 18), (archive()[:-40], 0), (archive(b"data", b"other"), 0)):
            with self.subTest(size=len(body), curl_rc=curl_rc):
                rc, left, old = self.run_job(body, curl_rc)
                self.assertNotIn(rc, (0, 20))
                self.assertEqual(left, old)

    def test_a_failed_copy_keeps_the_local_file(self):
        rc, left, _ = self.run_job(archive(), ssh_rc=255)
        self.assertEqual(rc, 20)
        self.assertEqual(len(left), 30)

    @unittest.skipIf(yaml is None, "needs PyYAML")
    def test_only_the_admin_key_opens_it(self):
        rules = yaml.safe_load((ROOT / ".sops.yaml").read_text())["creation_rules"]
        self.assertEqual(re.findall(r"age1\w+", self.SCRIPT.read_text()), [rules[-1]["age"]])

    def test_prometheus_trusts_the_same_ca(self):
        ours = ROOT / "ansible/roles/openbao/files/ca.crt"
        theirs = ROOT / "stacks/monitoring-server/openbao-ca.crt"
        self.assertEqual(ours.exists() and ours.read_text(), theirs.exists() and theirs.read_text())


@unittest.skipUnless(shutil.which("just") and shutil.which("jq"), "just and jq are needed")
class Login(unittest.TestCase):
    def just(self, *args, reachable=True, valid=True, rc=0, **extra):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "token").write_text({True: "userpass-owner", False: "approle"}.get(valid, valid))
            fakes = {
                "ssh": 'echo "ssh $*" >> "$T/calls"',
                "curl": 'exit "${CURL-0}"',
                "pkill": 'echo "pkill" >> "$T/calls"',
                "open": 'echo "open $*" >> "$T/calls"',
                "bao": """echo "bao $* ${BAO_TOKEN-}" >> "$T/calls"
case $1 in
  status) exit "$STATUS" ;;
  token) [ "$(cat "$T/token")" != none ] || exit 2
         printf '{"data": {"display_name": "%s", "ttl": 3600}}' "$(cat "$T/token")" ;;
  login) printf userpass-owner > "$T/token" ;;
  kv) printf '<%s>' "$@"; cat ;;
esac""",
            }
            for name, body in fakes.items():
                (tmp / name).write_text(f"#!/bin/bash\n{body}\n")
                (tmp / name).chmod(0o755)
            env = {k: v for k, v in os.environ.items() if not k.startswith(("BAO_", "VAULT_"))}
            env |= {"PATH": f"{tmp}:{env['PATH']}", "T": str(tmp), "STATUS": "0" if reachable else "1", "BAO_TOKEN": "stale"}
            main, terminal = os.openpty()
            self.addCleanup(os.close, main)
            self.addCleanup(os.close, terminal)
            feed = {"input": extra.pop("piped")} if "piped" in extra else {"stdin": terminal}
            out = subprocess.run(["just", "--justfile", ROOT / "justfile", *args], env=env | extra, capture_output=True, text=True, **feed)
            self.assertEqual(out.returncode, rc, out.stderr)
            calls = (tmp / "calls").read_text() if (tmp / "calls").exists() else ""
            self.assertNotIn("stale", calls)
            self.opened = re.findall(r"^open (.*)$", calls, re.M)
            self.calls = calls
            self.tunnel, self.login = "ssh " in calls, "bao login" in calls
            return out

    def test_login_opens_the_tunnel_and_names_a_stale_token(self):
        out = self.just("bao-login", reachable=False, valid=False)
        self.assertEqual((self.tunnel, self.login), (True, True))
        self.assertIn("unset BAO_TOKEN", out.stderr)

    def test_an_open_tunnel_and_a_valid_login_are_kept(self):
        self.just("bao-login")
        self.assertEqual((self.tunnel, self.login), (False, False))

    def test_another_address_gets_no_tunnel(self):
        self.just("bao-login", reachable=False, BAO_ADDR="https://127.0.0.1:18200")
        self.assertFalse(self.tunnel)

    def test_bao_gets_its_arguments_and_piped_value_unchanged(self):
        out = self.just("bao", "kv", "patch", "-mount=kv", "a b", "x=-", piped="secret $value")
        self.assertEqual(out.stdout, "<kv><patch><-mount=kv><a b><x=->secret $value")

    def test_logout_revokes_then_closes_the_tunnel_and_never_logs_in(self):
        self.just("bao-logout")
        self.assertRegex(self.calls, r"bao token revoke -self \npkill\n\Z")
        self.just("bao-logout", valid="none")
        self.assertNotRegex(self.calls, "revoke|bao login")
        self.assertIn("pkill", self.calls)

    def test_logout_elsewhere_or_without_an_answer_leaves_the_tunnel(self):
        self.just("bao-logout", BAO_ADDR="https://127.0.0.1:18200")
        self.assertNotIn("pkill", self.calls)
        self.just("bao-logout", reachable=False, rc=1)
        self.assertNotRegex(self.calls, "revoke|pkill")

    def test_ui_opens_the_tunnel_and_the_page_without_a_login(self):
        self.just("bao-ui", reachable=False, valid=False)
        self.assertEqual((self.tunnel, self.login, self.opened), (True, False, ["https://127.0.0.1:8200/ui/"]))

    def test_ui_opens_nothing_when_it_is_off(self):
        self.just("bao-ui", rc=1, CURL="22")
        self.assertEqual(self.opened, [])


if __name__ == "__main__":
    unittest.main()

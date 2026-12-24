"""The playbooks and the pinned collection against a fake API. Needs opnsense/.venv and opnsense/collections (see
opnsense/README.md), sops, age-keygen and openssl; skipped otherwise, as in CI."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OPN = ROOT / "opnsense"
PLAYBOOK = OPN / ".venv/bin/ansible-playbook"
FIXTURE = json.loads((ROOT / "tests/fixtures/opnsense-api.json").read_text())
sys.path.insert(0, str(Path(__file__).resolve().parent))
from opnsense_fake_api import FakeApi, make_tls  # noqa: E402

READY = PLAYBOOK.exists() and (OPN / "collections/ansible_collections/oxlorg/opnsense").is_dir() and all(
    shutil.which(t) for t in ("sops", "age-keygen", "openssl"))


def example(area):
    return json.loads((OPN / f"examples/{area}.json").read_text())


@unittest.skipUnless(READY, "needs opnsense/.venv, opnsense/collections, sops, age-keygen and openssl")
class Modules(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        ca, cert, key = make_tls(cls.tmp)
        cls.api = FakeApi(str(cert), str(key))
        subprocess.run(["age-keygen", "-o", str(cls.tmp / "age.txt")], capture_output=True, check=True)
        cls.pub = re.search(r"age1\w+", (cls.tmp / "age.txt").read_text()).group(0)
        apikey = cls.tmp / "apikey.txt"
        apikey.write_text("key=FAKE-API-KEY-VALUE\nsecret=FAKE-API-SECRET-VALUE\n")
        apikey.chmod(0o600)
        (cls.tmp / "state").mkdir()
        cls.env = {**os.environ, "OPNSENSE_HOST": "localhost", "OPNSENSE_PORT": str(cls.api.port),
                   "OPNSENSE_CA_FILE": str(ca), "OPNSENSE_API_KEY_FILE": str(apikey),
                   "OPNSENSE_STATE_DIR": str(cls.tmp / "state"), "SOPS_AGE_KEY_FILE": str(cls.tmp / "age.txt"),
                   "OPNSENSE_STATE_RECIPIENT": cls.pub,
                   "PYTHONWARNINGS": "ignore", "ANSIBLE_LOCAL_TEMP": str(cls.tmp / "ansible-tmp"),
                   "ANSIBLE_NOCOLOR": "1"}
        for k in ("ANSIBLE_KEEP_REMOTE_FILES", "ANSIBLE_LOG_PATH", "ANSIBLE_CONFIG", "ANSIBLE_DEBUG"):
            cls.env.pop(k, None)

    @classmethod
    def tearDownClass(cls):
        cls.api.close()
        shutil.rmtree(cls.tmp, True)

    def setUp(self):
        self.api.fixture = json.loads(json.dumps(FIXTURE))
        self.api.requests.clear()
        self.api.fail_writes = self.api.redirect = False
        self.api.reload_reply = (200, {"status": "ok"})
        self.api.errors.clear()
        for area in ("aliases", "unbound_hosts", "wireguard", "monit"):
            self.seal(area, example(area))

    def seal(self, area, doc):
        out = subprocess.run(["sops", "-e", "--age", self.pub, "--input-type", "binary", "--output-type", "yaml",
                              "/dev/stdin"], input=json.dumps(doc).encode(), capture_output=True, check=True)
        (self.tmp / "state" / f"{area}.sops.yaml").write_bytes(out.stdout)

    def play(self, name, *extra):
        out = subprocess.run([str(PLAYBOOK), "-i", "inventory.yml", name, "-vvv", *extra], cwd=OPN, env=self.env,
                             capture_output=True, text=True, timeout=300)
        text = out.stdout + out.stderr
        self.assertEqual(self.api.errors, [], "a module called the API in a way the fake doesn't know")
        for marker in ("NOT-REAL", "FAKE-SMTP", "FAKE-API-SECRET", "FAKE-API-KEY"):
            self.assertNotIn(marker, text, "a secret reached the output")
        self.assertNotIn("PUT ", text, "a module was staged on disk: pipelining is off")
        return out.returncode, text

    def recap(self, text):
        return dict(re.findall(r"(\w+)=(\d+)", text.rsplit("PLAY RECAP", 1)[-1]))

    def test_check_finds_nothing_to_change_and_writes_nothing(self):
        code, text = self.play("check.yml")
        self.assertEqual(code, 0, text[-1500:])
        self.assertEqual(self.recap(text)["changed"], "0")
        self.assertIn("Pipelining is enabled", text)
        self.assertEqual(self.api.writes(), [])

    def test_blank_ports_and_keepalive_stay_blank(self):
        srv = next(iter(self.api.fixture["/api/wireguard/server/get"]["server"]["servers"]["server"].values()))
        srv["port"] = ""
        for peer in self.api.fixture["/api/wireguard/client/get"]["client"]["clients"]["client"].values():
            peer["serverport"] = peer["keepalive"] = ""
        sys.path.insert(0, str(OPN / "tools"))
        import state
        self.seal("wireguard", state.normalize("wireguard", self.api.fixture))
        code, text = self.play("check.yml", "-e", "opnsense_area=wireguard")
        self.assertEqual((code, self.recap(text)["changed"]), (0, "0"), text[-1500:])

    def test_a_missing_psk_stops_before_any_write(self):
        doc = example("wireguard")
        doc["peers"][0].pop("psk")
        self.seal("wireguard", doc)
        code, text = self.play("apply.yml", "-e", "opnsense_area=wireguard", "-e", "confirm_wireguard=yes")
        self.assertNotEqual(code, 0)
        self.assertIn("would wipe it", text)
        self.assertEqual(self.api.writes(), [])

    def test_one_sided_membership_is_refused(self):
        doc = example("wireguard")
        doc["servers"][0]["peers"].remove("example-peer-b")
        self.seal("wireguard", doc)
        code, text = self.play("check.yml", "-e", "opnsense_area=wireguard")
        self.assertNotEqual(code, 0)
        self.assertIn("instance doesn't list the peer", text)

    def test_unlinking_a_peer_must_be_explicit(self):
        doc = example("wireguard")
        doc["servers"][0]["peers"].remove("example-peer-b")
        doc["peers"][1]["servers"] = []
        self.seal("wireguard", doc)
        code, text = self.play("apply.yml", "-e", "opnsense_area=wireguard", "-e", "confirm_wireguard=yes")
        self.assertNotEqual(code, 0)
        self.assertIn("unlink_peers", text)
        self.assertEqual(self.api.writes(), [])
        doc["servers"][0]["unlink_peers"] = ["example-peer-b"]
        doc["peers"][1]["unlink_servers"] = ["ExampleWG"]
        self.seal("wireguard", doc)
        code, text = self.play("apply.yml", "-e", "opnsense_area=wireguard", "-e", "confirm_wireguard=yes")
        self.assertEqual(code, 0, text[-1500:])
        self.assertIn(("POST", "/api/wireguard/service/reconfigure"), self.api.writes())

    def converge(self, area, *extra):
        """Apply once (one reload), then a check finds nothing left to change."""
        code, text = self.play("apply.yml", "-e", f"opnsense_area={area}", *extra)
        self.assertEqual(code, 0, text[-2500:])
        self.assertEqual(len(self.api.reloads()), 1, self.api.writes())
        self.api.requests.clear()
        code, text = self.play("check.yml", "-e", f"opnsense_area={area}")
        self.assertEqual((code, self.recap(text)["changed"]), (0, "0"), text[-2500:])
        self.assertEqual(self.api.writes(), [])

    def test_every_area_converges_after_a_change(self):
        changes = {
            "aliases": lambda d: d["aliases"][0]["content"].append("198.51.100.0/25"),
            "unbound_hosts": lambda d: d["hosts"][0].update(description="changed"),
            "wireguard": lambda d: d["peers"][0].update(keepalive=30),
            "monit": lambda d: d["services"][1].update(start=d["services"][1]["start"] + "\necho ${HOSTNAME:-x} | cat"),
        }
        for area, change in changes.items():
            with self.subTest(area):
                self.api.requests.clear()
                doc = example(area)
                change(doc)
                self.seal(area, doc)
                self.converge(area, "-e", "confirm_wireguard=yes")

    def test_new_linked_objects_check_and_converge(self):
        wg = example("wireguard")
        wg["peers"].append({"name": "example-peer-c", "enabled": True, "public_key": "EXAMPLE-PEER-C-NOT-REAL=",
                            "allowed_ips": ["198.51.100.9/32"], "server": "", "port": None, "keepalive": None,
                            "servers": ["ExampleWG2"]})
        wg["servers"].append(dict(wg["servers"][0], name="ExampleWG2", port=51821, peers=["example-peer-c"],
                                  allowed_ips=["198.51.100.65/26"], public_key="EXAMPLE-WG2-PUBLIC-NOT-REAL=",
                                  private_key="EXAMPLE-WG2-PRIVATE-NOT-REAL="))
        monit = example("monit")
        monit["tests"].append(dict(monit["tests"][0], name="example_new_test"))
        monit["services"].append(dict(monit["services"][0], name="example_new_service", tests=["example_new_test"]))
        for area, doc in (("wireguard", wg), ("monit", monit)):
            with self.subTest(area):
                self.api.requests.clear()
                self.seal(area, doc)
                code, text = self.play("check.yml", "-e", f"opnsense_area={area}")
                self.assertEqual(code, 0, text[-2500:])
                self.assertIn("dependent check deferred", text)
                self.converge(area, "-e", "confirm_wireguard=yes")

    def test_an_empty_alias_list_writes_nothing(self):
        self.seal("aliases", {"area": "aliases", "aliases": []})
        code, text = self.play("check.yml", "-e", "opnsense_area=aliases")
        self.assertEqual((code, self.recap(text)["changed"]), (0, "0"), text[-1500:])
        self.assertEqual(self.api.writes(), [])

    def test_a_failed_write_prints_no_secret(self):
        for area, name in (("wireguard", "peers"), ("monit", "services")):
            with self.subTest(area):
                doc = example(area)
                doc[name][0]["enabled"] = not doc[name][0]["enabled"]
                self.seal(area, doc)
                self.api.fail_writes = True
                code, text = self.play("apply.yml", "-e", f"opnsense_area={area}", "-e", "confirm_wireguard=yes")
                self.assertNotEqual(code, 0)
                self.assertIn("withheld", text)

    def test_debug_mode_is_refused(self):
        self.env["ANSIBLE_DEBUG"] = "1"
        try:
            code, text = self.play("check.yml", "-e", "opnsense_area=aliases")
        finally:
            del self.env["ANSIBLE_DEBUG"]
        self.assertNotEqual(code, 0)
        self.assertIn("ANSIBLE_DEBUG", text)
        self.assertEqual(self.api.requests, [])

    def test_a_failed_reload_is_recovered_with_reload_only(self):
        for reply in ((500, {"status": "failed"}), (200, {"status": "failed", "detail": "FAKE-API-SECRET-ECHO"})):
            with self.subTest(reply):
                self.setUp()
                doc = example("aliases")
                doc["aliases"][0]["content"].append("198.51.100.0/25")
                self.seal("aliases", doc)
                self.api.reload_reply = reply
                code, text = self.play("apply.yml", "-e", "opnsense_area=aliases")
                self.assertNotEqual(code, 0)
                self.assertIn("didn't answer status ok", text)
                self.assertTrue(any("set_item" in p for _, p in self.api.writes()))
                self.api.reload_reply = (200, {"status": "ok"})
                self.api.requests.clear()
                code, text = self.play("apply.yml", "-e", "opnsense_area=aliases", "-e", "reload_only=yes")
                self.assertEqual(code, 0, text[-1500:])
                self.assertEqual(self.api.writes(), [("POST", "/api/firewall/alias/reconfigure")])

    def test_a_truncated_answer_stops_the_check(self):
        srv = next(iter(self.api.fixture["/api/wireguard/server/get"]["server"]["servers"]["server"].values()))
        srv.pop("enabled")
        code, text = self.play("check.yml", "-e", "opnsense_area=wireguard")
        self.assertNotEqual(code, 0)
        self.assertIn("has no enabled", text)
        self.assertEqual(self.api.writes(), [])

    def test_monit_services_are_written_after_what_they_depend_on(self):
        doc = example("monit")
        first = dict(doc["services"][0], name="example_svc_a", depends=["example_svc_b"])
        doc["services"] = [first, dict(doc["services"][0], name="example_svc_b")] + doc["services"]
        self.seal("monit", doc)
        self.converge("monit", "-e", "confirm_wireguard=yes")
        doc["services"][1]["depends"] = ["example_svc_a"]
        self.seal("monit", doc)
        self.api.requests.clear()
        code, text = self.play("apply.yml", "-e", "opnsense_area=monit", "-e", "confirm_wireguard=yes")
        self.assertNotEqual(code, 0)
        self.assertIn("depends has a cycle", text)
        self.assertEqual(self.api.writes(), [])

    def test_monit_and_wireguard_need_the_confirmation(self):
        for area in ("monit", "wireguard"):
            code, text = self.play("apply.yml", "-e", f"opnsense_area={area}")
            self.assertNotEqual(code, 0)
            self.assertIn("confirm_wireguard=yes", text)
        self.assertEqual(self.api.requests, [])

    def test_the_exporter_refuses_a_redirect(self):
        self.api.redirect = True
        out = subprocess.run([sys.executable, str(OPN / "tools/state.py"), "diff", "aliases"], env=self.env,
                             capture_output=True, text=True)
        self.assertNotEqual(out.returncode, 0)
        self.assertIn("redirects are refused", out.stderr)
        self.assertEqual([p for _, p, _, _ in self.api.requests], ["/api/firewall/alias/get"])


if __name__ == "__main__":
    unittest.main()

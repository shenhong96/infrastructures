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
from opnsense_fake_api import RELOADS, FakeApi, make_tls  # noqa: E402

READY = PLAYBOOK.exists() and (OPN / "collections/ansible_collections/oxlorg/opnsense").is_dir() and all(
    shutil.which(t) for t in ("sops", "age-keygen", "openssl"))


def example(area):
    return json.loads((OPN / f"examples/{area}.json").read_text())


CHANGES = {
    "aliases": lambda d: d["aliases"][0]["content"].append("198.51.100.0/25"),
    "unbound_hosts": lambda d: d["hosts"][0].update(description="changed"),
    "unbound_aliases": lambda d: d["host_aliases"][0].update(description="changed"),
    "unbound_forwards": lambda d: (d["forwards"][0].update(description="changed"), d["dots"][2].update(port=443)),
    "wireguard": lambda d: d["peers"][0].update(keepalive=30),
    "monit": lambda d: d["services"][1].update(start=d["services"][1]["start"] + "\necho ${HOSTNAME:-x} | cat"),
    "dnsmasq": lambda d: (d["ranges"][1].update(lease_time=7200), d["options"][0].update(value="192.0.2.2"),
                          d["general"].update(cache_size=1000)),
    "nat": lambda d: (d["destination"][2].update(local_port="8443"), d["source"][1].update(log=True)),
}
RELOAD_OF = {"aliases": "/api/firewall/alias/reconfigure", "unbound_hosts": "/api/unbound/service/reconfigure",
             "unbound_aliases": "/api/unbound/service/reconfigure", "unbound_forwards": "/api/unbound/service/reconfigure",
             "wireguard": "/api/wireguard/service/reconfigure", "monit": "/api/monit/service/reconfigure",
             "dnsmasq": "/api/dnsmasq/service/reconfigure", "nat": "/api/firewall/d_nat/apply"}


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
        self.api.fail_writes, self.api.redirect = 0, False
        self.api.reload_reply = self.api.on_get = None
        self.api.detail_patch = {}
        self.api.errors.clear()
        for area in ("aliases", "unbound_hosts", "unbound_aliases", "unbound_forwards", "wireguard", "monit", "dnsmasq",
                     "nat"):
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
        for marker in ("NOT-REAL", "FAKE-SMTP", "FAKE-API-SECRET", "FAKE-API-KEY", "FAKE-COND-TOKEN"):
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
        out = subprocess.run([sys.executable, str(OPN / "tools/state.py"), "diff", "wireguard"], env=self.env,
                             capture_output=True, text=True)
        self.assertEqual((out.returncode, out.stdout.strip()), (0, "wireguard: router matches the state"), out.stdout)

    def converge(self, area, *extra):
        """Apply once (one reload), then a check finds nothing left to change; returns the apply's writes."""
        code, text = self.play("apply.yml", "-e", f"opnsense_area={area}", *extra)
        self.assertEqual(code, 0, text[-2500:])
        self.assertEqual(len(self.api.reloads()), 1, self.api.writes())
        writes = self.api.writes()
        self.api.requests.clear()
        code, text = self.play("check.yml", "-e", f"opnsense_area={area}")
        self.assertEqual((code, self.recap(text)["changed"]), (0, "0"), text[-2500:])
        self.assertEqual(self.api.writes(), [])
        return writes

    def test_removing_the_last_link_to_a_router_only_instance_is_written(self):
        doc = example("wireguard")
        doc["servers"] = []
        doc["peers"][1].update(servers=[], unlink_servers=["ExampleWG"])
        self.seal("wireguard", doc)
        writes = self.converge("wireguard", "-e", "confirm_wireguard=yes")
        self.assertEqual([re.sub(r"/[0-9a-f-]{36}$", "", p) for _, p in writes],
                         ["/api/wireguard/client/set_client", "/api/wireguard/service/reconfigure"])
        srv = next(iter(self.api.fixture["/api/wireguard/server/get"]["server"]["servers"]["server"].values()))
        self.assertEqual(sorted(o["value"] for o in srv["peers"].values() if o["selected"]), ["example-peer-a"])

    def test_enabling_and_disabling_go_through_the_toggle_routes(self):
        flips = {"aliases": (("aliases",), ["/api/firewall/alias/toggleItem"]),
                 "unbound_hosts": (("hosts",), ["/api/unbound/settings/toggle_host_override"]),
                 "unbound_aliases": (("host_aliases",), ["/api/unbound/settings/toggle_host_alias"]),
                 "unbound_forwards": (("forwards", "dots"), ["/api/unbound/settings/toggleDot",
                                                            "/api/unbound/settings/toggleForward"]),
                 "wireguard": (("peers", "servers"), ["/api/wireguard/client/toggle_client",
                                                      "/api/wireguard/server/toggle_server"]),
                 "monit": (("services", "alerts"), ["/api/monit/settings/toggle_alert",
                                                    "/api/monit/settings/toggle_service"])}
        for area, (sections, toggles) in flips.items():
            with self.subTest(area):
                doc = example(area)
                for _ in range(2):
                    for name in sections:
                        doc[name][0]["enabled"] = not doc[name][0]["enabled"]
                    self.seal(area, doc)
                    self.api.requests.clear()
                    writes = self.converge(area, "-e", "confirm_wireguard=yes")
                    self.assertEqual(sorted(p.rsplit("/", 1)[0] for _, p in writes if p not in RELOADS), toggles)

    def test_every_area_converges_after_a_change(self):
        for area, change in CHANGES.items():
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

    def test_one_hostname_in_two_domains_changes_only_the_right_alias(self):
        aliases = self.api.fixture["/api/unbound/settings/get"]["unbound"]["aliases"]["alias"]
        aliases["2a7d9b1f-0000-4000-8000-000000000102"]["hostname"] = "smtp"
        before = json.loads(json.dumps(aliases["2a7d9b1f-0000-4000-8000-000000000101"]))
        doc = example("unbound_aliases")
        doc["host_aliases"][0].update(alias="smtp", description="changed")
        self.seal("unbound_aliases", doc)
        writes = self.converge("unbound_aliases")
        self.assertEqual(writes, [("POST", "/api/unbound/settings/set_host_alias/2a7d9b1f-0000-4000-8000-000000000102"),
                                  ("POST", "/api/unbound/service/reconfigure")])
        self.assertEqual(aliases["2a7d9b1f-0000-4000-8000-000000000102"]["description"], "changed")
        self.assertEqual(aliases["2a7d9b1f-0000-4000-8000-000000000101"], before)

    def test_an_automatic_alias_with_unreadable_digits_stops_before_any_write(self):
        aliases = self.api.fixture["/api/unbound/settings/get"]["unbound"]["aliases"]["alias"]
        first, second = (aliases[k] for k in ("2a7d9b1f-0000-4000-8000-000000000101",
                                              "2a7d9b1f-0000-4000-8000-000000000102"))
        auto = dict(second, hostname="auto", description="\u00b2", is_automatic="1")
        aliases.clear()
        aliases.update({"2a7d9b1f-0000-4000-8000-000000000101": first, "2a7d9b1f-0000-4000-8000-0000000000a2": auto,
                        "2a7d9b1f-0000-4000-8000-000000000102": second})
        doc = example("unbound_aliases")
        for item in doc["host_aliases"]:
            item["description"] = "changed"
        self.seal("unbound_aliases", doc)
        code, text = self.play("apply.yml", "-e", "opnsense_area=unbound_aliases")
        self.assertNotEqual(code, 0)
        self.assertIn("can't read as a number", text)
        self.assertEqual(self.api.writes(), [])

    def test_host_aliases_are_created_and_repointed_by_hostname_and_domain(self):
        doc = example("unbound_aliases")
        doc["host_aliases"][0]["target"] = "app.example.lan"
        doc["host_aliases"].append({"alias": "www", "domain": "example.lan", "target": "app.example.lan",
                                    "description": "", "enabled": True})
        self.seal("unbound_aliases", doc)
        writes = self.converge("unbound_aliases")
        self.assertEqual(sorted(re.sub(r"/[0-9a-f-]{36}$", "", p) for _, p in writes),
                         ["/api/unbound/service/reconfigure", "/api/unbound/settings/add_host_alias",
                          "/api/unbound/settings/set_host_alias"])
        aliases = self.api.fixture["/api/unbound/settings/get"]["unbound"]["aliases"]["alias"]
        self.assertEqual({a["hostname"]: [k for k, o in a["host"].items() if o["selected"]] for a in aliases.values()},
                         {"mx2": ["2a7d9b1f-0000-4000-8000-000000000001"], "smtp": ["2a7d9b1f-0000-4000-8000-000000000003"],
                          "www": ["2a7d9b1f-0000-4000-8000-000000000001"]}, "the first host override of that name")

    def test_a_host_alias_to_a_missing_host_stops_before_any_write(self):
        doc = example("unbound_aliases")
        doc["host_aliases"][0]["target"] = "new.example.lan"
        self.seal("unbound_aliases", doc)
        for name in ("check.yml", "apply.yml"):
            with self.subTest(name):
                code, text = self.play(name, "-e", "opnsense_area=unbound_aliases")
                self.assertNotEqual(code, 0)
                self.assertIn("apply unbound_hosts first", text)
                self.assertEqual(self.api.writes(), [])
        self.seal("unbound_aliases", example("unbound_aliases"))
        alias = self.api.fixture["/api/unbound/settings/get"]["unbound"]["aliases"]["alias"]
        host = alias["2a7d9b1f-0000-4000-8000-000000000101"]["host"]
        for k, o in host.items():
            o["selected"] = int(k == "2a7d9b1f-0000-4000-8000-000000000002")
        code, text = self.play("check.yml", "-e", "opnsense_area=unbound_aliases")
        self.assertNotEqual(code, 0)
        self.assertIn("points to a later record of app.example.lan", text)
        self.assertEqual(self.api.writes(), [])

    def test_a_host_alias_domain_the_collection_refuses_stops_before_any_write(self):
        doc = example("unbound_aliases")
        doc["host_aliases"][0]["description"] = "changed"
        doc["host_aliases"][1]["domain"] = "foo.1"
        self.seal("unbound_aliases", doc)
        code, text = self.play("apply.yml", "-e", "opnsense_area=unbound_aliases")
        self.assertNotEqual(code, 0)
        self.assertIn("the collection refuses domain foo.1", text)
        self.assertEqual(self.api.writes(), [])

    def test_an_automatic_alias_the_collection_cannot_read_stops_before_any_write(self):
        doc = example("unbound_aliases")
        doc["host_aliases"][0]["description"] = "changed"
        self.seal("unbound_aliases", doc)
        aliases = self.api.fixture["/api/unbound/settings/get"]["unbound"]["aliases"]["alias"]
        auto = dict(aliases["2a7d9b1f-0000-4000-8000-000000000102"], hostname="auto", is_automatic="1")
        del auto["host"]
        aliases["2a7d9b1f-0000-4000-8000-0000000000a2"] = auto
        code, text = self.play("apply.yml", "-e", "opnsense_area=unbound_aliases")
        self.assertNotEqual(code, 0)
        self.assertIn("has no host", text)
        self.assertEqual(self.api.writes(), [])

    def test_an_automatic_host_override_first_stops_the_check(self):
        hosts = self.api.fixture["/api/unbound/settings/get"]["unbound"]["hosts"]
        hosts["host"] = {"2a7d9b1f-0000-4000-8000-0000000000a1": {"hostname": "mail", "domain": "example.lan",
                                                                  "is_automatic": "1"}, **hosts["host"]}
        code, text = self.play("check.yml", "-e", "opnsense_area=unbound_aliases")
        self.assertNotEqual(code, 0)
        self.assertIn("points to a later record of mail.example.lan", text)
        self.assertEqual(self.api.writes(), [])

    def test_forwards_and_dots_are_created_each_by_its_own_route(self):
        doc = example("unbound_forwards")
        doc["forwards"].append({"domain": "", "target": "192.0.2.54", "port": 53, "forward_tcp": False,
                                "description": "", "enabled": True})
        doc["dots"].append({"domain": "2.0.192.in-addr.arpa", "target": "192.0.2.53", "port": 853,
                            "verify": "dns.example.com", "enabled": True})
        self.seal("unbound_forwards", doc)
        writes = self.converge("unbound_forwards")
        self.assertEqual(sorted(p for _, p in writes), ["/api/unbound/service/reconfigure",
                                                        "/api/unbound/settings/addDot",
                                                        "/api/unbound/settings/addForward"])
        dots = self.api.fixture["/api/unbound/settings/get"]["unbound"]["dots"]["dot"]
        kinds = sorted((d["domain"], d["server"], next(k for k, o in d["type"].items() if o["selected"]))
                       for d in dots.values())
        self.assertIn(("", "192.0.2.54", "forward"), kinds)
        self.assertIn(("2.0.192.in-addr.arpa", "192.0.2.53", "dot"), kinds)
        self.assertIn(("2.0.192.in-addr.arpa", "192.0.2.53", "forward"), kinds)

    def test_check_sees_each_forward_and_dot_change_before_apply(self):
        new_fwd = {"domain": "", "target": "192.0.2.54", "port": 53, "forward_tcp": False, "description": "",
                   "enabled": True}
        new_dot = {"domain": "example.lan", "target": "203.0.113.3", "port": 853, "verify": "", "enabled": True}
        changes = {"forward description": lambda d: d["forwards"][0].update(description="changed"),
                   "forward port": lambda d: d["forwards"][1].update(port=53),
                   "forward_tcp on": lambda d: d["forwards"][0].update(forward_tcp=True),
                   "forward_tcp off": lambda d: d["forwards"][1].update(forward_tcp=False),
                   "forward enabled": lambda d: d["forwards"][1].update(enabled=True),
                   "new forward": lambda d: d["forwards"].append(dict(new_fwd)),
                   "dot port": lambda d: d["dots"][0].update(port=443),
                   "dot verify set": lambda d: d["dots"][1].update(verify="dns.example.com"),
                   "dot verify cleared": lambda d: d["dots"][0].update(verify=""),
                   "dot enabled": lambda d: d["dots"][2].update(enabled=True),
                   "new dot": lambda d: d["dots"].append(dict(new_dot))}
        for name, change in changes.items():
            with self.subTest(name):
                self.setUp()
                raw = self.api.fixture["/api/unbound/settings/get"]["unbound"]["dots"]["dot"]
                for uuid, entry in raw.items():
                    if entry["type"]["dot"]["selected"]:
                        entry.update(description=f"UI note {uuid[-2:]}", forward_tcp_upstream="1")
                    else:
                        entry["verify"] = f"dns{uuid[-2:]}.example.com"
                ui_only = {u: {f: e[f] for f in ("description", "forward_tcp_upstream", "verify")}
                           for u, e in raw.items()}
                doc = example("unbound_forwards")
                change(doc)
                self.seal("unbound_forwards", doc)
                code, text = self.play("check.yml", "-e", "opnsense_area=unbound_forwards")
                self.assertEqual(code, 0, text[-2500:])
                self.assertGreater(int(self.recap(text)["changed"]), 0, "check mode must see the change")
                self.assertEqual(self.api.writes(), [])
                self.api.requests.clear()
                self.converge("unbound_forwards")
                sys.path.insert(0, str(OPN / "tools"))
                import state
                self.assertEqual(state.normalize("unbound_forwards", self.api.fixture),
                                 {**doc, **{k: sorted(doc[k], key=lambda i: (i["domain"], i["target"]))
                                            for k in ("forwards", "dots")}})
                for uuid, fields in ui_only.items():
                    if raw[uuid]["type"]["dot"]["selected"]:
                        fields.pop("verify")
                    else:
                        fields = {k: v for k, v in fields.items() if k == "verify"}
                    self.assertEqual({f: raw[uuid][f] for f in fields}, fields, "a field the module doesn't manage")

    def test_one_target_in_two_domains_changes_only_the_right_entry(self):
        dots = self.api.fixture["/api/unbound/settings/get"]["unbound"]["dots"]["dot"]
        dots["5d1e7c3a-0000-4000-8000-000000000006"] = dict(dots["5d1e7c3a-0000-4000-8000-000000000002"],
                                                            domain="example.com")
        dots["5d1e7c3a-0000-4000-8000-000000000007"] = dict(dots["5d1e7c3a-0000-4000-8000-000000000005"],
                                                            domain="example.lan")
        before = {k: json.loads(json.dumps(dots[k])) for k in ("5d1e7c3a-0000-4000-8000-000000000002",
                                                               "5d1e7c3a-0000-4000-8000-000000000005")}
        doc = example("unbound_forwards")
        doc["forwards"].append(dict(doc["forwards"][0], domain="example.com", description="changed"))
        doc["dots"].append(dict(doc["dots"][2], domain="example.lan", port=443))
        self.seal("unbound_forwards", doc)
        writes = self.converge("unbound_forwards")
        self.assertEqual(sorted(writes), [("POST", "/api/unbound/service/reconfigure"),
                                          ("POST", "/api/unbound/settings/setDot/5d1e7c3a-0000-4000-8000-000000000007"),
                                          ("POST", "/api/unbound/settings/setForward/5d1e7c3a-0000-4000-8000-000000000006")])
        self.assertEqual((dots["5d1e7c3a-0000-4000-8000-000000000006"]["description"],
                          dots["5d1e7c3a-0000-4000-8000-000000000007"]["port"]), ("changed", "443"))
        self.assertEqual({k: dots[k] for k in before}, before)

    def test_a_dot_entry_the_collection_would_mistake_stops_before_any_write(self):
        cases = {"catch-all clash": (lambda d: d["dots"][2].update(domain=""), "would change the wrong one"),
                 "verify name": (lambda d: d["dots"][1].update(verify="dns"), "refuses its verify name"),
                 "domain": (lambda d: d["forwards"][1].update(domain="foo.1"), "refuses its domain")}
        for name, (change, message) in cases.items():
            with self.subTest(name):
                self.setUp()
                doc = example("unbound_forwards")
                doc["forwards"][0]["description"] = "changed"
                change(doc)
                self.seal("unbound_forwards", doc)
                code, text = self.play("apply.yml", "-e", "opnsense_area=unbound_forwards")
                self.assertNotEqual(code, 0)
                self.assertIn(message, text)
                self.assertEqual(self.api.writes(), [])

    def test_an_automatic_forward_or_dot_the_modules_would_find_stops_before_any_write(self):
        dots = self.api.fixture["/api/unbound/settings/get"]["unbound"]["dots"]["dot"]
        dots["5d1e7c3a-0000-4000-8000-0000000000a1"] = dict(dots["5d1e7c3a-0000-4000-8000-000000000002"],
                                                            domain="example.com", is_automatic="1")
        dots["5d1e7c3a-0000-4000-8000-0000000000a2"] = dict(dots["5d1e7c3a-0000-4000-8000-000000000005"],
                                                            server="203.0.113.9", is_automatic="1")
        code, text = self.play("check.yml", "-e", "opnsense_area=unbound_forwards")
        self.assertEqual((code, self.recap(text)["changed"]), (0, "0"), text[-2500:])
        for name, change in (("forwards", lambda d: d["forwards"].append(dict(d["forwards"][0], domain="example.com"))),
                             ("dots", lambda d: d["dots"].append(dict(d["dots"][0], target="203.0.113.9")))):
            with self.subTest(name):
                self.api.requests.clear()
                doc = example("unbound_forwards")
                doc["forwards"][1]["description"] = "changed"
                change(doc)
                self.seal("unbound_forwards", doc)
                for play in ("check.yml", "apply.yml"):
                    code, text = self.play(play, "-e", "opnsense_area=unbound_forwards")
                    self.assertNotEqual(code, 0)
                    self.assertIn(f"{name}: ", text)
                    self.assertIn("would find an automatic entry on the router", text)
                    self.assertEqual(self.api.writes(), [])

    def test_a_blank_port_on_the_router_stops_before_any_write(self):
        for uuid in ("5d1e7c3a-0000-4000-8000-000000000002", "5d1e7c3a-0000-4000-8000-000000000001"):
            with self.subTest(uuid):
                self.setUp()
                self.api.fixture["/api/unbound/settings/get"]["unbound"]["dots"]["dot"][uuid]["port"] = ""
                doc = example("unbound_forwards")
                doc["forwards"][1]["description"] = "changed"
                self.seal("unbound_forwards", doc)
                for play in ("check.yml", "apply.yml"):
                    code, text = self.play(play, "-e", "opnsense_area=unbound_forwards")
                    self.assertNotEqual(code, 0)
                    self.assertIn(f"entry {uuid}: blank port", text)
                    self.assertEqual(self.api.writes(), [])

    def test_the_first_forward_and_dot_are_created_into_an_empty_list(self):
        self.api.fixture["/api/unbound/settings/get"]["unbound"]["dots"]["dot"] = []
        writes = self.converge("unbound_forwards")
        self.assertEqual(sorted(p for _, p in writes), ["/api/unbound/service/reconfigure"]
                         + ["/api/unbound/settings/addDot"] * 3 + ["/api/unbound/settings/addForward"] * 2)
        sys.path.insert(0, str(OPN / "tools"))
        import state
        self.assertEqual(state.normalize("unbound_forwards", self.api.fixture), example("unbound_forwards"))

    def test_check_sees_each_dnsmasq_change_before_apply(self):
        changes = {
            "range end": lambda d: d["ranges"][1].update(end_addr="192.0.2.150"),
            "range one-label domain": lambda d: d["ranges"][1].update(domain="lan"),
            "range tag": lambda d: d["ranges"][1].update(set_tag="example-tag"),
            "range tag cleared": lambda d: d["ranges"][0].update(set_tag=""),
            "range sync": lambda d: d["ranges"][1].update(sync=False),
            "range lease": lambda d: d["ranges"][1].update(lease_time=7200),
            "v6 router advertisements": lambda d: d["ranges"][2].update(ra_mode=["ra-names", "slaac"], ra_interval=30),
            "v6 prefix": lambda d: d["ranges"][2].update(prefix_len=56),
            "option value": lambda d: d["options"][0].update(value="192.0.2.2"),
            "option code": lambda d: d["options"][0].update(option=15, value="example.lan"),
            "option force": lambda d: d["options"][0].update(force=True),
            "option tags": lambda d: d["options"][1].update(tag=["example-guest", "example-tag"]),
            "option interface": lambda d: d["options"][1].update(interface="lan"),
            "inverted flag": lambda d: d["general"].update(resolve_etc_hosts=False),
            "inverted dhcp flag": lambda d: d["general"].update(dhcp_hasync=False),
            "dhcp flag": lambda d: d["general"].update(dhcp_authoritative=False),
            "one-label dhcp domain": lambda d: d["general"].update(dhcp_domain="lan"),
            "add_mac": lambda d: d["general"].update(add_mac="standard"),
            "blank number set": lambda d: d["general"].update(dhcp_reply_delay=5),
            "port": lambda d: d["general"].update(port=53054),
            "listen interfaces": lambda d: d["general"].update(interfaces=["lan", "opt1", "wan"]),
            "no DHCP list cleared": lambda d: d["general"].update(dhcp_disable_interfaces=[]),
        }
        for name, change in changes.items():
            with self.subTest(name):
                self.setUp()
                doc = example("dnsmasq")
                change(doc)
                self.seal("dnsmasq", doc)
                code, text = self.play("check.yml", "-e", "opnsense_area=dnsmasq")
                self.assertEqual(code, 0, text[-2500:])
                self.assertEqual(self.recap(text)["changed"], "1", "check mode must see the change, and only it")
                self.assertEqual(self.api.writes(), [])

    def dnsmasq_converges(self, doc):
        self.seal("dnsmasq", doc)
        writes = self.converge("dnsmasq", "-e", "confirm_wireguard=yes")
        sys.path.insert(0, str(OPN / "tools"))
        import state
        self.assertEqual(state.normalize("dnsmasq", self.api.fixture),
                         {**doc, **{k: sorted(doc[k], key=lambda i: i["description"]) for k in ("ranges", "options")}})
        return writes

    def test_dnsmasq_changes_converge_and_leave_unmanaged_fields_alone(self):
        root = self.api.fixture["/api/dnsmasq/settings/get"]["dnsmasq"]
        doc = example("dnsmasq")
        doc["ranges"][1].update(end_addr="192.0.2.150", domain="lan", set_tag="example-tag", mode=["static"])
        doc["ranges"][2].update(ra_mode=[], ra_interval=None, ra_router_lifetime=None)
        doc["ranges"].append(dict(doc["ranges"][1], description="Spare pool", start_addr="198.51.100.60",
                                  end_addr="198.51.100.70", set_tag="", mode=[]))
        doc["options"][0].update(option=15, value="example.lan", force=True, tag=["example-guest"])
        doc["options"][1].update(type="match", set_tag="example-guest", tag=[])
        doc["options"].append(dict(doc["options"][0], description="Domain", tag=[]))
        doc["general"].update(resolve_etc_hosts=False, dhcp_hasync=False, dhcp_domain="lan", add_mac="standard",
                              cache_size=1000, interfaces=["lan", "opt1", "wan"], dhcp_disable_interfaces=[])
        writes = self.dnsmasq_converges(doc)
        self.assertEqual(sorted(re.sub(r"/[0-9a-f-]{36}$", "", p) for _, p in writes),
                         ["/api/dnsmasq/service/reconfigure", "/api/dnsmasq/settings/add_option",
                          "/api/dnsmasq/settings/add_range", "/api/dnsmasq/settings/set",
                          "/api/dnsmasq/settings/set_option", "/api/dnsmasq/settings/set_option",
                          "/api/dnsmasq/settings/set_range", "/api/dnsmasq/settings/set_range"])
        self.assertEqual((root["strip_subnet"], root["dhcp"]["log_dhcp"]), ("1", "1"), "fields the module never sends")
        self.assertEqual(root["dhcp_ranges"]["6c2f0a1e-0000-4000-8000-000000000003"]["nosync"], "1")
        self.assertEqual(root["dhcp_ranges"]["6c2f0a1e-0000-4000-8000-000000000001"]["prefix_len"], "")

    def test_a_state_that_would_stop_dhcp_stops_before_any_write(self):
        for change, message in ((lambda d: d["general"].update(enabled=False), "turns dnsmasq off"),
                                (lambda d: d["general"].update(interfaces=["lan"]), "IPv4 DHCP on interface opt1"),
                                (lambda d: [r.update(interface="opt1") for r in d["ranges"]],
                                 "IPv4 DHCP on interface lan")):
            with self.subTest(message):
                doc = example("dnsmasq")
                doc["options"][0]["value"] = "192.0.2.2"
                change(doc)
                self.seal("dnsmasq", doc)
                for play in ("check.yml", "apply.yml"):
                    code, text = self.play(play, "-e", "opnsense_area=dnsmasq", "-e", "confirm_wireguard=yes")
                    self.assertNotEqual(code, 0)
                    self.assertIn(message, text)
                    self.assertEqual(self.api.writes(), [])

    def test_a_dhcp_option_value_never_reaches_the_output(self):
        option = self.api.fixture["/api/dnsmasq/settings/get"]["dnsmasq"]["dhcp_options"][
            "6c2f0a1e-0000-4000-8000-000000000101"]
        option["value"] = "https://boot.example.com/cfg?token=FAKE-COND-TOKEN-OLD"
        doc = example("dnsmasq")
        doc["options"][0]["value"] = "https://boot.example.com/cfg?token=FAKE-COND-TOKEN-NEW"
        self.seal("dnsmasq", doc)
        code, text = self.play("check.yml", "-e", "opnsense_area=dnsmasq")
        self.assertEqual(code, 0, text[-1500:])
        self.assertIn("options: LAN DNS: value: (changed; value not shown)", text)
        self.dnsmasq_converges(doc)
        self.assertEqual(option["value"], doc["options"][0]["value"])

    def test_router_values_the_exporter_refuses_stop_before_any_write(self):
        root = self.api.fixture["/api/dnsmasq/settings/get"]["dnsmasq"]
        cases = {"numeric option value": (lambda: root["dhcp_options"]["6c2f0a1e-0000-4000-8000-000000000101"].update(
                     value="007"), "the router fails the export's checks"),
                 "empty one-choice list": (lambda: root["dhcp_ranges"]["6c2f0a1e-0000-4000-8000-000000000001"].update(
                     set_tag=[]), "empty list for set_tag")}
        for name, (change, message) in cases.items():
            with self.subTest(name):
                self.setUp()
                root = self.api.fixture["/api/dnsmasq/settings/get"]["dnsmasq"]
                change()
                doc = example("dnsmasq")
                doc["options"][0]["value"] = "7"
                self.seal("dnsmasq", doc)
                for play in ("check.yml", "apply.yml"):
                    code, text = self.play(play, "-e", "opnsense_area=dnsmasq", "-e", "confirm_wireguard=yes")
                    self.assertNotEqual(code, 0)
                    self.assertIn(message, text)
                    self.assertEqual(self.api.writes(), [])

    def test_a_mode_list_the_module_would_join_writes_nothing(self):
        doc = example("dnsmasq")
        doc["ranges"][1]["lease_time"] = 7200
        doc["ranges"][2]["ra_mode"] = ["ra-only,ra-names"]
        doc["ranges"][0]["lease_time"] = -1
        self.seal("dnsmasq", doc)
        code, text = self.play("apply.yml", "-e", "opnsense_area=dnsmasq", "-e", "confirm_wireguard=yes")
        self.assertNotEqual(code, 0)
        self.assertIn("ra_mode has a choice the module doesn't know", text)
        self.assertIn("must each be 0 or more", text)
        self.assertEqual(self.api.writes(), [])

    def test_the_first_range_and_option_are_created_into_an_empty_list(self):
        root = self.api.fixture["/api/dnsmasq/settings/get"]["dnsmasq"]
        root["dhcp_ranges"] = root["dhcp_options"] = []
        code, text = self.play("check.yml", "-e", "opnsense_area=dnsmasq")
        self.assertEqual(code, 0, text[-2500:])
        self.assertIn("ranges: to create: LAN pool", text)
        self.assertEqual(self.api.writes(), [])
        writes = self.dnsmasq_converges(example("dnsmasq"))
        self.assertEqual(sorted(p for _, p in writes), ["/api/dnsmasq/service/reconfigure"]
                         + ["/api/dnsmasq/settings/add_option"] * 2 + ["/api/dnsmasq/settings/add_range"] * 3)

    def test_an_option_listing_a_tag_twice_writes_nothing(self):
        doc = example("dnsmasq")
        doc["ranges"][1]["lease_time"] = 7200
        doc["options"][1]["tag"] = ["example-tag", "example-tag"]
        self.seal("dnsmasq", doc)
        code, text = self.play("apply.yml", "-e", "opnsense_area=dnsmasq", "-e", "confirm_wireguard=yes")
        self.assertNotEqual(code, 0)
        self.assertIn("tag names a tag twice", text)
        self.assertEqual(self.api.writes(), [])

    def test_a_failed_general_write_stops_before_the_reload(self):
        doc = example("dnsmasq")
        doc["general"]["cache_size"] = 1000
        self.seal("dnsmasq", doc)
        self.api.fail_writes = 1
        code, text = self.play("apply.yml", "-e", "opnsense_area=dnsmasq", "-e", "confirm_wireguard=yes")
        self.assertNotEqual(code, 0)
        self.assertIn("general failed on the router", text)
        self.assertIn("withheld", text)
        self.assertEqual((self.api.writes(), self.api.reloads()), ([("POST", "/api/dnsmasq/settings/set")], []))

    def test_a_dnsmasq_link_the_collection_would_miss_stops_before_any_write(self):
        cases = {"interface": (lambda d: d["ranges"][1].update(interface="opt9"), "not an interface the collection"),
                 "tag": (lambda d: d["options"][0].update(set_tag="example-gone"), "not on the router exactly once"),
                 "prefix": (lambda d: d["ranges"][1].update(prefix_len=64), "prefix_len is set on an IPv4 range")}
        for name, (change, message) in cases.items():
            with self.subTest(name):
                doc = example("dnsmasq")
                doc["options"][0]["value"] = "192.0.2.2"
                change(doc)
                self.seal("dnsmasq", doc)
                code, text = self.play("apply.yml", "-e", "opnsense_area=dnsmasq", "-e", "confirm_wireguard=yes")
                self.assertNotEqual(code, 0)
                self.assertIn(message, text)
                self.assertEqual(self.api.writes(), [])

    def test_check_sees_each_nat_change_before_apply(self):
        changes = {
            "forward target": lambda d: d["destination"][2].update(target="192.0.2.11"),
            "forward local port": lambda d: d["destination"][2].update(local_port="8443"),
            "forward destination port": lambda d: d["destination"][1].update(destination_port="2222"),
            "forward interfaces": lambda d: d["destination"][2].update(interface=["opt1", "wan"]),
            "forward any ip protocol": lambda d: d["destination"][2].update(ip_protocol="any"),
            "forward protocol": lambda d: d["destination"][2].update(protocol="udp"),
            "forward source": lambda d: d["destination"][1].update(source_invert=False),
            "forward reflection": lambda d: d["destination"][2].update(nat_reflection="disable"),
            "forward pool": lambda d: d["destination"][2].update(pool_opts="random"),
            "forward categories": lambda d: d["destination"][0].update(categories=["games"]),
            "forward sync": lambda d: d["destination"][1].update(sync=True),
            "forward sequence": lambda d: d["destination"][2].update(sequence=5),
            "forward redirect": lambda d: d["destination"][1].update(no_port_forward=False),
            "forward on": lambda d: d["destination"][0].update(enabled=True),
            "forward tag": lambda d: d["destination"][1].update(tag=""),
            "outbound target": lambda d: d["source"][1].update(target="203.0.113.6"),
            "outbound target port": lambda d: d["source"][0].update(target_port=4500),
            "outbound static port": lambda d: d["source"][0].update(static_port=False),
            "outbound protocol": lambda d: d["source"][0].update(protocol="TCP"),
            "outbound no NAT": lambda d: d["source"][1].update(no_nat=True),
            "outbound off": lambda d: d["source"][1].update(enabled=False),
            "outbound interface": lambda d: d["source"][1].update(interface="opt1"),
            "outbound sequence": lambda d: d["source"][1].update(sequence=15),
        }
        for name, change in changes.items():
            with self.subTest(name):
                self.setUp()
                doc = example("nat")
                change(doc)
                self.seal("nat", doc)
                code, text = self.play("check.yml", "-e", "opnsense_area=nat")
                self.assertEqual(code, 0, text[-2500:])
                self.assertEqual(self.recap(text)["changed"], "1", "check mode must see the change, and only it")
                self.assertEqual(self.api.writes(), [])

    def nat_converges(self, doc):
        self.seal("nat", doc)
        writes = self.converge("nat", "-e", "confirm_wireguard=yes")
        sys.path.insert(0, str(OPN / "tools"))
        import state
        rows = self.api.fixture["/api/firewall/source_nat/search_rule"]["rows"]
        details = {state.SNAT_DETAIL + r["uuid"]: self.api.snat_detail(r["uuid"])
                   for r in rows if not r.get("is_automatic")}
        self.assertEqual(state.normalize("nat", {**self.api.fixture, **details}),
                         {**doc, **{k: sorted(doc[k], key=lambda i: i["description"]) for k in ("destination", "source")}})
        return writes

    def test_nat_changes_converge_and_leave_unmanaged_fields_alone(self):
        rules = self.api.fixture["/api/firewall/d_nat/get"]["DNat"]["rule"]
        rules["7d1e3c5a-0000-4000-8000-000000000001"]["associated-rule-id"] = "kept"
        rows = self.api.fixture["/api/firewall/source_nat/search_rule"]["rows"]
        rows[0].update(poolopts="random", tag="kept", nosync="1")
        doc = example("nat")
        doc["destination"][2].update(target="192.0.2.11", interface=["opt1", "wan"], ip_protocol="any",
                                     categories=[], pool_opts="random", sequence=5)
        doc["destination"][1].update(source_invert=False, source_net="any", sync=True, tag="")
        doc["destination"].append(dict(doc["destination"][1], description="New forward", associated_rule="",
                                       destination_port="8080", local_port="80", categories=["games"]))
        doc["source"][1].update(target="203.0.113.6", target_port=4500, interface="opt1")
        doc["source"].append(dict(doc["source"][0], description="New outbound", protocol="TCP", sequence=30))
        writes = self.nat_converges(doc)
        self.assertEqual(sorted(re.sub(r"/[0-9a-f-]{36}$", "", p) for _, p in writes),
                         ["/api/firewall/d_nat/add_rule", "/api/firewall/d_nat/apply",
                          "/api/firewall/d_nat/set_rule", "/api/firewall/d_nat/set_rule",
                          "/api/firewall/source_nat/add_rule", "/api/firewall/source_nat/set_rule"])
        self.assertEqual(rules["7d1e3c5a-0000-4000-8000-000000000001"]["associated-rule-id"], "kept")
        self.assertEqual((rows[0]["poolopts"], rows[0]["tag"], rows[0]["nosync"]), ("random", "kept", "1"),
                         "fields the module never sends")
        self.assertEqual(len([r for r in rows if r.get("is_automatic")]), 2, "automatic rules untouched")

    def test_turning_nat_rules_on_and_off_uses_the_toggles(self):
        doc = example("nat")
        doc["destination"][0]["enabled"] = True
        doc["source"][0]["enabled"] = False
        code, text = self.play("check.yml", "-e", "opnsense_area=nat") if self.seal("nat", doc) is None else (1, "")
        self.assertEqual(code, 0, text[-2500:])
        self.assertIn("Game ports: OPENS a port forward", text)
        writes = self.nat_converges(doc)
        self.assertEqual(sorted(re.sub(r"/[0-9a-f-]{36}$", "", p) for _, p in writes),
                         ["/api/firewall/d_nat/apply", "/api/firewall/d_nat/toggle_rule",
                          "/api/firewall/source_nat/toggle_rule"])

    def test_a_nat_state_the_plan_refuses_stops_before_any_write(self):
        new = dict(example("nat")["destination"][2], description="New forward")
        cases = {"linked rule": (lambda d: d["destination"].append(new), "would create a linked filter rule"),
                 "associated rule": (lambda d: d["destination"][1].update(associated_rule="rule"),
                                     "changes associated_rule"),
                 "automatic name": (lambda d: d["source"][1].update(description="Auto created rule"),
                                    "an automatic rule on the router has this description"),
                 "interface": (lambda d: d["destination"][2].update(interface=["opt9"]),
                               "an interface it names is not on the router"),
                 "category": (lambda d: d["destination"][2].update(categories=["gone"]),
                              "a category it names is not on the router"),
                 "case": (lambda d: d["destination"][2].update(protocol="TCP"), "protocol is not in the case"),
                 "forward protocol": (lambda d: d["destination"][2].update(protocol="bogus"),
                                      "its protocol is not one the router offers"),
                 "outbound protocol": (lambda d: d["source"][1].update(protocol="BOGUS"),
                                       "its protocol is not one the router offers")}
        for name, (change, message) in cases.items():
            with self.subTest(name):
                doc = example("nat")
                doc["source"][0]["log"] = True
                change(doc)
                self.seal("nat", doc)
                for play in ("check.yml", "apply.yml"):
                    code, text = self.play(play, "-e", "opnsense_area=nat", "-e", "confirm_wireguard=yes")
                    self.assertNotEqual(code, 0)
                    self.assertIn(message, text)
                    self.assertEqual(self.api.writes(), [])

    def test_router_nat_values_the_exporter_refuses_stop_before_any_write(self):
        cases = {"outbound mode": (lambda fx: fx["/api/firewall/source_nat/get"]["filter"]["general"].update(
                     snat_mode={"automatic": {"value": "Automatic", "selected": 1}}), "exactly one of hybrid or manual"),
                 "a detail the module would compare instead": (lambda fx: self.api.detail_patch.update({
                     "9a4b2c6d-0000-4000-8000-000000000002": {"target": "203.0.113.9"}}),
                     "differs from its search row"),
                 "a detail for another rule": (lambda fx: self.api.detail_patch.update({
                     "9a4b2c6d-0000-4000-8000-000000000002": {"uuid": "9a4b2c6d-0000-4000-8000-000000000001"}}),
                     "differs from its search row"),
                 "is_automatic as text": (lambda fx: fx["/api/firewall/source_nat/search_rule"]["rows"][0].update(
                     is_automatic="0"), "malformed is_automatic"),
                 "blank target": (lambda fx: fx["/api/firewall/d_nat/get"]["DNat"]["rule"][
                     "7d1e3c5a-0000-4000-8000-000000000002"].update(target=""), "blank target")}
        for name, (change, message) in cases.items():
            with self.subTest(name):
                self.setUp()
                change(self.api.fixture)
                doc = example("nat")
                doc["source"][0]["log"] = True
                self.seal("nat", doc)
                for play in ("check.yml", "apply.yml"):
                    code, text = self.play(play, "-e", "opnsense_area=nat", "-e", "confirm_wireguard=yes")
                    self.assertNotEqual(code, 0)
                    self.assertIn(message, text)
                    self.assertEqual(self.api.writes(), [])

    def test_outbound_rules_past_the_modules_first_page_are_refused(self):
        snat = self.api.fixture["/api/firewall/source_nat/search_rule"]
        auto = snat["rows"][-1]
        snat["rows"] += [dict(auto, uuid=f"automatic_x{n}") for n in range(995)]
        snat["total"] = snat["rowCount"] = len(snat["rows"])
        doc = example("nat")
        doc["source"].append(dict(doc["source"][0], description="New outbound", sequence=30))
        writes = self.nat_converges(doc)
        self.assertEqual(sorted(p for _, p in writes), ["/api/firewall/d_nat/apply", "/api/firewall/source_nat/add_rule"])
        doc["source"].append(dict(doc["source"][0], description="Another outbound", sequence=31))
        self.seal("nat", doc)
        for play in ("check.yml", "apply.yml"):
            code, text = self.play(play, "-e", "opnsense_area=nat", "-e", "confirm_wireguard=yes")
            self.assertNotEqual(code, 0)
            self.assertIn("would make 1001 rows", text)
            self.assertEqual(self.api.writes(), [])

    def test_the_first_nat_rules_are_created_into_empty_lists(self):
        self.api.fixture["/api/firewall/d_nat/get"]["DNat"]["rule"] = []
        snat = self.api.fixture["/api/firewall/source_nat/search_rule"]
        snat["rows"] = [r for r in snat["rows"] if r.get("is_automatic")]
        snat["total"] = snat["rowCount"] = len(snat["rows"])
        doc = example("nat")
        doc["destination"] = [dict(d, categories=[]) for d in doc["destination"] if d["associated_rule"] != "rule"]
        code, text = self.play("check.yml", "-e", "opnsense_area=nat") if self.seal("nat", doc) is None else (1, "")
        self.assertEqual(code, 0, text[-2500:])
        self.assertIn("destination: to create: Game ports", text)
        writes = self.nat_converges(doc)
        self.assertEqual(sorted(p for _, p in writes), ["/api/firewall/d_nat/add_rule"] * 2
                         + ["/api/firewall/d_nat/apply"] + ["/api/firewall/source_nat/add_rule"] * 2)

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
                self.api.fail_writes = 99
                code, text = self.play("apply.yml", "-e", f"opnsense_area={area}", "-e", "confirm_wireguard=yes")
                self.assertNotEqual(code, 0)
                self.assertIn("withheld", text)

    def test_a_failed_write_stops_the_loop(self):
        changes = (("unbound_hosts", "hosts", lambda i: i.update(description="changed")),
                   ("unbound_aliases", "host_aliases", lambda i: i.update(description="changed")),
                   ("unbound_forwards", "forwards", lambda i: i.update(description="changed")),
                   ("unbound_forwards", "dots", lambda i: i.update(port=443)),
                   ("wireguard", "peers", lambda i: i.update(keepalive=30)),
                   ("monit", "tests", lambda i: i.update(condition=i["condition"] + " for 3 cycles")),
                   ("dnsmasq", "ranges", lambda i: i.update(lease_time=7200)),
                   ("dnsmasq", "options", lambda i: i.update(force=not i["force"])),
                   ("nat", "destination", lambda i: i.update(local_port="8080")),
                   ("nat", "source", lambda i: i.update(log=not i["log"])))
        for area, name, change in changes:
            with self.subTest(f"{area}: {name}"):
                self.setUp()
                doc = example(area)
                for item in doc[name][:2]:
                    change(item)
                self.seal(area, doc)
                self.api.fail_writes = 1
                code, text = self.play("apply.yml", "-e", f"opnsense_area={area}", "-e", "confirm_wireguard=yes")
                self.assertNotEqual(code, 0)
                self.assertIn(f"{'converge' if area.startswith('unbound') else name} failed on the router", text)
                self.assertIn("withheld", text)
                self.assertEqual(len(self.api.writes()), 1, self.api.writes())
                self.assertEqual(self.api.reloads(), [])

    def test_apply_writes_the_state_it_checked(self):
        doc = example("wireguard")
        doc["peers"][0]["keepalive"] = 30
        self.seal("wireguard", doc)
        other = json.loads(json.dumps(doc))
        other["peers"][0].pop("psk")
        other["peers"][0]["allowed_ips"] = ["198.51.100.99/32"]
        self.api.on_get = lambda: self.seal("wireguard", other)
        code, text = self.play("apply.yml", "-e", "opnsense_area=wireguard", "-e", "confirm_wireguard=yes")
        self.assertEqual(code, 0, text[-2500:])
        self.assertIn("/api/wireguard/client/set_client", "".join(p for _, p in self.api.writes()))
        self.assertNotIn("198.51.100.99", "".join(b or "" for _, _, b, _ in self.api.requests))

    def test_debug_mode_is_refused(self):
        self.env["ANSIBLE_DEBUG"] = "1"
        try:
            code, text = self.play("check.yml", "-e", "opnsense_area=aliases")
        finally:
            del self.env["ANSIBLE_DEBUG"]
        self.assertNotEqual(code, 0)
        self.assertIn("ANSIBLE_DEBUG", text)
        self.assertEqual(self.api.requests, [])

    def test_a_failed_or_wrong_reload_answer_is_recovered_with_reload_only(self):
        for area, change in CHANGES.items():
            key = RELOADS[RELOAD_OF[area]]
            other = "status" if key == "result" else "result"
            for reply in ((500, {key: "failed"}), (200, {key: "failed", "detail": "FAKE-API-SECRET-ECHO"}),
                          (200, {other: "ok"})):
                with self.subTest(f"{area}: {reply}"):
                    self.setUp()
                    doc = example(area)
                    change(doc)
                    self.seal(area, doc)
                    self.api.reload_reply = reply
                    code, text = self.play("apply.yml", "-e", f"opnsense_area={area}", "-e", "confirm_wireguard=yes")
                    self.assertNotEqual(code, 0)
                    self.assertIn(f"didn't answer {key} ok", text)
                    self.assertTrue(any(re.search(r"/set(_|[A-Z])", p) for _, p in self.api.writes()))
                    self.api.reload_reply = None
                    self.api.requests.clear()
                    code, text = self.play("apply.yml", "-e", f"opnsense_area={area}", "-e", "reload_only=yes",
                                           "-e", "confirm_wireguard=yes")
                    self.assertEqual(code, 0, text[-1500:])
                    self.assertEqual(self.api.writes(), [("POST", RELOAD_OF[area])])

    def test_a_monit_condition_never_reaches_the_output(self):
        doc = example("monit")
        doc["tests"][0]["condition"] = 'failed port 443 protocol https request "/health?token=FAKE-COND-TOKEN-1"'
        doc["services"][1]["match"] = "example-daemon --token FAKE-COND-TOKEN-2"
        self.seal("monit", doc)
        out = subprocess.run([sys.executable, str(OPN / "tools/state.py"), "diff", "monit"], env=self.env,
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 1, out.stderr)
        self.assertIn(f"tests: {doc['tests'][0]['name']}: condition: (changed; value not shown)", out.stdout)
        self.assertIn(f"services: {doc['services'][1]['name']}: match: (changed; value not shown)", out.stdout)
        self.assertNotIn("FAKE-COND-TOKEN", out.stdout + out.stderr)
        code, text = self.play("check.yml", "-e", "opnsense_area=monit")
        self.assertEqual(code, 0, text[-1500:])
        self.assertIn("condition: (changed; value not shown)", text)
        self.assertIn("match: (changed; value not shown)", text)
        writes = [(m, p.rsplit("/", 1)[0]) for m, p in self.converge("monit", "-e", "confirm_wireguard=yes")]
        self.assertIn(("POST", "/api/monit/settings/set_test"), writes)
        self.assertIn(("POST", "/api/monit/settings/set_service"), writes)

    def test_two_peers_with_one_name_stop_the_check(self):
        peers = self.api.fixture["/api/wireguard/client/get"]["client"]["clients"]["client"]
        peers["3b8e0c2a-0000-4000-8000-000000000002"]["name"] = "example-peer-a"
        code, text = self.play("check.yml", "-e", "opnsense_area=wireguard")
        self.assertNotEqual(code, 0)
        self.assertIn("both example-peer-a", text)
        self.assertEqual(self.api.writes(), [])

    def test_removing_an_alias_address_converges(self):
        doc = example("aliases")
        doc["aliases"][0]["content"].pop()
        self.seal("aliases", doc)
        self.converge("aliases")
        sys.path.insert(0, str(OPN / "tools"))
        import state
        self.assertEqual(state.normalize("aliases", self.api.fixture)["aliases"][0]["content"],
                         doc["aliases"][0]["content"])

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
        for area in ("monit", "wireguard", "dnsmasq", "nat"):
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

import contextlib
import http.server
import io
import ipaddress
import json
import os
import random
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

try:
    import yaml
except ImportError:
    yaml = None

ROOT = Path(__file__).resolve().parent.parent
OPN = ROOT / "opnsense"
TOOL = OPN / "tools/state.py"
FIXTURE = json.loads((ROOT / "tests/fixtures/opnsense-api.json").read_text())
sys.path.insert(0, str(OPN / "tools"))
sys.path.insert(0, str(ROOT / "policy"))
import gate  # noqa: E402
import state  # noqa: E402

ENV = {"HOME": "/home/x", "PATH": "/bin"}
ALLOWED_MODULES = {"alias_multi", "unbound_host", "unbound_host_alias", "unbound_forward", "unbound_dot", "wireguard_peer", "wireguard_server", "monit_test", "monit_service",
                   "monit_alert", "dnsmasq_range", "dnsmasq_option", "dnsmasq_general", "nat_destination", "nat_source", "rule",
                   "raw", "all"}
PLAYBOOK_FILES = sorted(OPN.glob("*.yml")) + sorted(OPN.glob("tasks/**/*.yml"))


def example(area):
    return json.loads((OPN / f"examples/{area}.json").read_text())


def quiet(fn, *args):
    """(exit code, stdout, stderr and any exit message)"""
    out, err = io.StringIO(), io.StringIO()
    code = 0
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            fn(*args)
        except SystemExit as e:
            code = e.code or 0
    return code, out.getvalue(), err.getvalue() + (code if isinstance(code, str) else "")


def norm(area, responses=FIXTURE):
    with contextlib.redirect_stderr(io.StringIO()):
        return state.normalize(area, responses)


class Normalize(unittest.TestCase):
    def test_fixture_normalizes_to_the_examples(self):
        for area in state.AREAS:
            with self.subTest(area):
                self.assertEqual(norm(area), example(area))

    def test_order_of_the_api_response_does_not_matter(self):
        shuffled = json.loads(json.dumps(FIXTURE), object_hook=lambda d: dict(random.sample(list(d.items()), len(d))))
        for area in state.AREAS:
            self.assertEqual(json.dumps(norm(area, shuffled), sort_keys=True),
                             json.dumps(example(area), sort_keys=True))

    def test_excluded_aliases_are_dropped(self):
        _, _, err = quiet(state.normalize, "aliases", FIXTURE)
        names = [a["name"] for a in norm("aliases")["aliases"]]
        for gone in ("crowdsec_example", "bogons", "__lan_network", "EXAMPLE_FEED"):
            self.assertNotIn(gone, names)
        self.assertIn("EXAMPLE_FEED", err)
        self.assertNotIn("FAKE-PASSWORD", json.dumps(norm("aliases")))
        self.assertEqual(names[-1], "EXAMPLE_GROUP", "a network group comes after the aliases it holds")

    def test_automatic_entries_are_dropped_and_malformed_ones_refused(self):
        hosts = {"/api/unbound/settings/get": {"unbound": {"hosts": {"host": {
            "not-a-uuid": {"hostname": "ghost", "domain": "example.com", "rr": "A"}}}}}}
        self.assertIn("not a UUID", quiet(state.normalize, "unbound_hosts", hosts)[2])
        auto = {"/api/firewall/alias/get": {"alias": {"aliases": {"alias": {
            "1f6c8a0e-0000-4000-8000-0000000000aa": {"name": "AUTO", "type": "host", "is_automatic": "1"}}}}}}
        self.assertEqual(norm("aliases", auto)["aliases"], [])

    def test_booleans_selections_and_numbers(self):
        a = {x["name"]: x for x in norm("aliases")["aliases"]}
        self.assertIs(a["EXAMPLE_NETS"]["statistics"], True)
        self.assertEqual(a["EXAMPLE_PORTS"]["categories"], ["example"])
        self.assertEqual(a["EXAMPLE_SERVERS"]["content"], ["192.0.2.10", "192.0.2.11"])
        mx = norm("unbound_hosts")["hosts"][-1]
        self.assertEqual((mx["record_type"], mx["value"], mx["prio"], mx["enabled"]),
                         ("MX", "mx.example.com", 10, False))
        self.assertNotIn("prio", norm("unbound_hosts")["hosts"][0])
        peer = norm("wireguard")["peers"][0]
        self.assertEqual((peer["port"], peer["keepalive"], peer["servers"]), (51820, 25, ["ExampleWG"]))

    def test_blanks_stay_blank(self):
        fx = json.loads(json.dumps(FIXTURE))
        srv = next(iter(fx["/api/wireguard/server/get"]["server"]["servers"]["server"].values()))
        srv["mtu"] = srv["port"] = ""
        monit = fx["/api/monit/settings/get"]["monit"]
        next(iter(monit["service"].values()))["timeout"] = ""
        next(iter(monit["alert"].values()))["reminder"] = ""
        wg, mon = norm("wireguard", fx), norm("monit", fx)
        self.assertEqual((wg["servers"][0]["mtu"], wg["servers"][0]["port"]), (None, None))
        self.assertIn(None, [s["service_timeout"] for s in mon["services"]])
        self.assertIsNone(mon["alerts"][0]["reminder"])
        errors = state.validate("wireguard", wg, ENV) + state.validate("monit", mon, ENV)
        self.assertEqual(len(errors), 3, "a blank the module would replace with its default is refused")
        self.assertEqual(sum(": port " in e for e in errors), 0, "a blank port is fine: the module keeps it blank")

    def test_a_truncated_entry_is_refused(self):
        for area, name, field in (("wireguard", "peers", "psk"), ("wireguard", "peers", "servers"),
                                  ("wireguard", "peers", "enabled"), ("wireguard", "servers", "peers"),
                                  ("wireguard", "servers", "privkey"), ("wireguard", "servers", "enabled"),
                                  ("wireguard", "servers", "tunneladdress"), ("wireguard", "servers", "disableroutes"),
                                  ("aliases", "aliases", "password"), ("aliases", "aliases", "enabled"),
                                  ("unbound_hosts", "hosts", "enabled"), ("unbound_aliases", "host_aliases", "host"),
                                  ("unbound_aliases", "host_aliases", "enabled"), ("unbound_forwards", "forwards", "type"),
                                  ("unbound_forwards", "forwards", "forward_tcp_upstream"),
                                  ("unbound_forwards", "dots", "verify"), ("monit", "services", "tests"),
                                  ("monit", "services", "enabled"), ("monit", "alerts", "enabled")):
            with self.subTest(f"{name}.{field}"):
                spec = state.AREAS[area][name]
                fx = json.loads(json.dumps(FIXTURE))
                entries = fx[spec["path"]]
                for k in spec["entries"]:
                    entries = entries[k]
                next(v for k, v in entries.items() if state.UUID.fullmatch(k)).pop(field)
                self.assertIn(f"has no {field}", quiet(state.normalize, area, fx)[2])
        fx = json.loads(json.dumps(FIXTURE))
        fx["/api/wireguard/client/get"]["client"]["clients"]["client"]["3b8e0c2a-0000-4000-8000-000000000001"] = "x"
        self.assertIn("not an object", quiet(state.normalize, "wireguard", fx)[2])

    def test_a_malformed_value_is_refused(self):
        for field, value in (("enabled", "yes"), ("enabled", 1), ("disableroutes", ""), ("port", "51820a"),
                             ("mtu", None), ("pubkey", {"x": {"selected": 1}})):
            with self.subTest(f"{field}={value!r}"):
                fx = json.loads(json.dumps(FIXTURE))
                next(iter(fx["/api/wireguard/server/get"]["server"]["servers"]["server"].values()))[field] = value
                code, _, err = quiet(state.normalize, "wireguard", fx)
                self.assertNotEqual(code, 0)
                self.assertIn("malformed", err)

    def test_a_null_value_or_a_malformed_selection_is_refused(self):
        peer, srv = "3b8e0c2a-0000-4000-8000-000000000001", "/api/wireguard/server/get"
        cases = (("client", "psk", None), ("client", "pubkey", None), ("client", "psk", 1), ("server", "privkey", None),
                 ("server", "pubkey", ["x"]), ("client", "servers", ""), ("client", "servers", None),
                 ("client", "servers", {"x": "ExampleWG"}), ("client", "servers", {"x": {"value": "ExampleWG"}}),
                 ("client", "servers", {"x": {"value": "ExampleWG", "selected": "yes"}}),
                 ("client", "servers", {"x": {"value": None, "selected": 1}}), ("server", "peers", {"x": None}))
        for kind, field, value in cases:
            with self.subTest(f"{kind}.{field}={value!r}"):
                fx = json.loads(json.dumps(FIXTURE))
                if kind == "client":
                    fx["/api/wireguard/client/get"]["client"]["clients"]["client"][peer][field] = value
                else:
                    next(iter(fx[srv]["server"]["servers"]["server"].values()))[field] = value
                code, out, err = quiet(state.normalize, "wireguard", fx)
                self.assertNotEqual(code, 0)
                self.assertIn(f"malformed {field}", err)
                self.assertNotIn("NOT-REAL", out + err)
        for field in ("tests", "depends"):
            with self.subTest(f"monit.{field}"):
                fx = json.loads(json.dumps(FIXTURE))
                next(iter(fx["/api/monit/settings/get"]["monit"]["service"].values()))[field] = {"x": {"selected": 1}}
                self.assertIn(f"malformed {field}", quiet(state.normalize, "monit", fx)[2])
        fx = json.loads(json.dumps(FIXTURE))
        fx["/api/wireguard/client/get"]["client"]["clients"]["client"][peer]["servers"] = []
        self.assertEqual(norm("wireguard", fx)["peers"][0]["servers"], [], "PHP sends an empty map as []")
        self.assertNotIn("psk", norm("wireguard")["peers"][1], "an empty PSK is no PSK")

    def test_a_url_with_a_login_or_token_is_never_exported(self):
        fx = json.loads(json.dumps(FIXTURE))
        entries = fx["/api/firewall/alias/get"]["alias"]["aliases"]["alias"]
        uuid = next(k for k, v in entries.items() if v["name"] == "EXAMPLE_NETS")
        for url in ("https://feed.example.com/list?api_token=FAKE-TOKEN-123", "https://u:FAKE-TOKEN-123@feed.example.com/"):
            with self.subTest(url):
                entries[uuid]["content"] = {url: {"value": url, "selected": 1}}
                code, out, err = quiet(state.normalize, "aliases", fx)
                self.assertNotIn("EXAMPLE_NETS", [a["name"] for a in norm("aliases", fx)["aliases"]])
                self.assertNotIn("FAKE-TOKEN", out + err)
                doc = example("aliases")
                doc["aliases"][0].update(type="url", content=[url])
                errors = state.validate("aliases", doc, ENV)
                self.assertTrue(errors)
                self.assertNotIn("FAKE-TOKEN", "\n".join(errors))
        doc = example("aliases")
        doc["aliases"][0].update(type="url", content=["https://feed.example.com/list.txt?format=plain"])
        self.assertEqual(state.validate("aliases", doc, ENV), [])

    def test_an_unexpected_answer_is_refused(self):
        for broken in ({}, {"alias": {}}, {"alias": {"aliases": {"alias": "nope"}}}, {"alias": {"aliases": None}}):
            with self.subTest(broken):
                code, _, err = quiet(state.normalize, "aliases", {"/api/firewall/alias/get": broken})
                self.assertIn("unexpected answer", err)
        empty = {"/api/firewall/alias/get": {"alias": {"aliases": {"alias": []}}}}
        self.assertEqual(norm("aliases", empty)["aliases"], [])

    def test_monit_general_settings_are_never_exported(self):
        out = json.dumps(norm("monit"))
        self.assertNotIn("FAKE-SMTP-PASSWORD", out)
        self.assertNotIn("smtp.example.com", out)

    def test_an_instance_on_a_carp_vip_is_refused(self):
        fx = json.loads(json.dumps(FIXTURE))
        srv = next(iter(fx["/api/wireguard/server/get"]["server"]["servers"]["server"].values()))
        srv["carp_depend_on"] = {"vip1": {"value": "[192.0.2.1]", "selected": 1}}
        self.assertNotEqual(quiet(state.normalize, "wireguard", fx)[0], 0)

    def test_two_live_entries_with_the_same_identity_are_refused(self):
        fx = json.loads(json.dumps(FIXTURE))
        peers = fx["/api/wireguard/client/get"]["client"]["clients"]["client"]
        peers["3b8e0c2a-0000-4000-8000-000000000002"]["name"] = "example-peer-a"
        code, out, err = quiet(state.normalize, "wireguard", fx)
        self.assertNotEqual(code, 0)
        self.assertIn("two peers entries are both example-peer-a", err)
        self.assertNotIn("NOT-REAL", out + err)
        with mock.patch.object(state, "fetch_area", return_value=fx):
            self.assertIn("both example-peer-a", quiet(state.plan, "wireguard", example("wireguard"))[2])
        fx = json.loads(json.dumps(FIXTURE))
        host = fx["/api/unbound/settings/get"]["unbound"]["hosts"]["host"]["2a7d9b1f-0000-4000-8000-000000000002"]
        host["rr"] = {"A": {"value": "A", "selected": 1}}
        self.assertIn("both app/example.lan/A", quiet(state.normalize, "unbound_hosts", fx)[2])
        fx = json.loads(json.dumps(FIXTURE))
        aliases = fx["/api/unbound/settings/get"]["unbound"]["aliases"]["alias"]
        aliases["2a7d9b1f-0000-4000-8000-000000000102"].update(hostname="smtp", domain="example.lan")
        self.assertIn("both smtp/example.lan", quiet(state.normalize, "unbound_aliases", fx)[2])

    def test_a_host_alias_points_to_one_host_override_the_collection_can_name(self):
        app_a, app_aaaa = "2a7d9b1f-0000-4000-8000-000000000001", "2a7d9b1f-0000-4000-8000-000000000002"

        def point(host):
            fx = json.loads(json.dumps(FIXTURE))
            alias = fx["/api/unbound/settings/get"]["unbound"]["aliases"]["alias"]["2a7d9b1f-0000-4000-8000-000000000101"]
            alias["host"] = host(alias["host"])
            return fx
        first = point(lambda h: {k: dict(o, selected=int(k == app_a)) for k, o in h.items()})
        self.assertEqual(norm("unbound_aliases", first)["host_aliases"][1]["target"], "app.example.lan")
        later = point(lambda h: {k: dict(o, selected=int(k == app_aaaa)) for k, o in h.items()})
        self.assertIn("points to a later record of app.example.lan", quiet(state.normalize, "unbound_aliases", later)[2])
        for name, host in (("none", lambda h: {k: dict(o, selected=0) for k, o in h.items()}),
                           ("two", lambda h: {k: dict(o, selected=1) for k, o in h.items()}),
                           ("empty", lambda h: []),
                           ("blank and one", lambda h: {"": {"value": "None", "selected": 1}, **h}),
                           ("gone", lambda h: {"2a7d9b1f-0000-4000-8000-0000000000ff": {"value": "x", "selected": 1}})):
            with self.subTest(name):
                code, _, err = quiet(state.normalize, "unbound_aliases", point(host))
                self.assertNotEqual(code, 0)
                self.assertIn("doesn't point to exactly one managed host override", err)

    def test_a_selected_option_without_a_name_is_refused(self):
        paths = {"client": ("/api/wireguard/client/get", ("client", "clients", "client"), "servers", "wireguard"),
                 "server": ("/api/wireguard/server/get", ("server", "servers", "server"), "peers", "wireguard"),
                 "tests": ("/api/monit/settings/get", ("monit", "service"), "tests", "monit"),
                 "depends": ("/api/monit/settings/get", ("monit", "service"), "depends", "monit")}
        for kind, (path, keys, field, area) in paths.items():
            with self.subTest(kind):
                fx = json.loads(json.dumps(FIXTURE))
                node = fx[path]
                for k in keys:
                    node = node[k]
                blank = {"0e4d6a5b-0000-4000-8000-0000000000ff": {"value": "", "selected": 1}}
                next(iter(node.values()))[field] = blank
                self.assertIn(f"malformed {field}", quiet(state.normalize, area, fx)[2])
        fx = json.loads(json.dumps(FIXTURE))
        next(iter(fx["/api/monit/settings/get"]["monit"]["service"].values()))["interface"] = {
            "": {"value": "", "selected": 1}}
        self.assertEqual(norm("monit", fx)["services"][0]["interface"], "", "a blank single choice is fine")


class Validate(unittest.TestCase):
    def test_examples_are_valid(self):
        for area in state.AREAS:
            with self.subTest(area):
                self.assertEqual(state.validate(area, example(area), ENV), [])

    def test_rejects(self):
        def broken(area, change):
            doc = example(area)
            change(doc)
            return state.validate(area, doc, ENV)
        cases = {
            "unknown area": state.validate("firewall_rules", {}, ENV),
            "wrong area": state.validate("aliases", example("monit"), ENV),
            "extra section": broken("aliases", lambda d: d.update(rules=[])),
            "unmanaged field": broken("aliases", lambda d: d["aliases"][0].update(url_password="x")),
            "missing field": broken("unbound_hosts", lambda d: d["hosts"][0].pop("value")),
            "duplicate": broken("aliases", lambda d: d["aliases"].append(dict(d["aliases"][0]))),
            "crowdsec alias": broken("aliases", lambda d: d["aliases"][0].update(name="crowdsec_example")),
            "builtin alias": broken("aliases", lambda d: d["aliases"][0].update(name="bogons")),
            "external alias": broken("aliases", lambda d: d["aliases"][0].update(type="external")),
            "record type": broken("unbound_hosts", lambda d: d["hosts"][0].update(record_type="TXT")),
            "env var in a path": broken("monit", lambda d: d["services"][1].update(path="/bin/sh -c 'cd $HOME'")),
            "home in a path": broken("monit", lambda d: d["tests"][0].update(path="~/x.sh")),
            "no private key": broken("wireguard", lambda d: d["servers"][0].update(private_key="")),
            "no public key": broken("wireguard", lambda d: d["peers"][0].update(public_key="")),
            "one-sided instance": broken("wireguard", lambda d: d["servers"][0]["peers"].pop()),
            "one-sided peer": broken("wireguard", lambda d: d["peers"][0]["servers"].clear()),
            "blank refresh": broken("aliases", lambda d: d["aliases"].append(
                dict(d["aliases"][0], name="EXAMPLE_TABLE", type="urltable", updatefreq_days=""))),
            "enabled as text": broken("wireguard", lambda d: d["servers"][0].update(enabled="yes")),
            "port as text": broken("wireguard", lambda d: d["peers"][0].update(port="51820")),
            "addresses not a list": broken("wireguard", lambda d: d["servers"][0].update(allowed_ips="198.51.100.1/24")),
            "depends cycle": broken("monit", lambda d: (d["services"][0].update(depends=["example_disk_check"]),
                                                        d["services"][1].update(depends=["ExampleHost"]))),
            "depends on itself": broken("monit", lambda d: d["services"][0].update(depends=["ExampleHost"])),
            "duplicate peer": broken("wireguard", lambda d: d["peers"].append(dict(d["peers"][1]))),
            "duplicate host": broken("unbound_hosts", lambda d: d["hosts"].append(dict(d["hosts"][0]))),
            "duplicate host alias": broken("unbound_aliases", lambda d: d["host_aliases"].append(
                dict(d["host_aliases"][0], target="app.example.lan"))),
            "no alias target": broken("unbound_aliases", lambda d: d["host_aliases"][0].update(target="")),
            "alias target missing": broken("unbound_aliases", lambda d: d["host_aliases"][0].pop("target")),
            "alias enabled as text": broken("unbound_aliases", lambda d: d["host_aliases"][0].update(enabled="1")),
            "custom test": broken("monit", lambda d: d["tests"][0].update(type="Custom")),
            "hostname address": broken("monit", lambda d: d["services"][0].update(address="host.example.com")),
        }
        for name, errors in cases.items():
            with self.subTest(name):
                self.assertTrue(errors)

    def test_a_monit_address_must_be_an_ip(self):
        doc = example("monit")
        for ok in ("192.0.2.5", "2001:db8::5", "[2001:db8::5]", " "):
            doc["services"][0]["address"] = ok
            self.assertEqual(state.validate("monit", doc, ENV), [], ok)
        fx = json.loads(json.dumps(FIXTURE))
        next(iter(fx["/api/monit/settings/get"]["monit"]["service"].values()))["address"] = "host.example.com"
        code, _, err = quiet(state.check, "monit", norm("monit", fx))
        self.assertIn("address must be an IP", err)
        self.assertNotIn("host.example.com", err)

    def test_a_custom_test_stays_in_the_ui(self):
        fx = json.loads(json.dumps(FIXTURE))
        test = fx["/api/monit/settings/get"]["monit"]["test"]["5d0a2e4c-0000-4000-8000-000000000001"]
        for o in test["type"].values():
            o["selected"] = int(o["value"] == "Custom")
        err = io.StringIO()
        with mock.patch.object(state, "fetch_area", return_value=fx), contextlib.redirect_stderr(err):
            doc = state.export("monit")
        self.assertIn("skipped test ExampleCPU", err.getvalue())
        self.assertEqual([t["name"] for t in doc["tests"]], ["example_disk_test"])
        self.assertEqual(state.validate("monit", doc, ENV), [])
        self.assertEqual(state.references("monit", norm("monit", fx), doc)[0], [],
                         "a service may still name the test the router keeps")

    def test_a_custom_test_on_the_router_cannot_be_overwritten(self):
        fx = json.loads(json.dumps(FIXTURE))
        test = fx["/api/monit/settings/get"]["monit"]["test"]["5d0a2e4c-0000-4000-8000-000000000001"]
        for o in test["type"].values():
            o["selected"] = int(o["value"] == "Custom")
        problems = state.live_problems("monit", norm("monit", fx), example("monit"))
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("ExampleCPU is a Custom test", problems[0])
        self.assertEqual(state.live_problems("monit", norm("monit"), example("monit")), [])

    def test_a_wireguard_key_must_have_no_surrounding_space(self):
        for section, field in (("peers", "psk"), ("peers", "public_key"), ("servers", "private_key"),
                               ("servers", "public_key")):
            for bad in (" ", "\t\n", " EXAMPLE-KEY-NOT-REAL=", "EXAMPLE-KEY-NOT-REAL=\n"):
                with self.subTest(f"{section} {field} {bad!r}"):
                    doc = example("wireguard")
                    doc[section][0][field] = bad
                    errors = state.validate("wireguard", doc, ENV)
                    self.assertTrue(any(f"malformed {field}" in e for e in errors), errors)
                    self.assertNotIn("NOT-REAL", "\n".join(errors))
        for path, keys, field in (("/api/wireguard/client/get", ("client", "clients", "client"), "psk"),
                                  ("/api/wireguard/client/get", ("client", "clients", "client"), "pubkey"),
                                  ("/api/wireguard/server/get", ("server", "servers", "server"), "privkey")):
            with self.subTest(f"live {field}"):
                fx = json.loads(json.dumps(FIXTURE))
                node = fx[path]
                for k in keys:
                    node = node[k]
                next(iter(node.values()))[field] = " "
                code, out, err = quiet(state.normalize, "wireguard", fx)
                self.assertNotEqual(code, 0)
                self.assertIn("malformed field", err)

    def test_services_come_after_what_they_depend_on(self):
        doc = example("monit")
        doc["services"][0]["depends"] = ["example_disk_check", "router_only_service"]
        self.assertEqual(state.validate("monit", doc, ENV), [])
        self.assertEqual([s["name"] for s in state.dependency_order(doc["services"])],
                         ["example_disk_check", "ExampleHost"])

    def test_shell_syntax_ansible_leaves_alone_is_fine(self):
        doc = example("monit")
        doc["services"][1]["path"] = "/bin/sh -c 'x=$(date +%s); echo ${x:-0} $x $$ | cat'"
        self.assertEqual(state.validate("monit", doc, ENV), [])

    def test_a_router_only_instance_keeps_its_managed_peer(self):
        live, want = norm("wireguard"), example("wireguard")
        want["servers"] = []
        for peer in want["peers"]:
            peer["servers"], peer["keepalive"] = [], 30
        self.assertEqual(state.validate("wireguard", want, ENV), [])
        problems = state.live_problems("wireguard", live, want)
        self.assertEqual(len(problems), 2, problems)
        self.assertTrue(all("unlink_servers" in p for p in problems))
        for peer in want["peers"]:
            peer["unlink_servers"] = ["ExampleWG"]
        self.assertEqual(state.live_problems("wireguard", live, want), [])
        want = example("wireguard")
        want["servers"] = []
        self.assertEqual(state.live_problems("wireguard", live, want), [], "a peer may list a router-only instance")

    def test_references_must_exist_and_new_ones_defer_the_check(self):
        live, want = norm("wireguard"), example("wireguard")
        new_peer = dict(want["peers"][0], name="example-peer-c", public_key="EXAMPLE-PEER-C-NOT-REAL=")
        new_peer.pop("psk")
        want["peers"].append(new_peer)
        want["servers"][0]["peers"].append("example-peer-c")
        self.assertEqual(state.references("wireguard", live, want), ([], {"peers": [], "servers": ["ExampleWG"]}))
        want["servers"][0]["peers"].append("nobody")
        self.assertIn("nobody", state.references("wireguard", live, want)[0][0])
        live, want = norm("monit"), example("monit")
        want["tests"].append(dict(want["tests"][0], name="example_new_test"))
        want["services"][0]["tests"].append("example_new_test")
        self.assertEqual(state.references("monit", live, want)[1]["services"], [want["services"][0]["name"]])

    def test_an_unmanaged_alias_cannot_be_overwritten(self):
        live = norm("aliases")
        unmanaged = state.unmanaged_aliases(FIXTURE, live)
        self.assertLessEqual({"EXAMPLE_FEED", "crowdsec_example", "bogons", "__lan_network"}, unmanaged)
        want = example("aliases")
        want["aliases"].append(dict(want["aliases"][0], name="EXAMPLE_FEED"))
        names = state.module_alias_names(FIXTURE, live, want["aliases"])
        problems = state.live_problems("aliases", live, want, unmanaged, names)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("EXAMPLE_FEED", problems[0])

    def test_alias_content_must_fit_its_type_for_the_collection(self):
        good = {"host": ["192.0.2.1", "app.example.com", "192.0.2.1-192.0.2.9", "!192.0.2.3"],
                "network": ["198.51.100.0/24", "2001:db8::/32", "!192.0.2.0/25", "192.0.2.1-192.0.2.9"],
                "port": ["443", "8000:8080", "https", "any"], "url": ["https://feed.example.com/list.txt"],
                "urltable": ["http://203.0.113.5/list.txt"], "mac": ["00:00:5e:00:53"], "asn": ["64496"],
                "geoip": ["NL"], "networkgroup": ["EXAMPLE_NETS"]}
        bad = {"url": ["198.51.100.0/24"], "urltable": ["feed.example.com/list.txt"], "host": ["198.51.100.0/24"],
               "network": ["app.example.com"], "port": ["70000"], "mac": ["00:00:5e:00:53:zz"], "asn": ["0"],
               "networkgroup": ["198.51.100.0/24"]}
        for kind, values in good.items():
            with self.subTest(f"good {kind}"):
                doc = example("aliases")
                doc["aliases"][0].update(type=kind, content=values, **(
                    {"updatefreq_days": "1"} if kind == "urltable" else {}))
                self.assertEqual(state.validate("aliases", doc, ENV), [])
        for kind, values in bad.items():
            with self.subTest(f"bad {kind}"):
                doc = example("aliases")
                doc["aliases"][0].update(type=kind, content=values, **(
                    {"updatefreq_days": "1"} if kind == "urltable" else {}))
                errors = state.validate("aliases", doc, ENV)
                self.assertEqual(errors, [f"aliases: EXAMPLE_NETS: content doesn't fit type {kind} for the "
                                          "collection; fix the type or content in the UI, then export again"])
        fx = json.loads(json.dumps(FIXTURE))
        entry = next(v for v in fx["/api/firewall/alias/get"]["alias"]["aliases"]["alias"].values()
                     if v.get("name") == "EXAMPLE_NETS")
        for o in entry["type"].values():
            o["selected"] = int(o["value"] == "url")
        with mock.patch.object(state, "fetch_area", return_value=fx):
            code, out, err = quiet(state.export, "aliases")
        self.assertIn("EXAMPLE_NETS: content doesn't fit type url", err)
        self.assertNotIn("198.51.100", out + err)
        live, want = norm("aliases"), example("aliases")
        want["aliases"][3]["content"].append("ROUTER_ONLY")
        self.assertEqual(state.validate("aliases", want, ENV), [], "a word may name an alias only the router has")
        names = state.module_alias_names(FIXTURE, live, want["aliases"])
        self.assertEqual(len(state.live_problems("aliases", live, want, set(), names)), 1)
        want["aliases"][3]["content"][-1] = "__lan_network"
        self.assertIn("__lan_network", state.unmanaged_aliases(FIXTURE, live))
        self.assertEqual(len(state.live_problems("aliases", live, want, set(), names)), 1,
                         "the collection doesn't count its built-in aliases as content")
        want["aliases"][3]["content"][-1] = "EXAMPLE_PORTS"
        self.assertEqual(state.live_problems("aliases", live, want, set(), names), [])

    def test_automatic_entries_count_as_the_collection_counts_them(self):
        auto_host = {"2a7d9b1f-0000-4000-8000-0000000000a1": {"hostname": "mail", "domain": "example.lan",
                                                            "is_automatic": "1"}}
        fx = json.loads(json.dumps(FIXTURE))
        unbound = fx["/api/unbound/settings/get"]["unbound"]
        unbound["hosts"]["host"] = {**auto_host, **unbound["hosts"]["host"]}
        self.assertEqual(len(norm("unbound_hosts", fx)["hosts"]), 3, "unbound_hosts still drops it")
        self.assertIn("points to a later record of mail.example.lan", quiet(state.normalize, "unbound_aliases", fx)[2])
        unbound["aliases"]["alias"] = {}
        with mock.patch.object(state, "fetch_area", return_value=fx):
            problems = state.plan("unbound_aliases", example("unbound_aliases"))["problems"]
        self.assertEqual(len(problems), 2, problems)
        self.assertTrue(all("first host override named mail.example.lan is automatic" in p for p in problems))
        fx = json.loads(json.dumps(FIXTURE))
        unbound = fx["/api/unbound/settings/get"]["unbound"]
        unbound["hosts"]["host"].update(auto_host)
        alias = unbound["aliases"]["alias"]["2a7d9b1f-0000-4000-8000-000000000101"]
        alias["host"] = {k: dict(o, selected=int(k == "2a7d9b1f-0000-4000-8000-0000000000a1"))
                         for k, o in {**alias["host"], **dict.fromkeys(auto_host, {"value": "x"})}.items()}
        self.assertIn("exactly one managed host override", quiet(state.normalize, "unbound_aliases", fx)[2])
        fx = json.loads(json.dumps(FIXTURE))
        aliases = fx["/api/unbound/settings/get"]["unbound"]["aliases"]["alias"]
        aliases["2a7d9b1f-0000-4000-8000-0000000000a2"] = dict(aliases["2a7d9b1f-0000-4000-8000-000000000101"],
                                                               is_automatic="1")
        self.assertIn("automatic alias of the same name", quiet(state.normalize, "unbound_aliases", fx)[2])
        del aliases["2a7d9b1f-0000-4000-8000-000000000101"]
        with mock.patch.object(state, "fetch_area", return_value=fx):
            problems = state.plan("unbound_aliases", example("unbound_aliases"))["problems"]
        self.assertEqual(problems, ["host_aliases: smtp/example.lan is an automatic alias on the router; the state "
                                    "must not name it"])

    def test_automatic_entries_are_checked_too(self):
        alias_path = ("unbound", "aliases", "alias")
        fx = json.loads(json.dumps(FIXTURE))
        aliases = fx["/api/unbound/settings/get"]["unbound"]["aliases"]["alias"]
        auto = dict(aliases["2a7d9b1f-0000-4000-8000-000000000102"], hostname="auto", is_automatic="1")
        aliases["2a7d9b1f-0000-4000-8000-0000000000a2"] = auto
        self.assertEqual(len(norm("unbound_aliases", fx)["host_aliases"]), 2, "a whole automatic alias is fine")
        for field in ("host", "enabled", "hostname"):
            with self.subTest(f"automatic alias without {field}"):
                broken = json.loads(json.dumps(fx))
                del broken["/api/unbound/settings/get"]["unbound"]["aliases"]["alias"][
                    "2a7d9b1f-0000-4000-8000-0000000000a2"][field]
                self.assertIn(f"has no {field}", quiet(state.normalize, "unbound_aliases", broken)[2])
        broken = json.loads(json.dumps(fx))
        broken["/api/unbound/settings/get"]["unbound"]["aliases"]["alias"]["2a7d9b1f-0000-4000-8000-0000000000a2"][
            "host"] = {"x": {"value": "x"}}
        self.assertIn("malformed host", quiet(state.normalize, "unbound_aliases", broken)[2])
        broken = json.loads(json.dumps(fx))
        broken["/api/unbound/settings/get"]["unbound"]["aliases"]["alias"]["2a7d9b1f-0000-4000-8000-0000000000a2"][
            "description"] = "\u00b2"
        self.assertIn("can't read as a number", quiet(state.normalize, "unbound_aliases", broken)[2])
        for keys, area in ((("unbound", "hosts", "host"), "unbound_hosts"), (alias_path, "unbound_aliases"),
                           (("unbound", "hosts", "host"), "unbound_aliases"), (("alias", "aliases", "alias"), "aliases")):
            for value in ("unknown", "yes", True, None, 0.0, 1.0):
                with self.subTest(f"{area}: {keys[1]} is_automatic={value!r}"):
                    fx = json.loads(json.dumps(FIXTURE))
                    path = "/api/firewall/alias/get" if area == "aliases" else "/api/unbound/settings/get"
                    node = fx[path]
                    for k in keys:
                        node = node[k]
                    next(v for k, v in node.items() if state.UUID.fullmatch(k))["is_automatic"] = value
                    self.assertIn("malformed is_automatic", quiet(state.normalize, area, fx)[2])

    def test_numbers_the_collection_would_rewrite_are_refused(self):
        uuid = "2a7d9b1f-0000-4000-8000-000000000101"
        for field, value, ok in (("hostname", "001", False), ("hostname", "1", True), ("description", "007", False),
                                 ("description", "7", True), ("hostname", "\u00b2", False)):
            with self.subTest(f"{field}={value!r}"):
                fx = json.loads(json.dumps(FIXTURE))
                fx["/api/unbound/settings/get"]["unbound"]["aliases"]["alias"][uuid][field] = value
                code, _, err = quiet(state.normalize, "unbound_aliases", fx)
                self.assertEqual(code == 0, ok, err)
                if not ok:
                    self.assertRegex(err, "would read as another number|can't read as a number")
                doc = example("unbound_aliases")
                doc["host_aliases"][1]["alias" if field == "hostname" else field] = value
                self.assertEqual(state.validate("unbound_aliases", doc, ENV) == [], ok)
        fx = json.loads(json.dumps(FIXTURE))
        aliases = fx["/api/unbound/settings/get"]["unbound"]["aliases"]["alias"]
        aliases[uuid]["hostname"] = "1"
        aliases["2a7d9b1f-0000-4000-8000-0000000000a2"] = dict(aliases[uuid], hostname="01", is_automatic="1")
        self.assertIn("automatic alias of the same name", quiet(state.normalize, "unbound_aliases", fx)[2])
        del aliases[uuid]
        doc = example("unbound_aliases")
        doc["host_aliases"][1]["alias"] = "1"
        with mock.patch.object(state, "fetch_area", return_value=fx):
            self.assertIn("host_aliases: 1/example.lan is an automatic alias on the router; the state must not name it",
                          state.plan("unbound_aliases", doc)["problems"])

    def test_a_selected_host_needs_a_name(self):
        fx = json.loads(json.dumps(FIXTURE))
        host = fx["/api/unbound/settings/get"]["unbound"]["aliases"]["alias"]["2a7d9b1f-0000-4000-8000-000000000101"][
            "host"]
        host["2a7d9b1f-0000-4000-8000-000000000003"]["value"] = ""
        self.assertIn("malformed host", quiet(state.normalize, "unbound_aliases", fx)[2])

    def test_a_host_alias_domain_must_pass_the_collection_check(self):
        for domain, ok in (("example.lan", True), ("lan", True), ("foo.1", False), ("-bad.example.com", False)):
            with self.subTest(domain):
                doc = example("unbound_aliases")
                doc["host_aliases"][0]["domain"] = domain
                self.assertEqual(state.validate("unbound_aliases", doc, ENV) == [], ok)
                fx = json.loads(json.dumps(FIXTURE))
                fx["/api/unbound/settings/get"]["unbound"]["aliases"]["alias"][
                    "2a7d9b1f-0000-4000-8000-000000000102"]["domain"] = domain
                code, _, err = quiet(state.normalize, "unbound_aliases", fx)
                self.assertEqual(code == 0, ok, err)
                if not ok:
                    self.assertIn("the collection refuses its domain", err)

    def test_a_host_alias_target_must_be_on_the_router(self):
        want = example("unbound_aliases")
        want["host_aliases"][0]["target"] = "app.example.lan"
        with mock.patch.object(state, "fetch_area", return_value=FIXTURE):
            result = state.plan("unbound_aliases", want)
        self.assertEqual(result["problems"], [])
        self.assertIn('host_aliases: mx2/example.com: target: "mail.example.lan" -> "app.example.lan"',
                      result["changes"])
        want["host_aliases"].append(dict(want["host_aliases"][0], alias="www", target="new.example.lan"))
        with mock.patch.object(state, "fetch_area", return_value=FIXTURE):
            result = state.plan("unbound_aliases", want)
        self.assertEqual(result["problems"], ["host_aliases: www/example.com: target new.example.lan is not a host "
                                              "override on the router; apply unbound_hosts first, or fix the target"])
        self.assertIn("host_aliases: to create: www/example.com", result["changes"])

    def dots(self, change):
        fx = json.loads(json.dumps(FIXTURE))
        change(fx["/api/unbound/settings/get"]["unbound"]["dots"]["dot"])
        return quiet(state.normalize, "unbound_forwards", fx)

    def test_forwards_and_dots_come_from_one_list_by_type(self):
        doc = norm("unbound_forwards")
        self.assertEqual(([f["target"] for f in doc["forwards"]], [d["target"] for d in doc["dots"]]),
                         (["192.0.2.53", "198.51.100.53"], ["203.0.113.1", "203.0.113.2", "2001:db8::53"]))
        first = "5d1e7c3a-0000-4000-8000-000000000001"
        for name, kind in (("no forward option", lambda t: t.pop("forward")),
                           ("both selected", lambda t: t["forward"].update(selected=1)),
                           ("none selected", lambda t: t["dot"].update(selected=0)),
                           ("another type", lambda t: t.update(stub={"value": "x", "selected": 1}) or
                            t["dot"].update(selected=0))):
            with self.subTest(name):
                code, _, err = self.dots(lambda e: kind(e[first]["type"]))
                self.assertNotEqual(code, 0)
                self.assertIn("type the collection can't read", err)
        self.assertIn("can't read as a number", self.dots(lambda e: e[first].update(description="\u00b2"))[2])

    def test_forward_and_dot_values_must_pass_the_collection_checks(self):
        fwd, dot = "5d1e7c3a-0000-4000-8000-000000000002", "5d1e7c3a-0000-4000-8000-000000000003"
        long_zone = "0." * 27 + "8.b.d.0.1.0.0.2.ip6.arpa"
        cases = ((fwd, "domain", "lan", True), (fwd, "domain", "10.in-addr.arpa", True),
                 (fwd, "domain", "8.b.d.0.1.0.0.2.ip6.arpa", True), (fwd, "domain", "", True),
                 (fwd, "domain", "foo.1", False), (fwd, "domain", "_tcp.example.com", False),
                 (fwd, "domain", long_zone, False), (fwd, "description", "x" * 255, True),
                 (fwd, "domain", "token=abc", False), (fwd, "domain", "a.b?c=d.com", False),
                 (fwd, "domain", "example.com\n", False), (fwd, "domain", "3.2.1.in-addr.arpa", True),
                 (fwd, "description", "x" * 256, False), (fwd, "description", "007", False),
                 (fwd, "port", "0", False), (fwd, "port", "", False), (fwd, "server", "", False),
                 (fwd, "server", "2001:db8::53", True), (fwd, "server", "dns.example.com", False),
                 (fwd, "server", "[2001:db8::53]", False), (fwd, "server", "192.0.2.0/24", False),
                 (fwd, "server", "2001:db8::1%zone", False), (fwd, "server", "fe80::1%em0", False),
                 (dot, "verify", "[192.0.2.1X", False), (dot, "verify", "[192.0.2.1]", True),
                 (dot, "verify", "fe80::1%em0", False), (dot, "verify", "[fe80::1%em0]", False),
                 (dot, "verify", "192.0.2.1", True), (dot, "verify", "[2001:db8::1]", True),
                 (dot, "verify", "dns.example.com", True), (dot, "verify", "dns", False),
                 (dot, "verify", "dns_1.example.com", False), (dot, "port", "", False))
        for uuid, field, value, ok in cases:
            with self.subTest(f"{field}={value!r}"):
                code, _, err = self.dots(lambda e: e[uuid].update({field: value}))
                self.assertEqual(code == 0, ok, err)
                doc = example("unbound_forwards")
                name, n = ("forwards", 0) if uuid == fwd else ("dots", 1)
                doc[name][n][{"server": "target"}.get(field, field)] = state.number(value) if field == "port" else value
                self.assertEqual(state.validate("unbound_forwards", doc, ENV) == [], ok)

    def test_malformed_forward_values_are_never_echoed(self):
        fwd, dot = "5d1e7c3a-0000-4000-8000-000000000002", "5d1e7c3a-0000-4000-8000-000000000003"
        for url, uuid, field in ((u, uuid, f) for u in ("https://user:FAKE-TOKEN-333@example.com/?token=FAKE-TOKEN-444",
                                                        "2001:db8::1%zone?token=FAKE-TOKEN-555",
                                                        "token=FAKE-TOKEN-888", "x.y?token=FAKE-TOKEN-999.com")
                                 for uuid, f in ((fwd, "server"), (fwd, "domain"), (dot, "verify"), (dot, "server"))):
            with self.subTest(f"{field}: {url}"):
                code, out, err = self.dots(lambda e: e[uuid].update({field: url}))
                self.assertNotEqual(code, 0)
                self.assertIn(f"entry {uuid}", err)
                self.assertNotIn("FAKE-TOKEN", out + err)
                doc = example("unbound_forwards")
                name, n = ("forwards", 0) if uuid == fwd else ("dots", 1)
                doc[name][n][{"server": "target"}.get(field, field)] = url
                errors = state.validate("unbound_forwards", doc, ENV)
                self.assertTrue(errors)
                self.assertNotIn("FAKE-TOKEN", "".join(errors))
        for field in ("domain", "target"):
            with self.subTest(f"duplicate {field}"):
                doc = example("unbound_forwards")
                doc["forwards"][0][field] = "https://user:FAKE-TOKEN-666@example.com/"
                doc["forwards"].append(dict(doc["forwards"][0]))
                errors = state.validate("unbound_forwards", doc, ENV)
                self.assertIn("forwards[2]: same domain and target as forwards[0]", errors)
                self.assertNotIn("FAKE-TOKEN", "".join(errors))
                fx = json.loads(json.dumps(FIXTURE))
                dots = fx["/api/unbound/settings/get"]["unbound"]["dots"]["dot"]
                dots[fwd]["server" if field == "target" else field] = "https://user:FAKE-TOKEN-777@example.com/"
                dots["5d1e7c3a-0000-4000-8000-0000000000fe"] = dict(dots[fwd])
                code, out, err = quiet(state.normalize, "unbound_forwards", fx)
                self.assertNotEqual(code, 0)
                self.assertNotIn("FAKE-TOKEN", out + err)

    def test_automatic_forwards_and_dots_are_matched_but_never_exported(self):
        auto = {"5d1e7c3a-0000-4000-8000-0000000000a1": dict(
            FIXTURE["/api/unbound/settings/get"]["unbound"]["dots"]["dot"]["5d1e7c3a-0000-4000-8000-000000000002"],
            domain="example.com", is_automatic="1"),
            "5d1e7c3a-0000-4000-8000-0000000000a2": dict(
            FIXTURE["/api/unbound/settings/get"]["unbound"]["dots"]["dot"]["5d1e7c3a-0000-4000-8000-000000000005"],
            domain="example.lan", server="203.0.113.9", is_automatic="1")}
        fx = json.loads(json.dumps(FIXTURE))
        fx["/api/unbound/settings/get"]["unbound"]["dots"]["dot"].update(json.loads(json.dumps(auto)))
        self.assertEqual(norm("unbound_forwards", fx), example("unbound_forwards"), "automatic entries stay out")
        for name, change, message in (
                ("forward", lambda d: d["forwards"].append(dict(d["forwards"][0], domain="example.com")),
                 "forwards: example.com/192.0.2.53: the collection would find an automatic entry"),
                ("dot without a domain", lambda d: d["dots"].append(dict(d["dots"][0], target="203.0.113.9")),
                 "dots: /203.0.113.9: the collection would find an automatic entry"),
                ("dot clash", lambda d: d["dots"][0].update(domain="example.lan", target="203.0.113.9"),
                 "dots: example.lan/203.0.113.9: the collection would find an automatic entry")):
            with self.subTest(name):
                doc = example("unbound_forwards")
                change(doc)
                self.assertEqual(state.validate("unbound_forwards", doc, ENV), [])
                with mock.patch.object(state, "fetch_area", return_value=fx):
                    problems = state.plan("unbound_forwards", doc)["problems"]
                self.assertTrue(any(message in p for p in problems), problems)
        doc = example("unbound_forwards")
        doc["dots"].append(dict(doc["dots"][0], domain="", target="203.0.113.10"))
        fx2 = json.loads(json.dumps(fx))
        fx2["/api/unbound/settings/get"]["unbound"]["dots"]["dot"]["5d1e7c3a-0000-4000-8000-0000000000a2"][
            "server"] = "203.0.113.10"
        with mock.patch.object(state, "fetch_area", return_value=fx2):
            problems = state.plan("unbound_forwards", doc)["problems"]
        self.assertTrue(any("dots: /203.0.113.10: the collection would find an automatic entry" in p
                            for p in problems), problems)
        fx2["/api/unbound/settings/get"]["unbound"]["dots"]["dot"]["5d1e7c3a-0000-4000-8000-0000000000a2"][
            "domain"] = ""
        doc = example("unbound_forwards")
        doc["dots"].append(dict(doc["dots"][2], target="203.0.113.10"))
        with mock.patch.object(state, "fetch_area", return_value=fx2):
            problems = state.plan("unbound_forwards", doc)["problems"]
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("dots: 203.0.113.10: the router and the state together", problems[0])
        self.assertIn("automatic ones count", problems[0])
        fx3 = json.loads(json.dumps(fx))
        fx3["/api/unbound/settings/get"]["unbound"]["dots"]["dot"]["5d1e7c3a-0000-4000-8000-0000000000a2"][
            "server"] = "203.0.113.1"
        self.assertIn("dots /203.0.113.1: the collection would find an automatic entry",
                      quiet(state.normalize, "unbound_forwards", fx3)[2])
        fx4 = json.loads(json.dumps(fx))
        fx4["/api/unbound/settings/get"]["unbound"]["dots"]["dot"]["5d1e7c3a-0000-4000-8000-0000000000a1"][
            "domain"] = "2.0.192.in-addr.arpa"
        self.assertIn("would find an automatic entry", quiet(state.normalize, "unbound_forwards", fx4)[2])
        for broken, message in ((lambda a: a.pop("enabled"), "has no enabled"),
                                (lambda a: a["type"].pop("dot"), "type the collection can't read"),
                                (lambda a: a.update(description="\u00b2"), "can't read as a number"),
                                (lambda a: a.update(is_automatic="yes"), "malformed is_automatic")):
            with self.subTest(message):
                fx5 = json.loads(json.dumps(fx))
                broken(fx5["/api/unbound/settings/get"]["unbound"]["dots"]["dot"]["5d1e7c3a-0000-4000-8000-0000000000a1"])
                self.assertIn(message, quiet(state.normalize, "unbound_forwards", fx5)[2])

    def test_a_blank_live_port_stops_the_plan(self):
        for uuid in ("5d1e7c3a-0000-4000-8000-000000000002", "5d1e7c3a-0000-4000-8000-000000000001"):
            with self.subTest(uuid):
                fx = json.loads(json.dumps(FIXTURE))
                fx["/api/unbound/settings/get"]["unbound"]["dots"]["dot"][uuid]["port"] = ""
                with mock.patch.object(state, "fetch_area", return_value=fx):
                    code, _, err = quiet(state.plan, "unbound_forwards", example("unbound_forwards"))
                self.assertNotEqual(code, 0)
                self.assertIn(f"entry {uuid}: blank port", err)

    def test_forwards_and_dots_the_collection_cannot_tell_apart_are_refused(self):
        fwd = "5d1e7c3a-0000-4000-8000-000000000002"
        new = "5d1e7c3a-0000-4000-8000-0000000000fe"
        code, _, err = self.dots(lambda e: e.update({new: dict(e[fwd], port="5353")}))
        self.assertIn("both 2.0.192.in-addr.arpa/192.0.2.53", err)
        code, _, err = self.dots(lambda e: e.update({new: dict(e["5d1e7c3a-0000-4000-8000-000000000001"],
                                                               domain="example.com")}))
        self.assertIn("DNS over TLS to 203.0.113.1 has an entry with no domain and one with a domain", err)
        code, _, _ = self.dots(lambda e: e["5d1e7c3a-0000-4000-8000-000000000003"].update(
            type={"dot": {"value": "DNS over TLS", "selected": 0}, "forward": {"value": "Forward", "selected": 1}},
            domain="2.0.192.in-addr.arpa", server="192.0.2.53"))
        self.assertNotEqual(code, 0, "two forwards alike")
        code, _, err = self.dots(lambda e: e["5d1e7c3a-0000-4000-8000-000000000003"].update(
            domain="2.0.192.in-addr.arpa", server="192.0.2.53"))
        self.assertEqual(code, 0, "a forward and a DoT entry alike are two kinds: " + err)
        doc = example("unbound_forwards")
        doc["dots"].append(dict(doc["dots"][0], domain="example.com"))
        self.assertIn("dots: 203.0.113.1: an entry with no domain and one with a domain share this target, and the "
                      "collection finds the one with no domain by its target alone",
                      state.validate("unbound_forwards", doc, ENV))
        doc = example("unbound_forwards")
        doc["dots"][0]["domain"] = "example.com"
        with mock.patch.object(state, "fetch_area", return_value=FIXTURE):
            result = state.plan("unbound_forwards", doc)
        self.assertEqual(len(result["problems"]), 1, result)
        self.assertIn("dots: 203.0.113.1: the router and the state together", result["problems"][0])
        self.assertIn("dots: to create: example.com/203.0.113.1", result["changes"])
        self.assertIn("dots: only on the router: /203.0.113.1 (apply never deletes it)", result["changes"])

    def test_what_applying_would_break(self):
        live, want = norm("wireguard"), example("wireguard")
        self.assertEqual(state.live_problems("wireguard", live, want), [])
        want["peers"][0].pop("psk")
        want["servers"][0]["peers"].remove("example-peer-b")
        problems = state.live_problems("wireguard", live, want)
        self.assertEqual(len(problems), 2, problems)
        self.assertNotIn("NOT-REAL", "\n".join(problems))
        want["servers"][0]["unlink_peers"] = ["example-peer-b"]
        self.assertEqual(len(state.live_problems("wireguard", live, want)), 1)


DNSMASQ = "/api/dnsmasq/settings/get"
LAN_POOL, V6_POOL, IOT_POOL = (f"6c2f0a1e-0000-4000-8000-00000000000{n}" for n in (1, 2, 3))
LAN_DNS, TAGGED_DNS = "6c2f0a1e-0000-4000-8000-000000000101", "6c2f0a1e-0000-4000-8000-000000000102"
GUEST_TAG = "6c2f0a1e-0000-4000-8000-0000000000f2"


class Dnsmasq(unittest.TestCase):
    def raw(self, change):
        fx = json.loads(json.dumps(FIXTURE))
        change(fx[DNSMASQ]["dnsmasq"])
        return fx

    def refused(self, change):
        code, out, err = quiet(state.normalize, "dnsmasq", self.raw(change))
        self.assertNotEqual(code, 0)
        return out + err

    def plan(self, change, fx=FIXTURE):
        doc = example("dnsmasq")
        change(doc)
        self.assertEqual(state.validate("dnsmasq", doc, ENV), [])
        with mock.patch.object(state, "fetch_area", return_value=fx):
            return state.plan("dnsmasq", doc)

    def test_ranges_options_and_general_come_from_one_read(self):
        doc = norm("dnsmasq")
        self.assertEqual(sorted(doc), ["area", "general", "options", "ranges"])
        self.assertIsInstance(doc["general"], dict)
        g = doc["general"]
        self.assertEqual((g["port"], g["interfaces"], g["dhcp_disable_interfaces"], g["dhcp_domain"]),
                         (53053, ["lan", "opt1"], ["wan"], "example.lan"))
        self.assertEqual((g["forward_private_reverse"], g["resolve_etc_hosts"], g["ident"], g["dhcp_hasync"]),
                         (False, True, False, True), "the API holds these inverted")
        self.assertIsNone(g["cache_size"])
        ranges = {r["description"]: r for r in doc["ranges"]}
        self.assertEqual((ranges["IoT pool"]["set_tag"], ranges["IoT pool"]["sync"]), ("example-guest", False))
        self.assertEqual((ranges["LAN v6"]["prefix_len"], ranges["LAN v6"]["ra_mode"]), (64, ["slaac"]))
        self.assertEqual([(o["option"], o["option6"], o["tag"]) for o in doc["options"]],
                         [(6, None, []), (None, 23, ["example-tag"])])
        self.assertNotIn("strip_subnet", g, "a field the module never sends stays in the UI")

    def test_the_general_settings_are_one_object(self):
        doc = example("dnsmasq")
        doc["general"] = [doc["general"]]
        self.assertEqual(state.validate("dnsmasq", doc, ENV), ["general: not a mapping"])
        for change, error in ((lambda g: g.pop("dhcp_hasync"), "general: missing dhcp_hasync"),
                              (lambda g: g.update(strip_subnet=True), "general: unmanaged fields strip_subnet"),
                              (lambda g: g.update(port=None), "general: port is blank on the router"),
                              (lambda g: g.update(enabled="1"), "general: malformed enabled"),
                              (lambda g: g.update(interfaces="lan"), "general: malformed interfaces")):
            with self.subTest(error):
                doc = example("dnsmasq")
                change(doc["general"])
                self.assertTrue(any(e.startswith(error) for e in state.validate("dnsmasq", doc, ENV)),
                                state.validate("dnsmasq", doc, ENV))
        want = example("dnsmasq")
        self.assertEqual(state.diff("dnsmasq", norm("dnsmasq"), want), [])
        want["general"]["port"] = 53
        want["options"][0]["value"] = "https://boot.example.com/cfg?token=FAKE-TOKEN-NEW"
        live = norm("dnsmasq", self.raw(lambda d: d["dhcp_options"][LAN_DNS].update(
            value="https://boot.example.com/cfg?token=FAKE-TOKEN-OLD")))
        lines = state.diff("dnsmasq", live, want)
        self.assertEqual(lines, ["options: LAN DNS: value: (changed; value not shown)",
                                 "general: settings: port: 53053 -> 53"])
        with mock.patch.object(state, "fetch_area", return_value=self.raw(
                lambda d: d["dhcp_options"][LAN_DNS].update(value="https://boot.example.com/cfg?token=FAKE-TOKEN-OLD"))):
            result = state.plan("dnsmasq", want)
        self.assertNotIn("FAKE-TOKEN", json.dumps(result))

    def test_a_truncated_or_malformed_answer_is_refused(self):
        for change, message in ((lambda d: d.pop("dhcp"), "is not one settings object"),
                                (lambda d: d.pop("no_hosts"), "has no no_hosts"),
                                (lambda d: d["dhcp"].pop("nosync"), "has no dhcp.nosync"),
                                (lambda d: d.update(port="x"), "malformed port"),
                                (lambda d: d["dhcp_ranges"][LAN_POOL].pop("nosync"), "has no nosync"),
                                (lambda d: d["dhcp_ranges"][LAN_POOL].update(interface=None), "malformed interface"),
                                (lambda d: d["dhcp_options"][LAN_DNS].update(force="yes"), "malformed force"),
                                (lambda d: d["dhcp_options"][LAN_DNS].pop("tag"), "has no tag"),
                                (lambda d: d.update(dhcp_tags={GUEST_TAG: {}}), "not a list of named tags")):
            with self.subTest(message):
                self.assertIn(message, self.refused(change))

    def test_values_the_collection_would_refuse_or_rewrite_are_refused(self):
        cases = (
            ("ranges", 1, dict(description=""), "blank description"),
            ("ranges", 1, dict(description="007"), "would read a number"),
            ("ranges", 1, dict(prefix_len=64), "prefix_len is set on an IPv4 range"),
            ("ranges", 2, dict(prefix_len=None), "would send 64 instead"),
            ("ranges", 2, dict(prefix_len=65), "prefix_len must be 1 to 64"),
            ("ranges", 1, dict(ra_interval=60), "with no ra_mode, and the module would blank it"),
            ("ranges", 2, dict(ra_router_lifetime=None), "with an ra_mode, and the module would send its own"),
            ("ranges", 1, dict(lease_time=None), "lease_time is blank on the router"),
            ("options", 0, dict(option=None), "neither option nor option6"),
            ("options", 0, dict(type="other"), "type must be set or match"),
            ("options", 0, dict(type="match", set_tag="example-tag"), "a match option needs a set_tag and no "),
            ("options", 1, dict(type="match", set_tag="example-tag"), "a match option needs a set_tag and no "),
            ("options", 0, dict(value="0192"), "would read a number"),
            ("general", None, dict(dhcp_reply_delay=61), "dhcp_reply_delay must be 0 to 60"),
            ("general", None, dict(dhcp_domain="00"), "would read a number"),
        )
        for name, n, change, message in cases:
            with self.subTest(f"{name}: {change}"):
                doc = example("dnsmasq")
                (doc[name] if n is None else doc[name][n]).update(change)
                errors = state.validate("dnsmasq", doc, ENV)
                self.assertTrue(any(message in e for e in errors), errors)
                self.assertNotIn("0192", "".join(errors))
        doc = example("dnsmasq")
        doc["options"][0].update(type="match", set_tag="example-tag", interface="", option=None, option6=23)
        self.assertEqual(state.validate("dnsmasq", doc, ENV), [], "a match option with only a set_tag is fine")
        doc = example("dnsmasq")
        doc["ranges"].append(dict(doc["ranges"][0]))
        self.assertIn("ranges[3]: same description as ranges[0]", state.validate("dnsmasq", doc, ENV))
        fx = self.raw(lambda d: d["dhcp_ranges"][LAN_POOL].update(prefix_len="64"))
        code, _, err = quiet(state.check, "dnsmasq", norm("dnsmasq", fx))
        self.assertIn("prefix_len is set on an IPv4 range", err, "the exporter refuses it too")
        self.assertIn("two ranges entries are both LAN pool", self.refused(
            lambda d: d["dhcp_ranges"].update({"6c2f0a1e-0000-4000-8000-0000000000fe": d["dhcp_ranges"][LAN_POOL]})))

    def test_digits_the_collection_cannot_read_are_refused(self):
        for change, message in (
                (lambda d: d["dhcp_ranges"][IOT_POOL].update(domain="\u00b2"), f"ranges entry {IOT_POOL} has digits"),
                (lambda d: d["dhcp_options"][LAN_DNS].update(value="\u00b2"), f"options entry {LAN_DNS} has digits"),
                (lambda d: d.update(regdhcpdomain="\u00b2"), "general entry settings has digits"),
                (lambda d: d["dhcp"].update(domain="\u00b2"), "general entry settings has digits"),
                (lambda d: d["dhcp_options"][LAN_DNS]["option"].update(x={"value": "x", "selected": 1}) or
                 d["dhcp_options"][LAN_DNS]["option"]["6"].update(selected=0), "option code that is not a number")):
            with self.subTest(message):
                self.assertIn(message, self.refused(change))

    def test_tags_are_named_once_on_the_router(self):
        self.assertIn("shares its name with another tag", self.refused(
            lambda d: d["dhcp_tags"][GUEST_TAG].update(tag="example-tag")))
        self.assertIn(f"ranges entry {IOT_POOL}: a tag it selects is not on the router", self.refused(
            lambda d: d["dhcp_tags"].pop(GUEST_TAG)))
        self.assertIn(f"options entry {TAGGED_DNS}: a tag it selects", self.refused(
            lambda d: d["dhcp_tags"]["6c2f0a1e-0000-4000-8000-0000000000f1"].update(tag="")))
        problems = self.plan(lambda d: d["options"][1].update(tag=["example-gone"]))["problems"]
        self.assertEqual(problems, ["options: Tagged v6 DNS: a tag it names is not on the router exactly once"])
        fx = self.raw(lambda d: d["dhcp_tags"].update({f"6c2f0a1e-0000-4000-8000-0000000000f{n}": {"tag": "example-x"}
                                                      for n in (3, 4)}))
        self.assertEqual(self.plan(lambda d: d["options"][0].update(set_tag="example-guest"), fx)["problems"], [],
                         "two tags of one name don't matter until one is named")
        self.assertEqual(self.plan(lambda d: d["options"][0].update(set_tag="example-x"), fx)["problems"],
                         ["options: LAN DNS: a tag it names is not on the router exactly once"])

    def test_interfaces_the_collection_cannot_find_or_would_mistake(self):
        def opt9(d):
            d["dhcp_ranges"][LAN_POOL]["interface"] = {"opt9": {"value": "Gone", "selected": 1}}
        self.assertIn("ranges: LAN pool: its interface is not an interface the collection can find", self.refused(opt9))
        self.assertIn("interface lan: another interface's description is lan", self.refused(
            lambda d: d["interface"]["wan"].update(value="lan")))
        problems = self.plan(lambda d: d["ranges"][1].update(constructor="opt9"))["problems"]
        self.assertEqual(problems, ["ranges: LAN pool: its constructor is not an interface the collection can find on "
                                    "the router"])
        problems = self.plan(lambda d: d["options"][1].update(interface="lan"))["problems"]
        self.assertEqual(problems, [])

    def test_the_plan_stops_a_state_that_would_stop_dhcp(self):
        result = self.plan(lambda d: None)
        self.assertEqual((result["changes"], result["problems"]), ([], []))
        lan4, lan6, opt1 = ("IPv4 DHCP on interface lan", "IPv6 DHCP on interface lan", "IPv4 DHCP on interface opt1")
        for change, problems in (
                (lambda d: d["general"].update(enabled=False), ["turns dnsmasq off", lan4, lan6, opt1]),
                (lambda d: d["general"].update(interfaces=["lan"]), [opt1]),
                (lambda d: d["general"]["dhcp_disable_interfaces"].append("lan"), [lan4, lan6]),
                (lambda d: d["general"].update(dhcp_default_fw_rules=False), ["automatic DHCP firewall rules off"]),
                (lambda d: d["ranges"][0].update(interface="lan"), [opt1]),
                (lambda d: d["ranges"][1].update(interface="opt1"), [lan4]),
                (lambda d: d["ranges"][1].update(mode=["static"]), [lan4]),
                (lambda d: d["ranges"][2].update(mode=["static"]), [lan6])):
            with self.subTest(problems):
                found = self.plan(change)["problems"]
                self.assertEqual(len(found), len(problems), found)
                for p, want in zip(found, problems):
                    self.assertIn(want, p)
        for change in (lambda d: d["ranges"].pop(0), lambda d: d["general"].update(interfaces=[]),
                       lambda d: d["ranges"][1].update(end_addr="192.0.2.150"),
                       lambda d: d["ranges"].append(dict(d["ranges"][1], description="LAN pool 2"))
                       or d["ranges"][1].update(mode=["static"])):
            self.assertEqual(self.plan(change)["problems"], [], "a range the state drops is never deleted")

    def test_ranges_that_hand_out_no_addresses_do_not_count(self):
        for mode in (["ra-only"], ["ra-stateless"], ["ra-names", "ra-only"]):
            with self.subTest(mode):
                problems = self.plan(lambda d: d["ranges"][2].update(ra_mode=mode))["problems"]
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("IPv6 DHCP on interface lan", problems[0])
        self.assertEqual(self.plan(lambda d: d["ranges"][2].update(ra_mode=["ra-names", "slaac"]))["problems"], [])

    def test_automatic_ranges_count_as_serving(self):
        fx = self.raw(lambda d: d["dhcp_ranges"].update({"6c2f0a1e-0000-4000-8000-0000000000a1": dict(
            d["dhcp_ranges"][V6_POOL], description="Automatic", interface={"opt1": {"value": "IoT", "selected": 1}},
            is_automatic="1")}))
        self.assertEqual(norm("dnsmasq", fx), example("dnsmasq"), "never exported")
        problems = self.plan(lambda d: d["general"].update(interfaces=["lan"]), fx)["problems"]
        self.assertEqual(len(problems), 2, problems)
        self.assertIn("IPv4 DHCP on interface opt1", problems[0])
        self.assertIn("IPv6 DHCP on interface opt1", problems[1])

    def test_the_plan_runs_the_export_checks_on_the_router(self):
        for change, message in (
                (lambda d: d["dhcp_options"][LAN_DNS].update(value="007"), "options[0]: the collection would read a "
                                                                            "number"),
                (lambda d: d["dhcp_ranges"][LAN_POOL].update(prefix_len="64"), "prefix_len is set on an IPv4 range"),
                (lambda d: d["dhcp_ranges"][LAN_POOL].update(lease_time=""), "lease_time is blank on the router")):
            with self.subTest(message):
                doc = example("dnsmasq")
                doc["options"][0]["value"] = "7"
                with mock.patch.object(state, "fetch_area", return_value=self.raw(change)):
                    code, _, err = quiet(state.plan, "dnsmasq", doc)
                self.assertNotEqual(code, 0)
                self.assertIn("the router fails the export's checks", err)
                self.assertIn(message, err)
                self.assertNotIn("007", err)

    def test_a_tag_named_after_another_tags_uuid_is_refused(self):
        tag = "6c2f0a1e-0000-4000-8000-0000000000f1"
        for order in (lambda t: t, lambda t: dict(reversed(list(t.items())))):
            with self.subTest(order):
                def rename(d):
                    d["dhcp_tags"][tag]["tag"] = GUEST_TAG
                    d["dhcp_tags"] = order(d["dhcp_tags"])
                self.assertIn(f"options entry {TAGGED_DNS}: a tag it selects", self.refused(rename))
        problems = self.plan(lambda d: d["options"][0].update(set_tag=GUEST_TAG))["problems"]
        self.assertIn("options: LAN DNS: a tag it names is another tag's UUID, and the collection matches either; "
                      "rename the tag in the UI", problems)
        self.assertIn("not a list of named tags", self.refused(
            lambda d: d["dhcp_tags"].update({"example-tag": {"tag": "x"}})))

    def test_empty_lists_for_one_choice_selections_are_refused(self):
        for change, message in ((lambda d: d["dhcp_ranges"][LAN_POOL].update(set_tag=[]), "empty list for set_tag"),
                                (lambda d: d["dhcp_options"][LAN_DNS].update(type=[]), "empty list for type"),
                                (lambda d: d.update(add_mac=[]), "empty list for add_mac")):
            with self.subTest(message):
                self.assertIn(message, self.refused(change))
        self.assertEqual(norm("dnsmasq", self.raw(lambda d: d["dhcp_ranges"][LAN_POOL].update(mode=[])))["ranges"][1]
                         ["mode"], [], "a list field may be empty")

    def test_mode_lists_hold_only_known_choices_once(self):
        for field, bad in (("ra_mode", ["ra-only,ra-names"]), ("ra_mode", ["slaac", "slaac"]), ("ra_mode", [""]),
                           ("ra_mode", ["ra-only\nslaac"]), ("mode", ["static,x"]), ("mode", ["other"])):
            with self.subTest(bad):
                doc = example("dnsmasq")
                doc["ranges"][2][field] = bad
                self.assertTrue(any(f"{field} has a choice the module doesn't know" in e
                                    for e in state.validate("dnsmasq", doc, ENV)), bad)
        fx = self.raw(lambda d: d["dhcp_ranges"][V6_POOL]["ra_mode"].update(
            {"ra-only,ra-names": {"value": "x", "selected": 1}}))
        self.assertIn("ra_mode has a choice", quiet(state.check, "dnsmasq", norm("dnsmasq", fx))[2])

    def test_numbers_below_zero_are_refused(self):
        for name, n, field in (("ranges", 1, "lease_time"), ("ranges", 1, "ra_mtu"), ("ranges", 2, "ra_interval"),
                               ("ranges", 2, "ra_router_lifetime"), ("options", 0, "option"),
                               ("options", 1, "option6")):
            with self.subTest(field):
                doc = example("dnsmasq")
                doc[name][n][field] = -1
                self.assertTrue(any("must each be 0 or more" in e for e in state.validate("dnsmasq", doc, ENV)))

    def test_a_dotted_key_cannot_stand_in_for_a_nested_dhcp_field(self):
        self.assertIn("is not one settings object", self.refused(
            lambda d: d.update({"dhcp.domain": d["dhcp"].pop("domain")})))
        self.assertIn("is not one settings object", self.refused(lambda d: d.update({"dhcp.domain": "x"})))

    def test_an_option_may_not_list_a_tag_twice(self):
        doc = example("dnsmasq")
        doc["options"][1]["tag"] = ["example-tag", "example-tag"]
        self.assertIn("options[1]: tag names a tag twice, and the module would stop", state.validate("dnsmasq", doc, ENV))

    def test_one_choice_selections_with_several_chosen_are_refused(self):
        def both(field, keys):
            return lambda m: [m[field][k].update(selected=1) for k in keys]
        for change, message in (
                (lambda d: both("interface", ("lan", "opt1"))(d["dhcp_ranges"][LAN_POOL]),
                 f"ranges entry {LAN_POOL} selects more than one interface"),
                (lambda d: both("domain_type", ("interface", "range"))(d["dhcp_ranges"][LAN_POOL]),
                 "selects more than one domain_type"),
                (lambda d: both("option", ("6", "15"))(d["dhcp_options"][LAN_DNS]),
                 f"options entry {LAN_DNS} selects more than one option"),
                (lambda d: both("set_tag", ("", GUEST_TAG))(d["dhcp_options"][LAN_DNS]), "more than one set_tag"),
                (lambda d: both("add_mac", ("", "text"))(d), "general entry settings selects more than one add_mac")):
            with self.subTest(message):
                self.assertIn(message, self.refused(change))
        tags = self.raw(lambda d: d["dhcp_options"][LAN_DNS]["tag"][GUEST_TAG].update(selected=1)
                        or d["dhcp_options"][LAN_DNS]["tag"]["6c2f0a1e-0000-4000-8000-0000000000f1"].update(selected=1))
        self.assertEqual(norm("dnsmasq", tags)["options"][0]["tag"], ["example-guest", "example-tag"],
                         "tags are a list: several are fine")

    def test_listed_interfaces_must_be_on_the_router(self):
        for field in ("interfaces", "dhcp_disable_interfaces"):
            with self.subTest(field):
                problems = self.plan(lambda d: d["general"][field].append("opt9"))["problems"]
                self.assertIn(f"general: {field} names an interface that is not on the router", problems)
                for bad in ([""], [" "], ["wan", "wan"]):
                    doc = example("dnsmasq")
                    doc["general"][field] = bad
                    self.assertIn(f"general: {field} has a blank or repeated interface",
                                  state.validate("dnsmasq", doc, ENV))
        self.assertIn("interfaces names an interface that is not on the router", self.refused(
            lambda d: d["dhcp"]["no_interface"].update(opt9={"value": "Gone", "selected": 1})))

    def test_general_numbers_below_the_collection_minimum_are_refused(self):
        for field in state.DNSMASQ_GENERAL_NUMBERS:
            with self.subTest(field):
                doc = example("dnsmasq")
                doc["general"][field] = -1
                self.assertTrue(any("must each be 0 or more" in e for e in state.validate("dnsmasq", doc, ENV)))
        doc = example("dnsmasq")
        doc["general"].update(port=0, cache_size=0, dhcp_reply_delay=0)
        self.assertEqual(state.validate("dnsmasq", doc, ENV), [])

    def test_live_descriptions_the_collection_would_read_otherwise_are_refused(self):
        for value in ("007", " ", "", "\t"):
            with self.subTest(repr(value)):
                err = self.refused(lambda d: d["dhcp_options"][LAN_DNS].update(description=value))
                self.assertIn(f"options entry {LAN_DNS} has a blank description, or one the collection", err)
                fx = self.raw(lambda d: d["dhcp_ranges"][IOT_POOL].update(description=value))
                with mock.patch.object(state, "fetch_area", return_value=fx):
                    code, _, err = quiet(state.plan, "dnsmasq", example("dnsmasq"))
                self.assertNotEqual(code, 0, "the plan stops too")
                self.assertIn(f"ranges entry {IOT_POOL} has a blank description", err)
        doc = example("dnsmasq")
        doc["ranges"][0]["description"] = "  "
        self.assertTrue(any("blank description" in e for e in state.validate("dnsmasq", doc, ENV)))
        for bad in (dict(set_tag=" "), dict(tag=[" "])):
            doc = example("dnsmasq")
            doc["options"][1].update(bad)
            self.assertTrue(any("a tag name is blank" in e for e in state.validate("dnsmasq", doc, ENV)), bad)
        self.assertIn("a tag it selects is not on the router, has no name", self.refused(
            lambda d: d["dhcp_tags"][GUEST_TAG].update(tag="  ")))

    def test_automatic_entries_are_searched_too(self):
        auto = lambda desc: lambda d: d["dhcp_ranges"].update({"6c2f0a1e-0000-4000-8000-0000000000a1": dict(
            d["dhcp_ranges"][LAN_POOL], description=desc, is_automatic="1")})
        self.assertEqual(norm("dnsmasq", self.raw(auto("Automatic"))), example("dnsmasq"), "never exported")
        self.assertIn("ranges: LAN pool: an automatic entry on the router has this description",
                      self.refused(auto("LAN pool")))
        problems = self.plan(lambda d: d["ranges"].append(dict(d["ranges"][1], description="7")),
                             self.raw(auto("007")))["problems"]
        self.assertEqual(problems, ["ranges: 7: an automatic entry on the router has this description, and the "
                                    "collection could change that one; the state must not name it"])
        self.assertIn("has digits the collection can't read", self.refused(auto("\u00b2")))
        self.assertIn("has no nosync", self.refused(lambda d: auto("Automatic")(d) or d["dhcp_ranges"][
            "6c2f0a1e-0000-4000-8000-0000000000a1"].pop("nosync")))


DNAT, DNAT_ROWS = "/api/firewall/d_nat/get", "/api/firewall/d_nat/search_rule"
SNAT_ROWS, SNAT_GET = "/api/firewall/source_nat/search_rule", "/api/firewall/source_nat/get"
WEB, GAMES, SSH = (f"7d1e3c5a-0000-4000-8000-00000000000{n}" for n in (1, 2, 3))
GUEST_OUT = "9a4b2c6d-0000-4000-8000-000000000001"
SNAT_DETAIL = f"/api/firewall/source_nat/get_rule/{GUEST_OUT}"


def guest_out(fx, **fields):
    """The router changed the rule: its search row and its detail agree."""
    fx[SNAT_ROWS]["rows"][0].update(fields)
    fx[SNAT_DETAIL]["rule"].update(fields)


def dnat_row(fx, **row):
    fx[DNAT_ROWS]["rows"].append(row)
    fx[DNAT_ROWS]["total"] = len(fx[DNAT_ROWS]["rows"])


class Nat(unittest.TestCase):
    def raw(self, change):
        fx = json.loads(json.dumps(FIXTURE))
        change(fx)
        return fx

    def refused(self, change):
        code, out, err = quiet(state.normalize, "nat", self.raw(change))
        self.assertNotEqual(code, 0)
        return out + err

    def plan(self, change, fx=FIXTURE):
        doc = example("nat")
        change(doc)
        self.assertEqual(state.validate("nat", doc, ENV), [])
        with mock.patch.object(state, "fetch_area", return_value=fx):
            return state.plan("nat", doc)

    def test_port_forwards_and_outbound_rules_come_from_what_the_modules_read(self):
        doc = norm("nat")
        self.assertEqual(sorted(doc), ["area", "destination", "source"])
        self.assertEqual([d["description"] for d in doc["destination"]], ["Game ports", "SSH from the office",
                                                                           "Web server"])
        self.assertEqual([d["description"] for d in doc["source"]], ["Console static port", "Guest network out"])
        games, ssh = doc["destination"][0], doc["destination"][1]
        self.assertEqual((games["enabled"], games["log"], games["categories"]), (False, True, ["example", "games"]))
        self.assertEqual((ssh["ip_protocol"], ssh["interface"], ssh["sync"], ssh["no_port_forward"]),
                         ("any", ["opt1", "wan"], False, True), "blank ipprotocol is any; nosync is inverted")
        self.assertEqual((ssh["source_invert"], ssh["source_net"]), (True, "198.51.100.0/24"))
        self.assertEqual((doc["source"][1]["target"], doc["source"][1]["target_port"]), ("", None),
                         "a blank target is the interface's address")
        self.assertEqual({p for spec in state.AREAS["nat"].values() for p in (spec["path"], *spec["extra"])},
                         {DNAT, DNAT_ROWS, SNAT_ROWS, SNAT_GET})

    def test_automatic_rules_are_never_exported(self):
        self.assertNotIn("Auto created rule", json.dumps(norm("nat")))
        self.assertNotIn("Example automatic redirect", json.dumps(norm("nat")))
        self.assertIn("automatic rule in the port forwards' model", self.refused(
            lambda fx: fx[DNAT]["DNat"]["rule"][WEB].update(is_automatic="1")))

    def test_a_row_the_module_would_skip_or_miss_is_refused(self):
        cases = {"is_automatic as text": (lambda fx: fx[SNAT_ROWS]["rows"][0].update(is_automatic="0"),
                                          "malformed is_automatic"),
                 "a second page": (lambda fx: fx[SNAT_ROWS].update(total=9), "not one page of rows"),
                 "a manual row without a UUID": (lambda fx: fx[SNAT_ROWS]["rows"][0].update(uuid="x"),
                                                 "not a UUID"),
                 "a dotted key": (lambda fx: fx[DNAT]["DNat"]["rule"][WEB].update({"source.network": "any"}),
                                  "has no source or destination object"),
                 "no nested source": (lambda fx: fx[DNAT]["DNat"]["rule"][WEB].pop("source"),
                                      "has no source or destination object"),
                 "a missing field": (lambda fx: fx[DNAT]["DNat"]["rule"][WEB].pop("pass"), "has no pass"),
                 "a missing outbound field": (lambda fx: fx[SNAT_ROWS]["rows"][0].pop("staticnatport"),
                                              "has no staticnatport"),
                 "two protocols": (lambda fx: fx[DNAT]["DNat"]["rule"][WEB]["protocol"]["udp"].update(selected=1),
                                   "selects more than one protocol"),
                 "a category named apart from its key": (
                     lambda fx: fx[DNAT]["DNat"]["rule"][WEB]["category"]["example"].update(value="Example"),
                     "a category whose name is not its key"),
                 "unreadable digits": (lambda fx: fx[SNAT_ROWS]["rows"][0].update(tag="\u00b2"),
                                       "digits the collection can't read"),
                 "a target port range": (lambda fx: fx[SNAT_ROWS]["rows"][1].update(target_port="1000:2000"),
                                         "target port that is not a number"),
                 "automatic outbound mode": (lambda fx: fx[SNAT_GET]["filter"]["general"].update(
                     snat_mode={"automatic": {"value": "Automatic", "selected": 1}}), "exactly one of hybrid or manual"),
                 "hybrid and automatic": (lambda fx: fx[SNAT_GET]["filter"]["general"]["snat_mode"][
                     "automatic"].update(selected=1), "exactly one of hybrid or manual"),
                 "automatic and hybrid": (lambda fx: fx[SNAT_GET]["filter"]["general"].update(snat_mode={
                     "automatic": {"value": "Automatic", "selected": 1}, "hybrid": {"value": "Hybrid", "selected": 1}}),
                     "exactly one of hybrid or manual"),
                 "no total": (lambda fx: fx[SNAT_ROWS].pop("total"), "not one page of rows with its total"),
                 "a text total": (lambda fx: fx[DNAT_ROWS].update(total="2"), "not one page of rows with its total"),
                 "over the module's search limit": (lambda fx: fx[SNAT_ROWS].update(
                     rows=fx[SNAT_ROWS]["rows"] + [dict(fx[SNAT_ROWS]["rows"][3], uuid=f"automatic_x{n}")
                                                   for n in range(997)], total=1001), "more than 1000 rows"),
                 "a port forward IP protocol option named any": (
                     lambda fx: fx[DNAT]["DNat"]["rule"][WEB].update(ipprotocol={
                         "any": {"value": "any", "selected": 1}, "inet": {"value": "IPv4", "selected": 0}}),
                     "IP protocol option named any"),
                 "no detail": (lambda fx: fx.pop(SNAT_DETAIL), "detail, which the module compares, is missing"),
                 "a detail that differs": (lambda fx: fx[SNAT_DETAIL]["rule"].update(log="1"),
                                           "differs from its search row"),
                 "a detail with another interface": (lambda fx: fx[SNAT_DETAIL]["rule"].update(
                     interface={"opt1": {"value": "EXAMPLE_OPT", "selected": 1}}), "differs from its search row"),
                 "a detail with another target": (lambda fx: fx[SNAT_DETAIL]["rule"].update(target="203.0.113.9"),
                                                  "differs from its search row"),
                 "a detail for another rule": (lambda fx: fx[SNAT_DETAIL]["rule"].update(uuid=SNAT_DETAIL[:-1] + "2"),
                                               "differs from its search row"),
                 "a source address": (lambda fx: fx[DNAT]["DNat"]["rule"][WEB]["source"].update(address="192.0.2.5"),
                                      "has a source or destination address"),
                 "a destination address": (lambda fx: fx[DNAT]["DNat"]["rule"][WEB]["destination"].update(
                     address="192.0.2.6"), "has a source or destination address"),
                 "an automatic outbound row without a description": (
                     lambda fx: fx[SNAT_ROWS]["rows"][3].pop("description"), "missing or malformed description"),
                 "an automatic port forward row without a description": (
                     lambda fx: fx[DNAT_ROWS]["rows"][0].pop("descr"), "missing or malformed descr"),
                 "a null filter": (lambda fx: fx[SNAT_GET].update(filter=None), "no filter.general.snat_mode"),
                 "a null general": (lambda fx: fx[SNAT_GET]["filter"].update(general=None),
                                    "no filter.general.snat_mode"),
                 "a list answer": (lambda fx: fx.update({SNAT_GET: []}), "no filter.general.snat_mode"),
                 "a manual search row of no port forward": (lambda fx: dnat_row(fx, uuid=WEB[:-1] + "9", descr="Web server"), "a manual row is not a port forward"),
                 "a manual search row with another description": (lambda fx: dnat_row(fx, uuid=WEB, descr="Other"), "a manual row is not a port forward"),
                 "port forwards with different interface options": (
                     lambda fx: fx[DNAT]["DNat"]["rule"][GAMES].update(interface=[]), "different interface options"),
                 "port forwards with different protocol options": (
                     lambda fx: fx[DNAT]["DNat"]["rule"][SSH]["protocol"].pop("icmp"), "different protocol options"),
                 "no outbound mode": (lambda fx: fx[SNAT_GET]["filter"].pop("general"), "no filter.general.snat_mode")}
        for name, (change, message) in cases.items():
            with self.subTest(name):
                self.assertIn(message, self.refused(change))

    def test_an_address_the_module_never_reads_stops_the_plan(self):
        for side in ("source", "destination"):
            with self.subTest(side):
                fx = self.raw(lambda fx: fx[DNAT]["DNat"]["rule"][WEB][side].update(address="192.0.2.5"))
                with mock.patch.object(state, "fetch_area", return_value=fx):
                    code, _, err = quiet(state.plan, "nat", example("nat"))
                self.assertNotEqual(code, 0)
                self.assertIn("has a source or destination address", err)

    def test_a_matching_manual_search_row_passes(self):
        fx = self.raw(lambda fx: dnat_row(fx, uuid=WEB, descr="Web server"))
        self.assertEqual(norm("nat", fx), example("nat"))

    def test_a_non_object_model_entry_never_echoes_its_key(self):
        err = self.refused(lambda fx: fx[DNAT]["DNat"]["rule"].update({"FAKE-SECRET-KEY": "x"}))
        self.assertIn("entry 3 is not an object", err)
        self.assertNotIn("FAKE-SECRET", err)

    def test_interfaces_and_protocols_are_checked_against_every_option_map(self):
        def no_interfaces(fx):
            for r in fx[DNAT]["DNat"]["rule"].values():
                r["interface"] = []
        err = self.refused(no_interfaces)
        self.assertIn("source: Guest network out: an interface it names is not on the router", err)
        for section, n, protocol in (("destination", 0, "bogus"), ("source", 0, "BOGUS")):
            with self.subTest(section):
                problems = self.plan(lambda d: d[section][n].update(protocol=protocol))["problems"]
                self.assertTrue(any("its protocol is not one the router offers" in p for p in problems), problems)

    def test_a_blank_automatic_description_is_kept_out(self):
        fx = self.raw(lambda fx: (fx[SNAT_ROWS]["rows"][3].update(description=""),
                                  fx[DNAT_ROWS]["rows"][0].update(descr="")))
        self.assertEqual(norm("nat", fx), example("nat"))

    def test_outbound_rows_after_the_apply_must_fit_the_modules_first_page(self):
        def pad(total):
            def change(fx):
                auto = fx[SNAT_ROWS]["rows"][3]
                fx[SNAT_ROWS]["rows"] += [dict(auto, uuid=f"automatic_x{n}") for n in range(total - 4)]
                fx[SNAT_ROWS]["total"] = total
            return change
        new = dict(example("nat")["source"][0], description="New outbound")
        self.assertEqual(self.plan(lambda d: d["source"].append(new), self.raw(pad(999)))["problems"], [])
        problems = self.plan(lambda d: d["source"].append(new), self.raw(pad(1000)))["problems"]
        self.assertTrue(any("would make 1001 rows" in p for p in problems), problems)
        self.assertEqual(self.plan(lambda d: None, self.raw(pad(1000)))["problems"], [])

    def test_a_reordered_list_is_no_change_to_a_linked_rule(self):
        def both(fx):
            rule = fx[DNAT]["DNat"]["rule"][WEB]
            rule["interface"]["opt1"]["selected"] = 1
            rule["category"]["games"]["selected"] = 1
        result = self.plan(lambda d: d["destination"][2].update(interface=["wan", "opt1"],
                                                                categories=["games", "example"]), self.raw(both))
        self.assertEqual(result["changes"], [])

    def test_a_malformed_is_automatic_never_echoes_the_row_id(self):
        err = self.refused(lambda fx: fx[SNAT_ROWS]["rows"][2].update(uuid="FAKE-ROW-ID", is_automatic="1"))
        self.assertIn("row 2 has a malformed is_automatic", err)
        self.assertNotIn("FAKE-ROW-ID", err)

    def test_no_categories_on_the_router_is_an_empty_list(self):
        def none(fx):
            for r in fx[DNAT]["DNat"]["rule"].values():
                r["category"] = []
        doc = norm("nat", self.raw(none))
        self.assertEqual([d["categories"] for d in doc["destination"]], [[], [], []])
        self.assertEqual(state.validate("nat", doc, ENV), [])
        with mock.patch.object(state, "fetch_area", return_value=self.raw(none)):
            problems = state.plan("nat", example("nat"))["problems"]
        self.assertIn("destination: Web server: a category it names is not on the router", problems)

    def test_blank_booleans_read_as_off_as_the_module_reads_them(self):
        fx = self.raw(lambda fx: (fx[DNAT]["DNat"]["rule"][WEB].update(log="", nosync=""),
                                  guest_out(fx, staticnatport="")))
        self.assertEqual(norm("nat", fx), example("nat"))
        self.assertIn("has a malformed log", self.refused(lambda fx: fx[DNAT]["DNat"]["rule"][WEB].update(log="2")))

    def test_values_the_modules_would_refuse_or_rewrite_are_refused(self):
        cases = {
            "blank description": (("destination", 0, {"description": " "}), "blank description"),
            "numeric description": (("source", 0, {"description": "007"}), "would read a number"),
            "upper port forward protocol": (("destination", 0, {"protocol": "TCP"}), "protocol is not in the case"),
            "lower outbound protocol": (("source", 0, {"protocol": "udp"}), "protocol is not in the case"),
            "blank target": (("destination", 0, {"target": ""}), "blank target"),
            "blank outbound interface": (("source", 0, {"interface": ""}), "blank interface"),
            "sequence over the module's limit": (("source", 0, {"sequence": 100000}), "sequence must be 1 to 99999"),
            "sequence zero": (("destination", 0, {"sequence": 0}), "sequence must be 1 to 999999"),
            "blank sequence": (("destination", 0, {"sequence": None}), "sequence is blank on the router"),
            "unknown ip protocol": (("destination", 0, {"ip_protocol": ""}), "ip_protocol is not one"),
            "outbound any ip protocol": (("source", 0, {"ip_protocol": "any"}), "ip_protocol is not one"),
            "unknown pool option": (("destination", 0, {"pool_opts": "rr"}), "pool_opts is not one"),
            "repeated interface": (("destination", 0, {"interface": ["wan", "wan"]}), "interface has a blank or"),
            "target port": (("source", 0, {"target_port": 70000}), "target_port must be 1 to 65535"),
            "interface as text": (("destination", 0, {"interface": "wan"}), "malformed interface"),
            "tag as list": (("destination", 0, {"tag": []}), "malformed tag"),
        }
        for name, ((section, n, change), message) in cases.items():
            with self.subTest(name):
                doc = example("nat")
                doc[section][n].update(change)
                errors = state.validate("nat", doc, ENV)
                self.assertTrue(any(message in e for e in errors), errors)
                self.assertNotIn("007", "".join(errors))
        doc = example("nat")
        doc["source"].append(dict(doc["source"][0]))
        self.assertIn("source[2]: same description as source[0]", state.validate("nat", doc, ENV))
        fx = self.raw(lambda fx: fx[DNAT]["DNat"]["rule"][SSH].update(descr="Web server"))
        self.assertIn("both Web server", quiet(state.normalize, "nat", fx)[2])
        fx = self.raw(lambda fx: fx[DNAT]["DNat"]["rule"][SSH].update(target=""))
        self.assertIn("blank target", quiet(state.check, "nat", norm("nat", fx))[2])

    def test_the_plan_runs_the_export_checks_on_the_router(self):
        fx = self.raw(lambda fx: guest_out(fx, description=""))
        with mock.patch.object(state, "fetch_area", return_value=fx):
            code, _, err = quiet(state.plan, "nat", example("nat"))
        self.assertNotEqual(code, 0)
        self.assertIn("the router fails the export's checks", err)
        self.assertIn("blank description", err)

    def test_the_router_matches_the_example(self):
        result = self.plan(lambda d: None)
        self.assertEqual((result["changes"], result["problems"]), ([], []))

    def test_a_port_forward_that_opens_is_shown(self):
        result = self.plan(lambda d: d["destination"][0].update(enabled=True))
        self.assertIn("destination: Game ports: enabled: false -> true", result["changes"])
        self.assertTrue(any(c.startswith("destination: Game ports: OPENS a port forward") and "192.0.2.20" in c
                            for c in result["changes"]), result["changes"])
        self.assertEqual(result["problems"], [])
        new = dict(example("nat")["destination"][1], description="New forward", no_port_forward=False)
        result = self.plan(lambda d: d["destination"].append(new))
        self.assertIn("destination: to create: New forward", result["changes"])
        self.assertTrue(any("New forward: OPENS" in c for c in result["changes"]))
        result = self.plan(lambda d: d["destination"].append(dict(new, no_port_forward=True)))
        self.assertFalse(any("OPENS" in c for c in result["changes"]), "a new no-redirect exception opens nothing")
        result = self.plan(lambda d: d["destination"][1].update(no_port_forward=False))
        self.assertTrue(any(c.startswith("destination: SSH from the office: OPENS") for c in result["changes"]),
                        "an exception that becomes a redirect opens a port")
        result = self.plan(lambda d: d["destination"][2].update(no_port_forward=True))
        self.assertFalse(any("OPENS" in c for c in result["changes"]))
        result = self.plan(lambda d: d["destination"][0].update(enabled=True, no_port_forward=True))
        self.assertFalse(any("OPENS" in c for c in result["changes"]), "turned on as an exception redirects nothing")
        result = self.plan(lambda d: d["destination"][2].update(local_port="8443"))
        self.assertIn("destination: Web server: its registered filter rule changes with it", result["changes"])

    def test_what_the_router_would_do_on_its_own_or_refuse_stops_the_plan(self):
        new = dict(example("nat")["destination"][2], description="New forward")
        cases = {
            "a new linked rule": (lambda d: d["destination"].append(new), "would create a linked filter rule"),
            "associated rule changed": (lambda d: d["destination"][1].update(associated_rule=""),
                                        "changes associated_rule"),
            "an automatic rule's description": (lambda d: d["source"][0].update(description="Auto created rule"),
                                                "an automatic rule on the router has this description"),
            "an automatic port forward's description": (
                lambda d: d["destination"][0].update(description="Example automatic redirect"),
                "an automatic rule on the router has this description"),
            "unknown interface": (lambda d: d["destination"][0].update(interface=["opt9"]),
                                  "an interface it names is not on the router"),
            "unknown outbound interface": (lambda d: d["source"][0].update(interface="opt9"),
                                           "an interface it names is not on the router"),
            "unknown category": (lambda d: d["destination"][0].update(categories=["gone"]),
                                 "a category it names is not on the router"),
        }
        for name, (change, message) in cases.items():
            with self.subTest(name):
                problems = self.plan(change)["problems"]
                self.assertTrue(any(message in p for p in problems), problems)

    def test_an_automatic_description_on_a_manual_rule_is_refused_at_export(self):
        fx = self.raw(lambda fx: guest_out(fx, description="Auto created rule"))
        self.assertIn("an automatic rule on the router has this description", quiet(state.normalize, "nat", fx)[2])


RULES, RULE_ROWS = "/api/firewall/filter/get", "/api/firewall/filter/search_rule"
LAN_ANY, GUESTS, WEB_IN, ICMP6, VPN_DNS = (f"7c3e9b1d-0000-4000-8000-00000000000{n}" for n in range(1, 6))


def model(fx):
    return fx[RULES]["filter"]["rules"]["rule"]


def row_of(fx, uuid):
    return next(r for r in fx[RULE_ROWS]["rows"] if r["uuid"] == uuid)


class Rules(unittest.TestCase):
    def raw(self, change):
        fx = json.loads(json.dumps(FIXTURE))
        change(fx)
        return fx

    def refused(self, change):
        code, out, err = quiet(state.normalize, "rules", self.raw(change))
        self.assertNotEqual(code, 0)
        return out + err

    def plan(self, change, fx=FIXTURE):
        doc = example("rules")
        change(doc)
        self.assertEqual(state.validate("rules", doc, ENV), [])
        with mock.patch.object(state, "fetch_area", return_value=fx):
            return state.plan("rules", doc)

    def rule(self, doc, description):
        return next(r for r in doc["rules"] if r["description"] == description)

    def test_rules_come_from_the_model_the_module_reads(self):
        doc = norm("rules")
        self.assertEqual([r["description"] for r in doc["rules"]],
                         ["Allow LAN to any", "Block guests to LAN", "ICMPv6 echo", "VPN clients to DNS",
                      "Web from WAN"])
        web, icmp6 = self.rule(doc, "Web from WAN"), self.rule(doc, "ICMPv6 echo")
        self.assertEqual((web["enabled"], web["categories"], web["tcp_flags"], web["tcp_flags_clear"]),
                         (False, ["Example", "Office"], ["syn"], ["ack", "syn"]), "categories by name")
        self.assertEqual((web["max_states"], web["max_src_conn_rate"], web["overload"], web["state_timeout"]),
                         (100, 10, "EXAMPLE_TABLE", 3600))
        self.assertEqual(icmp6["icmpv6_type"], ["echorep", "echoreq"], "the module's names, not the router's numbers")
        self.assertEqual({p for spec in state.AREAS["rules"].values() for p in (spec["path"], *spec["extra"])},
                         {RULES, RULE_ROWS})

    def test_automatic_rules_are_never_exported_and_wireguard_group_rules_are(self):
        text = json.dumps(norm("rules"))
        for gone in ("Default deny", "bogon"):
            self.assertNotIn(gone, text)
        self.assertIn("VPN clients to DNS", text)

    def test_a_wireguard_group_rule_change_is_named_for_the_second_yes(self):
        note = "rules: {}: WireGuard group rule: created or changed; the apply needs -e confirm_wireguard=yes too"
        cases = {"no change": (lambda d: None, []),
                 "a change on the group": (lambda d: self.rule(d, "VPN clients to DNS").update(log=True),
                                           ["VPN clients to DNS"]),
                 "moved off the group": (lambda d: self.rule(d, "VPN clients to DNS").update(interface=["lan"]),
                                         ["VPN clients to DNS"]),
                 "a new rule on the group": (lambda d: d["rules"].append(dict(d["rules"][0], description="New",
                                                                              interface=["wireguard"])), ["New"]),
                 "every interface but the LAN": (lambda d: d["rules"][0].update(int_not=True), ["Allow LAN to any"]),
                 "any interface": (lambda d: d["rules"][0].update(interface=[]), ["Allow LAN to any"]),
                 "every interface but the group": (lambda d: self.rule(d, "VPN clients to DNS").update(int_not=True),
                                                   ["VPN clients to DNS"]),
                 "a change off the group": (lambda d: d["rules"][0].update(log=True), [])}
        for name, (change, named) in cases.items():
            with self.subTest(name):
                result = self.plan(change)
                self.assertEqual(result["wireguard"], named)
                self.assertEqual([c for c in result["changes"] if "WireGuard group rule" in c],
                                 [note.format(d) for d in named])
                self.assertEqual(result["problems"], [])

    def test_a_rule_or_row_the_module_would_misread_is_refused(self):
        cases = {"two actions": (lambda fx: model(fx)[LAN_ANY]["action"]["block"].update(selected=1),
                                 "selects more than one, or an empty list, for action"),
                 "an empty select": (lambda fx: model(fx)[LAN_ANY].update(gateway=[]),
                                     "selects more than one, or an empty list, for gateway"),
                 "unreadable digits": (lambda fx: model(fx)[VPN_DNS].update(tag="\u00b2"),
                                       "digits the collection can't read"),
                 "nosync": (lambda fx: model(fx)[GUESTS].update(nosync="1"), "never sends"),
                 "received-on": (lambda fx: model(fx)[GUESTS]["received-on"]["lan"].update(selected=1),
                                 "never sends"),
                 "a field this tool doesn't know": (lambda fx: model(fx)[GUESTS].update({"FAKE-FIELD": "x"}),
                                                    "never sends"),
                 "an automatic model entry": (lambda fx: model(fx)[ICMP6].update(is_automatic="1"),
                                              "an automatic rule in the filter model"),
                 "an ICMPv6 key named like the module's type": (lambda fx: [r["icmp6type"].update(
                     echoreq={"value": "echoreq", "selected": int(r is model(fx)[ICMP6])}) for r in model(fx).values()]
                     and model(fx)[ICMP6]["icmp6type"]["128"].update(selected=0), "an ICMPv6 type the module has no name"),
                 **{f"an automatic row's description {v!r}": (lambda fx, v=v: fx[RULE_ROWS]["rows"][0].update(
                     description=v), "row 0 has a malformed description") for v in (0, False, [], {})},
                 "an unknown field holding 0": (lambda fx: model(fx)[GUESTS].update({"FAKE-FIELD": "0"}),
                                                 "fields this tool doesn't know"),
                 "an unknown blank field": (lambda fx: model(fx)[GUESTS].update({"FAKE-FIELD": ""}),
                                            "fields this tool doesn't know"),
                 "an interface id with a comma": (lambda fx: [r["interface"].update(
                     {"lan,wan": {"value": "X", "selected": 0}}) for r in model(fx).values()], "holds a comma"),
                 "a category id with a comma": (lambda fx: [r["categories"].update(
                     {"a,b": {"value": "X", "selected": 0}}) for r in model(fx).values()], "holds a comma"),
                 "an active received-on option with a blank id": (lambda fx: [r["received-on"].update(
                     {"": {"value": "X", "selected": int(r is model(fx)[GUESTS])}}) for r in model(fx).values()],
                     "has a received-on interface"),
                 "a category with a blank id": (lambda fx: [r["categories"].update(
                     {"": {"value": "Blank", "selected": int(r is model(fx)[GUESTS])}}) for r in model(fx).values()],
                     "an option with a blank id"),
                 "two interfaces named like the WireGuard group": (lambda fx: [r["interface"].update(
                     opt3={"value": "WireGuard home", "selected": 0}) for r in model(fx).values()],
                     "more than one interface option is named like the WireGuard group"),
                 "max-pkt-rate": (lambda fx: model(fx)[GUESTS].update({"max-pkt-rate-number": "5"}), "never sends"),
                 "received-on-not": (lambda fx: model(fx)[GUESTS].update({"received-on-not": "1"}), "never sends"),
                 "a display copy that is not text": (lambda fx: model(fx)[GUESTS].update({"%source_net": None}),
                                                     "a display field that is not text"),
                 "a missing field": (lambda fx: model(fx)[GUESTS].pop("statetype"), "has no statetype"),
                 "a missing field on a WireGuard group rule": (lambda fx: model(fx)[VPN_DNS].pop("quick"),
                                                               "has no quick"),
                 "a malformed bool": (lambda fx: model(fx)[GUESTS].update(quick=""), "malformed quick"),
                 "different options": (lambda fx: model(fx)[WEB_IN]["protocol"].pop("UDP"),
                                       "different protocol options"),
                 "different option names": (lambda fx: model(fx)[VPN_DNS]["interface"]["lan"].update(value="X"),
                                            "different interface options"),
                 "two categories of one name": (lambda fx: [r["categories"][next(iter(r["categories"]))].update(
                     value="Office") for r in model(fx).values()], "two categories share a name"),
                 "a second page": (lambda fx: fx[RULE_ROWS].update(total=99), "not one page of rows"),
                 "no total": (lambda fx: fx[RULE_ROWS].pop("total"), "not one page of rows"),
                 "a text is_automatic": (lambda fx: row_of(fx, LAN_ANY).update(is_automatic="0"),
                                         "malformed is_automatic"),
                 "a manual row without a UUID": (lambda fx: row_of(fx, LAN_ANY).update(uuid="x"), "not a UUID"),
                 "a manual row of no rule": (lambda fx: fx[RULE_ROWS]["rows"].append(
                     dict(row_of(fx, LAN_ANY), uuid=LAN_ANY[:-1] + "9")) or fx[RULE_ROWS].update(
                     total=len(fx[RULE_ROWS]["rows"])), "manual rows are not the rules of the model"),
                 "a rule with no row": (lambda fx: fx[RULE_ROWS].update(
                     rows=[r for r in fx[RULE_ROWS]["rows"] if r["uuid"] != ICMP6], total=8),
                     "manual rows are not the rules of the model"),
                 "a row with another description": (lambda fx: row_of(fx, GUESTS).update(description="Other"),
                                                    "manual rows are not the rules of the model"),
                 "a row with a malformed description": (lambda fx: fx[RULE_ROWS]["rows"][0].update(description=5),
                                                        "row 0 has a malformed description"),
                 "no model": (lambda fx: fx[RULES].update(filter=None), "unexpected answer")}
        for name, (change, message) in cases.items():
            with self.subTest(name):
                err = self.refused(change)
                self.assertIn(message, err)
                self.assertNotIn("FAKE-FIELD", err)

    def test_display_copies_and_derived_order_fields_are_ignored(self):
        fx = self.raw(lambda fx: model(fx)[WEB_IN].update({"%source_net": "EXAMPLE_ANY", "%destination_net": "Web",
                                                          "sort_order": "1.5", "prio_group": "9"}))
        self.assertEqual(norm("rules", fx), example("rules"))
        self.assertNotIn("EXAMPLE_ANY", json.dumps(norm("rules", fx)))

    def test_the_wireguard_group_is_found_by_its_label_too(self):
        def rename(fx):
            for r in model(fx).values():
                r["interface"] = {("wg_group" if k == "wireguard" else k): o for k, o in r["interface"].items()}
        fx = self.raw(rename)
        want = example("rules")
        self.rule(want, "VPN clients to DNS")["interface"] = ["wg_group"]
        self.assertEqual(norm("rules", fx), want)
        with mock.patch.object(state, "fetch_area", return_value=fx):
            want["rules"][0]["log"] = True
            self.assertEqual(state.plan("rules", want)["wireguard"], [])
            want["rules"][0]["interface"] = ["wg_group"]
            self.assertEqual(state.plan("rules", want)["wireguard"], ["Allow LAN to any"])

    def test_what_automatic_rows_carry_is_tolerated(self):
        fx = self.raw(lambda fx: (fx[RULE_ROWS]["rows"][0].update(quick=None, action="", ipprotocol="", description=None),
                                  row_of(fx, GUESTS).pop("is_automatic", None)))
        self.assertEqual(norm("rules", fx), example("rules"))

    def test_a_malformed_row_or_model_entry_never_echoes_its_id(self):
        err = self.refused(lambda fx: fx[RULE_ROWS]["rows"][1].update(uuid="FAKE-ROW-ID", is_automatic=1))
        self.assertIn("row 1 has a malformed is_automatic", err)
        self.assertNotIn("FAKE-ROW-ID", err)
        err = self.refused(lambda fx: model(fx).update({"FAKE-SECRET-KEY": "x"}))
        self.assertIn("entry 5 is not an object", err)
        self.assertNotIn("FAKE-SECRET", err)

    def test_values_the_module_would_refuse_or_rewrite_are_refused(self):
        cases = {
            "blank description": ({"description": " "}, "blank description"),
            "numeric description": ({"description": "007"}, "would read a number"),
            "numeric port": ({"destination_port": "0443"}, "would read a number"),
            "unknown action": ({"action": "allow"}, "action is not one the module accepts"),
            "any ip protocol": ({"ip_protocol": "any"}, "ip_protocol is not one"),
            "blank state type": ({"state_type": ""}, "state_type is not one"),
            "priority 8": ({"set_prio": "8"}, "set_prio is not one"),
            "an icmp type the module lacks": ({"icmp_type": ["squery"]}, "icmp_type has an entry"),
            "an icmpv6 number": ({"icmpv6_type": ["128"]}, "icmpv6_type has an entry"),
            "a tcp flag": ({"tcp_flags": ["xmas"], "tcp_flags_clear": ["syn"]}, "tcp_flags has an entry"),
            "tcp flags alone": ({"tcp_flags": ["syn"]}, "tcp_flags and tcp_flags_clear must be set together"),
            "a connection rate alone": ({"max_src_conn_rate": 10}, "must be set together, or none"),
            "an overload table alone": ({"overload": "EXAMPLE_TABLE"}, "must be set together, or none"),
            "adaptive start alone": ({"adaptive_start": 5}, "adaptive_start and adaptive_end"),
            "repeated interface": ({"interface": ["lan", "lan"]}, "interface has a blank or repeated entry"),
            "blank category": ({"categories": [""]}, "categories has a blank"),
            "blank protocol": ({"protocol": ""}, "blank protocol"),
            "a negative limit": ({"max_states": -1}, "max_states must not be below 0"),
            "sequence zero": ({"sequence": 0}, "sequence must be 1 to 999999"),
            "blank sequence": ({"sequence": None}, "sequence is blank on the router"),
            "state timeout zero": ({"state_timeout": 0}, "state_timeout must be at least 1"),
            "interface as text": ({"interface": "lan"}, "malformed interface"),
            "prio as number": ({"prio": 3}, "malformed prio"),
            "quick as text": ({"quick": "1"}, "malformed quick"),
        }
        for name, (change, message) in cases.items():
            with self.subTest(name):
                doc = example("rules")
                doc["rules"][0].update(change)
                errors = state.validate("rules", doc, ENV)
                self.assertTrue(any(message in e for e in errors), errors)
                self.assertNotIn("007", "".join(errors))
        doc = example("rules")
        doc["rules"].append(dict(doc["rules"][0]))
        self.assertIn("rules[5]: same description as rules[0]", state.validate("rules", doc, ENV))
        fx = self.raw(lambda fx: model(fx)[GUESTS].update(description="Allow LAN to any") or row_of(
            fx, GUESTS).update(description="Allow LAN to any"))
        self.assertIn("both Allow LAN to any", quiet(state.normalize, "rules", fx)[2])
        fx = self.raw(lambda fx: model(fx)[GUESTS]["protocol"]["any"].update(selected=0))
        self.assertIn("blank protocol", quiet(state.check, "rules", norm("rules", fx))[2])
        fx = self.raw(lambda fx: model(fx)[GUESTS]["tcpflags1"]["syn"].update(selected=1))
        self.assertIn("tcp_flags and tcp_flags_clear", quiet(state.check, "rules", norm("rules", fx))[2])

    def test_the_plan_runs_the_export_checks_on_the_router(self):
        fx = self.raw(lambda fx: model(fx)[GUESTS]["statetype"]["keep"].update(selected=0))
        with mock.patch.object(state, "fetch_area", return_value=fx):
            code, _, err = quiet(state.plan, "rules", example("rules"))
        self.assertNotEqual(code, 0)
        self.assertIn("the router fails the export's checks", err)
        self.assertIn("state_type is not one the module accepts", err)

    def test_the_router_matches_the_example(self):
        result = self.plan(lambda d: None)
        self.assertEqual((result["changes"], result["problems"]), ([], []))
        self.assertEqual(result["model"], model(FIXTURE))
        self.assertEqual((result["untouched"], result["wireguard"]), ({}, []))
        self.assertEqual(result["creates"], 0)
        self.assertEqual(self.plan(lambda d: d["rules"].append(dict(d["rules"][0], description="New")))["creates"], 1)
        self.assertEqual(sorted(self.plan(lambda d: d["rules"].pop(0))["untouched"]), [LAN_ANY])

    def test_a_reordered_list_is_no_change(self):
        result = self.plan(lambda d: (d["rules"].reverse(), self.rule(d, "Web from WAN").update(
            categories=["Office", "Example"], tcp_flags_clear=["syn", "ack"])))
        self.assertEqual((result["changes"], result["problems"]), ([], []))

    def test_order_drift_is_shown(self):
        result = self.plan(lambda d: self.rule(d, "Block guests to LAN").update(sequence=50))
        self.assertIn("rules: Block guests to LAN: sequence: 200 -> 50", result["changes"])
        self.assertTrue(any("Block guests to LAN: changes what an enabled block rule matches or where it sits in "
                            "the order; it may block less" in c for c in result["changes"]), result["changes"])

    def test_traffic_that_would_newly_pass_is_shown(self):
        def notes(change):
            return [c for c in self.plan(change)["changes"] if ": PASSES" in c or "STOPS BLOCKING" in c
                    or "may pass more" in c]
        new = dict(self.rule(example("rules"), "Allow LAN to any"), description="New pass")
        self.assertTrue(any(c.startswith("rules: New pass: PASSES traffic") and "any from lan to any on lan" in c
                            for c in notes(lambda d: d["rules"].append(new))))
        self.assertEqual(notes(lambda d: d["rules"].append(dict(new, enabled=False))), [], "a new rule that is off")
        self.assertEqual(notes(lambda d: d["rules"].append(dict(new, action="block"))), [])
        self.assertTrue(any(c.startswith("rules: Web from WAN: PASSES traffic") and "192.0.2.10:443" in c
                            for c in notes(lambda d: self.rule(d, "Web from WAN").update(enabled=True))))
        swapped = notes(lambda d: self.rule(d, "Block guests to LAN").update(action="pass"))
        self.assertTrue(any("Block guests to LAN: PASSES traffic" in c for c in swapped), swapped)
        self.assertTrue(any("Block guests to LAN: STOPS BLOCKING" in c for c in swapped), swapped)
        self.assertTrue(any("Block guests to LAN: STOPS BLOCKING" in c
                            for c in notes(lambda d: self.rule(d, "Block guests to LAN").update(enabled=False))))
        self.assertTrue(any("Allow LAN to any: changes what an enabled pass rule matches" in c and "may pass more" in c
                            for c in notes(lambda d: self.rule(d, "Allow LAN to any").update(source_net="any"))))
        self.assertEqual(notes(lambda d: self.rule(d, "Allow LAN to any").update(log=True)), [])
        inverted = notes(lambda d: d["rules"].append(dict(new, int_not=True)))
        self.assertTrue(any("on every interface except lan)" in c for c in inverted), inverted)
        self.assertTrue(any("Allow LAN to any: changes what an enabled pass rule matches" in c for c in notes(
            lambda d: self.rule(d, "Allow LAN to any").update(allow_opts=True))), "IP options newly pass")
        multi = notes(lambda d: d["rules"].append(dict(new, interface=["lan", "opt1"])))
        self.assertTrue(any("on lan, opt1)" in c for c in multi), multi)
        fx = self.raw(lambda fx: model(fx)[LAN_ANY]["tos"]["lowdelay"].update(selected=1)
                      or model(fx)[LAN_ANY]["tos"][""].update(selected=0))
        self.assertTrue(any("Allow LAN to any: changes what an enabled pass rule matches" in c and "may pass more" in c
                            for c in self.plan(lambda d: None, fx)["changes"]), "dropping a TOS match broadens")
        self.assertTrue(any("Block guests to LAN: changes what an enabled block rule matches" in c
                            and "may block less" in c for c in self.plan(
                                lambda d: self.rule(d, "Block guests to LAN").update(prio="3"))["changes"]))
        self.assertEqual(notes(lambda d: self.rule(d, "Allow LAN to any").update(enabled=False)), [])

    def test_what_the_router_would_refuse_stops_the_plan(self):
        cases = {
            "an automatic rule's description": ({"description": "Default deny / state violation rule"},
                                                "an automatic rule on the router has this description"),
            "unknown interface": ({"interface": ["opt9"]}, "interface: a value it names is not on the router"),
            "unknown protocol": ({"protocol": "tcp"}, "protocol: a value it names is not on the router"),
            "unknown category": ({"categories": ["Gone"]}, "categories: a value it names is not on the router"),
            "unknown gateway": ({"gateway": "OTHER_GW"}, "gateway: a value it names is not on the router"),
            "unknown tos": ({"tos": "0x10"}, "tos: a value it names is not on the router"),
            "unknown icmp type": ({"icmp_type": ["photuris"]}, None),
        }
        for name, (change, message) in cases.items():
            with self.subTest(name):
                problems = self.plan(lambda d: d["rules"][0].update(change))["problems"]
                if message is None:
                    self.assertEqual(problems, [])
                else:
                    self.assertTrue(any(message in p for p in problems), problems)

    def test_no_rule_on_the_router_refuses_every_rule(self):
        def empty(fx):
            model_ = fx[RULES]["filter"]["rules"]
            model_["rule"] = []
            fx[RULE_ROWS].update(rows=[r for r in fx[RULE_ROWS]["rows"] if r.get("is_automatic")], total=4)
        self.assertEqual(norm("rules", self.raw(empty))["rules"], [])
        problems = self.plan(lambda d: None, self.raw(empty))["problems"]
        self.assertEqual(len(problems), 5, problems)
        self.assertTrue(all("no rule on the router lists the options to check it against" in p for p in problems))


class Export(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.key = self.tmp / "apikey.txt"
        self.key.write_text("key=FAKE-API-KEY-VALUE\nsecret=FAKE-API-SECRET-VALUE\n")
        self.key.chmod(0o600)
        self.calls = []

    def opener(self, context):
        def open_(req, timeout=None):
            self.calls.append((req.get_method(), req.full_url, context))
            return io.BytesIO(json.dumps(FIXTURE[req.full_url.split(":443", 1)[1]]).encode())
        return mock.Mock(open=open_)

    def run_tool(self, *argv, env=None):
        env = {"OPNSENSE_API_KEY_FILE": str(self.key), "OPNSENSE_HOST": "fw.example.lan", **(env or {})}
        with mock.patch.dict(os.environ, env), mock.patch.object(state, "opener", self.opener):
            return quiet(state.main, list(argv))

    def test_reads_with_get_only_and_never_prints_the_api_key(self):
        sealed = {}
        with mock.patch.object(state, "export_target", lambda area: self.tmp / f"{area}.sops.yaml"), \
                mock.patch.object(state, "encrypt", lambda path, text: sealed.update({path.name: text})):
            for area in ("aliases", "unbound_hosts", "monit"):
                code, out, err = self.run_tool("export", area)
                self.assertEqual(code, 0, err)
                self.assertEqual(json.loads(sealed[f"{area}.sops.yaml"]), example(area))
                self.assertNotIn("FAKE-API", out + err)
        for area in ("unbound_hosts", "unbound_aliases", "unbound_forwards"):
            code, out, err = self.run_tool("export", area, "--stdout")
            self.assertEqual(json.loads(out), example(area))
        self.assertEqual({m for m, _, _ in self.calls}, {"GET"})
        self.assertEqual({u for _, u, _ in self.calls}, {
            "https://fw.example.lan:443/api/firewall/alias/get", "https://fw.example.lan:443/api/unbound/settings/get",
            "https://fw.example.lan:443/api/monit/settings/get"})

    def test_scripts_and_url_lists_never_reach_stdout(self):
        fx = json.loads(json.dumps(FIXTURE))
        svc = next(iter(fx["/api/monit/settings/get"]["monit"]["service"].values()))
        svc["start"] = "/bin/sh -c 'curl -H \"X-Api: FAKE-TOKEN-111\" https://example.com'"
        entries = fx["/api/firewall/alias/get"]["alias"]["aliases"]["alias"]
        url = "https://feed.example.com/FAKE-TOKEN-222/list.txt"
        alias = next(v for v in entries.values() if v["name"] == "EXAMPLE_NETS")
        alias["content"] = {url: {"value": url, "selected": 1}}
        alias["type"] = {k: dict(o, selected=int(k == "url")) for k, o in alias["type"].items()}
        with mock.patch.dict(FIXTURE, fx):
            for area in ("monit", "aliases"):
                code, out, err = self.run_tool("export", area, "--stdout")
                self.assertNotEqual(code, 0)
                self.assertNotIn("FAKE-TOKEN", out + err)
        self.assertEqual(self.calls, [])

    def test_dnsmasq_exports_into_the_encrypted_file_only(self):
        sealed = {}
        with mock.patch.object(state, "export_target", lambda area: self.tmp / f"{area}.sops.yaml"), \
                mock.patch.object(state, "encrypt", lambda path, text: sealed.update({path.name: text})):
            code, out, err = self.run_tool("export", "dnsmasq")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(sealed["dnsmasq.sops.yaml"]), example("dnsmasq"))
        self.assertIn("3 ranges, 2 options", err)
        self.assertIn("--stdout is only for the Unbound areas", self.run_tool("export", "dnsmasq", "--stdout")[2])
        self.assertEqual({(m, u) for m, u, _ in self.calls}, {("GET", "https://fw.example.lan:443/api/dnsmasq/settings/get")})

    def test_nat_exports_into_the_encrypted_file_only(self):
        sealed = {}
        with mock.patch.object(state, "export_target", lambda area: self.tmp / f"{area}.sops.yaml"), \
                mock.patch.object(state, "encrypt", lambda path, text: sealed.update({path.name: text})):
            code, out, err = self.run_tool("export", "nat")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(sealed["nat.sops.yaml"]), example("nat"))
        self.assertIn("3 destination, 2 source", err)
        self.assertIn("--stdout is only for the Unbound areas", self.run_tool("export", "nat", "--stdout")[2])
        self.assertEqual({(m, u) for m, u, _ in self.calls}, {("GET", f"https://fw.example.lan:443{p}") for p in (
            DNAT, DNAT_ROWS, SNAT_ROWS, SNAT_GET, SNAT_DETAIL, SNAT_DETAIL[:-1] + "2")})

    def test_rules_export_into_the_encrypted_file_only(self):
        sealed = {}
        with mock.patch.object(state, "export_target", lambda area: self.tmp / f"{area}.sops.yaml"), \
                mock.patch.object(state, "encrypt", lambda path, text: sealed.update({path.name: text})):
            code, out, err = self.run_tool("export", "rules")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(sealed["rules.sops.yaml"]), example("rules"))
        self.assertIn("5 rules encrypted", err)
        self.assertNotIn("skipped", err)
        self.assertNotIn("VPN clients to DNS", out + err)
        self.assertIn("--stdout is only for the Unbound areas", self.run_tool("export", "rules", "--stdout")[2])
        self.assertEqual({(m, u) for m, u, _ in self.calls},
                         {("GET", f"https://fw.example.lan:443{p}") for p in (RULES, RULE_ROWS)})

    def test_wireguard_keys_never_reach_stdout(self):
        for argv in (("export", "wireguard", "--stdout"), ("export", "wireguard", "--with-keys", "--stdout")):
            code, out, err = self.run_tool(*argv)
            self.assertNotEqual(code, 0)
            self.assertNotIn("NOT-REAL", out + err)

    def test_tls_is_verified_unless_explicitly_turned_off(self):
        self.run_tool("export", "unbound_hosts", "--stdout")
        ctx = self.calls[-1][2]
        self.assertEqual((ctx.verify_mode, ctx.check_hostname), (ssl.CERT_REQUIRED, True))
        _, _, err = self.run_tool("export", "unbound_hosts", "--stdout", "--insecure")
        self.assertEqual(self.calls[-1][2].verify_mode, ssl.CERT_NONE)
        self.assertIn("TLS verification is off", err)

    def test_key_file_must_be_owner_only(self):
        for mode in (0o644, 0o400, 0o700):
            self.key.chmod(mode)
            self.assertIn("mode 0600", self.run_tool("export", "unbound_hosts", "--stdout")[2])
        self.assertNotEqual(self.run_tool("export", "unbound_hosts", "--stdout", env={"OPNSENSE_API_KEY_FILE": ""})[0], 0)
        self.key.chmod(0o600)
        link = self.tmp / "link.txt"
        link.symlink_to(self.tmp)
        self.assertIn("regular file", self.run_tool("export", "unbound_hosts", "--stdout",
                                                    env={"OPNSENSE_API_KEY_FILE": str(link)})[2])
        self.assertIn("OPNSENSE_HOST", self.run_tool("export", "unbound_hosts", "--stdout", env={"OPNSENSE_HOST": ""})[2])
        with mock.patch.object(state, "REPO", self.tmp):
            self.assertIn("inside the repo", self.run_tool("export", "unbound_hosts", "--stdout")[2])
        self.assertEqual(self.calls, [])

    def test_diff_hides_secrets(self):
        want = example("wireguard")
        want["peers"][0]["psk"] = "OTHER-FAKE-PSK="
        want["servers"][0]["mtu"] = 1400
        lines = state.diff("wireguard", norm("wireguard"), want)
        self.assertIn("peers: example-peer-a: psk: (secret differs)", lines)
        self.assertIn("servers: ExampleWG: mtu: 1420 -> 1400", lines)
        self.assertNotIn("NOT-REAL", "\n".join(lines))
        self.assertNotIn("OTHER-FAKE", "\n".join(lines))
        self.assertEqual(state.diff("monit", norm("monit"), example("monit")), [])

    def test_diff_ignores_unlink_lists_and_list_order(self):
        want = example("wireguard")
        want["servers"][0]["unlink_peers"] = ["example-peer-gone"]
        want["peers"][1]["unlink_servers"] = ["ExampleWG-gone"]
        for item in want["peers"] + want["servers"]:
            item["allowed_ips"].reverse()
            item.get("peers", item.get("servers")).reverse()
        self.assertGreater(len(want["servers"][0]["peers"]), 1)
        self.assertEqual(state.diff("wireguard", norm("wireguard"), want), [])
        want = example("aliases")
        want["aliases"][0]["content"].reverse()
        self.assertEqual(state.diff("aliases", norm("aliases"), want), [])
        want["aliases"][0]["content"].append("198.51.100.0/25")
        self.assertEqual(len(state.diff("aliases", norm("aliases"), want)), 1)

    def test_diff_names_changed_scripts_and_url_lists_without_values(self):
        want = example("monit")
        want["services"][1]["start"] = "/bin/sh -c 'curl -H \"X-Api: FAKE-TOKEN-456\" https://example.com'"
        lines = state.diff("monit", norm("monit"), want)
        self.assertEqual(lines, ["services: example_disk_check: start: (changed; value not shown)"])
        want = example("monit")
        want["services"][1]["match"] = "example-daemon --token FAKE-TOKEN-654"
        lines = state.diff("monit", norm("monit"), want)
        self.assertEqual(lines, ["services: example_disk_check: match: (changed; value not shown)"])
        want = example("monit")
        want["tests"][0]["condition"] = 'failed port 443 protocol https request "/x?token=FAKE-TOKEN-321"'
        lines = state.diff("monit", norm("monit"), want)
        self.assertEqual(lines, [f"tests: {want['tests'][0]['name']}: condition: (changed; value not shown)"])
        live = example("aliases")
        live["aliases"][0].update(type="url", content=["https://feed.example.com/a.txt"])
        want = json.loads(json.dumps(live))
        want["aliases"][0]["content"] = ["https://feed.example.com/b.txt?FAKE-TOKEN-789"]
        self.assertNotIn("FAKE-TOKEN", "\n".join(state.diff("aliases", live, want)))

    def test_a_redirect_is_never_followed(self):
        hits = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append((self.server.server_port, self.headers.get("Authorization")))
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{other.server_port}/x")
                self.end_headers()

            def log_message(self, *a):
                pass

        first, other = (http.server.HTTPServer(("127.0.0.1", 0), Handler) for _ in range(2))
        for srv in (first, other):
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
        req = state.urllib.request.Request(f"http://127.0.0.1:{first.server_port}/api", headers={"Authorization": "x"})
        with self.assertRaises(urllib.error.HTTPError) as e:
            state.opener(None).open(req, timeout=5)
        self.assertEqual(e.exception.code, 302)
        self.assertEqual([p for p, _ in hits], [first.server_port])


@unittest.skipUnless(shutil.which("sops") and shutil.which("age-keygen"), "sops and age-keygen are needed")
class Blobs(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        key = self.tmp / "key.txt"
        subprocess.run(["age-keygen", "-o", str(key)], capture_output=True, check=True)
        self.pub = re.search(r"age1\w+", key.read_text()).group(0)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("OPNSENSE_")}
        self.env["SOPS_AGE_KEY_FILE"] = str(key)

    def seal(self, area, doc):
        out = subprocess.run(["sops", "-e", "--age", self.pub, "--input-type", "binary", "--output-type", "yaml",
                              "/dev/stdin"], input=json.dumps(doc, indent=2).encode(), capture_output=True, check=True)
        (self.tmp / f"{area}.sops.yaml").write_bytes(out.stdout)

    def feed(self, area, redirect="3>&1 >/dev/null"):
        env = {**self.env, "OPNSENSE_STATE_DIR": str(self.tmp), "OPNSENSE_STATE_RECIPIENT": self.pub}
        return subprocess.run(["/bin/sh", "-c", f'"$0" "$1" feed {area} {redirect}', sys.executable, str(TOOL)],
                              capture_output=True, text=True, env=env)

    def test_feed_round_trips_every_example(self):
        for area in state.AREAS:
            with self.subTest(area):
                self.seal(area, example(area))
                out = self.feed(area)
                self.assertEqual(out.returncode, 0, out.stderr)
                fed = json.loads(out.stdout)
                self.assertEqual(fed["desired"], example(area))
                self.assertEqual(fed["plan"]["problems"], ["set OPNSENSE_API_KEY_FILE to the API key file OPNsense "
                                                           "gave you"], "a failed plan is a problem, not a crash")

    def test_the_plan_checks_the_state_feed_returns(self):
        """One decrypt per run: replacing the blob while the plan reads the router changes nothing fed."""
        self.seal("wireguard", example("wireguard"))
        script = ("import sys, state\n"
                  "real, calls = state.decrypt, []\n"
                  "state.decrypt = lambda p: calls.append(p) or real(p)\n"
                  "def plan(area, want):\n"
                  "    open(sys.argv[1], 'w').write('x')\n"
                  "    return {'changes': [], 'problems': [], 'servers': [], 'deferred': {}, 'saw': want}\n"
                  "state.plan = plan\n"
                  "state.main(['feed', 'wireguard'])\n"
                  "print('decrypts', len(calls), file=sys.stderr)\n")
        env = {**self.env, "OPNSENSE_STATE_DIR": str(self.tmp), "OPNSENSE_STATE_RECIPIENT": self.pub,
               "PYTHONPATH": str(OPN / "tools")}
        out = subprocess.run(["/bin/sh", "-c", '"$0" -c "$1" "$2" 3>&1 >/dev/null', sys.executable, script,
                              str(self.tmp / "wireguard.sops.yaml")], capture_output=True, text=True, env=env)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("decrypts 1", out.stderr)
        fed = json.loads(out.stdout)
        self.assertEqual(fed["desired"], example("wireguard"))
        self.assertEqual(fed["plan"]["saw"], fed["desired"])

    def test_feed_never_prints_to_a_terminal_or_a_file(self):
        self.seal("wireguard", example("wireguard"))
        tty, other = os.openpty()
        self.addCleanup(os.close, tty)
        self.addCleanup(os.close, other)
        for redirect in ("", f"3>{os.ttyname(other)}", f"3>{self.tmp}/leak.json"):
            with self.subTest(redirect):
                out = self.feed("wireguard", redirect)
                self.assertNotEqual(out.returncode, 0)
                self.assertNotIn("NOT-REAL", out.stdout + out.stderr)
        self.assertEqual((self.tmp / "leak.json").read_text(), "")
        self.assertIn("{export,diff}", subprocess.run([sys.executable, str(TOOL), "-h"], capture_output=True,
                                                      text=True).stdout)

    def test_inline_scripts_survive_byte_for_byte(self):
        script = ("/bin/sh -c 'n=$(pgrep -c example-daemon | awk \"{print \\$1}\"); [ \"${n:-0}\" -gt 0 ] || exit 1"
                  "\n# it's | fine'\t\\n")
        doc = example("monit")
        doc["services"][1]["path"] = doc["services"][1]["start"] = script
        self.seal("monit", doc)
        out = json.loads(self.feed("monit").stdout)["desired"]
        self.assertEqual(out["services"][1]["path"].encode(), script.encode())
        self.assertEqual(out["services"][1]["start"], script)

    def test_a_blob_another_key_can_open_is_refused(self):
        self.seal("aliases", example("aliases"))
        blob = self.tmp / "aliases.sops.yaml"
        good = blob.read_text()
        self.assertTrue(state.sealed_for(good, self.pub))
        self.assertFalse(state.sealed_for(good, "age1other"))
        two = good.replace("    age:\n", "    age:\n        - recipient: age1extra\n          enc: x\n", 1)
        enc_first = good.replace("    age:\n", "    age:\n        - enc: x\n          recipient: age1extra\n", 1)
        flow = good.replace("    age:\n", "    age:\n        - {enc: x, recipient: age1extra}\n", 1)
        pgp = good.replace("    age:\n", "    pgp:\n        - fp: ABCDEF\n    age:\n", 1)
        vault = good.replace("    age:\n", "    hc_vault:\n        - vault_address: https://vault.example.com\n    age:\n", 1)
        for text in (two, enc_first, flow, pgp, vault, "sops: [x]\n", "not: sops\n", "{"):
            self.assertFalse(state.sealed_for(text, self.pub), text[-300:])
        for text in (two, enc_first, pgp):
            self.assertFalse(state.sealed_for(text, self.pub))
            blob.write_text(text)
            fed = json.loads(self.feed("aliases").stdout)
            self.assertIsNone(fed["desired"])
            self.assertIn("not encrypted to exactly", fed["plan"]["problems"][0])

    def test_a_tampered_or_invalid_blob_fails_closed(self):
        self.seal("aliases", example("aliases"))
        blob = self.tmp / "aliases.sops.yaml"
        blob.write_text(blob.read_text().replace("data: ENC[", "data: ENC[x", 1))
        out = self.feed("aliases")
        problem = f"{self.tmp}/aliases.sops.yaml: sops could not decrypt it"
        self.assertEqual(json.loads(out.stdout), {"desired": None, "plan": {
            "changes": [], "problems": [problem], "servers": [], "deferred": {}}})
        self.assertNotIn("EXAMPLE_", out.stdout + out.stderr)
        bad = example("aliases")
        bad["aliases"][0]["name"] = "crowdsec_example"
        self.seal("aliases", bad)
        fed = json.loads(self.feed("aliases").stdout)
        self.assertIsNone(fed["desired"])
        self.assertIn("built in or owned by a plugin", fed["plan"]["problems"][0])

    def test_export_encrypts_to_exactly_the_admin_key_and_leaves_no_plaintext(self):
        target = self.tmp / "out" / "wireguard.sops.yaml"
        state.encrypt(target, json.dumps(example("wireguard")))
        blob = target.read_text()
        self.assertIn("ENC[", blob)
        self.assertEqual(re.findall(r"recipient: (age1\w+)", blob), [state.admin_recipient()])
        self.assertTrue(state.admin_recipient().startswith("age1wk8x"))
        self.assertNotIn("NOT-REAL", blob)
        self.assertEqual(sorted(p.name for p in target.parent.iterdir()), ["wireguard.sops.yaml"])
        with mock.patch.object(state, "admin_recipient", lambda: "age1other"):
            self.assertNotEqual(quiet(state.encrypt, target, "{}")[0], 0)
        self.assertEqual(target.read_text(), blob, "a wrongly encrypted blob is rolled back")

    def test_edit_state_checks_the_blob_before_and_after(self):
        here = self.tmp / "opnsense"
        (here / "state").mkdir(parents=True)
        self.tmp, saved = here / "state", self.tmp
        self.seal("aliases", example("aliases"))
        self.tmp = saved
        blob = here / "state/aliases.sops.yaml"
        good = blob.read_text()
        with mock.patch.object(state, "HERE", here), mock.patch.object(state, "admin_recipient", lambda: self.pub):
            self.assertEqual(quiet(state.main, ["sealed", "aliases"])[0], 0)
            blob.write_text(good.replace("    age:\n", "    age:\n        - enc: x\n          recipient: age1extra\n", 1))
            self.assertIn("not encrypted to exactly", quiet(state.main, ["sealed", "aliases"])[2])
            blob.write_text(good)
            with mock.patch("sys.stdin", io.StringIO("not json")):
                self.assertIn("not JSON", quiet(state.main, ["reseal", "aliases"])[2])
            bad = example("aliases")
            bad["aliases"][0].pop("type")
            for text in ("{}", "[]", json.dumps(example("monit")), json.dumps(bad)):
                with self.subTest(text[:40]), mock.patch("sys.stdin", io.StringIO(text)):
                    self.assertNotEqual(quiet(state.main, ["reseal", "aliases"])[0], 0)
            self.assertEqual(blob.read_text(), good)
            with mock.patch("sys.stdin", io.StringIO(json.dumps(example("aliases")))), \
                    mock.patch.object(state, "encrypt") as enc:
                self.assertEqual(quiet(state.main, ["reseal", "aliases"])[0], 0)
            enc.assert_called_once_with(here / "state/aliases.sops.yaml", json.dumps(example("aliases")))

    def test_export_goes_only_into_opnsense_state(self):
        here = self.tmp / "opnsense"
        (here / "elsewhere").mkdir(parents=True)
        (here / "state").symlink_to(here / "elsewhere")
        with mock.patch.object(state, "HERE", here):
            self.assertIn("plain files", quiet(state.export_target, "aliases")[2])
        (here / "state").unlink()
        (here / "state").mkdir()
        with mock.patch.object(state, "HERE", here):
            self.assertEqual(state.export_target("aliases"), here / "state/aliases.sops.yaml")

    def test_an_empty_router_does_not_wipe_the_state(self):
        here = self.tmp / "opnsense"
        (here / "state").mkdir(parents=True)
        self.tmp, saved = here / "state", self.tmp
        self.seal("aliases", example("aliases"))
        self.tmp = saved
        empty = {"area": "aliases", "aliases": []}
        with mock.patch.dict(os.environ, self.env), mock.patch.object(state, "HERE", here), \
                mock.patch.object(state, "admin_recipient", lambda: self.pub), \
                mock.patch.object(state, "export", lambda *a: empty), mock.patch.object(state, "encrypt") as enc:
            self.assertIn("--allow-empty", quiet(state.main, ["export", "aliases"])[2])
            enc.assert_not_called()
            quiet(state.main, ["export", "aliases", "--allow-empty"])
            enc.assert_called_once()


class Encrypt(unittest.TestCase):
    def test_a_failed_encryption_keeps_the_old_state(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        target = tmp / "aliases.sops.yaml"
        target.write_text("old")
        failed = subprocess.CompletedProcess([], 1, b"partial", b"")
        with mock.patch.object(state.subprocess, "run", return_value=failed):
            code, out, err = quiet(state.encrypt, target, '{"area": "aliases", "aliases": []}')
        self.assertNotEqual(code, 0)
        self.assertIn("could not encrypt", err)
        self.assertEqual(target.read_text(), "old")
        self.assertEqual(sorted(p.name for p in tmp.iterdir()), ["aliases.sops.yaml"])


class Invariants(unittest.TestCase):
    def test_edit_state_takes_only_the_canonical_path(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        here = tmp / "opnsense"
        (here / "tools").mkdir(parents=True)
        (here / "state/sub").mkdir(parents=True)
        shutil.copy(OPN / "tools/edit-state", here / "tools/edit-state")
        for f in ("state/wireguard.sops.yaml", "state/sub/wireguard.sops.yaml", "state/Wireguard.sops.yaml"):
            (here / f).write_text("x")
        (here / "state/aliases.sops.yaml").symlink_to(here / "state/wireguard.sops.yaml")
        for cwd, args in ((here, ["state/sub/wireguard.sops.yaml"]), (here, ["./state/wireguard.sops.yaml"]),
                          (here, ["state/sub/../wireguard.sops.yaml"]), (here, [str(here / "state/wireguard.sops.yaml")]),
                          (here, ["state/Wireguard.sops.yaml"]), (here, ["state/aliases.sops.yaml"]),
                          (here, ["state/wireguard.sops.yaml", "state/wireguard.sops.yaml"]),
                          (tmp, ["opnsense/state/wireguard.sops.yaml"]), (here / "state", ["sub/wireguard.sops.yaml"])):
            with self.subTest(f"{cwd.name}: {args}"):
                out = subprocess.run(["bash", str(here / "tools/edit-state"), *args], cwd=cwd, capture_output=True,
                                     text=True)
                self.assertEqual(out.returncode, 2, out.stderr)
        out = subprocess.run(["bash", str(here / "tools/edit-state"), "state/wireguard.sops.yaml"], cwd=here,
                             capture_output=True, text=True)
        self.assertIn("needs opnsense/.venv", out.stderr, "the canonical path gets past the path check")

    def test_area_files_match_the_tool(self):
        self.assertEqual({p.stem for p in (OPN / "tasks/areas").glob("*.yml")}, set(state.AREAS))
        self.assertEqual({p.stem for p in (OPN / "examples").glob("*.json")}, set(state.AREAS))

    def test_only_allowlisted_modules_and_nothing_deletes(self):
        for f in PLAYBOOK_FILES:
            text = f.read_text()
            with self.subTest(f.name):
                self.assertLessEqual(set(re.findall(r"oxlorg\.opnsense\.(\w+)", text)), ALLOWED_MODULES)
                for banned in ("purge", "absent", "api_key:", "api_secret:", "ssl_verify: false", "check_mode: false",
                               "webgui", "lockout", "interface_", "ansible.builtin.raw", "ansible.builtin.uri"):
                    self.assertNotIn(banned, text)

    def test_apply_needs_an_area_and_a_wireguard_confirmation(self):
        text = (OPN / "apply.yml").read_text()
        self.assertIn("opnsense_area in opnsense_areas", text)
        self.assertIn("opnsense_area not in ['wireguard', 'monit', 'dnsmasq', 'nat'] or opnsense_wireguard_confirmed",
                      text)
        self.assertIn("opnsense_area != 'rules' or opnsense_firewall_confirmed", text)

    @unittest.skipIf(yaml is None, "needs PyYAML")
    def test_playbook_structure(self):
        inv = yaml.safe_load((OPN / "inventory.yml").read_text())
        self.assertEqual(inv["all"]["vars"]["opnsense_areas"], list(state.AREAS))
        self.assertIs(inv["all"]["hosts"]["localhost"]["ansible_pipelining"], True)
        for play in yaml.safe_load((OPN / "check.yml").read_text()):
            self.assertIs(play["check_mode"], True)
        for name in ("check.yml", "apply.yml"):
            for play in yaml.safe_load((OPN / name).read_text()):
                self.assertIs(play["module_defaults"]["group/oxlorg.opnsense.all"]["ssl_verify"], True)
        text = "".join(f.read_text() for f in PLAYBOOK_FILES)
        self.assertEqual(len(re.findall(r"opnsense_tool\b", text)), 2, "one state.py run (feed) reads the state")
        self.assertEqual(re.findall(r"opnsense_tool ~ ' (\w+)", text), ["feed"])
        for f in sorted((OPN / "tasks").glob("**/*.yml")):
            tasks = yaml.safe_load(f.read_text())
            for task, after in zip(tasks, tasks[1:] + [{}]):
                if any(k.startswith("oxlorg.opnsense.") for k in task):
                    self.assertIs(task.get("failed_when"), False, "Ansible prints a failed task's message despite no_log")
                    self.assertIn("ansible.builtin.assert", after, f"{task['name']}: its failure must stop the run")
                    if "oxlorg.opnsense.raw" in task and task["oxlorg.opnsense.raw"]["command"] != "get":
                        key, other = ("result", "status") if f.stem == "wireguard" else ("status", "result")
                        self.assertIn(f"response.{key} ", after["ansible.builtin.assert"]["that"])
                        self.assertNotIn(f"response.{other}", after["ansible.builtin.assert"]["that"])
            for task in tasks:
                with self.subTest(f"{f.name}: {task.get('name')}"):
                    self.assertTrue(task.get("name"))
                    module = next(k for k in task if "." in k)
                    self.assertTrue(module.startswith(("ansible.builtin.", "oxlorg.opnsense.")))
                    if module.startswith("oxlorg.opnsense.") or re.search(r"opnsense_(desired|read)", json.dumps(task)):
                        self.assertIs(task.get("no_log"), True)
                    if module.startswith("oxlorg.opnsense.") and "loop" in task:
                        self.assertEqual(task["loop_control"]["break_when"],
                                         f"{task['register']}.failed_when_suppressed_exception is defined",
                                         "a failed write must stop the loop before the next item is written")
                    if module == "oxlorg.opnsense.raw" and task[module]["command"] == "get":
                        self.assertEqual((f.stem, task[module]["action"]), ("rules", "get"))
                        self.assertIn("not opnsense_dry_run", task["when"])
                    elif module == "oxlorg.opnsense.raw":
                        self.assertEqual((task[module]["command"], task[module]["action"]),
                                         ("apply" if f.stem in ("nat", "rules") else "reconfigure", "post"))
                        self.assertIn("not opnsense_dry_run", task["when"])
                    elif module.startswith("oxlorg.opnsense."):
                        self.assertIs(task[module].get("reload"), False)
                        self.assertIn("not opnsense_reload_only", task.get("when", ""))

    def test_nothing_in_opnsense_is_a_gate_file(self):
        files = subprocess.run(["git", "ls-files", "--cached", "--others", "--exclude-standard", "opnsense"], cwd=ROOT,
                               capture_output=True, text=True, check=True).stdout.split()
        self.assertTrue(files)
        self.assertEqual([f for f in files if gate.is_gate_file(f)], [])
        self.assertEqual([f for f in files if f.startswith("opnsense/state/") and not f.endswith(".sops.yaml")], [])

    def test_gitignore_keeps_collections_and_plaintext_out(self):
        def ignored(path):
            return subprocess.run(["git", "check-ignore", "-q", path], cwd=ROOT).returncode == 0
        self.assertTrue(ignored("opnsense/collections/ansible_collections/oxlorg/opnsense/plugins/module_utils/a.py"))
        self.assertTrue(ignored("opnsense/state/aliases.json"))
        self.assertFalse(ignored("opnsense/state/aliases.sops.yaml"))

    def test_example_data_is_documentation_only(self):
        docs = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
        text = json.dumps(FIXTURE) + "".join(p.read_text() for p in (OPN / "examples").glob("*.json"))
        addrs = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d+)?\b|\b[0-9a-f]{1,4}:[0-9a-f:]*::?[0-9a-f]*\b", text)
        self.assertTrue(addrs)
        for a in addrs:
            net = ipaddress.ip_network(a, strict=False)
            self.assertTrue(any(net.subnet_of(d) for d in docs if d.version == net.version), a)
        for host in re.findall(r"\b[\w-]+\.(?:[\w-]+\.)*(?:com|lan|net|org)\b", text):
            self.assertRegex(host, r"(^|\.)example\.(com|lan)$")


if __name__ == "__main__":
    unittest.main()

"""The private CA's wiring (docs/pki.md): the step-ca config and intermediate template the pki role
renders, its unit, and the inventory entry that hands the YubiKey to CT 123. Run from the repo root:
python3 -m unittest discover tests"""
import ipaddress
import json
import re
import sys
import unittest
from pathlib import Path

try:
    import yaml
    from jinja2 import Environment
except ImportError:  # ci always has both
    yaml = None

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "policy"))
import gate  # noqa: E402

ROLE = ROOT / "ansible/roles/pki"
HOST = ROOT / "ansible/roles/proxmox_host"


def render(path, **vars):
    env = Environment()  # the two Ansible filters the templates use
    env.filters["to_json"] = json.dumps
    env.filters["regex_replace"] = lambda s, pattern, repl: re.sub(pattern, repl, s)
    return env.from_string(path.read_text()).render(**vars)


@unittest.skipIf(yaml is None, "needs PyYAML and Jinja2")
class CaConfig(unittest.TestCase):
    def setUp(self):
        self.defaults = yaml.safe_load((ROLE / "defaults/main.yml").read_text())
        hosts = yaml.safe_load((ROOT / "ansible/inventory.yml").read_text())["all"]["children"]["containers"]["hosts"]
        self.ip = ip = re.search(r"ip=([0-9.]+)/", hosts["pki"]["pct"]["net0"]).group(1)
        # pki_dns_names as Ansible renders it, with the real address
        self.vars = {**self.defaults, "pki_ip": ip, "pki_dns_names": [ip if n == "{{ pki_ip }}" else n for n in self.defaults["pki_dns_names"]]}
        self.ca = json.loads(render(ROLE / "templates/ca.json.j2", **self.vars))
        self.intermediate = json.loads(render(ROLE / "templates/intermediate.tpl.j2", **self.vars).replace(
            "{{ toJson .Subject }}", '"subject"'))  # step fills this in at signing
        self.unit = (ROLE / "files/step-ca.service").read_text()

    def test_only_an_acme_provisioner_and_no_root_key(self):
        self.assertEqual([(p["type"], p["name"]) for p in self.ca["authority"]["provisioners"]], [("ACME", "acme")])
        self.assertNotIn("root_ca_key", json.dumps(self.ca))  # the root key is on the YubiKey

    def test_intermediate_key_is_on_the_yubikey_not_in_the_root_slot(self):
        slot = str(self.defaults["pki_intermediate_slot"])
        self.assertEqual(self.ca["key"], "yubikey:slot-id=" + slot)
        self.assertNotEqual(slot, "9c")  # the root's slot
        self.assertEqual(self.ca["kms"], {"type": "yubikey", "uri": "yubikey:pin-source=" + self.defaults["pki_yubikey_pin_file"]})
        self.assertNotIn("password", self.unit)  # no key file to decrypt

    def test_mtls_identities_are_fenced_from_acme_and_from_each_other(self):
        zone, servers = self.defaults["pki_client_domain"], self.defaults["pki_server_domain"]
        self.assertNotEqual(zone, servers)
        # Inside the name constraints, or step-ca's leaf would not verify.
        for z in (zone, servers):
            self.assertTrue(any(z.endswith("." + d) for d in self.defaults["pki_permitted_domains"]), z)
        key = {"kty": "EC", "crv": "P-256", "x": "x", "y": "y", "kid": "k", "use": "sig", "alg": "ES256"}
        clients = [{"name": "hermes", "names": ["hermes." + zone], "key": key},
                   {"name": "alertmanager", "names": ["alertmanager." + zone], "key": key}]
        gateway = {"name": "gateway", "names": ["gateway." + servers], "key": key}
        ca = json.loads(render(ROLE / "templates/ca.json.j2", **{
            **self.vars, "pki_client_provisioners": clients, "pki_server_provisioners": [gateway]}))
        acme, *jwks = ca["authority"]["provisioners"]
        # A LAN host that takes over an address and passes HTTP-01 must not get an mTLS name, nor
        # the CA's own: an impostor CA could spend a client's one-time token on its own key.
        self.assertEqual(acme["options"]["x509"], {"templateFile": "/etc/step-ca/templates/acme.tpl"})
        self.assertEqual(acme["challenges"], ["http-01"])  # dns-01 would allow wildcards
        acme_tpl = render(ROLE / "templates/acme.tpl.j2", **self.vars)
        for z in (zone, servers):
            self.assertIn(f'(eq $name "{z}") (hasSuffix ".{z}" $name) }}}}{{{{ fail', acme_tpl)
        for own in self.ca["dnsNames"]:
            self.assertIn(f'eq $name "{own}" }}}}{{{{ fail', acme_tpl)
        self.assertIn('"extKeyUsage": ["serverAuth"]', acme_tpl)  # never a client certificate
        for z in (zone, servers):
            self.assertIn("*." + z, ca["authority"]["policy"]["x509"]["allow"]["dns"])  # one label deep
        self.assertEqual(len(jwks), 3)
        for p in (acme, *jwks):
            self.assertNotIn("policy", p)  # step-ca ignores these on a provisioner; templates are the fence
            self.assertFalse({"allow", "deny"} & set(p["options"]["x509"]))
        for jwk, client in zip(jwks, clients + [gateway]):
            self.assertEqual((jwk["type"], jwk["name"]), ("JWK", client["name"]))
            usage = ["serverAuth", "clientAuth"] if client is gateway else ["clientAuth"]
            self.assertEqual(jwk["options"]["x509"], {  # its own names only, whatever it asks for
                "templateFile": "/etc/step-ca/templates/identity.tpl",
                "templateData": {"names": client["names"], "usage": usage}})
            self.assertNotIn("encryptedKey", jwk)  # step-ca would publish it at /provisioners

    def test_policy_and_name_constraints_permit_the_same_names(self):
        domains, ranges = self.defaults["pki_permitted_domains"], self.defaults["pki_permitted_ip_ranges"]
        allow = self.ca["authority"]["policy"]["x509"]["allow"]
        self.assertEqual(domains, ["home.arpa", "lan.ahlooii.com"])
        mtls = ["*." + self.defaults["pki_client_domain"], "*." + self.defaults["pki_server_domain"]]
        self.assertEqual(sorted(allow["dns"]), sorted(domains + ["*." + d for d in domains] + mtls))
        self.assertEqual(allow["ip"], ranges)
        constraints = self.intermediate["nameConstraints"]
        self.assertTrue(constraints["critical"])
        self.assertEqual((constraints["permittedDNSDomains"], constraints["permittedIPRanges"]), (domains, ranges))

    def test_the_cas_own_names_are_permitted(self):
        # step-ca will not start otherwise ("is not permitted by any constraint").
        nets = [ipaddress.ip_network(r) for r in self.defaults["pki_permitted_ip_ranges"]]
        for name in self.ca["dnsNames"]:
            try:
                self.assertTrue(any(ipaddress.ip_address(name) in n for n in nets), name)
            except ValueError:
                self.assertTrue(any(name == d or name.endswith("." + d) for d in self.defaults["pki_permitted_domains"]), name)

    def test_unit_waits_for_every_file_ca_json_needs(self):
        needed = {self.ca["root"], self.ca["crt"], self.defaults["pki_yubikey_pin_file"]}
        conditions = set(re.findall(r"^ConditionFileNotEmpty=(\S+)$", self.unit, re.M))
        self.assertEqual(conditions, needed)

    def test_unit_will_not_spend_pin_tries(self):
        # Unreadable PIN file: the YubiKey KMS falls back to the factory PIN.
        self.assertIn("ExecStartPre=/usr/bin/test -r " + self.defaults["pki_yubikey_pin_file"], self.unit)
        self.assertIn("Environment=XDG_DATA_HOME=/tmp\n", self.unit)  # ykman exits 1 where it cannot write
        check = re.search(r"^ExecStartPre=/bin/sh -c '(.*)'$", self.unit, re.M).group(1)
        pattern = re.search(r'grep -Eq "(.*)"', check).group(1).replace("\\\\", "\\")  # systemd unescapes \\
        full, spent = "PIN tries remaining:      3/3", "PIN tries remaining:      2/3"
        self.assertRegex(full, pattern)
        self.assertNotRegex(spent, pattern)
        self.assertIn("ExecStart=/usr/local/bin/step-ca ", self.unit)  # the cgo build, not a .deb

    def test_packages_are_sha256_pinned(self):
        for deb in self.defaults["pki_debs"]:
            self.assertRegex(deb["sha256"], r"^[0-9a-f]{64}$", deb["name"])


@unittest.skipIf(yaml is None, "needs PyYAML and Jinja2")
class YubiKeyHandOver(unittest.TestCase):
    def setUp(self):
        self.inventory = yaml.safe_load((ROOT / "ansible/inventory.yml").read_text())["all"]["children"]
        self.pki = self.inventory["containers"]["hosts"]["pki"]

    def test_container_is_unprivileged_laptop_only_and_reached_over_pct(self):
        self.assertEqual(self.pki["pct"]["unprivileged"], "1")
        self.assertEqual(self.pki["container_connection"], "pct")
        self.assertIn("pki", self.inventory["skip_inside"]["hosts"])  # no sshd, no base role
        self.assertIn("pki", gate.LAPTOP_TAGS)
        limit = yaml.safe_load((ROOT / "ansible/roles/semaphore/defaults/main.yml").read_text())["semaphore_apply_limit"]
        self.assertIn("!pki", limit.split(":"))

    def test_vmid_dataset_and_address_are_unique(self):
        hosts = self.inventory["containers"]["hosts"]
        ips = [re.search(r"ip=([0-9.]+)/", h["pct"]["net0"]).group(1) for h in hosts.values()]
        macs = [re.search(r"hwaddr=([0-9A-F:]+)", h["pct"]["net0"]).group(1) for h in hosts.values()]
        for values in (ips, macs, [h["vmid"] for h in hosts.values()], [h["dataset"] for h in hosts.values()]):
            self.assertEqual(len(values), len(set(values)))

    def test_udev_rule_hands_over_only_the_yubikey_and_is_off_by_default(self):
        self.assertEqual(yaml.safe_load((HOST / "defaults/main.yml").read_text())["proxmox_host_ca_yubikey_product"], "")
        rule = render(HOST / "templates/70-yubikey-ca.rules.j2",
                      proxmox_host_ca_yubikey_product="0406", proxmox_host_ca_yubikey_container_root=100000)
        lines = [line for line in rule.splitlines() if line and not line.startswith("#")]
        self.assertEqual(len(lines), 1)
        for part in ('ATTR{idVendor}=="1050"', 'ATTR{idProduct}=="0406"', 'OWNER="100000"', 'MODE="0660"'):
            self.assertIn(part, lines[0])
        # Committed, or the next --tags host run takes the key away from the CA.
        host = yaml.safe_load((ROOT / "ansible/host_vars/proxmox/main.yml").read_text())
        self.assertEqual(host["proxmox_host_ca_yubikey_product"], "0406")

    def test_host_pki_runs_only_the_cas_host_tasks(self):
        imports = yaml.safe_load((HOST / "tasks/main.yml").read_text())
        tagged = [t["ansible.builtin.import_tasks"] for t in imports if "host_pki" in str(t.get("tags", ""))]
        self.assertEqual(tagged, ["pki.yml"])
        text = (HOST / "tasks/pki.yml").read_text()
        paths = set(re.findall(r"/etc/[\w./-]+", text))
        self.assertEqual(paths, {"/etc/udev/rules.d/70-yubikey-ca.rules", "/etc/pve/firewall/123.fw"})
        self.assertNotIn("tags:", text)

    def test_firewall_opens_only_the_ca_port(self):
        text = (HOST / "files/123.fw").read_text()
        for line in ("enable: 1", "policy_in: DROP", "policy_out: DROP", "ipfilter: 1", "macfilter: 1"):
            self.assertIn(line, text.splitlines())
        net0 = self.pki["pct"]["net0"]
        self.assertIn("firewall=1", net0.split(","))
        ip = re.search(r"ip=([0-9.]+)/", net0).group(1)
        self.assertEqual(text.split("[IPSET ipfilter-net0]")[1].split("[RULES]")[0].split(), [ip])
        rules = [r.removesuffix(" -log nolog") for r in text.split("[RULES]")[1].split("\n") if r.strip()]
        self.assertEqual(rules, [
            "IN ACCEPT -source 192.168.9.0/24 -p tcp -dport 9000",
            "OUT ACCEPT -dest 192.168.9.151 -p udp -dport 53",
            "OUT ACCEPT -dest 192.168.9.151 -p tcp -dport 53",
            "OUT ACCEPT -dest 192.168.9.0/24 -p tcp -dport 80",
            "OUT DROP -dest 10.0.0.0/8,100.64.0.0/10,172.16.0.0/12,192.168.0.0/16",
            "OUT ACCEPT -p tcp -dport 80,443",
        ])


@unittest.skipIf(yaml is None, "needs PyYAML and Jinja2")
class Monitoring(unittest.TestCase):
    def setUp(self):
        self.hosts = yaml.safe_load((ROOT / "ansible/inventory.yml").read_text())["all"]["children"]["containers"]["hosts"]

    def test_the_guest_alerts_cover_every_container_but_diag(self):
        rules = (ROOT / "stacks/monitoring-server/alerts.yml").read_text()
        want = sorted(str(h["vmid"]) for name, h in self.hosts.items() if name != "diag")
        lists = [sorted(ids.split("|")) for ids in re.findall(r'pve_up\{id=~"lxc/\(([0-9|]+)\)"\}', rules)]
        self.assertEqual(lists, [want, want])
        self.assertIn(f"}}) < {len(want)}\n", rules)

    def test_no_telemetry_or_backup_is_expected_from_ct_123(self):
        """Nothing in it sends any, so expecting it would alert for good."""
        tasks = yaml.safe_load((HOST / "tasks/monitoring.yml").read_text())
        content = next(t for t in tasks if t["name"] == "Expected machines and backups")["ansible.builtin.copy"]["content"]
        # Ansible turns a filter's generator into a list, plain Jinja does not.
        out = Environment().from_string(content.replace(") %}", ") | list %}")).render(groups={"containers": list(self.hosts)}, hostvars=self.hosts)
        self.assertIn('host="monitoring"', out)
        self.assertNotIn('"pki"', out)
        self.assertNotIn('"123"', out)

    def test_the_probe_trusts_the_root_the_identities_use(self):
        self.assertEqual((ROOT / "stacks/monitoring-server/pki-root.crt").read_text(),
                         (ROOT / "ansible/roles/pki_identity/files/root_ca.crt").read_text())


if __name__ == "__main__":
    unittest.main()

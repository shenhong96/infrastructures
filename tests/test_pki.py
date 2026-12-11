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
        ip = re.search(r"ip=([0-9.]+)/", hosts["pki"]["pct"]["net0"]).group(1)
        # pki_dns_names as Ansible renders it, with the real address
        self.vars = {**self.defaults, "pki_dns_names": [ip if n == "{{ pki_ip }}" else n for n in self.defaults["pki_dns_names"]]}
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

    def test_client_identities_are_fenced_from_acme_and_from_each_other(self):
        zone = self.defaults["pki_client_domain"]
        # Inside the name constraints, or step-ca's leaf would not verify.
        self.assertTrue(any(zone.endswith("." + d) for d in self.defaults["pki_permitted_domains"]), zone)
        key = {"kty": "EC", "crv": "P-256", "x": "x", "y": "y", "kid": "k", "use": "sig", "alg": "ES256"}
        clients = [{"name": "hermes", "names": ["hermes." + zone], "key": key},
                   {"name": "alertmanager", "names": ["alertmanager." + zone], "key": key}]
        ca = json.loads(render(ROLE / "templates/ca.json.j2", **{**self.vars, "pki_client_provisioners": clients}))
        acme, *jwks = ca["authority"]["provisioners"]
        # A LAN host that passes HTTP-01 must not get a client name.
        self.assertEqual(acme["policy"]["x509"]["deny"]["dns"], [zone, "*." + zone])
        self.assertIn("*." + zone, ca["authority"]["policy"]["x509"]["allow"]["dns"])  # one label deep
        for jwk, client in zip(jwks, clients):
            self.assertEqual((jwk["type"], jwk["name"]), ("JWK", client["name"]))
            self.assertEqual(jwk["policy"]["x509"]["allow"], {"dns": client["names"]})  # its own names only
            self.assertNotIn("encryptedKey", jwk)  # step-ca would publish it at /provisioners

    def test_policy_and_name_constraints_permit_the_same_names(self):
        domains, ranges = self.defaults["pki_permitted_domains"], self.defaults["pki_permitted_ip_ranges"]
        allow = self.ca["authority"]["policy"]["x509"]["allow"]
        client = ["*." + self.defaults["pki_client_domain"]]
        self.assertEqual(sorted(allow["dns"]), sorted(domains + ["*." + d for d in domains] + client))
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

    def test_vmid_dataset_and_address_are_unique(self):
        hosts = self.inventory["containers"]["hosts"]
        ips = [re.search(r"ip=([0-9.]+)/", h["pct"]["net0"]).group(1) for h in hosts.values()]
        macs = [re.search(r"hwaddr=([0-9A-F:]+)", h["pct"]["net0"]).group(1) for h in hosts.values()]
        for values in (ips, macs, [h["vmid"] for h in hosts.values()], [h["dataset"] for h in hosts.values()]):
            self.assertEqual(len(values), len(set(values)))

    def test_udev_rule_hands_over_only_the_yubikey_and_is_off_by_default(self):
        self.assertEqual(yaml.safe_load((HOST / "defaults/main.yml").read_text())["proxmox_host_ca_yubikey_product"], "")
        rule = render(HOST / "templates/70-yubikey-ca.rules.j2",
                      proxmox_host_ca_yubikey_product="0407", proxmox_host_ca_yubikey_container_root=100000)
        lines = [line for line in rule.splitlines() if line and not line.startswith("#")]
        self.assertEqual(len(lines), 1)
        for part in ('ATTR{idVendor}=="1050"', 'ATTR{idProduct}=="0407"', 'OWNER="100000"', 'MODE="0660"'):
            self.assertIn(part, lines[0])


if __name__ == "__main__":
    unittest.main()

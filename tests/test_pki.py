"""The private CA's wiring (docs/pki.md): the step-ca config the pki role renders, its unit, and the
inventory entry that hands one YubiKey to CT 122 and nothing else. Run from the repo root:
python3 -m unittest discover tests"""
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


@unittest.skipIf(yaml is None, "needs PyYAML and Jinja2")
class CaConfig(unittest.TestCase):
    def setUp(self):
        self.defaults = yaml.safe_load((ROLE / "defaults/main.yml").read_text())
        env = Environment()
        env.filters["to_json"] = json.dumps  # an Ansible filter, not plain Jinja
        vars = {**self.defaults, "pki_dns_names": ["192.0.2.10", "pki.example"]}
        self.ca = json.loads(env.from_string((ROLE / "templates/ca.json.j2").read_text()).render(**vars))
        self.unit = (ROLE / "files/step-ca.service").read_text()

    def test_only_an_acme_provisioner_and_no_root_key(self):
        self.assertEqual([(p["type"], p["name"]) for p in self.ca["authority"]["provisioners"]], [("ACME", "acme")])
        # The root key is on the YubiKey: ca.json names the root certificate only.
        self.assertNotIn("root_ca_key", json.dumps(self.ca))
        self.assertNotIn("kms", self.ca)

    def test_service_certificate_durations_are_ordered_and_within_the_plan(self):
        claims = self.ca["authority"]["provisioners"][0]["claims"]
        hours = {k: int(v.rstrip("h")) for k, v in claims.items()}
        self.assertLessEqual(hours["minTLSCertDuration"], hours["defaultTLSCertDuration"])
        self.assertLessEqual(hours["defaultTLSCertDuration"], hours["maxTLSCertDuration"])
        self.assertGreaterEqual(hours["minTLSCertDuration"], 24)
        self.assertLessEqual(hours["maxTLSCertDuration"], 90 * 24)

    def test_unit_waits_for_every_file_ca_json_and_the_password_need(self):
        needed = {self.ca["root"], self.ca["crt"], self.ca["key"]}
        password = re.search(r"--password-file (\S+)", self.unit).group(1)
        conditions = set(re.findall(r"^ConditionFileNotEmpty=(\S+)$", self.unit, re.M))
        self.assertEqual(conditions, needed | {password})
        self.assertIn("ExecStart=/usr/local/bin/step-ca /etc/step-ca/config/ca.json ", self.unit)
        self.assertIn("dest: /etc/step-ca/config/ca.json", (ROLE / "tasks/main.yml").read_text())

    def test_database_is_the_only_writable_path(self):
        self.assertEqual(re.findall(r"^ReadWritePaths=(\S+)$", self.unit, re.M), [self.ca["db"]["dataSource"]])
        self.assertIn("ProtectSystem=strict", self.unit)

    def test_release_pins_are_sha256(self):
        for key in ("pki_step_ca_sha256", "pki_step_cli_sha256", "pki_kms_plugin_sha256"):
            self.assertRegex(self.defaults[key], r"^[0-9a-f]{64}$", key)

    def test_ceremony_tools_are_the_only_things_that_touch_the_yubikey(self):
        self.assertIn("pcscd", self.defaults["pki_packages"])
        self.assertIn("yubikey-manager", self.defaults["pki_packages"])
        self.assertEqual({t["name"] for t in self.defaults["pki_tools"]}, {"step-ca", "step", "step-kms-plugin"})


@unittest.skipIf(yaml is None, "needs PyYAML and Jinja2")
class YubiKeyHandOver(unittest.TestCase):
    def setUp(self):
        self.inventory = yaml.safe_load((ROOT / "ansible/inventory.yml").read_text())["all"]["children"]
        self.pki = self.inventory["containers"]["hosts"]["pki"]

    def test_container_is_unprivileged_and_reached_over_pct(self):
        self.assertEqual(self.pki["pct"]["unprivileged"], "1")
        self.assertEqual(self.pki["container_connection"], "pct")
        self.assertIn("pki", self.inventory["skip_inside"]["hosts"])  # no sshd, no base role

    def test_only_the_usb_bus_is_passed_in(self):
        pct = self.pki["pct"]
        self.assertEqual(pct["lxc.cgroup2.devices.allow"], "c 189:* rwm")
        self.assertEqual(pct["lxc.mount.entry"], "/dev/bus/usb dev/bus/usb none bind,optional,create=dir")
        self.assertFalse([k for k in pct if k.startswith("mp")])  # no host folder reaches the CA

    def test_vmid_dataset_and_address_are_unique(self):
        hosts = self.inventory["containers"]["hosts"]
        ips = [re.search(r"ip=([0-9.]+)/", h["pct"]["net0"]).group(1) for h in hosts.values()]
        macs = [re.search(r"hwaddr=([0-9A-F:]+)", h["pct"]["net0"]).group(1) for h in hosts.values()]
        for values in (ips, macs, [h["vmid"] for h in hosts.values()], [h["dataset"] for h in hosts.values()]):
            self.assertEqual(len(values), len(set(values)))

    def test_udev_hand_over_is_off_until_a_serial_is_set_and_names_that_serial(self):
        defaults = yaml.safe_load((HOST / "defaults/main.yml").read_text())
        self.assertEqual(defaults["proxmox_host_ca_yubikey_serial"], "")
        self.assertIn("proxmox_host_ca_yubikey_serial | length > 0", (HOST / "tasks/yubikey.yml").read_text())
        rule = Environment().from_string((HOST / "templates/70-yubikey-ca.rules.j2").read_text()).render(
            proxmox_host_ca_yubikey_serial="1234567", proxmox_host_ca_yubikey_container_root=100000)
        lines = [line for line in rule.splitlines() if line and not line.startswith("#")]
        self.assertEqual(len(lines), 1)
        self.assertIn('ATTR{serial}=="1234567"', lines[0])
        self.assertIn('ATTR{idVendor}=="1050"', lines[0])  # Yubico
        self.assertIn('OWNER="100000"', lines[0])
        self.assertIn('MODE="0660"', lines[0])  # never world-readable

    def test_laptop_only(self):
        self.assertIn("pki", gate.LAPTOP_TAGS)


if __name__ == "__main__":
    unittest.main()

import re
import unittest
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
            self.assertNotRegex(policy, r"[*+]")


if __name__ == "__main__":
    unittest.main()

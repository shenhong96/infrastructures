import re
import unittest
from pathlib import Path

try:
    import yaml
except ImportError:
    yaml = None

ROOT = Path(__file__).resolve().parent.parent


class OpenBao(unittest.TestCase):
    @unittest.skipIf(yaml is None, "needs PyYAML")
    def test_a_merge_never_runs_on_the_node(self):
        defaults = yaml.safe_load((ROOT / "ansible/roles/semaphore/defaults/main.yml").read_text())
        self.assertIn("!bao_pve", defaults["semaphore_apply_limit"].split(":"))

    def test_config_is_closed_by_default(self):
        config = (ROOT / "ansible/roles/openbao/files/bao.hcl").read_text()
        self.assertNotRegex(config, r"0\.0\.0\.0|tls_disable|\binitialize\b|disable_unauthed_generate_root_endpoints")
        listeners = re.findall(r'^\s*address\s*=\s*"([^"]+)"', config, re.M)
        self.assertEqual(sorted(listeners), ["127.0.0.1:8200", "192.168.9.164:8200", "192.168.9.164:8202"])

    def test_firewall_drops_by_default(self):
        rules = (ROOT / "ansible/roles/proxmox_host/files/124.fw").read_text()
        for line in ("enable: 1", "policy_in: DROP", "policy_out: DROP", "ipfilter: 1", "macfilter: 1"):
            self.assertIn(line, rules.splitlines())
        for rule in re.findall(r"^IN ACCEPT.*$", rules, re.M):
            self.assertRegex(rule, r"-source 192\.168\.9\.\d+ -p tcp -dport 820[02]\b")


if __name__ == "__main__":
    unittest.main()

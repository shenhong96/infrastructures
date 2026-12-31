import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


class MonitoringFirewall(unittest.TestCase):
    def test_every_machine_that_runs_alloy_gets_in_and_nobody_else(self):
        inventory = (ROOT / "ansible/inventory.yml").read_text()
        servers = re.findall(r'^server = "(.+)"', (ROOT / "stacks/monitoring/komodo.toml").read_text(), re.M)
        want = {"192.168.9.152"}  # the host's own Alloy and the gateway
        site = (ROOT / "ansible/site.yml").read_text()
        ansible = re.findall(r"tasks_from: alloy\n\s+vars:\n\s+proxmox_host_alloy_host: (\w+)", site)
        self.assertEqual(len(ansible), site.count("tasks_from: alloy"))
        for name in set(servers) - {"monitoring"} | set(ansible):
            block = re.search(rf"^        {name}:\n          vmid: .*?(?=^        \w+:\n|\Z)", inventory, re.M | re.S)
            want.add(re.search(r"ip=([0-9.]+)/", block[0])[1])
        text = (ROOT / "ansible/roles/proxmox_host/files/122.fw").read_text()
        rules = [r for r in text.split("[RULES]")[1].splitlines() if r]
        allowed = [re.fullmatch(r"IN ACCEPT -source ([0-9.]+) -p tcp -dport 3100,9090 -log nolog", r) for r in rules[:-3]]
        self.assertTrue(all(allowed), rules)
        self.assertEqual(sorted(m[1] for m in allowed), sorted(want))
        self.assertEqual(rules[-3:], ["IN DROP -p tcp -dport 3100,9090 -log nolog",
                                      # loki-oracle: only the gateway may push
                                      "IN ACCEPT -source 192.168.9.152 -p tcp -dport 3101 -log nolog",
                                      "IN DROP -p tcp -dport 3101 -log nolog"])
        self.assertRegex(text, r"(?m)^enable: 1$")
        self.assertRegex(text, r"(?m)^policy_in: ACCEPT$")  # Grafana, Scrutiny and SSH stay as they are

    def test_desktops_and_gymlog_need_a_password(self):
        aio = yaml.safe_load((ROOT / "stacks/aio/compose.yaml").read_text())["services"]
        self.assertFalse({"firefox", "webtop"} & set(aio))
        self.assertIn("PASSWORD=${CALIBRE_PASSWORD}", aio["calibre"]["environment"])
        self.assertEqual(aio["calibre"]["ports"], ["8181:8181"])  # no plain HTTP, no 8081 web server
        gymlog = yaml.safe_load((ROOT / "stacks/gymlog/compose.yaml").read_text())["services"]["gymlog"]
        self.assertEqual(gymlog["environment"]["GYMLOG_TOKEN"], "${GYMLOG_TOKEN}")


if __name__ == "__main__":
    unittest.main()

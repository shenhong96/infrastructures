import re
import subprocess
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SERVER = ROOT / "stacks/monitoring-server"


def docker_up():
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def image(name):
    return re.search(rf"^\s+image: ({re.escape(name)}:\S+)", (SERVER / "compose.yaml").read_text(), re.M).group(1)


def run(*args):
    out = subprocess.run(args, capture_output=True, text=True, timeout=300)
    return out.returncode, out.stdout + out.stderr


@unittest.skipUnless(docker_up(), "a Docker daemon is needed")
class MonitoringServerConfig(unittest.TestCase):
    def test_alert_rules_pass_their_tests(self):
        code, out = run("docker", "run", "--rm", "-v", f"{SERVER}:/w:ro", "-w", "/w", "--entrypoint", "promtool",
                        image("prom/prometheus"), "test", "rules", "alerts-test.yml")
        self.assertEqual(code, 0, out)

    def test_prometheus_config_and_rules_load(self):
        code, out = run("docker", "run", "--rm", "-v", f"{SERVER}:/etc/prometheus:ro", "--entrypoint", "promtool",
                        image("prom/prometheus"), "check", "config", "--syntax-only", "/etc/prometheus/prometheus.yml")
        self.assertEqual(code, 0, out)

    def test_alertmanager_config_loads(self):
        code, out = run("docker", "run", "--rm", "-v", f"{SERVER}:/w:ro", "--entrypoint", "amtool",
                        image("prom/alertmanager"), "check-config", "/w/alertmanager.yml")
        self.assertEqual(code, 0, out)

    def test_only_the_heartbeat_and_disk_alerts_go_to_hermes(self):
        names = re.findall(r"^\s+- alert: (\w+)", (SERVER / "alerts.yml").read_text(), re.M)
        self.assertIn("SmartHealthFailed", names)
        script = "for a in " + " ".join(names) + "; do echo $a $(amtool config routes test --config.file=/w/alertmanager.yml alertname=$a disk=d1); done"
        code, out = run("docker", "run", "--rm", "-v", f"{SERVER}:/w:ro", "--entrypoint", "sh", image("prom/alertmanager"), "-c", script)
        self.assertEqual(code, 0, out)
        self.assertEqual(dict(line.split() for line in out.splitlines()),
                         {n: "hermes" if n == "Watchdog" or n.startswith("Smart") else "digest" for n in names})

    def test_loki_config_verifies(self):
        for name in ("loki-config.yaml", "loki-oracle-config.yaml"):
            with self.subTest(name):
                code, out = run("docker", "run", "--rm", "-v", f"{SERVER / name}:/etc/loki/loki-config.yaml:ro",
                                image("grafana/loki"), "-config.file=/etc/loki/loki-config.yaml", "-verify-config")
                self.assertEqual(code, 0, out)


@unittest.skipUnless(docker_up(), "a Docker daemon is needed")
class MergedComposeFiles(unittest.TestCase):
    def test_every_stack_with_several_files_merges(self):
        for toml in sorted(ROOT.glob("stacks/*/komodo.toml")):
            for stack in tomllib.loads(toml.read_text()).get("stack", []):
                c = stack.get("config", {})
                files = c.get("file_paths") or []
                if len(files) < 2:
                    continue
                with self.subTest(stack["name"]):
                    folder = ROOT / c.get("run_directory", toml.parent.relative_to(ROOT).as_posix())
                    args = [a for f in files for a in ("-f", f)]
                    out = subprocess.run(["docker", "compose", *args, "config", "-q", "--no-interpolate"],
                                         cwd=folder, capture_output=True, text=True)
                    self.assertEqual(out.returncode, 0, out.stderr)


if __name__ == "__main__":
    unittest.main()

import importlib.util
import os
import re
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
AGENT = ROOT / "stacks/monitoring"
GRAFANA = ROOT / "stacks/monitoring-server"
HOST = ROOT / "stacks/host-monitoring"
KINDS = {"lxc", "vm", "proxmox"}


def load_builder():
    spec = importlib.util.spec_from_file_location("build_dashboards", ROOT / "tools/build_dashboards.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def host_file(path):
    return dict(re.findall(r"^\s+(HOST|HOST_KIND|VMID):\s*\"?([\w.-]*)\"?\s*$", path.read_text(), re.M))


class Agent(unittest.TestCase):
    def setUp(self):
        self.stacks = tomllib.loads((AGENT / "komodo.toml").read_text())["stack"]
        self.hosts = {p.stem: host_file(p) for p in sorted((AGENT / "hosts").glob("*.yaml"))}

    def test_every_machine_has_a_hosts_file_and_a_stack(self):
        servers = {s["name"] for s in tomllib.loads((ROOT / "komodo/servers.toml").read_text())["server"]}
        self.assertEqual(sorted(s["config"]["server"] for s in self.stacks), sorted(self.hosts))
        for stack in self.stacks:
            name, c = stack["name"], stack["config"]
            with self.subTest(name):
                self.assertIn(c["server"], servers)
                self.assertEqual(name, f"monitoring-{c['server']}")
                self.assertEqual(c["project_name"], "monitoring")
                self.assertEqual(c["file_paths"], ["compose.yaml", f"hosts/{c['server']}.yaml"])

    def test_hosts_files_say_who_the_machine_is(self):
        for name, found in self.hosts.items():
            with self.subTest(name):
                self.assertEqual(found.get("HOST"), name)
                self.assertIn(found.get("HOST_KIND"), KINDS)
                self.assertIn("VMID", found)  # empty on the Proxmox host itself

    def test_every_stack_restarts_alloy_on_every_file_it_reads(self):
        want = ["config.alloy"] + sorted(p.relative_to(AGENT).as_posix() for p in (AGENT / "modules").glob("*.alloy"))
        for stack in self.stacks:
            with self.subTest(stack["name"]):
                files = stack["config"]["config_files"]
                self.assertEqual([f["path"] for f in files], want)
                self.assertTrue(all(f["services"] == ["alloy"] and f["requires"] == "Restart" for f in files))

    def test_modules_declared_are_the_modules_used(self):
        declared = {m for p in (AGENT / "modules").glob("*.alloy") for m in re.findall(r'^declare "(\w+)"', p.read_text(), re.M)}
        used = set(re.findall(r"^homelab\.(\w+) ", (AGENT / "config.alloy").read_text(), re.M))
        self.assertEqual(used, declared)


class Dashboards(unittest.TestCase):
    def setUp(self):
        self.builder = load_builder()

    def test_committed_json_is_what_the_builder_builds(self):
        for name, text in self.builder.render().items():
            with self.subTest(name):
                path = self.builder.OUT / name
                self.assertTrue(path.is_file(), f"run python3 tools/build_dashboards.py and commit {name}")
                self.assertEqual(path.read_text(), text, f"{name} is stale: run python3 tools/build_dashboards.py")
        self.assertEqual(sorted(p.name for p in self.builder.OUT.glob("*.json")), sorted(self.builder.DASHBOARDS))

    def test_dashboards_use_the_provisioned_datasources(self):
        provisioned = (GRAFANA / "grafana-datasources/datasources.yaml").read_text()
        for ds in (self.builder.PROM, self.builder.LOKI):
            self.assertIn(f"uid: {ds['uid']}", provisioned)
            self.assertRegex(provisioned, rf"uid: {ds['uid']}\n\s+type: {ds['type']}\n")


class LxcCpu(unittest.TestCase):
    def test_script_names_every_lxc_machine_and_runs_as_a_cgi(self):
        script = HOST / "lxc-cpu/metrics.sh"
        self.assertTrue(os.access(script, os.X_OK), "busybox httpd only runs an executable script")
        named = dict(re.findall(r"(\d+)=([\w-]+)", re.search(r'-v map="([^"]*)"', script.read_text()).group(1)))
        want = {f["VMID"]: name for p in (AGENT / "hosts").glob("*.yaml")
                for name, f in [(p.stem, host_file(p))] if f["HOST_KIND"] == "lxc"}
        want["120"] = "control"  # no hosts file: the host-style Alloy package
        self.assertEqual(named, want)

    def test_script_reads_a_guest_cgroup(self):
        with tempfile.TemporaryDirectory() as root:
            g = Path(root, "118")
            g.mkdir()
            files = {
                "cpu.stat": "usage_usec 3000000\nuser_usec 2000000\nsystem_usec 1000000\n",
                "cpu.pressure": "some avg10=0.00 avg60=0.00 avg300=0.00 total=500000\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
                "cpuset.cpus.effective": "0-5\n",
                "cpu.max": "max 100000\n",
                "memory.current": "3000\n",
                "memory.max": "4000\n",
                "memory.stat": "anon 1000\nfile 500\nshmem 200\nslab_unreclaimable 30\npgmajfault 7\n",
                "memory.events": "low 0\nhigh 0\nmax 0\noom 2\noom_kill 1\n",
                "memory.pressure": "some avg10=0.00 avg60=0.00 avg300=0.00 total=3000000\nfull avg10=0 avg60=0 avg300=0 total=1\n",
                "io.pressure": "some avg10=0.00 avg60=0.00 avg300=0.00 total=4000000\nfull avg10=0 avg60=0 avg300=0 total=2\n",
            }
            for name, text in files.items():
                (g / name).write_text(text)
            out = subprocess.run(["sh", str(HOST / "lxc-cpu/metrics.sh")], env={**os.environ, "CGROOT": root},
                                 capture_output=True, text=True, check=True).stdout
        got = dict(re.findall(r'^(\w+)\{host="vpn",vmid="118"\} (\S+)$', out, re.M))
        self.assertEqual({k: float(v) for k, v in got.items()}, {
            "lxc_cpu_usage_seconds_total": 3, "lxc_cpu_user_seconds_total": 2, "lxc_cpu_system_seconds_total": 1,
            "lxc_pressure_cpu_waiting_seconds_total": 0.5, "lxc_pressure_cpu_stalled_seconds_total": 0,
            "lxc_cpu_cores": 6, "lxc_memory_usage_bytes": 3000, "lxc_memory_limit_bytes": 4000,
            "lxc_memory_unreclaimable_bytes": 1230, "lxc_memory_oom_kills_total": 1,
            "lxc_memory_major_faults_total": 7,
            "lxc_pressure_memory_waiting_seconds_total": 3, "lxc_pressure_memory_stalled_seconds_total": 0.000001,
            "lxc_pressure_io_waiting_seconds_total": 4, "lxc_pressure_io_stalled_seconds_total": 0.000002,
        })

    def test_prometheus_scrapes_it_and_loads_the_rules(self):
        prom = (GRAFANA / "prometheus.yml").read_text()
        self.assertIn('metrics_path: /cgi-bin/metrics', prom)
        self.assertIn('192.168.9.152:9101', prom)  # lxc-cpu on the host's network
        self.assertIn('- "lxc-rules.yml"', prom)


class ReadOnlyProxy(unittest.TestCase):
    def conf(self):
        return "".join((HOST / "readonly-proxy" / f).read_text() for f in ("default.conf.template", "gateway.conf"))

    def test_both_listeners_serve_the_same_file_and_9443_the_log_push_too(self):
        servers = {}
        for name in ("default.conf.template", "mtls.conf"):
            text = (HOST / "readonly-proxy" / name).read_text()
            body = re.search(r"^server \{\n(.*?)^\}", text, re.M | re.S).group(1)
            body, push = re.sub(r"^    location .*?^    \}\n", "", body, flags=re.M | re.S), re.findall(r"^    location .*?^    \}\n", body, re.M | re.S)
            self.assertEqual([p.split("{")[0].strip() for p in push],
                             ["location @bad_certificate", "location = /loki/api/v1/push"] if name == "mtls.conf" else [])
            if push:
                self.assertEqual(push[0].split("{")[1].split(), ["return", "503;", "}"])
                self.assertIn("proxy_pass http://192.168.9.162:3101/loki/api/v1/push;", push[1])  # never the homelab's Loki
                self.assertIn("limit_req zone=push", push[1])
                self.assertIn("if ($push_encoding_ok = 0) { return 415; }", push[1])
            servers[name] = [l.strip() for l in body.splitlines() if l.strip() and not l.strip().startswith("#")]
        shared = "include /etc/nginx/gateway/gateway.conf;"
        self.assertEqual(servers["default.conf.template"], ["listen 9091;", shared])
        extra = servers["mtls.conf"]
        self.assertEqual(extra[0], "listen 9443 ssl;")
        self.assertEqual(extra[-2:], ["if ($caller_ok = 0) { return 403; }", shared])
        for line in ("ssl_verify_client on;", "ssl_client_certificate /etc/nginx/pki/root_ca.crt;",
                     "ssl_session_tickets off;", "ssl_protocols TLSv1.2 TLSv1.3;"):
            self.assertIn(line, extra)
        self.assertEqual(extra[-3], "error_page 495 =503 @bad_certificate;")
        self.assertTrue(all(l.startswith("ssl_") for l in extra[1:-3]), extra)

    def test_who_may_do_what_on_9443(self):
        text = (HOST / "readonly-proxy/mtls.conf").read_text()
        maps = {n: b.split() for n, b in re.findall(r"^map \S+ \$(\w+) \{(.*?)\n\}", text, re.M | re.S)}
        self.assertEqual(maps, {
            "caller": ["default", '"-";', r'"~^CN=hermes\.client\.home\.arpa\z"', "hermes;",
                       r'"~^CN=oracle-logs\.client\.home\.arpa\z"', "oracle-logs;"],
            "caller_ok": ["default", "0;", '"~^hermes:[A-Z]+:(?!/loki/)"', "1;", r'"~^oracle-logs:POST:/loki/api/v1/push\z"', "1;"],
            "push_refused": ["default", "1;", "~^2", "0;"],
            "push_encoding_ok": ["default", "0;", '""', "1;", "snappy", "1;"]})

    def test_coverage_goes_over_mtls_and_checks_the_server(self):
        proxy = HOST / "readonly-proxy"
        self.assertRegex((HOST / "compose.yaml").read_text(), r'COVERAGE_MTLS: "on"')
        self.assertEqual((proxy / "coverage-plain.conf").read_text(), "proxy_pass http://192.168.9.156:8795;\n")
        self.assertEqual((proxy / "coverage-mtls.conf").read_text().splitlines(), [
            "proxy_ssl_name coverage.mtls.home.arpa;", "include /etc/nginx/gateway/upstream-mtls.conf;",
            "proxy_pass https://192.168.9.156:8796;"])
        tls = (proxy / "upstream-mtls.conf").read_text().splitlines()
        self.assertLessEqual({"proxy_ssl_verify on;", "proxy_ssl_server_name on;"}, set(tls))

    def test_no_provisioner_key_in_the_container(self):
        """/etc/pki-identity itself holds the keys that mint; only the gateway's own folders may go in."""
        compose = (HOST / "compose.yaml").read_text()
        self.assertEqual(re.findall(r"^\s*-\s*(/etc/\S*:\S*)", compose, re.M), ["/etc/pki-identity/gateway:/etc/nginx/pki:ro",
                          "/etc/pki-identity/gateway-client:/etc/nginx/pki-client:ro"])

    def test_proxy_allows_only_get_and_the_listed_paths(self):
        conf = self.conf()
        self.assertIn("if ($method_ok = 0) { return 403; }", conf)
        self.assertNotRegex(conf, r"limit_except|\bPUT\b|\bDELETE\b|\bPATCH\b")
        block = re.search(r'map "\$request_method:\$uri" \$method_ok \{(.*?)\}', conf, re.S).group(1)
        allowed = re.findall(r'^\s*"([^"]+)"\s+1;', block, re.M)
        self.assertEqual(sorted(allowed), sorted(["~^GET:", "POST:/coverage/watch",
                                                  "POST:/coverage/unwatch", "POST:/coverage/refresh",
                                                  "POST:/coverage/grab", "POST:/coverage/manual-import/request",
                                                  "POST:/loki/api/v1/push"]))
        paths = re.findall(r"^\s*location\s+(?:[=~]\s+)?(\S+)", conf, re.M)
        self.assertEqual(sorted(paths), sorted(["/", "/api/v1/query", "/api/v1/query_range", "/api/v1/series",
                                                "/api/v1/labels", "/api/v1/metadata",
                                                "^/api/v1/label/[^/]+/values$", "/homepage/", "/coverage/",
                                                "/diag/", "/logs/v1/lines", "/logs/v1/patterns", "/logs/v1/units",
                                                "/logs/v1/security",
                                                "/api/v1/rules", "/api/v1/alerts", "/api/v1/targets"]))
        # everything else, /api/v1/admin/ and /api/v1/status/ included, stays refused
        self.assertIn("location / { return 403; }", conf)

    def test_diag_logs_never_carry_the_path(self):
        conf = self.conf()
        fmts = re.findall(r"log_format\s+(\w+)\s+.*?;\n", conf, re.S)
        self.assertEqual(fmts, ["json"])
        fmt = re.search(r"log_format json .*?;\n", conf, re.S).group(0)
        self.assertIn('"uri":"$log_uri"', fmt)
        self.assertIn('"port":"$server_port"', fmt)  # shows when nobody uses 9091 any more
        self.assertIn('"client":"$ssl_client_s_dn","verify":"$ssl_client_verify"', fmt)  # Hermes and the log shipper share an address
        self.assertIn('"upstream_addr":"$upstream_addr"', fmt)  # and 8795
        self.assertIn('add_header X-Homelab-Log-Policy path-only-v1 always;', conf)
        self.assertNotRegex(fmt, r"\$(request_uri|uri|args|query_string|request)\b")
        block = re.search(r"map \$uri \$log_uri \{(.*?)\}", conf, re.S).group(1)
        self.assertNotRegex(block, r"\$(request_uri|args|query_string|request)\b")
        for route in ('api/v1', 'homepage', 'coverage'):
            self.assertRegex(block, rf'"~\^/{route}/"\s+\$uri;')
        self.assertRegex(block, r'default\s+"\[withheld\]";')
        self.assertRegex(block, r'"~\^/diag/"\s+"/diag/\$diag_app/\[path withheld\]";')
        self.assertRegex(conf, r"(?m)^\s*error_log /dev/null;")
        self.assertNotRegex(conf, r"access_log\s+\S+\s+(?!json;)\w+;")

    def test_diag_log_names_every_diag_app(self):
        conf = self.conf()
        logged = re.search(r"\(\?<a>([\w|-]+)\)", conf).group(1).split("|")
        config = (ROOT / "ansible/roles/diag/templates/config.json.j2").read_text()
        apps = re.findall(r"^\s+'([\w-]+)': \{'base':", config, re.M)
        self.assertEqual(sorted(logged), sorted(apps))

    def test_diag_socket_mounted_read_only(self):
        compose = (HOST / "compose.yaml").read_text()
        mounts = re.findall(r"^\s*-\s*(/run/diag-wake\S*)", compose, re.M)
        self.assertEqual(mounts, ["/run/diag-wake:/run/diag-wake:ro"])


class AlertmanagerSwitch(unittest.TestCase):
    """start.sh with a stand-in for Alertmanager; mtls_alertmanager_lab.py runs the real one."""
    def config(self, trial="exit 0", **env):
        """The configuration it starts with. `trial` is how the trial start ends."""
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp, "alertmanager")
            fake.write_text(f"""#!/bin/sh
case "$*" in *--storage.path=/tmp/trial*--web.listen-address=127.0.0.1:0*--cluster.listen-address=*) {trial} ;; esac
cat "${{1#--config.file=}}"
""")
            fake.chmod(0o755)
            script = (GRAFANA / "alertmanager-start.sh").read_text()
            for old, new in (("/etc/alertmanager/alertmanager.yml", str(GRAFANA / "alertmanager.yml")), ("/tmp/alertmanager.yml", f"{tmp}/out.yml"),
                             ("/tmp/trial.log", f"{tmp}/log"), ("timeout 3 ", ""), ("/bin/alertmanager", str(fake))):
                self.assertIn(old, script)
                script = script.replace(old, new)
            return subprocess.run(["sh", "-c", script], env={**os.environ, **env}, capture_output=True, text=True, check=True).stdout

    def test_plain_unless_switched_on_and_the_trial_survives(self):
        original = (GRAFANA / "alertmanager.yml").read_text()
        self.assertRegex((GRAFANA / "compose.yaml").read_text(), r'HERMES_MTLS: "on"')
        self.assertEqual(self.config(), original)
        self.assertEqual(self.config(HERMES_MTLS="off"), original)
        self.assertEqual(self.config(trial="exit 1", HERMES_MTLS="on"), original)

    def test_switched_on_only_the_receivers_change_places(self):
        plain = (GRAFANA / "alertmanager.yml").read_text()
        on = self.config(HERMES_MTLS="on")
        changed = [(a.strip(), b.strip()) for a, b in zip(plain.splitlines(), on.splitlines()) if a != b]
        self.assertEqual(changed, [("- name: hermes", "- name: hermes-plain"), ("- name: hermes-mtls", "- name: hermes")])
        urls = lambda text: dict(re.findall(r"- name: (hermes\S*)\n    webhook_configs:\n      - url: (\S+)", text))
        self.assertEqual(urls(plain)["hermes"], "http://10.0.96.1:18864/alertmanager")
        self.assertEqual(urls(on)["hermes"], "https://10.0.96.1:18865/alertmanager")
        self.assertIn("server_name: receiver.mtls.home.arpa", on)
        self.assertNotIn("insecure_skip_verify", on)


class OracleLoki(unittest.TestCase):
    def setUp(self):
        self.compose = yaml.safe_load((GRAFANA / "compose.yaml").read_text())
        self.svc = self.compose["services"]

    def test_same_version_and_storage_as_the_other_loki(self):
        self.assertEqual(self.svc["loki-oracle"]["image"], self.svc["loki"]["image"])
        ours, theirs = (yaml.safe_load((GRAFANA / f).read_text()) for f in ("loki-oracle-config.yaml", "loki-config.yaml"))
        for part in ("auth_enabled", "common", "schema_config", "compactor"):
            self.assertEqual(ours[part], theirs[part])
        self.assertNotIn("ruler", ours)
        self.assertEqual(ours["limits_config"]["retention_period"], ours["limits_config"]["max_query_lookback"])

    def test_it_is_fenced_in(self):
        s = self.svc["loki-oracle"]
        self.assertEqual((s["mem_limit"], s["memswap_limit"]), ("1g", "1g"))
        self.assertEqual((s["cap_drop"], s["read_only"]), (["ALL"], True))
        self.assertEqual([n for n, x in self.svc.items() if "networks" in x], ["loki-oracle"])
        self.assertEqual(self.compose["networks"], {"loki-oracle": {"driver_opts": {"com.docker.network.bridge.enable_ip_masquerade": "false"}}})
        data = [v.split(":")[0] for n in ("loki", "loki-oracle") for v in self.svc[n]["volumes"] if v.startswith("/")]
        self.assertEqual(len(set(data)), 2)

    def test_its_readers_use_the_published_port(self):
        self.assertEqual(self.svc["loki-oracle"]["ports"], ["192.168.9.162:3101:3100"])
        for name in ("prometheus.yml", "grafana-datasources/datasources.yaml", "logdoor/logdoor.py"):
            self.assertIn("192.168.9.162:3101", (GRAFANA / name).read_text())

    def test_the_gateways_log_is_the_one_that_gets_rotated(self):
        stack = tomllib.loads((HOST / "komodo.toml").read_text())["stack"][0]["config"]
        path = (ROOT / "ansible/roles/proxmox_host/files/homelab-gateway.logrotate").read_text().split(" ")[0]
        self.assertEqual(path, f"/var/lib/docker/volumes/{stack['project_name']}_proxylog/_data/access.json")
        self.assertIn("proxylog:/var/log/proxy\n", (HOST / "compose.yaml").read_text())


class Probes(unittest.TestCase):
    """No rule pages, by the owner's choice."""

    def test_probe_list_is_every_caddy_site(self):
        caddy = (ROOT / "stacks/proxy/Caddyfile").read_text()
        sites = {f"https://{s}" for s in re.findall(r"^([a-z0-9-]+(?:\.[a-z0-9-]+)+) \{", caddy, re.M)}
        probed = set(re.findall(r"^\s+- (https://\S+)$", (GRAFANA / "caddy-sites.yml").read_text(), re.M))
        self.assertTrue(sites)
        self.assertEqual(probed, sites, "stacks/monitoring-server/caddy-sites.yml must list exactly the Caddyfile's sites")

    def test_adguard_probe_targets_the_ct_that_runs_adguard(self):
        server = tomllib.loads((ROOT / "stacks/adguard/komodo.toml").read_text())["stack"][0]["config"]["server"]
        inventory = (ROOT / "ansible/inventory.yml").read_text()
        # The host appears in several groups; its pct block is the one with a net0.
        ip = re.search(rf"^ {{8}}{server}:\n(?:(?! {{8}}\w).*\n)*? +net0: .*\bip=([\d.]+)/", inventory, re.M).group(1)
        prom = (GRAFANA / "prometheus.yml").read_text()
        self.assertIn(f'- targets: ["{ip}:53"]\n        labels: {{host: {server}, service: adguard}}', prom)

    def test_no_rule_pages(self):
        for name in ("alerts.yml", "lxc-rules.yml", "loki-rules/homelab-proxy.yaml"):
            with self.subTest(name):
                self.assertNotRegex((GRAFANA / name).read_text(), r"tier:\s*\"?page")


class HostPublishesNoPorts(unittest.TestCase):
    """firewall=1 guests cannot reach a Docker-published port on the hypervisor: use host networking."""

    def test_every_service_on_the_host_network_and_none_publishes(self):
        compose = (HOST / "compose.yaml").read_text()
        services = re.search(r"^services:\n(.*?)(?=^\S|\Z)", compose, re.M | re.S).group(1)
        blocks = re.split(r"^  (?=[\w-]+:\n)", services, flags=re.M)
        blocks = {b.split(":", 1)[0]: b for b in blocks if re.match(r"[\w-]+:\n", b)}
        self.assertIn("hermes-homelab-gateway", blocks)
        for name, block in blocks.items():
            with self.subTest(name):
                self.assertNotRegex(block, r"(?m)^    (ports|expose|networks):")
                self.assertRegex(block, r"(?m)^    network_mode: host$")


if __name__ == "__main__":
    unittest.main()

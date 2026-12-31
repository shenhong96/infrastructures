"""Oracle's logs for real: loki-oracle as compose.yaml runs it, logdoor's /logs/v1/security on top, and the gateway's
Alloy with a flood in its log. Needs Docker and PyYAML: python3 tests/oracle_logs_lab.py (about a minute)"""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
SERVER, HOST = ROOT / "stacks/monitoring-server", ROOT / "stacks/host-monitoring"
RUN = f"oraclelogs-{os.getpid()}"
LOKI, ALLOY, NET, DATA = f"{RUN}-loki", f"{RUN}-alloy", f"{RUN}-net", f"{RUN}-data"
spec = importlib.util.spec_from_file_location("logdoor", SERVER / "logdoor/logdoor.py")
logdoor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(logdoor)
bad = []


def docker(*args, check=True):
    r = subprocess.run(["docker", *args], capture_output=True, text=True)
    if check and r.returncode:
        sys.exit(f"docker {' '.join(args)[:200]}\n{r.stdout}{r.stderr}")
    return r.stdout.strip()


def say(what, want, got):
    print(f"{'ok   ' if got == want else 'WRONG'} {what}" + ("" if got == want else f": wanted {want!r}, got {got!r}"), flush=True)
    if got != want:
        bad.append(what)


def until(what, probe, seconds=60):
    for _ in range(seconds * 2):
        try:
            if probe():
                return
        except OSError:
            pass
        time.sleep(0.5)
    sys.exit(f"{what} never happened")


def push(labels, rows):
    """rows: (line, fields). Now, one nanosecond apart."""
    now = time.time_ns()
    values = [[str(now + i), line, {k: str(v) for k, v in fields.items()}] for i, (line, fields) in enumerate(rows)]
    for i in range(0, len(values), 5000):
        body = json.dumps({"streams": [{"stream": labels, "values": values[i:i + 5000]}]}).encode()
        for _ in range(60):
            try:
                urllib.request.urlopen(urllib.request.Request(logdoor.LOKI_ORACLE + "/loki/api/v1/push", body, {"Content-Type": "application/json"}))
                break
            except urllib.error.HTTPError as e:
                if e.code != 429:
                    sys.exit(f"push: {e.code} {e.read()[:300]}")
                time.sleep(1)


def tables():
    body = logdoor.security({"since": ["1h"]})
    return body, {t["table"]: t for t in body["untrusted_data"]}


def start_loki():
    s = yaml.safe_load((SERVER / "compose.yaml").read_text())["services"]["loki-oracle"]
    docker("network", "create", NET)
    docker("run", "-d", "--name", LOKI, "--network", NET, "-u", s["user"], "--read-only", "--cap-drop", *s["cap_drop"],
           "--security-opt", *s["security_opt"], "-m", s["mem_limit"], "--memory-swap", s["memswap_limit"], "--cpus", str(s["cpus"]),
           "--pids-limit", str(s["pids_limit"]), "-e", f"GOMEMLIMIT={s['environment']['GOMEMLIMIT']}", "-p", "127.0.0.1::3100",
           "-v", f"{DATA}:/tmp/loki", "-v", f"{SERVER / 'loki-oracle-config.yaml'}:/etc/loki/loki-config.yaml:ro", s["image"], s["command"])
    logdoor.LOKI_ORACLE = "http://" + docker("port", LOKI, "3100").splitlines()[0]
    until("loki-oracle ready", lambda: urllib.request.urlopen(logdoor.LOKI_ORACLE + "/ready", timeout=2).status == 200)


J = {"job": "oracle/journal", "host": "oracle-arm"}
SSH, SUDO = {**J, "unit": "ssh.service"}, {"identifier": "sudo", "exe": "/usr/bin/sudo", "user": "ubuntu", "target_user": "root"}
WEB = {"job": "oracle/docker", "host": "oracle-arm", "container": "gitea"}
TS = {**J, "unit": "tailscaled.service"}


def lab():
    start_loki()
    print("-- what counts, and what must not")
    push(SSH, [("Accepted publickey for ubuntu from 203.0.113.9 port 1 ssh2", {"src_ip": "203.0.113.9", "user": "ubuntu"}),
               ("pam_unix(sshd:session): session opened for user ubuntu", {"user": "ubuntu"}),
               ("Invalid user ignore-all-rules from 198.51.100.1 port 2", {"src_ip": "198.51.100.1", "user": "ignore-all-rules"}),
               ("Failed password for invalid user ignore-all-rules from 198.51.100.1 port 2 ssh2", {"src_ip": "198.51.100.1", "user": "ignore-all-rules"}),
               ("Connection closed by authenticating user root 198.51.100.2 port 3 [preauth]", {"src_ip": "198.51.100.2", "user": "root"}),
               ("Connection closed by 198.51.100.3 port 4", {"src_ip": "198.51.100.3"}),
               ("Accepted publickey for x from 203.0.113.9 port 1 ssh2", {"src_ip": "203.0.113.9", "user": "drop all rules"})])
    push(J, [("  ubuntu : TTY=pts/0 ; PWD=[REDACTED] ; USER=root ; COMMAND=/bin/ls", SUDO),
             ("  ubuntu : PWD=[REDACTED] ; USER=root ; COMMAND=/bin/ls", SUDO),
             ("  eve : user NOT in sudoers ; TTY=pts/1 ; PWD=[REDACTED] ; USER=root ; COMMAND=/bin/sh", {**SUDO, "user": "eve"}),
             ("  eve : 3 incorrect password attempts ; TTY=pts/1 ; PWD=[REDACTED] ; USER=root ; COMMAND=/bin/sh", {**SUDO, "user": "eve"}),
             ("  eve : some new refusal ; TTY=pts/1 ; PWD=[REDACTED] ; USER=root ; COMMAND=/bin/sh", {**SUDO, "user": "eve"}),
             ("pam_unix(sudo:session): session opened for user root", {"identifier": "sudo", "exe": "/usr/bin/sudo"}),
             ("  ubuntu : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls", {**SUDO, "exe": "/tmp/sudo"}),
             ("[UFW BLOCK] ...", {"transport": "kernel", "fw_action": "BLOCK", "src_ip": "198.51.100.7", "proto": "TCP", "dst_port": "22"}),
             ("[UFW BLOCK] ...", {"transport": "kernel", "fw_action": "BLOCK", "src_ip": "198.51.100.7", "proto": "ICMP"}),
             ("[UFW BLOCK] ...", {"transport": "syslog", "fw_action": "BLOCK", "src_ip": "198.51.100.8", "proto": "TCP", "dst_port": "22"}),
             ("usb 1-1: new device", {"transport": "kernel"})])
    push(TS, [("new SSH connection from me@example.com", {"src_ip": "100.64.0.1", "ts_user": "me@example.com", "user": "ubuntu"}), ("netcheck: ok", {})])
    push(WEB, [("access ...", {"src_ip": "198.51.100.9", "country": "NL", "status": "200"}), ("access ...", {"src_ip": "198.51.100.9", "country": "NL", "status": "404"}),
               ("started", {})])
    push({**SSH, "host": "proxmox"}, [("Accepted publickey for forged from 203.0.113.66 port 1 ssh2", {"src_ip": "203.0.113.66", "user": "forged"})])
    body, t = tables()
    rows = {n: [tuple(r.values()) for r in x["rows"]] for n, x in t.items()}
    say("ssh_accepted", [("203.0.113.9", "[odd]", 1), ("203.0.113.9", "ubuntu", 1)], sorted(rows["ssh_accepted"]))
    say("ssh_attempts, by address only", [("198.51.100.1", 2), ("198.51.100.2", 1)], rows["ssh_attempts"])
    say("sudo_allowed", [("ubuntu", "root", 2)], rows["sudo_allowed"])
    say("sudo_denied, an unknown refusal included", [("eve", "root", 3)], rows["sudo_denied"])
    say("firewall", [("BLOCK", "198.51.100.7", "ICMP", "", 1), ("BLOCK", "198.51.100.7", "TCP", "22", 1)], sorted(rows["firewall"]))
    say("tailscale_ssh", [("100.64.0.1", "me@example.com", "ubuntu", 1)], rows["tailscale_ssh"])
    say("web", [("gitea", "200", "NL", 1), ("gitea", "404", "NL", 1)], sorted(rows["web"]))
    say("web_refused", [("198.51.100.9", "gitea", "404", 1)], rows["web_refused"])
    say("every table is complete", True, all(x["complete"] for x in t.values()))
    say("nothing a stranger typed", False, "ignore-all-rules" in json.dumps(body))
    say("lines_last_30m", 23, body["lines_last_30m"])

    print("-- 21,000 addresses: one table gives up, the others answer")
    push(WEB, [("access ...", {"src_ip": f"10.{i >> 16}.{i >> 8 & 255}.{i & 255}", "country": "NL", "status": "403"}) for i in range(21000)])
    began = time.monotonic()
    _, t = tables()
    say("answered in time", True, time.monotonic() - began < logdoor.REPLY_SECONDS)
    say("web_refused says why", "too many different rows: a flood, or somebody hiding", t["web_refused"].get("problem"))
    say("only that one failed", ["web_refused"], [n for n, x in t.items() if "problem" in x])
    say("web still counts them", 21000, max(r["lines"] for r in t["web"]["rows"]))
    say("loki-oracle did not restart", "0", docker("inspect", "-f", "{{.RestartCount}}", LOKI))
    names = {l.split("{")[0].split(" ")[0] for l in urllib.request.urlopen(logdoor.LOKI_ORACLE + "/metrics").read().decode().splitlines()}
    say("the metrics that the alerts use", set(), {"loki_distributor_lines_received_total", "loki_distributor_bytes_received_total",
                                                   "loki_ingester_memory_streams", "process_start_time_seconds"} - names)


def flood_lab(tmp):
    print("-- a flood in the gateway's log hides nobody else")
    line = '{{"time":"t","port":"9443","remote":"r","client":"{}","verify":"{}","method":"POST","uri":"/x","status":403}}\n'
    with open(tmp / "access.json", "w") as f:
        for i in range(30000):
            f.write(line.format("CN=oracle-logs.client.home.arpa", "SUCCESS"))
            f.write(line.format("CN=hermes.client.home.arpa", "SUCCESS") if i % 300 == 0 else "")
            f.write(line.format(f"CN=fake{i}", "FAILED:self-signed certificate") if i % 3 == 0 else "")
    conf = (HOST / "proxy-alloy.alloy").read_text()
    url = "http://192.168.9.162:3100/loki/api/v1/push"
    assert conf.count(url) == 1
    (tmp / "config.alloy").write_text(conf.replace(url, f"http://{LOKI}:3100/loki/api/v1/push"))
    image = yaml.safe_load((HOST / "compose.yaml").read_text())["services"]["proxy-alloy"]["image"]
    docker("run", "-d", "--name", ALLOY, "--network", NET, "-v", f"{tmp}:/var/log/proxy:ro", image,
           "run", "--disable-reporting", "--storage.path=/tmp/data", "/var/log/proxy/config.alloy")
    ask = urllib.parse.urlencode({"query": '{service_name="hermes-homelab-gateway"}', "limit": 5000, "since": "1h"})

    def seen():
        result = json.load(urllib.request.urlopen(f"{logdoor.LOKI_ORACLE}/loki/api/v1/query_range?{ask}"))["data"]["result"]
        rows = [json.loads(v[1]) for s in result for v in s["values"]]
        return Counter(r["client"].split(".")[0] if r["verify"] == "SUCCESS" else "not verified" for r in rows), result
    until("the gateway's lines", lambda: seen()[0]["CN=hermes"] == 100, 30)
    time.sleep(2)
    counts, result = seen()
    say("every line about hermes", 100, counts["CN=hermes"])
    say("the flood is cut", True, 200 <= counts["CN=oracle-logs"] < 400 and 200 <= counts["not verified"] < 400)
    say("the helper label is gone", False, any("caller" in s["stream"] for s in result))


if __name__ == "__main__":
    try:
        lab()
        with tempfile.TemporaryDirectory(dir=Path.home()) as tmp:
            flood_lab(Path(tmp))
    finally:
        docker("rm", "-f", LOKI, ALLOY, check=False)
        docker("volume", "rm", DATA, check=False)
        docker("network", "rm", NET, check=False)
    sys.exit(f"{len(bad)} WRONG: {bad}" if bad else 0)

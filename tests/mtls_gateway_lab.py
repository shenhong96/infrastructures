"""The gateway's two listeners and roles/pki_identity's script, for real: nginx with the stack's own files
and mounts, the real coverage API behind it, a throwaway step-ca, and a Debian "host" that issues, renews and reloads.
Needs Docker and PyYAML: python3 tests/mtls_gateway_lab.py"""
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_pki_identity import ROLE, ROOT, STACK, readme_identity, render_conf  # noqa: E402

STEP_CA = "smallstep/step-ca:0.30.2"
STEP_CLI = "smallstep/step-cli:" + re.search(r"/v([\d.]+)/step-cli_", (ROLE / "defaults/main.yml").read_text()).group(1)
RUN = f"mtlsgw-{os.getpid()}"  # two runs at once must not remove each other's containers
IMAGE = f"{RUN}-img"
POD, HOST, NGINX, CA, COVERAGE = (f"{RUN}-{n}" for n in ("pod", "host", "nginx", "ca", "coverage"))  # all share the pod's network
MON, PROMETHEUS, NET = f"{RUN}-mon", f"{RUN}-prometheus", f"{RUN}-net"  # CT 122: a second pod, since both have a port 9443
VOLUMES = {n: f"{RUN}-{n}" for n in ("pki", "lab", "wake", "log")}
SERVER, CALLER, CANARY = "gateway.mtls.home.arpa", "hermes.client.home.arpa", "s3cretcanary"

# Every address nginx proxies to except coverage, answering with the path it was asked for.
UPSTREAM = """
import os, socket, socketserver, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"upstream " + self.path.encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    do_POST = do_GET
    def address_string(self): return "-"
    def log_message(self, *a): pass
class U(socketserver.ThreadingMixIn, socketserver.UnixStreamServer): pass
for port in map(int, sys.argv[1:]):
    threading.Thread(target=ThreadingHTTPServer(("", port), H).serve_forever).start()
if not os.path.exists("/wake"): sys.exit()
if os.path.exists("/wake/diag.sock"): os.unlink("/wake/diag.sock")
u = U("/wake/diag.sock", H); os.chmod("/wake/diag.sock", 0o666); u.serve_forever()
"""

LEAF = """{"subject": {"commonName": "%s"}, "dnsNames": ["%s"], "keyUsage": ["digitalSignature"], "extKeyUsage": ["%s"]}"""

SETUP = r"""
ids="gateway alertmanager gateway-client coverage prometheus"; cd /lab
step certificate create Root root.crt root.key --profile root-ca --no-password --insecure
step certificate create Int int.crt int.key --profile intermediate-ca --ca root.crt --ca-key root.key --no-password --insecure
step certificate create Other other.crt other.key --profile root-ca --no-password --insecure
for n in $ids; do
  mkdir -p /etc/pki-identity/$n
  step crypto jwk create $n.pub $n.jwk --kty EC --crv P-256 --use sig --no-password --insecure
  cp $n.jwk /etc/pki-identity/; cp root.crt /etc/pki-identity/$n/root_ca.crt
done
"""


def docker(*args, check=True, stdin=None):
    r = subprocess.run(["docker", *args], capture_output=True, text=True, input=stdin)
    if check and r.returncode:
        sys.exit(f"docker {' '.join(args)[:200]}\n{r.stdout}{r.stderr}")
    return r


def host(script, check=True):
    return docker("exec", "-i", HOST, "sh", "-ec", script, check=check)


def write(path, text):
    docker("exec", "-i", HOST, "sh", "-c", f"cat > {path}", stdin=text)


bad = []


def say(what, want, got):
    ok = got == want if not hasattr(want, "search") else bool(want.search(got))
    print(f"{'ok   ' if ok else 'WRONG'} {what}" + ("" if ok else f": wanted {want!r}, got {got!r}"), flush=True)
    if not ok:
        bad.append(what)


def curl(url, *args, cert=None, ca="/lab/root.crt"):
    """'<status> <body>', or 'curl <exit code> <error>' when there was no answer."""
    tls = ["--cacert", ca, "--resolve", f"{SERVER}:9443:127.0.0.1", "--resolve", "gateway.home.arpa:9443:127.0.0.1"]
    tls += ["--cert", f"/lab/{cert}.crt", "--key", f"/lab/{cert}.key"] if cert else []
    r = docker("exec", HOST, "curl", "-sS", "-m", "10", "-w", "\n%{http_code}", *tls, *args, url, check=False)
    if r.returncode:
        return f"curl {r.returncode} {r.stderr.strip()}"
    body, _, code = r.stdout.rpartition("\n")
    return f"{code} {body}"


def plain(path, *args):
    return curl("http://127.0.0.1:9091" + path, *args)


def mtls(path="/api/v1/query?query=up", *args, cert="hermes", **kw):
    return curl(f"https://{SERVER}:9443{path}", *args, cert=cert, **kw)


def leaf(name, cn, usage="clientAuth", ca="int", life="--not-after 24h"):
    write(f"/lab/{name}.tpl", LEAF % (cn, cn, usage))
    host(f"cd /lab; step certificate create '{cn}' {name}.crt {name}.key --template {name}.tpl --ca {ca}.crt --ca-key {ca}.key "
         f"{life} --kty EC --crv P-256 --no-password --insecure -f; [ {ca} = other ] || cat int.crt >> {name}.crt")


def served():
    """Serial of the certificate nginx presents."""
    return host(f"openssl s_client -connect 127.0.0.1:9443 -servername {SERVER} </dev/null 2>/dev/null | openssl x509 -noout -serial",
                check=False).stdout.strip()


def on_disk(name="gateway", of="tls.crt tls.key"):
    return host(f"cd /etc/pki-identity/{name}; sha256sum {of}; stat -c %Y {of}", check=False).stdout


def serial(name="gateway"):
    return host(f"openssl x509 -noout -serial -in /etc/pki-identity/{name}/tls.crt").stdout.strip()


def run(name="gateway"):
    r = docker("exec", HOST, "pki-identity", name, check=False)
    time.sleep(1)  # nginx -s reload returns before the new workers serve
    return r


def until(what, probe):
    for _ in range(40):
        if probe():
            return
        time.sleep(0.5)
    sys.exit(f"{what} never came up")


def start_nginx(name=NGINX, pod=POD, stack=STACK, service="hermes-homelab-gateway", **env):
    svc = yaml.safe_load((stack / "compose.yaml").read_text())["services"][service]
    named = {"/run/diag-wake": VOLUMES["wake"], "proxylog": VOLUMES["log"]}
    mounts = []
    for v in svc["volumes"]:
        src, dst, *ro = v.split(":")
        if src.startswith("/etc/pki-identity/"):
            mounts += ["--mount", f"type=volume,src={VOLUMES['pki']},dst={dst},volume-subpath={src.split('/')[3]},readonly"]
        else:
            src = str(stack / src) if src.startswith("./") else named[src]
            mounts += ["-v", ":".join([src, dst, *ro])]
    env = [a for k, v in {**svc.get("environment", {}), **env}.items() for a in ("-e", f"{k}={v}")]
    docker("run", "-d", "--name", name, "--network", f"container:{pod}", *mounts, *env, svc["image"])


def up9091():
    until("9091", lambda: plain("/api/v1/query").startswith("200"))


def logged():
    """The access log, without what differs between any two requests."""
    lines = docker("exec", HOST, "cat", "/log/access.json").stdout.splitlines()
    return [{k: v for k, v in json.loads(line).items() if k not in ("time", "request_time", "port")} for line in lines]


def setup():
    docker("build", "-q", "-t", IMAGE, "-", stdin=f"""FROM debian:13
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends docker-cli openssl curl ca-certificates >/dev/null
COPY --from={STEP_CLI} /usr/local/bin/step /usr/local/bin/step
""")
    docker("network", "create", NET)
    docker("run", "-d", "--name", MON, "--cap-add", "NET_ADMIN", "--network", NET, "--network-alias", "prometheus", "python:3.13-alpine", "sh", "-c",
           "ip addr add 192.168.9.162/32 dev lo; exec python3 -c \"$0\" 9090 3110", UPSTREAM)
    docker("run", "-d", "--name", POD, "--cap-add", "NET_ADMIN", "--network", NET, "-v", f"{VOLUMES['wake']}:/wake", "python:3.13-alpine", "sh", "-c",
           f"for a in 192.168.9.156 192.168.9.151; do ip addr add $a/32 dev lo; done; ip route add 192.168.9.162/32 via $(getent hosts {MON} | cut -d' ' -f1); "
           "exec python3 -c \"$0\" 7777", UPSTREAM)
    docker("run", "-d", "--init", "--name", HOST, "--network", f"container:{POD}", "-v", f"{VOLUMES['pki']}:/etc/pki-identity",
           "-v", f"{VOLUMES['lab']}:/lab", "-v", f"{VOLUMES['log']}:/log", "-v", "/var/run/docker.sock:/var/run/docker.sock",
           "-v", f"{ROLE / 'files/pki-identity'}:/usr/local/sbin/pki-identity:ro", IMAGE, "sleep", "infinity")
    host(SETUP)

    def provisioner(name, cn, usage):
        return {"type": "JWK", "name": name, "key": json.loads(host(f"cat /lab/{name}.pub").stdout),
                "options": {"x509": {"template": LEAF % (cn, cn, usage)}},
                "claims": {"minTLSCertDuration": "1h", "maxTLSCertDuration": "720h", "defaultTLSCertDuration": "168h"}}

    write("/lab/ca.json", json.dumps({
        "root": "/lab/root.crt", "crt": "/lab/int.crt", "key": "/lab/int.key", "address": ":9000", "dnsNames": ["127.0.0.1"],
        "db": {"type": "badgerv2", "dataSource": "/tmp/db"},
        "authority": {"provisioners": [provisioner("gateway", SERVER, 'serverAuth", "clientAuth'),
                                       provisioner("alertmanager", "alertmanager.client.home.arpa", "clientAuth"),
                                       provisioner("gateway-client", "gateway.client.home.arpa", "clientAuth"),
                                       provisioner("coverage", "coverage.mtls.home.arpa", 'serverAuth", "clientAuth'),
                                       provisioner("prometheus", "prometheus.mtls.home.arpa", 'serverAuth", "clientAuth')]}}))
    docker("run", "-d", "--name", CA, "-u", "0", "--network", f"container:{POD}", "-v", f"{VOLUMES['lab']}:/lab",
           "--entrypoint", "step-ca", STEP_CA, "/lab/ca.json")
    until("step-ca", lambda: host("step ca health --ca-url https://127.0.0.1:9000 --root /lab/root.crt", check=False).returncode == 0)

    write("/lab/config.json", json.dumps({"bind": "192.168.9.156", "port": 8795, "mtls_port": 8796, "allow": ["192.168.9.156"]}))
    docker("run", "-d", "--name", COVERAGE, "--network", f"container:{POD}", "-v", f"{VOLUMES['pki']}:/etc/pki-identity:ro",
           "-v", f"{VOLUMES['lab']}:/lab:ro", "-v", f"{ROOT / 'ansible/roles/vpn/files/coverage'}:/src:ro", "python:3.13-alpine", "sh", "-c",
           "mkdir /root/coverage; cp /src/*.py /lab/config.json /root/coverage; exec python3 /root/coverage/coverage.py serve")
    readme = [readme_identity(n) for n in ("gateway", "gateway-client", "coverage", "prometheus")]
    for identity in readme:
        for key in identity.keys() & {"reload", "check"}:
            identity[key] = identity[key].replace("hermes-homelab-gateway", NGINX).replace("prometheus-mtls", PROMETHEUS)
    client = {"name": "alertmanager", "cn": "alertmanager.client.home.arpa", "owner": "nobody", "group": "nogroup", "mode": "0400",
              "reload": "echo reloaded >> /lab/reloads"}
    for identity in (*readme, client):
        write(f"/etc/pki-identity/{identity['name']}.conf", render_conf(identity, "https://127.0.0.1:9000"))


def lab():
    setup()
    print("-- no certificate files")
    start_nginx()
    up9091()
    say("9091 answers", "200 upstream /api/v1/query?query=up", plain("/api/v1/query?query=up"))
    say("9443 is closed", re.compile("^curl 7 "), mtls(cert=None))
    say("nginx did not complain", "", "\n".join(re.findall(r".*\[(?:emerg|error|warn)\].*", docker("logs", NGINX).stderr)))

    print("-- unusable certificate files")
    leaf("hermes", CALLER)
    for what, files in {"garbage": "echo x > tls.crt; echo x > tls.key", "no key": "cp /lab/hermes.crt tls.crt",
                        "another key": "cp /lab/hermes.crt tls.crt; cp /lab/int.key tls.key",
                        "no root": "cp /lab/hermes.crt tls.crt; cp /lab/hermes.key tls.key; mv root_ca.crt ../root"}.items():
        host(f"cd /etc/pki-identity/gateway; {files}")
        docker("restart", NGINX)
        up9091()
        say(f"{what}: 9091 up, 9443 closed", re.compile("^curl 7 "), mtls(cert=None))
        host("cd /etc/pki-identity/gateway; rm -f tls.*; [ ! -e ../root ] || mv ../root root_ca.crt")
    docker("restart", NGINX)
    up9091()

    print("-- 9443 is taken")

    def squat():
        p = subprocess.Popen(["docker", "exec", HOST, "openssl", "s_server", "-accept", "9443", "-cert", "/lab/hermes.crt", "-key", "/lab/hermes.key"],
                             stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
        time.sleep(1)
        return p

    def free(squatter):
        host("kill $(pidof openssl)")
        squatter.wait(10)

    squatter = squat()
    say("first certificate: the run fails", True, run().returncode != 0)
    say("  and is not forgotten", "/etc/pki-identity/gateway.reload-pending\n", host("ls /etc/pki-identity/*pending", check=False).stdout)
    docker("restart", NGINX)
    time.sleep(3)
    say("at start: 9091 up", re.compile("^200 "), plain("/api/v1/query"))
    say("  and nginx is not restarting", "true 0\n", docker("inspect", "-f", "{{.State.Running}} {{.RestartCount}}", NGINX).stdout)
    free(squatter)
    say("freed: the next run opens it", (0, "400"), (run().returncode, mtls(cert=None)[:3]))
    docker("stop", NGINX)
    squatter = squat()
    docker("start", NGINX)
    up9091()
    say("taken at a later start, nothing due: every run fails", (True, True), (run().returncode != 0, run().returncode != 0))
    free(squatter)
    say("  freed: the next run opens it", (0, "400"), (run().returncode, mtls(cert=None)[:3]))
    say("  and the one after has nothing to do", 0, run().returncode)
    host("rm /etc/pki-identity/gateway/tls.*")
    host(f"docker exec {NGINX} /docker-entrypoint.d/40-mtls.sh reload")
    time.sleep(1)

    print("-- first certificate")
    started = docker("inspect", "-f", "{{.State.StartedAt}}", NGINX).stdout
    r = run()
    say("minted", (0, True), (r.returncode, r.returncode == 0 or r.stderr))
    say("9443 opened without a restart", started, docker("inspect", "-f", "{{.State.StartedAt}}", NGINX).stdout)
    say("subject and name", re.compile(rf"subject=CN ?= ?{SERVER}\n(?s:.*)DNS:{SERVER}\n$"),
        host("openssl x509 -noout -subject -ext subjectAltName -in /etc/pki-identity/gateway/tls.crt").stdout)
    say("P-256, 7 days", ["1", "1"], host("cd /etc/pki-identity/gateway; openssl x509 -noout -text -in tls.crt | grep -c prime256v1; "
        "openssl x509 -noout -checkend 600000 -in tls.crt >/dev/null && ! openssl x509 -noout -checkend 605000 -in tls.crt >/dev/null && echo 1").stdout.split())
    say("modes", "644 root root\n600 root root\n", host("cd /etc/pki-identity/gateway; stat -c '%a %U %G' tls.crt tls.key").stdout)
    say("nothing else in the mounted folder", "root_ca.crt\ntls.crt\ntls.key\n", host("ls -A /etc/pki-identity/gateway").stdout)

    print("-- who gets in on 9443")
    say("hermes", "200 upstream /api/v1/query?query=up", mtls())
    for v in ("1.2", "1.3"):
        say(f"hermes, TLS {v}", re.compile("^200 "), mtls("/api/v1/query", f"--tlsv{v}", "--tls-max", v))
    say("TLS 1.1 refused", re.compile("^curl 35 "), mtls("/api/v1/query", "--tlsv1.0", "--tls-max", "1.1", "--ciphers", "DEFAULT@SECLEVEL=0"))
    say("no certificate", re.compile("^400 (?s:.*)No required SSL certificate was sent"), mtls(cert=None))
    leaf("alien", CALLER, ca="other")
    leaf("expired", CALLER, life="--not-before -48h --not-after -24h")
    leaf("serveronly", CALLER, usage="serverAuth")
    for name, reason in {"alien": "unable to|self.signed", "expired": "certificate has expired", "serveronly": "unsuitable certificate purpose|unsupported"}.items():
        say(f"{name} certificate", re.compile("^400 (?s:.*)The SSL certificate error"), mtls(cert=name))
        chain = host(f"openssl verify -purpose sslclient -CAfile /lab/root.crt -untrusted /lab/{name}.crt /lab/{name}.crt 2>&1", check=False)
        say(f"  because", re.compile(reason), chain.stdout + chain.stderr)
    for i, cn in enumerate(["alertmanager.client.home.arpa", "x" + CALLER, CALLER + ".evil", CALLER.upper(), CALLER.replace(".", "-")]):
        leaf(f"wrong{i}", cn)
        say(f"right CA, {cn}", re.compile("^403 "), mtls(cert=f"wrong{i}"))
    ticket = "openssl s_client -connect 127.0.0.1:9443 -tls1_2 -cert /lab/hermes.crt -key /lab/hermes.key -reconnect </dev/null 2>/dev/null"
    say("no session is resumed", ["6", "0"], host(f"{ticket} > /tmp/s; grep -c ^New, /tmp/s; grep -c ^Reused, /tmp/s || true").stdout.split())

    print("-- whom the client accepts")
    say("server under another name", re.compile("^curl 60 .*gateway.home.arpa"), curl("https://gateway.home.arpa:9443/", cert="hermes"))
    say("server by address", re.compile("^curl 60 .*127.0.0.1"), curl("https://127.0.0.1:9443/", cert="hermes"))
    say("server from another CA", re.compile("^curl 60 .*certificate"), mtls(ca="/lab/other.crt"))

    print("-- both listeners alike")
    requests = [("/api/v1/query?query=" + CANARY,), ("/api/v1/label/job/values",), ("/api/v1/admin/tsdb",), ("/" + CANARY,), ("/homepage/x",),
                ("/coverage/list?k=" + CANARY,), ("/coverage/watch", "-d", CANARY), ("/coverage/other", "-d", CANARY),
                ("/coverage/watch", "-d", "x" * 5000), ("/logs/v1/units",), ("/logs/v1/other",), (f"/diag/sonarr/{CANARY}?apikey={CANARY}",),
                (f"/diag/{CANARY}",), ("/api/v1/query", "-X", "DELETE"), ("/api/v1/query", "-H", f"Authorization: Bearer {CANARY}"),
                ("/coverage/%2e%2e/api/v1/admin",), ("/api/v1/query", "-H", "X: " + CANARY * 3000)]
    n = len(logged())
    answers = [plain(*r) for r in requests]
    a = logged()[n:]
    say("same answers", answers, [mtls(*r) for r in requests])
    b = logged()[n + len(a):]
    say("a log line each", len(requests), len(a))
    say("same log lines", a, b)
    ports = [json.loads(x)["port"] for x in docker("exec", HOST, "cat", "/log/access.json").stdout.splitlines()[-len(a + b):]]
    say("but for the port", ["9091"] * len(a) + ["9443"] * len(b), ports)
    n = len(logged())
    mtls(f"/{CANARY}?k={CANARY}", cert=None)
    mtls(f"/{CANARY}?k={CANARY}", cert="alien")
    mtls(f"/{CANARY}?k={CANARY}", cert="wrong0")
    say("refused callers' unknown paths are withheld too", [("[withheld]", 400), ("[withheld]", 400), ("[withheld]", 403)],
        [(x["uri"], x["status"]) for x in logged()[n:]])
    everything = docker("logs", NGINX)
    say("no canary in any log", 0, (everything.stdout + everything.stderr + docker("exec", HOST, "cat", "/log/access.json").stdout).count(CANARY))

    print("-- renewal")
    before = on_disk()
    say("nothing due: exit 0", 0, run().returncode)
    say("nothing due: files untouched", before, on_disk())
    key = on_disk(of="tls.key")

    def aged(life="--not-before -72h --not-after 96h"):
        """A certificate of the CA's, with the key on disk, 3 of its 7 days old."""
        host(f"cd /etc/pki-identity/gateway; step certificate create {SERVER} tls.crt --key tls.key --template /lab/gw.tpl --ca /lab/int.crt "
             f"--ca-key /lab/int.key {life} -f; cat /lab/int.crt >> tls.crt; chmod 644 tls.crt")
        host(f"docker exec {NGINX} /docker-entrypoint.d/40-mtls.sh reload", check=False)
        time.sleep(1)

    write("/lab/gw.tpl", LEAF % (SERVER, SERVER, 'serverAuth", "clientAuth'))
    aged()
    old = serial()
    say("the old one is served", old, served())
    r = run()
    say("due: exit 0", (0, ""), (r.returncode, "" if r.returncode == 0 else r.stderr))
    say("due: a new one, same key", (True, key), (serial() != old, on_disk(of="tls.key")))
    say("nginx serves the new one", serial(), served())
    say("still no restart", started, docker("inspect", "-f", "{{.State.StartedAt}}", NGINX).stdout)
    say("hermes still gets in", re.compile("^200 "), mtls())

    print("-- two reloads at once")
    twice = "{ s reload || echo failed; } & sleep 0.0%02d; s reload || echo failed; wait"
    lost = [i for i in range(100) if "failed" in host(f"s() {{ docker exec {NGINX} /docker-entrypoint.d/40-mtls.sh $1; }}; " + twice % i).stdout or host("sleep 0.3; openssl s_client -connect 127.0.0.1:9443 </dev/null 2>/dev/null | grep -c BEGIN", check=False).stdout.strip() != "1"]
    say("9443 stays open", [], lost)

    print("-- expired")
    aged("--not-before -48h --not-after -24h")
    say("the client refuses it", re.compile("^curl 60 .*expired"), mtls())
    old = serial()
    say("minted again", (0, True), (run().returncode, serial() != old))
    say("hermes gets in", re.compile("^200 "), mtls())

    print("-- the consumer is down")
    aged()
    docker("stop", NGINX)
    say("fails", True, run().returncode != 0)
    docker("start", NGINX)
    up9091()
    new = on_disk()
    say("next run reloads, exit 0", (0, new, False), (run().returncode, on_disk(), "pending" in host("ls /etc/pki-identity").stdout))

    aged()
    docker("stop", NGINX)
    host("touch /etc/pki-identity/gateway.reload-pending")
    old = serial()
    say("and still renews what is due", (True, True), (run().returncode != 0, serial() != old))
    docker("start", NGINX)
    up9091()
    say("then catches up", (0, serial()), (run().returncode, served()))

    print("-- the CA is down")
    aged()
    docker("stop", CA)
    before, old = on_disk(), served()
    say("due: fails", True, run().returncode != 0)
    say("due: files untouched and still served", (before, old), (on_disk(), served()))
    say("hermes still gets in", re.compile("^200 "), mtls())
    aged("--not-before -1h --not-after 167h")
    say("not due: exit 0", 0, run().returncode)
    aged("--not-before -48h --not-after -24h")
    before = on_disk()
    say("expired: fails, files untouched", (True, before), (run().returncode != 0, on_disk()))
    docker("start", CA)
    until("step-ca", lambda: host("step ca health --ca-url https://127.0.0.1:9000 --root /lab/root.crt", check=False).returncode == 0)
    say("CA back: minted, hermes gets in", (0, "200"), (run().returncode, mtls()[:3]))

    print("-- a client identity, with an owner")
    for _ in range(2):
        say("exit 0", 0, run("alertmanager").returncode)
    say("owner and mode of the key", "400 nobody nogroup\n", host("stat -c '%a %U %G' /etc/pki-identity/alertmanager/tls.key").stdout)
    say("reloaded once in two runs", "reloaded\n", host("cat /lab/reloads").stdout)
    host("cp /lab/gateway.jwk /etc/pki-identity/alertmanager.jwk; rm /etc/pki-identity/alertmanager/tls.crt")
    say("another identity's key mints nothing", (True, "root_ca.crt\ntls.key\n"),
        (run("alertmanager").returncode != 0, host("ls /etc/pki-identity/alertmanager").stdout))
    say("no leftovers", "", host("ls -A /etc/pki-identity | grep '^\\.' || true").stdout)

    print("-- the gateway to coverage")
    plain_answer = plain("/coverage/shows")
    say("plain, by default", re.compile("^200 .*ok.*true"), plain_answer)

    def upstream():
        return host(f"docker exec {NGINX} cat /etc/nginx/upstream/coverage.conf").stdout.strip().split("proxy_pass ")[-1]

    def answers(path="/coverage/shows"):
        return plain(path)[:3], mtls(path)[:3]

    def switch(**env):
        docker("rm", "-f", NGINX)
        start_nginx(**env)
        up9091()

    def reload():
        code = docker("exec", NGINX, "/docker-entrypoint.d/40-mtls.sh", "reload", check=False).returncode
        time.sleep(1)
        return code

    switch(COVERAGE_MTLS="on")
    say("on, no certificate: starts, stays plain", ("http://192.168.9.156:8795;", ("200", "200")), (upstream(), answers()))
    say("  and says so", True, "coverage stays plain" in docker("logs", NGINX).stderr)
    say("  a reload then fails, on plain", (True, "http://192.168.9.156:8795;"), (reload() != 0, upstream()))
    started = docker("inspect", "-f", "{{.State.StartedAt}}", NGINX).stdout
    say("certificate minted: goes TLS without a restart", (0, "https://192.168.9.156:8796;", started),
        (run("gateway-client").returncode, upstream(), docker("inspect", "-f", "{{.State.StartedAt}}", NGINX).stdout))
    say("coverage has none yet: 502, the rest works", (("502", "502"), ("200", "200")), (answers(), answers("/api/v1/query")))
    say("coverage's minted: answers at once", (0, plain_answer, ("200", "200")), (run("coverage").returncode, plain("/coverage/shows"), answers()))
    say("a write gets through too", re.compile("^400 .*ok.*false"), plain("/coverage/watch", "-d", "{}"))

    def impostor(cn="coverage.mtls.home.arpa", **kw):
        leaf("impostor", cn, usage='serverAuth", "clientAuth', **kw)
        host("cp /lab/impostor.crt /etc/pki-identity/coverage/tls.crt; cp /lab/impostor.key /etc/pki-identity/coverage/tls.key")
        return answers()

    # nginx logs no reason, so each refusal below differs from this one in a single thing.
    say("same CA and name by hand: accepted", ("200", "200"), impostor())
    say("server with another name", ("502", "502"), impostor("gateway.mtls.home.arpa"))
    say("server from another CA", ("502", "502"), impostor(ca="other"))
    say("server expired", ("502", "502"), impostor(life="--not-before -48h --not-after -24h"))
    say("script repairs it, no restart", (0, ("200", "200")), (run("coverage").returncode, answers()))
    host("cp /etc/pki-identity/gateway-client/tls.key /lab/keep; cp /lab/hermes.key /etc/pki-identity/gateway-client/tls.key")
    docker("restart", NGINX)
    up9091()
    say("bad client files at start: plain, 9443 up", ("http://192.168.9.156:8795;", ("200", "200")), (upstream(), answers()))
    aged()
    old = serial()
    say("  the listener still renews, the run fails", (True, True, True), (run().returncode != 0, serial() != old, served() == serial()))
    host("cp /lab/keep /etc/pki-identity/gateway-client/tls.key")
    say("  repaired, nothing due: the next run turns it on", (0, "https://192.168.9.156:8796;", ("200", "200")), (run("gateway-client").returncode, upstream(), answers()))
    host("echo x > /etc/pki-identity/gateway-client/tls.key")
    say("bad client files at a reload: plain, 9443 up, reload fails", (True, "http://192.168.9.156:8795;", ("200", "200")), (reload() != 0, upstream(), answers()))
    host("cp /lab/keep /etc/pki-identity/gateway-client/tls.key; echo x > /etc/pki-identity/gateway/tls.key")
    say("bad listener files at a reload: coverage on, reload fails", (True, "https://192.168.9.156:8796;", "200"), (reload() != 0, upstream(), plain("/coverage/shows")[:3]))
    say("  repaired by the next run", (0, ("200", "200")), (run().returncode, answers()))
    last = [json.loads(x)["upstream_addr"] for x in docker("exec", HOST, "tail", "-n1", "/log/access.json").stdout.splitlines()]
    say("the log names coverage's port", ["192.168.9.156:8796"], last)
    switch()
    say("switched off: plain", ("http://192.168.9.156:8795;", ("200", "200")), (upstream(), answers()))

    print("-- the gateway to Prometheus")
    host("rm -f /etc/pki-identity/gateway-client/tls.*")
    start_nginx(PROMETHEUS, MON, ROOT / "stacks/monitoring-server", "prometheus-mtls")

    def direct(path="/api/v1/query?query=up", *args, cert="gw"):
        """Straight to CT 122's port, past the gateway."""
        return curl(f"https://prometheus.mtls.home.arpa:9443{path}", "--connect-to", "::192.168.9.162:9443", *args, cert=cert)

    switch(PROMETHEUS_MTLS="on", COVERAGE_MTLS="on")
    up = lambda: host(f"docker exec {NGINX} cat /etc/nginx/upstream/prometheus.conf").stdout.strip().split("proxy_pass ")[-1]
    say("on, no certificates: starts, stays plain", ("http://192.168.9.162:9090;", ("200", "200")), (up(), answers("/api/v1/query")))
    say("no certificate: runs with no port", ("true 0\n", True),
        (docker("inspect", "-f", "{{.State.Running}} {{.RestartCount}}", PROMETHEUS).stdout, direct(cert=None).startswith("curl 7 ")))
    say("the gateway's minted: 502 until Prometheus has one", (0, "https://192.168.9.162:9443;", ("502", "502"), ("200", "200")),
        (run("gateway-client").returncode, up(), answers("/api/v1/query"), answers()))
    say("Prometheus' minted: answers", (0, "200 upstream /api/v1/query?query=up", ("200", "200")),
        (run("prometheus").returncode, plain("/api/v1/query?query=up"), answers("/api/v1/label/job/values")))
    say("logs, past it, still answer", ("200", "200"), answers("/logs/v1/units"))
    leaf("gw", "gateway.client.home.arpa")
    say("the gateway's certificate", "200 upstream /api/v1/query?query=up", direct())
    for path in ("/", "/metrics", "/api/v1/admin/tsdb", "/api/v1/write", "/api/v1/status/config", "/api/v1/query/x", "/api/v1/query%0a", "/-/reload"):
        say(f"refused path {path}", "403", direct(path)[:3])
    for method in ("POST", "PUT", "DELETE"):
        say(f"refused method {method}", "403", direct("/api/v1/query", "-X", method)[:3])
    say("no certificate", re.compile("^400 (?s:.*)No required SSL certificate was sent"), direct(cert=None))
    leaf("gwalien", "gateway.client.home.arpa", ca="other")
    leaf("gwexpired", "gateway.client.home.arpa", life="--not-before -48h --not-after -24h")
    for name in ("gwalien", "gwexpired"):
        say(f"{name[2:]} certificate", re.compile("^400 (?s:.*)The SSL certificate error"), direct(cert=name))
    say("hermes, right CA", "403", direct(cert="hermes")[:3])
    direct(f"/{CANARY}?k={CANARY}")
    log = docker("logs", PROMETHEUS)
    say("its log names callers, not paths", (True, 0), ('"CN=hermes.client.home.arpa" GET 403' in log.stdout, (log.stdout + log.stderr).count(CANARY)))
    old = host("sha256sum /etc/pki-identity/prometheus/tls.crt").stdout
    for what, cn, kw in (("another name", "coverage.mtls.home.arpa", {}), ("another CA", "prometheus.mtls.home.arpa", {"ca": "other"}),
                         ("expired", "prometheus.mtls.home.arpa", {"life": "--not-before -48h --not-after -24h"})):
        leaf("impostor", cn, usage='serverAuth", "clientAuth', **kw)
        host(f"cp /lab/impostor.crt /etc/pki-identity/prometheus/tls.crt; cp /lab/impostor.key /etc/pki-identity/prometheus/tls.key; "
             f"docker exec {PROMETHEUS} /docker-entrypoint.d/40-mtls.sh reload")
        time.sleep(1)
        say(f"server with {what}: 502, coverage works", (("502", "502"), ("200", "200")), (answers("/api/v1/query"), answers()))
    say("script repairs it", (0, True, ("200", "200")),
        (run("prometheus").returncode, old != host("sha256sum /etc/pki-identity/prometheus/tls.crt").stdout, answers("/api/v1/query")))
    host("echo x > /etc/pki-identity/prometheus/tls.key")
    docker("restart", PROMETHEUS)
    time.sleep(3)
    say("bad files at start: runs with no port", ("true 0\n", True),
        (docker("inspect", "-f", "{{.State.Running}} {{.RestartCount}}", PROMETHEUS).stdout, direct().startswith("curl 7 ")))
    switch()
    say("switched off: plain", ("http://192.168.9.162:9090;", ("200", "200")), (up(), answers("/api/v1/query")))

    print("-- roll back")
    host("rm /etc/pki-identity/gateway/tls.* /etc/pki-identity/gateway.*")
    host(f"docker exec {NGINX} /docker-entrypoint.d/40-mtls.sh reload")
    time.sleep(1)
    say("9443 is closed", re.compile("^curl 7 "), mtls())
    say("9091 answers", re.compile("^200 "), plain("/api/v1/query"))


def cleanup():
    docker("rm", "-f", NGINX, PROMETHEUS, CA, COVERAGE, HOST, POD, MON, check=False)
    docker("network", "rm", NET, check=False)
    docker("volume", "rm", "-f", *VOLUMES.values(), check=False)
    docker("rmi", "-f", IMAGE, check=False)


if __name__ == "__main__":
    try:
        lab()
    finally:
        cleanup()
    print(f"{len(bad)} wrong")
    sys.exit(bool(bad))

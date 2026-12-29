"""Alertmanager with the stack's own config, start script and mounts, sending to a receiver that asks for a
client certificate. Needs Docker, PyYAML and cryptography: python3 tests/mtls_alertmanager_lab.py"""
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from throwaway_ca import CA, HOUR, x509  # noqa: E402

STACK = Path(__file__).resolve().parent.parent / "stacks/monitoring-server"
POD, AM = "mtlsam-receiver", "mtlsam-alertmanager"
SERVER, CALLER = "receiver.mtls.home.arpa", "alertmanager.client.home.arpa"

# Both of Oracle's ports; one line per delivery. A context per connection, so its certificate can change.
RECEIVER = r"""
import json, ssl, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        peer = self.connection.getpeercert() if isinstance(self.connection, ssl.SSLSocket) else {}
        print(json.dumps({"port": self.server.server_port, "path": self.path, "auth": self.headers["Authorization"], "receiver": body["receiver"],
                          "client": [v for rdn in peer.get("subject", ()) for _, v in rdn], "serial": peer.get("serialNumber"),
                          "tls": self.connection.version() if peer else None, "disks": body["groupLabels"].get("disk"),
                          "hosts": [a["labels"].get("host") for a in body["alerts"]], "names": sorted(a["labels"]["alertname"] for a in body["alerts"])}), flush=True)
        self.send_response(200); self.end_headers()
    def log_message(self, *a): pass
class S(ThreadingHTTPServer):
    def finish_request(self, request, address):
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.verify_mode = ssl.CERT_REQUIRED
        c.load_verify_locations("/server/root_ca.crt"); c.load_cert_chain("/server/tls.crt", "/server/tls.key")
        with c.wrap_socket(request, server_side=True) as s: H(s, address, self)
    def handle_error(self, *a): print("refused", repr(sys.exc_info()[1]), file=sys.stderr, flush=True)
threading.Thread(target=ThreadingHTTPServer(("10.0.96.1", 18864), H).serve_forever).start()
S(("10.0.96.1", 18865), H).serve_forever()
"""

bad = []


def docker(*args, check=True):
    r = subprocess.run(["docker", *args], capture_output=True, text=True)
    if check and r.returncode:
        sys.exit(f"docker {' '.join(args)[:200]}\n{r.stdout}{r.stderr}")
    return r


def say(what, want, got):
    ok = bool(want.search(got)) if hasattr(want, "search") else got == want
    print(f"{'ok   ' if ok else 'WRONG'} {what}" + ("" if ok else f": wanted {want!r}, got {got!r}"), flush=True)
    if not ok:
        bad.append(what)


def deliveries():
    return [json.loads(line) for line in docker("logs", POD).stdout.splitlines()]


count = 0


def heartbeat(wait=8):
    """Fires a Watchdog of its own group and returns its delivery, or None."""
    global count
    count += 1
    host = f"beat{count}"
    docker("exec", AM, "amtool", "--alertmanager.url=http://127.0.0.1:9093", "alert", "add", "alertname=Watchdog", f"host={host}")
    return arrived(host, wait)


def arrived(host, wait):
    for _ in range(wait * 4):
        if got := [d for d in deliveries() if host in d["hosts"]]:
            return got[0]
        time.sleep(0.25)


def start(tmp, **env):
    docker("rm", "-f", AM, check=False)
    svc = yaml.safe_load((STACK / "compose.yaml").read_text())["services"]["alertmanager"]
    mounts = []
    for v in svc["volumes"]:
        src, dst, *ro = v.split(":") if isinstance(v, str) else (v["source"], v["target"], *(["ro"] if v.get("read_only") else []))
        mounts += ["-v", ":".join([str(STACK / src) if src.startswith("./") else f"{tmp}/{Path(src).name}", dst, *ro])]
    variables = [a for k, v in {**svc["environment"], **env}.items() for a in ("-e", f"{k}={v}")]
    entry, *args = svc["entrypoint"]
    docker("run", "-d", "--name", AM, "--network", f"container:{POD}", *mounts, *variables, "--entrypoint", entry, svc["image"], *args, *svc["command"])
    for _ in range(40):
        if docker("exec", AM, "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:9093/-/ready", check=False).returncode == 0:
            return True
        time.sleep(0.25)
    return False


def swap(folder, make):
    """Replaces the files as roles/pki_identity does: each by a rename, the key first."""
    new = make(folder.parent / (folder.name + ".new"))
    for name in ("root_ca.crt", "tls.key", "tls.crt"):
        (new / name).chmod(0o644)
        os.replace(new / name, folder / name)


def lab(tmp):
    ca, other = CA(), CA()
    pki, server = tmp / "alertmanager", tmp / "server"
    for d in (pki, server, tmp / "data"):
        d.mkdir()
    (tmp / "data").chmod(0o777)
    (tmp / "hermes-bearer-token").write_text("t0ken")
    client = lambda **kw: swap(pki, lambda new: ca.leaf(new, CALLER, **kw))
    serve = lambda cn=SERVER, by=ca, **kw: swap(server, lambda new: by.leaf(new, cn, x509.ExtendedKeyUsageOID.SERVER_AUTH, **kw))
    serve()
    docker("run", "-d", "--name", POD, "--cap-add", "NET_ADMIN", "-v", f"{server}:/server:ro", "python:3.13-alpine", "sh", "-c",
           "ip addr add 10.0.96.1/32 dev lo; exec python3 -c \"$0\"", RECEIVER)

    print("-- switched off")
    say("starts without a certificate", True, start(tmp, HERMES_MTLS="off"))
    d = heartbeat() or {}
    say("plain, with the bearer", (18864, "/alertmanager", "Bearer t0ken", "hermes"), tuple(d.get(k) for k in ("port", "path", "auth", "receiver")))

    print("-- disk alerts")
    for name, disk in (("SmartHealthFailed", "d1"), ("SmartPendingSectors", "d1"), ("SmartNvmeWear", "cache")):
        docker("exec", AM, "amtool", "--alertmanager.url=http://127.0.0.1:9093", "alert", "add", f"alertname={name}", f"disk={disk}", "host=proxmox")
    docker("exec", AM, "amtool", "--alertmanager.url=http://127.0.0.1:9093", "alert", "add", "alertname=StorageSpaceLow", "host=proxmox")
    arrived("proxmox", 45)
    time.sleep(2)
    say("one message per disk, nothing else", [("cache", ["SmartNvmeWear"]), ("d1", ["SmartHealthFailed", "SmartPendingSectors"])],
        sorted((d["disks"], d["names"]) for d in deliveries() if "Watchdog" not in d["names"]))

    print("-- switched on")
    say("starts without a certificate", True, start(tmp, HERMES_MTLS="on"))
    say("stays plain", 18864, (heartbeat() or {}).get("port"))
    say("and says so", re.compile("hermes stays plain"), docker("logs", AM).stderr)
    for what in ("another key", *(f"{state} {f}" for f in ("root_ca.crt", "tls.crt", "tls.key") for state in ("empty", "garbage"))):
        client()
        if what == "another key":
            ca.leaf(tmp / "spare", CALLER)
            os.replace(tmp / "spare/tls.key", pki / "tls.key")
            (pki / "tls.key").chmod(0o644)
        else:
            state, f = what.split()
            (pki / f).write_text("" if state == "empty" else "garbage")
        say(f"{what}: starts, plain, says so", (True, 18864, True),
            (start(tmp, HERMES_MTLS="on"), (heartbeat() or {}).get("port"), bool(re.search("hermes stays plain: .*level=ERROR", docker("logs", AM).stderr))))
    client()
    before = len(deliveries())
    say("starts with one", True, start(tmp, HERMES_MTLS="on"))
    say("its trial start sent nothing", (before, ""), (len(deliveries()), "".join(re.findall("stays plain", docker("logs", AM).stderr))))
    d = heartbeat() or {}
    say("mTLS, the same path, bearer and receiver name", (18865, "/alertmanager", "Bearer t0ken", "hermes", [CALLER], "TLSv1.3"),
        tuple(d.get(k) for k in ("port", "path", "auth", "receiver", "client", "tls")))

    print("-- renewal")
    client()
    renewed = heartbeat() or {}
    say("the new certificate is used, with no reload", (18865, True), (renewed.get("port"), renewed.get("serial") not in (None, d["serial"])))

    print("-- whom it accepts")
    for what, kw, reason in (("another name", {"cn": "gateway.mtls.home.arpa"}, "certificate is valid for gateway.mtls.home.arpa, not receiver"),
                             ("another CA", {"by": other}, "certificate signed by unknown authority"),
                             ("expired", {"start": -3 * HOUR, "end": -HOUR}, "certificate has expired")):
        serve(**kw)
        (server / "root_ca.crt").write_bytes(ca.root_pem())
        say(f"server with {what}: nothing sent", None, heartbeat(3))
        say("  because", re.compile(reason), docker("logs", AM).stderr)
    late = f"beat{count}"
    serve()
    say("repaired: the held alert arrives by itself", 18865, (arrived(late, 60) or {}).get("port"))

    print("-- a certificate that expired")
    client(start=-3 * HOUR, end=-HOUR)
    say("Alertmanager still starts", True, start(tmp, HERMES_MTLS="on"))
    say("the receiver refuses it", None, heartbeat(10))
    say("  because", re.compile("certificate has expired"), docker("logs", POD).stderr)
    client()
    say("renewed: the held alert arrives by itself", 18865, (arrived(f"beat{count}", 60) or {}).get("port"))

    print("-- switched off")
    say("starts", True, start(tmp, HERMES_MTLS="off"))
    say("plain again", 18864, (heartbeat() or {}).get("port"))


def cleanup():
    docker("rm", "-f", AM, POD, check=False)


if __name__ == "__main__":
    cleanup()
    try:
        with tempfile.TemporaryDirectory(dir=Path.home() if sys.platform == "darwin" else None, prefix=".mtlsam-lab-", ignore_cleanup_errors=True) as t:
            lab(Path(t))
    finally:
        cleanup()
    print(f"{len(bad)} wrong")
    sys.exit(bool(bad))

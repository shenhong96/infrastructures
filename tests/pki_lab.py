"""Asks a throwaway step-ca, running the role's rendered config with software keys, for certificates it
must issue and ones it must refuse. The unit tests cannot see what step-ca ignores: allow and deny lists
on a provisioner look right in ca.json and do nothing. Needs Docker, PyYAML and Jinja2:
python3 tests/pki_lab.py"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_pki import ROLE, render  # noqa: E402

NET, SUBNET, CA, CLIENT = "pki-lab", "10.99.0.0/24", "10.99.0.2", "10.99.0.3"
IMPOSTOR = "ca2.home.arpa"  # one of the CA's own names, resolving to the client: HTTP-01 passes
NAMES = ["svc.home.arpa", "svc.lan.ahlooii.com", "hermes.client.home.arpa", "oracle-logs.client.home.arpa", "client.home.arpa", "mtls.home.arpa",
         "gateway.mtls.home.arpa", "a.b.home.arpa", "github.com", IMPOSTOR]

SCRIPT = r"""
cd /tmp; apk add -q openssl curl; bad=0
R="--root /lab/root.crt --ca-url https://$CA:9000"
say() { if [ "$2" = "$3" ]; then echo "ok    $1"; else echo "WRONG $1: wanted '$2', got '$3'"; bad=1; fi; }
got() { openssl x509 -in c.crt -noout -ext subjectAltName,extendedKeyUsage 2>/dev/null | grep -v X509v3 | tr -s ' \n' ' ' | sed 's/^ //;s/ $//'; }
acme() { rm -f c.crt; step ca certificate "$1" c.crt c.key --provisioner acme --standalone -f $R >/dev/null 2>&1; got; }
jwk() { rm -f c.crt; key=$1; name=$2; shift 2
  T=$(step ca token "$name" --provisioner $key --key /lab/$key.key.json $R $* 2>/dev/null)
  step ca certificate "$name" c.crt c.key --token "$T" -f $R >/dev/null 2>&1; got; }

for n in svc.home.arpa svc.lan.ahlooii.com; do say "ACME $n" "TLS Web Server Authentication DNS:$n" "$(acme $n)"; done
say "ACME address" "TLS Web Server Authentication IP Address:$CLIENT" "$(acme $CLIENT)"
for n in github.com a.b.home.arpa client.home.arpa hermes.client.home.arpa oracle-logs.client.home.arpa mtls.home.arpa gateway.mtls.home.arpa \
         GATEWAY.mtls.home.arpa gateway.mtls.home.arpa. 'gateway。mtls.home.arpa' 'ｇateway.mtls.home.arpa' $IMPOSTOR '*.home.arpa' '*.mtls.home.arpa'; do say "ACME refused $n" "" "$(acme "$n")"; done

H="TLS Web Client Authentication DNS:hermes.client.home.arpa"
G="TLS Web Server Authentication, TLS Web Client Authentication DNS:gateway.mtls.home.arpa"
say "hermes key, own name" "$H" "$(jwk hermes hermes.client.home.arpa)"
say "hermes key asks for gateway, gets only its own" "$H" "$(jwk hermes gateway.mtls.home.arpa)"
say "hermes key asks for an extra name" "$H" "$(jwk hermes hermes.client.home.arpa --san hermes.client.home.arpa --san svc.home.arpa)"
step ca renew -f $R c.crt c.key >/dev/null 2>&1; say "hermes renews" "0 $H" "$? $(got)"
L="TLS Web Client Authentication DNS:oracle-logs.client.home.arpa"
say "oracle-logs key, own name" "$L" "$(jwk oracle-logs oracle-logs.client.home.arpa)"
for n in hermes.client.home.arpa gateway.mtls.home.arpa; do say "oracle-logs key asks for $n, gets only its own" "$L" "$(jwk oracle-logs $n)"; done
say "gateway key asks for hermes, gets only its own" "$G" "$(jwk gateway hermes.client.home.arpa)"
step ca renew -f $R c.crt c.key >/dev/null 2>&1; say "gateway renews" "0 $G" "$? $(got)"
say "no private key published" 0 "$(curl -s --cacert /lab/root.crt https://$CA:9000/provisioners | grep -c encryptedKey)"
step certificate create github.com b.crt b.key --ca /lab/int.crt --ca-key /lab/int.key --no-password --insecure -f >/dev/null 2>&1
say "stolen intermediate cannot sign github.com" 1 "$(openssl verify -CAfile /lab/root.crt -untrusted /lab/int.crt b.crt 2>&1 | grep -c 'permitted subtree violation')"
exit $bad
"""


def main():
    defaults = yaml.safe_load((ROLE / "defaults/main.yml").read_text())
    image = "smallstep/step-ca:" + defaults["pki_step_ca_version"]

    def docker(*args, **kw):
        return subprocess.run(["docker", *args], **{"check": True, **kw})

    with tempfile.TemporaryDirectory(dir=Path.home() if sys.platform == "darwin" else None, prefix=".pki-lab-") as tmp:
        lab = Path(tmp)
        (lab / "test.sh").write_text(SCRIPT)
        run = ["run", "--rm", "-u", "0", "-v", f"{lab}:/lab", "-w", "/lab", "--entrypoint", "sh"]
        docker(*run, image, "-ec", """
            for n in hermes oracle-logs gateway; do step crypto jwk create $n.pub.json $n.key.json --kty EC --crv P-256 --use sig --no-password --insecure; done
            step certificate create Root root.crt root.key --profile root-ca --no-password --insecure""", capture_output=True)

        def identity(name, zone):
            return [{"name": name, "names": [f"{name}.{zone}"], "key": json.loads((lab / f"{name}.pub.json").read_text())}]

        v = {**defaults, "pki_ip": CA, "pki_dns_names": [CA, "pki.home.arpa", IMPOSTOR], "pki_permitted_ip_ranges": [SUBNET],
             "pki_client_provisioners": identity("hermes", defaults["pki_client_domain"]) + identity("oracle-logs", defaults["pki_client_domain"]),
             "pki_server_provisioners": identity("gateway", defaults["pki_server_domain"])}
        ca = json.loads(render(ROLE / "templates/ca.json.j2", **v).replace("/etc/step-ca/templates", "/lab"))
        del ca["kms"]
        ca.update(root="/lab/root.crt", crt="/lab/int.crt", key="/lab/int.key", db={"type": "badgerv2", "dataSource": "/tmp/db"})
        (lab / "ca.json").write_text(json.dumps(ca))
        (lab / "acme.tpl").write_text(render(ROLE / "templates/acme.tpl.j2", **v))
        (lab / "int.tpl").write_text(render(ROLE / "templates/intermediate.tpl.j2", **v))
        (lab / "identity.tpl").write_text((ROLE / "files/identity.tpl").read_text())
        docker(*run, image, "-ec", "step certificate create Intermediate int.crt int.key --template int.tpl "
               "--ca root.crt --ca-key root.key --no-password --insecure", capture_output=True)
        try:
            docker("network", "create", "--subnet", SUBNET, NET, stdout=subprocess.DEVNULL)
            docker("run", "-d", "--name", NET, "-u", "0", "--network", NET, "--ip", CA, "--network-alias", "pki.home.arpa",
                   "-v", f"{lab}:/lab", "--entrypoint", "sh", image, "-c", "step-ca /lab/ca.json", stdout=subprocess.DEVNULL)
            docker("exec", NET, "sh", "-c",
                   "for i in $(seq 30); do step ca health --ca-url https://localhost:9000 --root /lab/root.crt && exit; sleep 1; done; exit 1",
                   check=False, capture_output=True)
            aliases = [a for n in NAMES for a in ("--network-alias", n)]
            env = [a for k in ("CA", "CLIENT", "IMPOSTOR") for a in ("-e", f"{k}={globals()[k]}")]
            return docker(*run[:-2], "--network", NET, "--ip", CLIENT, *aliases, *env, "--entrypoint", "sh", image,
                          "/lab/test.sh", check=False).returncode
        finally:
            docker("rm", "-f", NET, check=False, capture_output=True)
            docker("network", "rm", NET, check=False, capture_output=True)


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""The tailnet's policy, DNS and settings as code. See README.md."""
import argparse
import difflib
import getpass
import hashlib
import http.client
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

API = "https://api.tailscale.com/api/v2/tailnet/-/"
# area: (path, write method, media type)
AREAS = {
    "policy": ("acl", "POST", "application/hujson"),
    "dns": ("dns/configuration", "POST", "application/json"),
    "settings": ("settings", "PATCH", "application/json"),
}
CA = Path(__file__).resolve().parent.parent / "ansible/roles/openbao/files/ca.crt"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """urllib would resend the Authorization header to wherever a redirect points."""

    def redirect_request(self, *_):
        return None


class Tailnet:
    def __init__(self, token):
        self.token = token
        self.opener = urllib.request.build_opener(NoRedirect)

    def call(self, method, path, body=None, media="application/json", etag=None):
        headers = {"Authorization": f"Bearer {self.token}", "Accept": media, "Content-Type": media}
        if etag:
            headers["If-Match"] = etag
        req = urllib.request.Request(API + path, None if body is None else body.encode(), headers, method=method)
        try:
            with self.opener.open(req, timeout=30) as r:
                return r.read().decode(), r.headers.get("ETag")
        except urllib.error.HTTPError as e:
            if e.code == 412:
                sys.exit("refused: the live policy changed since the plan; plan again")
            sys.exit(f"{method} {path}: HTTP {e.code}: {e.read().decode(errors='replace')[:2000]}")
        except (OSError, http.client.HTTPException) as e:
            sys.exit(f"{method} {path}: {e}: " + ("nothing was read" if body is None else "it may have been applied; plan again"))

    def live(self, area):
        text, etag = self.call("GET", AREAS[area][0], media=AREAS[area][2])
        if area == "policy" and not etag:
            sys.exit("the API sent no ETag for the policy")
        return canonical(area, text), etag

    def validate(self, policy):
        """Checks the policy and runs its own `tests`; failures come back as HTTP 200 with a message."""
        text, _ = self.call("POST", "acl/validate", policy, AREAS["policy"][2])
        answer = json.loads(text or "{}")
        if answer.get("message") or answer.get("data"):
            sys.exit("the policy is not valid:\n" + json.dumps(answer, indent=2))


def canonical(area, text):
    """The policy keeps its text, comments included; the rest is JSON whose key order means nothing."""
    if area == "policy":
        if not text.strip():
            sys.exit("the policy is empty")
        return text
    doc = json.loads(text)
    if not isinstance(doc, dict) or not doc:
        sys.exit(f"{area}: not a JSON object with content")
    if area == "settings":
        doc.pop("regionalRoutingOn", None)
    return json.dumps(doc, indent=2, sort_keys=True) + "\n"


def diff(live, want):
    lines = "\n".join(difflib.unified_diff(live.splitlines(), want.splitlines(), "live", "wanted", lineterm=""))
    return lines or ("only line endings differ" if live != want else "")


def tokens(policy):
    """The policy without its layout: Tailscale reformats the text when it stores it."""
    found = [t.rstrip() for t in re.findall(r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*.*?\*/|[^\s"/,:\[\]{}]+|\S', policy, re.S)]
    kept = []
    for i, t in enumerate(found):
        after = next((n for n in found[i + 1:] if not n.startswith(("//", "/*"))), "")
        if t != "," or after not in ("]", "}"):
            kept.append(t)
    return kept


def plan_id(area, live, etag, want):
    return hashlib.sha256(json.dumps([area, live, etag, want]).encode()).hexdigest()[:16]


def body(area, live, want):
    """Settings are patched: only what differs is sent, because some fields are read-only."""
    if area != "settings":
        return want
    old, new = json.loads(live), json.loads(want)
    if gone := old.keys() - new.keys():
        sys.exit(f"settings: the wanted state must keep {', '.join(sorted(gone))}: a patch can't remove a field")
    return json.dumps({k: v for k, v in new.items() if k not in old or json.dumps(old[k]) != json.dumps(v)})


def apply(net, area, want, confirm):
    live, etag = net.live(area)
    if confirm != plan_id(area, live, etag, want):
        sys.exit("refused: not the id of the current plan; the live or the wanted side changed, so plan again")
    if live == want:
        sys.exit("nothing to apply")
    if area == "policy":
        net.validate(want)
    send = body(area, live, want)
    with tempfile.NamedTemporaryFile("w", prefix=f"tailnet-{area}-before-", delete=False) as f:
        f.write(live)
    print(f"the state before this apply: {f.name}", flush=True)
    path, method, media = AREAS[area]
    net.call(method, path, send, media, etag)
    print(f"{area}: written; reading it back", flush=True)
    now = net.live(area)[0]
    left = diff(now, want)
    if left and area == "policy" and tokens(now) == tokens(want):
        return print("policy: applied; Tailscale changed only the layout, so save what export prints, not your file")
    if left:
        sys.exit(f"written, but the tailnet still differs:\n{left}")
    print(f"{area}: applied; live and wanted are the same")


def bao(*args, text=None):
    env = {"BAO_ADDR": "https://127.0.0.1:8200", "BAO_CACERT": str(CA), **os.environ}
    return subprocess.run(["bao", "kv", *args], input=text, capture_output=True, text=True, env=env)


def load(area, missing_ok=False):
    out = bao("get", "-mount=kv", "-format=json", f"home/tailscale/{area}")
    if out.returncode:
        if missing_ok and "No value found" in out.stderr:
            return None, 0
        sys.exit(f"cannot read kv/home/tailscale/{area}: run just bao-login first")
    entry = json.loads(out.stdout)["data"]
    return canonical(area, entry["data"]["state"]), entry["metadata"]["version"]


def save(area, text):
    old, version = load(area, missing_ok=True)
    if old == text:
        return print(f"{area}: unchanged")
    if old is not None:
        print(diff(old, text).replace("--- live", "--- saved", 1))
    if bao("put", "-mount=kv", f"-cas={version}", f"home/tailscale/{area}", "state=-", text=text).returncode:
        sys.exit(f"kv/home/tailscale/{area}: not written: no access, or no longer at version {version}")
    print(f"{area}: saved as version {version + 1}")


def token():
    path = os.environ.get("TAILSCALE_TOKEN_FILE")
    value = Path(path).expanduser().read_text() if path else getpass.getpass("Tailscale API access token: ")
    value = value.strip()
    if not value.isascii() or not value.isprintable() or not value or " " in value:
        sys.exit("the token must be one line without spaces")
    return value


def read(path):
    return sys.stdin.read() if path == "-" else Path(path).read_text()


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    for name, text in (("export", "print the live state"), ("save", "store a file's state in OpenBao"),
                       ("plan", "show what an apply would change"), ("apply", "write the planned change to the tailnet")):
        s = sub.add_parser(name, help=text)
        s.add_argument("area", choices=AREAS)
        if name == "save":
            s.add_argument("file", help="- for standard input")
        if name in ("plan", "apply"):
            s.add_argument("--file", help="the wanted state, instead of the one in OpenBao")
        if name == "apply":
            s.add_argument("--confirm", required=True, metavar="PLAN_ID", help="the id that plan printed")
    a = p.parse_args(argv)
    if a.cmd == "save":
        return save(a.area, canonical(a.area, read(a.file)))
    if a.cmd == "export":
        return sys.stdout.write(Tailnet(token()).live(a.area)[0])
    want = canonical(a.area, read(a.file)) if a.file is not None else load(a.area)[0]
    net = Tailnet(token())
    if a.cmd == "apply":
        return apply(net, a.area, want, a.confirm)
    live, etag = net.live(a.area)
    if a.area == "policy":
        net.validate(want)
    if live == want:
        return print(f"{a.area}: no change")
    body(a.area, live, want)
    source = f" --file {shlex.quote(a.file)}" if a.file is not None else ""
    print(f"{diff(live, want)}\n\nto apply: tailscale/tailnet.py apply {a.area}{source} --confirm {plan_id(a.area, live, etag, want)}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as e:
        sys.exit(f"{type(e).__name__}: {e}")

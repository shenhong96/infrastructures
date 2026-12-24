"""A fake OPNsense API over TLS for the module tests: checks each request and keeps the writes in its own state."""
import copy
import http.server
import json
import re
import ssl
import subprocess
import threading
import uuid as uuidlib
from pathlib import Path


def make_tls(tmp):
    """A throwaway CA and a localhost certificate it signs, strict enough for Python 3.13's verification."""
    tmp = Path(tmp)

    def run(*args):
        subprocess.run(["openssl", *args], cwd=tmp, check=True, capture_output=True)

    run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "1",
        "-subj", "/CN=fake-ca", "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash")
    run("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "key.pem", "-out", "req.csr", "-subj", "/CN=localhost")
    (tmp / "ext.cnf").write_text("subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n"
                                 "authorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n"
                                 "extendedKeyUsage=serverAuth\nkeyUsage=digitalSignature,keyEncipherment\n")
    run("x509", "-req", "-in", "req.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "cert.pem",
        "-days", "1", "-extfile", "ext.cnf")
    return tmp / "ca.pem", tmp / "cert.pem", tmp / "key.pem"


# The command suffix of add_*/set_* -> (fixture path, keys down to the entries, the body's one key)
SECTIONS = {
    "item": ("/api/firewall/alias/get", ("alias", "aliases", "alias"), "alias"),
    "host_override": ("/api/unbound/settings/get", ("unbound", "hosts", "host"), "host"),
    "host_alias": ("/api/unbound/settings/get", ("unbound", "aliases", "alias"), "alias"),
    "Forward": ("/api/unbound/settings/get", ("unbound", "dots", "dot"), "dot"),
    "Dot": ("/api/unbound/settings/get", ("unbound", "dots", "dot"), "dot"),
    "client": ("/api/wireguard/client/get", ("client", "clients", "client"), "client"),
    "server": ("/api/wireguard/server/get", ("server", "servers", "server"), "server"),
    "test": ("/api/monit/settings/get", ("monit", "test"), "test"),
    "service": ("/api/monit/settings/get", ("monit", "service"), "service"),
    "alert": ("/api/monit/settings/get", ("monit", "alert"), "alert"),
    "range": ("/api/dnsmasq/settings/get", ("dnsmasq", "dhcp_ranges"), "range"),
    "option": ("/api/dnsmasq/settings/get", ("dnsmasq", "dhcp_options"), "option"),
}
# The one settings object the general module writes in place: route -> (fixture path, the body's one key).
SETTINGS = {"/api/dnsmasq/settings/set": ("/api/dnsmasq/settings/get", "dnsmasq")}
# Each reconfigure's success key in OPNsense 26.7.11: WireGuard's controller answers result, the others status.
RELOADS = {"/api/firewall/alias/reconfigure": "status", "/api/unbound/service/reconfigure": "status",
           "/api/wireguard/service/reconfigure": "result", "/api/monit/service/reconfigure": "status",
           "/api/dnsmasq/service/reconfigure": "status"}
TOGGLES = {"/api/firewall/alias/toggleItem": "item", "/api/unbound/settings/toggle_host_override": "host_override",
           "/api/unbound/settings/toggle_host_alias": "host_alias", "/api/unbound/settings/toggleForward": "Forward",
           "/api/unbound/settings/toggleDot": "Dot",
           "/api/wireguard/client/toggle_client": "client", "/api/wireguard/server/toggle_server": "server",
           "/api/monit/settings/toggle_service": "service", "/api/monit/settings/toggle_alert": "alert"}
WRITE = re.compile(r"^/api/(\w+)/(\w+)/(add|set)_?(\w+?)(?:/([0-9a-f-]{36}))?$")
# One list holds both kinds; each route may only touch its own.
KIND_OF = {"Forward": "forward", "Dot": "dot"}


# A new forward or DoT entry as OPNsense 26.7 creates it: the model's defaults, not a copy of another entry.
NEW = dict.fromkeys(KIND_OF, {
    "enabled": "1",
    "type": {"dot": {"value": "DNS over TLS", "selected": 0}, "forward": {"value": "Forward", "selected": 0}},
    "domain": "", "server": "", "port": "", "verify": "", "forward_tcp_upstream": "0", "description": ""})


def blank():
    return {"": {"value": "None", "selected": 1}}


# A new dnsmasq range or option as the model creates it; a write adds the options it selects.
NEW["range"] = {
    "interface": blank(), "set_tag": blank(), "start_addr": "", "end_addr": "", "subnet_mask": "",
    "constructor": blank(),
    "mode": {}, "prefix_len": "", "lease_time": "", "domain_type": {"range": {"value": "Range", "selected": 1}},
    "domain": "", "nosync": "0", "ra_mode": {}, "ra_priority": {"": {"value": "Normal", "selected": 1}}, "ra_mtu": "",
    "ra_interval": "", "ra_router_lifetime": "", "description": ""}
NEW["option"] = {"type": {"set": {"value": "Set", "selected": 1}}, "option": blank(), "option6": blank(),
                 "interface": blank(), "tag": {}, "set_tag": blank(), "value": "", "force": "0", "description": ""}


def kind_of(entry):
    return next((k for k, o in entry.get("type", {}).items() if str(o.get("selected")) == "1"), None)


def flat(v):
    if isinstance(v, dict):
        return ",".join(o.get("value", k) for k, o in v.items() if str(o.get("selected")) == "1")
    return v


class FakeApi:
    """Answers the routes the pinned modules use, checks each write's shape, and applies it to its state."""

    def __init__(self, cert, key):
        self.fixture, self.requests, self.errors = {}, [], []
        self.fail_writes, self.redirect = 0, False
        self.reload_reply = self.on_get = None
        api = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def reply(self, code, body, headers=()):
                data = json.dumps(body).encode()
                self.send_response(code)
                for k, v in headers:
                    self.send_header(k, v)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                api.requests.append(("GET", self.path, None, self.headers.get("Authorization")))
                if api.on_get:
                    hook, api.on_get = api.on_get, None
                    hook()
                if api.redirect:
                    return self.reply(302, {}, [("Location", "/elsewhere" + self.path)])
                if self.path in api.fixture:
                    return self.reply(200, api.fixture[self.path])
                if self.path.startswith("/api/wireguard/client/get_client"):
                    clients = api.entries("client")
                    uuid = self.path.rsplit("/", 1)[1]
                    return self.reply(200, {"client": clients.get(uuid) or next(iter(clients.values()))})
                if self.path.startswith("/api/wireguard/server/get_server"):
                    servers = api.entries("server")
                    uuid = self.path.rsplit("/", 1)[1]
                    return self.reply(200, {"server": servers.get(uuid) or next(iter(servers.values()))})
                api.errors.append(f"GET {self.path}")
                self.reply(404, {"error": "unknown"})

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
                api.requests.append(("POST", self.path, body, self.headers.get("Authorization")))
                if self.path == "/api/wireguard/client/search_client":
                    rows = [{"uuid": u, **{k: flat(v) for k, v in c.items()}} for u, c in api.entries("client").items()]
                    return self.reply(200, {"rows": rows, "rowCount": len(rows), "total": len(rows), "current": 1})
                if self.path in RELOADS:
                    return self.reply(*api.reload_reply or (200, {RELOADS[self.path]: "ok"}))
                if api.fail_writes:
                    api.fail_writes -= 1
                    return self.reply(500, {"echo": body, "smtp": "FAKE-SMTP-PASSWORD"})
                if self.path in SETTINGS:
                    error = api.write_settings(self.path, body)
                    if error:
                        api.errors.append(f"POST {self.path}: {error}")
                        return self.reply(400, {"result": "failed", "validations": {"fake": error}})
                    return self.reply(200, {"result": "saved"})
                route, _, uuid = self.path.rpartition("/")
                if route in TOGGLES:
                    entry = api.entries(TOGGLES[route]).get(uuid)
                    if entry is not None and TOGGLES[route] in KIND_OF and kind_of(entry) != KIND_OF[TOGGLES[route]]:
                        entry = None
                    if entry is None:
                        api.errors.append(f"POST {self.path}: no such entry")
                        return self.reply(200, {"result": "failed"})
                    entry["enabled"] = "0" if entry["enabled"] == "1" else "1"
                    return self.reply(200, {"result": "Enabled" if entry["enabled"] == "1" else "Disabled",
                                            "changed": True})
                error, uuid = api.write(self.path, body)
                if error:
                    api.errors.append(f"POST {self.path}: {error}")
                    return self.reply(400, {"result": "failed", "validations": {"fake": error}})
                self.reply(200, {"result": "saved", "uuid": uuid})

            def log_message(self, *a):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def entries(self, kind):
        path, keys, _ = SECTIONS[kind]
        node = self.fixture[path]
        for k in keys[:-1]:
            node = node[k]
        if node[keys[-1]] == []:
            node[keys[-1]] = {}
        return node[keys[-1]]

    def name_of(self, uuid):
        for kind in SECTIONS:
            if uuid in self.entries(kind):
                return self.entries(kind)[uuid].get("name", uuid)
        return uuid

    def write(self, path, body):
        m = WRITE.match(path)
        if not m or m.group(4) not in SECTIONS:
            return "unknown route", None
        mod, cont, op, kind, uuid = m.groups()
        get, _, key = SECTIONS[kind]
        if get != f"/api/{mod}/{cont}/get" or (op == "set") != bool(uuid):
            return "unknown route", None
        try:
            fields = json.loads(body)[key]
        except (ValueError, KeyError, TypeError):
            return f"the body is not {{{key!r}: {{...}}}}", None
        entries = self.entries(kind)
        template = NEW.get(kind) or next((v for k, v in entries.items() if re.fullmatch(r"[0-9a-f-]{36}", k)), None)
        if template is None:
            return "no entry to copy a new one from", None
        if unknown := set(fields) - set(template):
            return f"unknown fields {sorted(unknown)}", None
        if op == "set" and uuid not in entries:
            return "no such entry", None
        if kind in KIND_OF and (op == "set" and kind_of(entries[uuid]) != KIND_OF[kind]
                                or flat(fields.get("type")) != KIND_OF[kind]):
            return f"a {kind} route must write a {KIND_OF[kind]} entry", None
        if op == "add":
            uuid = str(uuidlib.uuid4())
            entries[uuid] = copy.deepcopy(template)
            if kind in KIND_OF:
                entries[uuid]["type"][KIND_OF[kind]]["selected"] = 1
        self.apply(kind, entries[uuid], fields)
        self.link(kind, uuid, entries[uuid])
        return None, uuid

    def write_settings(self, route, body):
        path, key = SETTINGS[route]
        try:
            fields = json.loads(body)[key]
        except (ValueError, KeyError, TypeError):
            return f"the body is not {{{key!r}: {{...}}}}"
        settings = self.fixture[path][key]

        def unknown(entry, given):
            return [f for f, v in given.items() if f not in entry
                    or isinstance(v, dict) and (not isinstance(entry[f], dict) or unknown(entry[f], v))]
        if bad := unknown(settings, fields):
            return f"unknown fields {sorted(bad)}"
        self.apply(key, settings, fields)
        return None

    def apply(self, kind, entry, fields):
        for f, v in fields.items():
            if isinstance(v, dict):
                self.apply(kind, entry[f], v)
                continue
            if type(v) is int:
                v = str(v)
            values = re.split(r"[\n,]", v) if isinstance(v, str) else v
            if (kind, f) == ("item", "content"):
                entry[f] = {x: {"value": x, "selected": 1} for x in values if x}
            elif isinstance(entry[f], dict):
                values = [x for x in values if x or "" in entry[f]]
                for k, o in entry[f].items():
                    o["selected"] = int(k in values)
                for x in values:
                    entry[f].setdefault(x, {"value": self.name_of(x), "selected": 1})
            else:
                entry[f] = ("1" if v else "0") if isinstance(v, bool) else str(v)

    def link(self, kind, uuid, entry):
        """OPNsense keeps peer/instance links on the instance; a client's list is a view of it."""
        if kind not in ("client", "server"):
            return
        other, mine, theirs = ("server", "servers", "peers") if kind == "client" else ("client", "peers", "servers")
        chosen = {k for k, o in entry[mine].items() if o["selected"]}
        for k, e in self.entries(other).items():
            e[theirs].setdefault(uuid, {"value": entry["name"], "selected": 0})["selected"] = int(k in chosen)

    def reloads(self):
        return [p for m, p, _, _ in self.requests if m == "POST" and p in RELOADS]

    def writes(self):
        return [(m, p) for m, p, _, _ in self.requests if m == "POST" and "search" not in p]

    def close(self):
        self.server.shutdown()
        self.server.server_close()

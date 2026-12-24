#!/usr/bin/env python3
"""The router's desired state, one encrypted blob per area: export it from the API, or diff it against the router."""
import argparse
import base64
import graphlib
import ipaddress
import json
import os
import re
import socket
import ssl
import stat
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent.parent
REPO = HERE.parent
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
EXCLUDED_ALIAS = re.compile(r"^(__|crowdsec)", re.I)
BUILTIN_ALIASES = {"bogons", "bogonsv6", "sshlockout", "virusprot"}
ALIAS_TYPES = {"host", "network", "port", "url", "urltable", "urljson", "geoip", "networkgroup", "mac", "asn",
               "dynipv6host"}
URL_TYPES = {"url", "urltable", "urljson"}
SECRET_FIELDS = {"private_key", "psk"}
KEYS = {"private_key", "public_key", "psk"}
LOCAL_FIELDS = {"unlink_peers", "unlink_servers"}
HIDDEN_VALUES = {("monit", "services"): {"path", "match", "start", "stop"}, ("monit", "tests"): {"path", "condition"},
                 ("dnsmasq", "options"): {"value"}}
CREDENTIAL = re.compile(r"token|key|secret|pass|auth|sig|cred|session", re.I)
SOPS_PROVIDERS = ("kms", "gcp_kms", "azure_kv", "hc_vault", "pgp", "key_groups", "shamir_threshold")
DNSMASQ_FLAGS = ("regdhcp", "regdhcpstatic", "dhcpfirst", "strict_order", "domain_needed", "log_queries", "strictbind",
                 "dnssec", "add_subnet")
DNSMASQ_DHCP_FLAGS = ("fqdn", "local", "authoritative", "default_fw_rules", "enable_ra")
# One-choice selections: the collection reads only the first selected option, so more than one is refused.
DNSMASQ_SCALARS = {"ranges": ("interface", "set_tag", "constructor", "domain_type", "ra_priority"),
                   "options": ("type", "option", "option6", "interface", "set_tag"), "general": ("add_mac",)}
DNSMASQ_MODES = {"mode": {"static"},
                 "ra_mode": {"ra-only", "slaac", "ra-names", "ra-stateless", "ra-advrouter", "off-link"}}
DNSMASQ_GENERAL_NUMBERS = ("port", "dns_forward_max", "cache_size", "local_ttl", "dhcp_lease_max", "dhcp_reply_delay")
# The general module's on/off fields that the API holds inverted: module field -> API field.
DNSMASQ_INVERTED = {"resolve_etc_hosts": "no_hosts", "ident": "no_ident", "resolv_system": "no_resolv",
                    "forward_private_reverse": "no_private_reverse", "dhcp_hasync": "dhcp.nosync"}
BOOLS = {"enabled", "statistics", "add_ptr", "disable_routes", "not_on", "forward_tcp", "sync", "force", "log",
         "source_invert", "destination_invert", "no_port_forward", "no_nat", "static_port", "quick", "int_not",
         "disable_replyto", "allow_opts",
         *DNSMASQ_FLAGS, *DNSMASQ_INVERTED, *(f"dhcp_{f}" for f in DNSMASQ_DHCP_FLAGS)}
NUMBERS = {"port", "mtu", "keepalive", "prio", "service_timeout", "reminder", "prefix_len", "lease_time", "ra_mtu",
           "ra_interval", "ra_router_lifetime", "option", "option6", "dns_forward_max", "cache_size", "local_ttl",
           "dhcp_lease_max", "dhcp_reply_delay", "sequence", "target_port", "state_timeout", "max_states",
           "max_src_nodes", "max_src_states", "max_src_conn", "max_src_conn_rate", "max_src_conn_rates",
           "adaptive_start", "adaptive_end"}
LISTS = {"content", "categories", "allowed_ips", "dns_servers", "peers", "servers", "tests", "depends", "events",
         "unlink_peers", "unlink_servers", "mode", "ra_mode", "tag", "interfaces", "dhcp_disable_interfaces",
         "tcp_flags", "tcp_flags_clear", "icmp_type", "icmpv6_type"}
NAMED = {"servers", "peers", "tests", "depends", "categories", "host"}
AUTOMATIC = ("0", "1", "", 0, 1)
PATH_FIELDS = {("monit", "services"): ("path", "pidfile"), ("monit", "tests"): ("path",)}
DEFAULTED_NUMBERS = {("wireguard", "servers"): ("mtu",), ("monit", "services"): ("service_timeout",),
                     ("monit", "alerts"): ("reminder",), ("unbound_hosts", "hosts"): ("prio",),
                     ("unbound_forwards", "forwards"): ("port",), ("unbound_forwards", "dots"): ("port",),
                     ("dnsmasq", "ranges"): ("lease_time",), ("dnsmasq", "general"): ("port",),
                     ("nat", "destination"): ("sequence",), ("nat", "source"): ("sequence",),
                     ("rules", "rules"): ("sequence",)}
FEED_FD = 3
# The pinned collection's alias content checks (helper/alias.py validate_values and helper/validate.py), verbatim.
COLLECTION_BUILTIN = re.compile(r"^(bogons|bogonsv6|sshlockout|virusprot|__wazuh_agent_drop|crowdsec_blocklists|"
                                r"crowdsec6_blocklists)$|^__.*?_network$")
MATCH_DOMAIN = re.compile(r"^(([a-zA-Z]{1})|([a-zA-Z]{1}[a-zA-Z]{1})|([a-zA-Z]{1}[0-9]{1})|([0-9]{1}[a-zA-Z]{1})|"
                          r"([a-zA-Z0-9][-_.a-zA-Z0-9]{0,61}[a-zA-Z0-9]))\."
                          r"([a-zA-Z]{2,13}|[a-zA-Z0-9-]{2,30}.[a-zA-Z]{2,3})$")
MATCH_HOSTNAME = re.compile(r"^[a-zA-Z0-9-\.]{1,253}$")
MIDDLE, LAST = r"(?:\.(?:1?\d{1,2}|2[0-4]\d|25[0-5]))", r"(?:\.(?:[1-9]\d?|1\d\d|2[0-4]\d|25[0-4]))"
MATCH_URL = re.compile(
    r"^(?:(?:https?|ftp)://)(?:\S+(?::\S*)?@)?(?:(?P<private_ip>(?:(?:10|127)" + MIDDLE + r"{2}" + LAST + r")|"
    r"(?:(?:169\.254|192\.168)" + MIDDLE + LAST + r")|(?:172\.(?:1[6-9]|2\d|3[0-1])" + MIDDLE + LAST + r"))|"
    r"(?P<public_ip>(?:[1-9]\d?|1\d\d|2[01]\d|22[0-3])" + MIDDLE + r"{2}" + LAST + r")|"
    r"(?:(?:[a-z\u00a1-\uffff0-9]-?)*[a-z\u00a1-\uffff0-9]+)(?:\.(?:[a-z\u00a1-\uffff0-9]-?)*[a-z\u00a1-\uffff0-9]+)*"
    r"(?:\.(?:[a-z\u00a1-\uffff]{2,})))(?::\d{2,5})?(?:/\S*)?(?:\?\S*)?$", re.UNICODE | re.I)
# The NAT modules' choices and limits (module arguments): a value outside them stops a module run, check mode included.
NAT_CHOICES = {"destination": {"ip_protocol": {"any", "inet", "inet6", "inet46"},
                               "pool_opts": {"", "round-robin", "round-robin sticky-address", "random",
                                             "random sticky-address", "source-hash", "bitmask"},
                               "nat_reflection": {"", "purenat", "disable"}, "associated_rule": {"", "pass", "rule"}},
               "source": {"ip_protocol": {"inet", "inet6", "inet46"}}}
NAT_SEQUENCE = {"destination": 999999, "source": 99999}
NAT_SCALARS = ("ipprotocol", "protocol", "poolopts", "natreflection", "pass")
NAT_MANUAL_MODES = ("hybrid", "advanced")
NAT_SEARCH_LIMIT = 1000
SNAT_DETAIL = "/api/firewall/source_nat/get_rule/"
# The outbound fields nat_source compares, as the API names them; for a matching rule it reads them from get_rule.
SNAT_FIELDS = {"bools": ("enabled", "nonat", "source_not", "destination_not", "log", "staticnatport"),
               "selects": ("interface", "ipprotocol", "protocol"),
               "texts": ("sequence", "target", "target_port", "description", "source_net", "source_port",
                         "destination_net", "destination_port")}
# The rule module's arguments (defaults/rule.py) as state field -> API field: everything it sends on every write.
RULE_TEXTS = ("description", "source_net", "source_port", "destination_net", "destination_port", "tag", "tagged")
RULE_BOOLS = {"enabled": "enabled", "quick": "quick", "int_not": "interfacenot", "source_invert": "source_not",
              "destination_invert": "destination_not", "disable_replyto": "disablereplyto", "log": "log",
              "allow_opts": "allowopts"}
RULE_NUMBERS = {"sequence": "sequence", "state_timeout": "statetimeout", "max_states": "max",
                "max_src_nodes": "max-src-nodes", "max_src_states": "max-src-states", "max_src_conn": "max-src-conn",
                "max_src_conn_rate": "max-src-conn-rate", "max_src_conn_rates": "max-src-conn-rates",
                "adaptive_start": "adaptivestart", "adaptive_end": "adaptiveend"}
RULE_MAPS = {"action": "action", "interface": "interface", "direction": "direction", "ip_protocol": "ipprotocol",
             "protocol": "protocol", "gateway": "gateway", "replyto": "replyto", "state_type": "statetype",
             "state_policy": "state-policy", "overload": "overload", "prio": "prio", "set_prio": "set-prio",
             "set_prio_low": "set-prio-low", "tcp_flags": "tcpflags1", "tcp_flags_clear": "tcpflags2",
             "schedule": "sched", "tos": "tos", "icmp_type": "icmptype", "icmpv6_type": "icmp6type",
             "categories": "categories", "divert_to": "divert-to", "shaper1": "shaper1", "shaper2": "shaper2"}
RULE_LISTS = ("interface", "tcp_flags", "tcp_flags_clear", "icmp_type", "icmpv6_type", "categories")
RULE_SENT = {*RULE_TEXTS, *RULE_BOOLS.values(), *RULE_NUMBERS.values(), *RULE_MAPS.values()}
# Derived by the router from the interfaces and sequence; "%"-prefixed fields are display copies.
RULE_IGNORED = {"audit", "sort_order", "prio_group", "is_automatic"}
# The fields the module never sends, each with the values that leave it inactive.
RULE_UNSENT = {"received-on": None, "received-on-not": ("", "0"), "nosync": ("", "0"), "nopfsync": ("", "0"),
               "tcpflags_any": ("", "0"), "udp-first": ("", "0"), "udp-multiple": ("", "0"), "udp-single": ("", "0"),
               "max-pkt-rate-number": ("", "0"), "max-pkt-rate-seconds": ("", "0")}
RULE_CHOICES = {"action": {"pass", "block", "reject"}, "direction": {"in", "out", "any"},
                "ip_protocol": {"inet", "inet6", "inet46"},
                "state_type": {"keep", "sloppy", "modulate", "synproxy", "none"},
                "state_policy": {"", "if-bound", "floating"},
                **dict.fromkeys(("prio", "set_prio", "set_prio_low"), {"", *"01234567"})}
RULE_FLAGS = {"syn", "ack", "fin", "rst", "psh", "urg", "ece", "cwr"}
RULE_MEMBERS = {"tcp_flags": RULE_FLAGS, "tcp_flags_clear": RULE_FLAGS,
                "icmp_type": {"echoreq", "echorep", "unreach", "redir", "routeradv", "routersol", "timex", "paramprob",
                              "timereq", "timerep", "photuris"}}
# The module names ICMPv6 types; the router keys them by number (defaults/rule.py RULE_ICMPV6_TYPES).
RULE_ICMP6 = {"1": "unreach", "2": "toobig", "3": "timex", "4": "paramprob", "128": "echoreq", "129": "echorep",
              "130": "listqry", "131": "listenrep", "132": "listendone", "133": "routersol", "134": "routeradv",
              "135": "neighbrsol", "136": "neighbradv", "137": "redir", "138": "routrrenum", "139": "niqry",
              "140": "nirep", "200": "mtraceresp", "201": "mtrace"}
RULE_MEMBERS["icmpv6_type"] = set(RULE_ICMP6.values())
# What decides which traffic a rule matches, and whether it wins.
RULE_MATCH = ("sequence", "quick", "interface", "int_not", "direction", "ip_protocol", "protocol", "source_invert",
              "source_net", "source_port", "destination_invert", "destination_net", "destination_port", "icmp_type",
              "icmpv6_type", "tcp_flags", "tcp_flags_clear", "tagged", "schedule", "prio", "tos", "allow_opts")
RULE_ROWS = "/api/firewall/filter/search_rule"
# What a section names in another section: (area, section, field) -> (target section, check-mode defers it).
REFS = {("wireguard", "peers", "servers"): ("servers", False), ("wireguard", "servers", "peers"): ("peers", True),
        ("monit", "services", "tests"): ("tests", True), ("monit", "services", "depends"): ("services", True)}


def state_dir():
    """Exports always go here; reading may point elsewhere (tests) with OPNSENSE_STATE_DIR."""
    return Path(os.environ.get("OPNSENSE_STATE_DIR") or HERE / "state")


def flag(v):
    return v in (1, "1", True)


def selected(v):
    if isinstance(v, dict):
        return next((k for k, o in v.items() if flag(o.get("selected"))), "")
    return v or ""


def selected_keys(v):
    if isinstance(v, dict):
        return sorted(k for k, o in v.items() if k and flag(o.get("selected")))
    return sorted(x for x in re.split(r"[\n,]", v or "") if x) if isinstance(v, str) else sorted(v or [])


def selected_values(v):
    if isinstance(v, dict):
        return sorted(o["value"] for o in v.values() if flag(o.get("selected")))
    return selected_keys(v)


def listed(v):
    if isinstance(v, dict):
        return sorted(k for k in v if k)
    return selected_keys(v)


def number(v):
    """A blank stays None: the modules send None as "", so the router's blank is kept."""
    return int(v) if str(v).strip().isdigit() else None


def credential_url(value):
    if "://" not in value:
        return False
    u = urllib.parse.urlsplit(value)
    return bool(u.username or u.password or any(CREDENTIAL.search(k) for k, _ in urllib.parse.parse_qsl(u.query)))


def alias(raw):
    kind = selected(raw.get("type"))
    name = raw.get("name", "")
    if kind not in ALIAS_TYPES or EXCLUDED_ALIAS.match(name) or name in BUILTIN_ALIASES:
        return None
    if selected(raw.get("authtype")) or raw.get("password") or any(map(credential_url, listed(raw.get("content")))):
        print(f"skipped alias {name}: URL authentication stays in the UI", file=sys.stderr)
        return None
    out = {
        "name": name, "type": kind, "content": listed(raw.get("content")),
        "description": raw.get("description", ""), "categories": selected_values(raw.get("categories")),
        "statistics": flag(raw.get("counters")), "enabled": flag(raw.get("enabled")),
    }
    if kind in ("urltable", "urljson"):
        out["updatefreq_days"] = str(raw.get("updatefreq", ""))
    if kind == "urljson":
        out["path_expression"] = raw.get("path_expression", "")
    if kind == "dynipv6host":
        out["interface"] = selected(raw.get("interface"))
    return out


def unbound_host(raw):
    rr = selected(raw.get("rr"))
    out = {
        "hostname": raw.get("hostname", ""), "domain": raw.get("domain", ""), "record_type": rr,
        "value": raw.get("mx" if rr == "MX" else "server", ""), "description": raw.get("description", ""),
        "add_ptr": flag(raw.get("addptr")), "enabled": flag(raw.get("enabled")),
    }
    if rr == "MX":
        out["prio"] = number(raw.get("mxprio"))
    return out


def unbound_alias(raw):
    """target stays every selected option, a blank one included, until host_alias_targets names it."""
    host = raw.get("host")
    return {"alias": raw.get("hostname", ""), "domain": raw.get("domain", ""),
            "target": [k for k, o in host.items() if flag(o["selected"])] if isinstance(host, dict) else [],
            "description": raw.get("description", ""), "enabled": flag(raw.get("enabled"))}


def module_domain(domain):
    """The collection's validate_domain: a single label is tested as dummy.<label>."""
    return bool(MATCH_DOMAIN.match(domain if "." in domain else f"dummy.{domain}"))


def dot_kind(raw):
    """The collection reads both kinds from one list and needs both options in each entry's type."""
    where = AREAS["unbound_forwards"]["forwards"]["path"]
    kind = raw.get("type")
    if (not isinstance(kind, dict) or not {"dot", "forward"} <= kind.keys()
            or sum(flag(o["selected"]) for o in kind.values()) != 1 or selected(kind) not in ("dot", "forward")):
        sys.exit(f"GET {where}: a query forward or DNS over TLS entry has a type the collection can't read; "
                 "nothing written")
    if any(isinstance(v, str) and collection_text(v) is None for v in raw.values()):
        sys.exit(f"GET {where}: a query forward or DNS over TLS entry has digits the collection can't read as a "
                 "number; fix it in the UI; nothing written")
    return selected(kind)


def unbound_forward(raw):
    if dot_kind(raw) != "forward":
        return None
    return {"domain": raw.get("domain", ""), "target": raw.get("server", ""), "port": number(raw.get("port")),
            "forward_tcp": flag(raw.get("forward_tcp_upstream")), "description": raw.get("description", ""),
            "enabled": flag(raw.get("enabled"))}


def unbound_dot(raw):
    if dot_kind(raw) != "dot":
        return None
    return {"domain": raw.get("domain", ""), "target": raw.get("server", ""), "port": number(raw.get("port")),
            "verify": raw.get("verify", ""), "enabled": flag(raw.get("enabled"))}


def plain_ip(value, brackets=False):
    """An address with no scope (whose text could be anything); brackets only around the whole of it."""
    if brackets and value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return "%" not in value


def forward_errors(name, item, live=False):
    """The collection's own checks of one forward or DoT entry, which stop a module run, check mode included, and the
    values it would never match or converge. Values are never echoed: a malformed one may hold anything."""
    errors = []
    if not plain_ip(item["target"]):
        errors.append("target is not an IP address")
    if item["domain"] and not (re.fullmatch(r"[A-Za-z0-9.-]+", item["domain"]) and module_domain(item["domain"])):
        errors.append("the collection refuses its domain")
    if live and item["port"] is None:
        errors.append("blank port, and the module would send 53 instead")
    if item["port"] is not None and not 1 <= item["port"] <= 65535:
        errors.append("port must be 1 to 65535")
    if name == "forwards" and len(item["description"]) > 255:
        errors.append("description longer than 255 characters")
    if name == "dots" and item["verify"] and not plain_ip(item["verify"], brackets=True) and not (
            MATCH_DOMAIN.match(item["verify"]) and MATCH_HOSTNAME.match(item["verify"])):
        errors.append("the collection refuses its verify name (an IP, or a hostname with a dot)")
    if any(collection_text(item[f]) != item[f] for f in ("domain", "target", "verify", "description") if f in item):
        errors.append("the collection would read a number in domain, target, verify or description as another "
                      "number (leading zeros or other digits)")
    return errors


def finds(name, want, entry):
    """Whether the collection, given `want`, would pick `entry`: by domain and target, or a DoT entry with no domain by
    its target alone."""
    return want["target"] == entry["target"] and (want["domain"] == entry["domain"]
                                                  or name == "dots" and not want["domain"])


def catch_all_clashes(dots, targets):
    """Targets (of those given) that have a DoT entry with no domain and one with a domain: the collection would take
    the first DoT entry of that target, whatever its domain."""
    domains = {}
    for d in dots:
        domains.setdefault(d["target"], set()).add(d["domain"])
    return sorted(t for t, ds in domains.items() if t in targets and "" in ds and len(ds) > 1)


def automatic_dots(responses):
    """{section: automatic entries}: the collection searches them too, so they are checked and matched, never
    exported."""
    entries = live_entries("unbound_forwards", "forwards", responses, automatic=True)
    return {name: [i for raw in entries.values() if flag(raw.get("is_automatic"))
                   and (i := spec["normalize"](raw)) is not None]
            for name, spec in AREAS["unbound_forwards"].items()}


def forward_live_checks(name, responses, entries, items):
    where = f"GET {AREAS['unbound_forwards'][name]['path']}"
    for uuid, raw in entries.items():
        item = AREAS["unbound_forwards"][name]["normalize"](raw)
        if item is not None and (errors := forward_errors(name, item, live=True)):
            sys.exit(f"{where}: {name} entry {uuid}: {'; '.join(errors)}; fix it in the UI, then export again; "
                     "nothing written")
    automatic = automatic_dots(responses)[name]
    for i in items:
        if any(finds(name, i, a) for a in automatic):
            sys.exit(f"{where}: {name} {i['domain']}/{i['target']}: the collection would find an automatic entry "
                     "for it; change one in the UI, then export again; nothing written")
    if name == "dots" and (clash := catch_all_clashes([*items, *automatic], {i["target"] for i in items})):
        sys.exit(f"{where}: DNS over TLS to {', '.join(clash)} has an entry with no domain and one with a domain, and "
                 "the collection finds the one with no domain by its target alone; keep one in the UI, then export "
                 "again; nothing written")


def wg_server(raw):
    if selected(raw.get("carp_depend_on")):
        sys.exit(f"instance {raw.get('name')} depends on a CARP VIP, which this tool doesn't manage")
    return {
        "name": raw.get("name", ""), "enabled": flag(raw.get("enabled")),
        "public_key": raw.get("pubkey", ""), "private_key": raw.get("privkey", ""), "port": number(raw.get("port")),
        "mtu": number(raw.get("mtu")), "dns_servers": selected_keys(raw.get("dns")),
        "allowed_ips": selected_keys(raw.get("tunneladdress")), "disable_routes": flag(raw.get("disableroutes")),
        "gateway": raw.get("gateway", ""), "peers": selected_values(raw.get("peers")),
    }


def wg_peer(raw):
    out = {
        "name": raw.get("name", ""), "enabled": flag(raw.get("enabled")), "public_key": raw.get("pubkey", ""),
        "allowed_ips": selected_keys(raw.get("tunneladdress")), "server": raw.get("serveraddress", ""),
        "port": number(raw.get("serverport")), "keepalive": number(raw.get("keepalive")),
        "servers": selected_values(raw.get("servers")),
    }
    if raw["psk"]:
        out["psk"] = raw["psk"]
    return out


def monit_test(raw):
    return {"name": raw.get("name", ""), "type": selected(raw.get("type")), "condition": raw.get("condition", ""),
            "action": selected(raw.get("action")), "path": raw.get("path", "")}


def monit_service(raw):
    out = {"name": raw.get("name", ""), "enabled": flag(raw.get("enabled")), "type": selected(raw.get("type")),
           "service_timeout": number(raw.get("timeout")), "interface": selected(raw.get("interface")),
           "tests": selected_values(raw.get("tests")), "depends": selected_values(raw.get("depends"))}
    for field in ("pidfile", "match", "path", "address", "start", "stop", "polltime", "description"):
        out[field] = raw.get(field, "")
    return out


def monit_alert(raw):
    return {"recipient": raw.get("recipient", ""), "enabled": flag(raw.get("enabled")),
            "not_on": flag(raw.get("noton")), "events": selected_keys(raw.get("events")),
            "format": raw.get("format", ""), "reminder": number(raw.get("reminder")),
            "description": raw.get("description", "")}


def dnsmasq_range(raw):
    """set_tag stays the selected tag's UUID until dnsmasq_tag_names names it."""
    out = {"description": raw.get("description", ""), "sync": not flag(raw.get("nosync")),
           "mode": selected_keys(raw.get("mode")), "ra_mode": selected_keys(raw.get("ra_mode"))}
    for field in ("interface", "set_tag", "constructor", "domain_type", "ra_priority"):
        out[field] = selected(raw.get(field))
    for field in ("start_addr", "end_addr", "subnet_mask", "domain"):
        out[field] = raw.get(field, "")
    for field in ("prefix_len", "lease_time", "ra_mtu", "ra_interval", "ra_router_lifetime"):
        out[field] = number(raw.get(field))
    return out


def dnsmasq_option(raw):
    """tag and set_tag stay the selected tags' UUIDs until dnsmasq_tag_names names them."""
    return {"description": raw.get("description", ""), "type": selected(raw.get("type")),
            "option": number(selected(raw.get("option"))), "option6": number(selected(raw.get("option6"))),
            "interface": selected(raw.get("interface")), "tag": selected_keys(raw.get("tag")),
            "set_tag": selected(raw.get("set_tag")), "value": raw.get("value", ""), "force": flag(raw.get("force"))}


def dnsmasq_general(raw):
    """Every field the general module sends, named as its arguments; the dhcp.* ones are flattened by live_entries."""
    out = {"enabled": flag(raw.get("enable")), "interfaces": selected_keys(raw.get("interface")),
           "dhcp_disable_interfaces": selected_keys(raw.get("dhcp.no_interface")),
           "add_mac": selected(raw.get("add_mac")), "regdhcpdomain": raw.get("regdhcpdomain", ""),
           "dhcp_domain": raw.get("dhcp.domain", "")}
    out.update({f: flag(raw.get(f)) for f in DNSMASQ_FLAGS})
    out.update({f: not flag(raw.get(api)) for f, api in DNSMASQ_INVERTED.items()})
    out.update({f"dhcp_{f}": flag(raw.get(f"dhcp.{f}")) for f in DNSMASQ_DHCP_FLAGS})
    out.update({f: number(raw.get(f)) for f in ("port", "dns_forward_max", "cache_size", "local_ttl")})
    out.update({f"dhcp_{f}": number(raw.get(f"dhcp.{f}")) for f in ("lease_max", "reply_delay")})
    return out


def module_ip6(value):
    """The collection's is_ip6, which picks the range's IPv4 or IPv6 handling."""
    try:
        ipaddress.IPv6Address(value[1:-1] if value.startswith("[") else value)
    except ValueError:
        return False
    return True


def dnsmasq_errors(name, item):
    """The collection's own checks of one range, option or the general settings, which stop a module run, check mode
    included, and the values it would rewrite or replace. Values are never echoed."""
    errors = []
    if any(isinstance(v, str) and collection_text(v) != v for v in item.values()):
        errors.append("the collection would read a number in a text field as another number (leading zeros or "
                      "other digits)")
    if name != "general" and not item["description"].strip():
        errors.append("blank description, and the collection finds an entry only by its description")
    if name != "general" and any(not t.strip() for t in [item["set_tag"]] * bool(item["set_tag"]) + item.get("tag", [])):
        errors.append("a tag name is blank, and the collection would read it as no tag")
    for field, choices in DNSMASQ_MODES.items() if name == "ranges" else ():
        if not set(item[field]) <= choices or len(set(item[field])) != len(item[field]):
            errors.append(f"{field} has a choice the module doesn't know, or one twice (the module joins them with "
                          "commas)")
    numbers = {"ranges": ("lease_time", "ra_mtu", "ra_interval", "ra_router_lifetime"),
               "options": ("option", "option6")}.get(name, ())
    if any(item[f] is not None and item[f] < 0 for f in numbers):
        errors.append(f"{', '.join(numbers)} must each be 0 or more")
    if name == "options" and len(set(item["tag"])) != len(item["tag"]):
        errors.append("tag names a tag twice, and the module would stop")
    if name == "ranges" and not module_ip6(item["start_addr"]) and item["prefix_len"] is not None:
        errors.append("prefix_len is set on an IPv4 range, and the module would blank it")
    if name == "ranges" and module_ip6(item["start_addr"]) and item["prefix_len"] is None:
        errors.append("blank prefix_len on an IPv6 range, and the module would send 64 instead")
    if name == "ranges" and item["prefix_len"] is not None and not 1 <= item["prefix_len"] <= 64:
        errors.append("prefix_len must be 1 to 64")
    ra = ("ra_interval", "ra_router_lifetime")
    if name == "ranges" and not item["ra_mode"] and any(item[f] is not None for f in ra):
        errors.append("ra_interval or ra_router_lifetime is set with no ra_mode, and the module would blank it")
    if name == "ranges" and item["ra_mode"] and any(item[f] is None for f in ra):
        errors.append("blank ra_interval or ra_router_lifetime with an ra_mode, and the module would send its own "
                      "default instead")
    if name == "options" and item["option"] is None and item["option6"] is None:
        errors.append("neither option nor option6 is set, and the module needs one")
    if name == "options" and item["type"] not in ("set", "match"):
        errors.append("type must be set or match")
    if name == "options" and item["type"] == "match" and (not item["set_tag"] or item["interface"] or item["tag"]):
        errors.append("a match option needs a set_tag and no interface or tag, or the module stops")
    if name == "general" and item["dhcp_reply_delay"] is not None and item["dhcp_reply_delay"] > 60:
        errors.append("dhcp_reply_delay must be 0 to 60")
    if name == "general" and item["port"] is not None and item["port"] > 65535:
        errors.append("port must be 0 to 65535")
    if name == "general" and any(item[f] is not None and item[f] < 0 for f in DNSMASQ_GENERAL_NUMBERS):
        errors.append(f"{', '.join(DNSMASQ_GENERAL_NUMBERS)} must each be 0 or more")
    for field in ("interfaces", "dhcp_disable_interfaces") if name == "general" else ():
        if any(not k.strip() for k in item[field]) or len(set(item[field])) != len(item[field]):
            errors.append(f"{field} has a blank or repeated interface")
    return errors


def dnsmasq_names(responses):
    """({interface id: its description}, {tag UUID: tag name}, {section: automatic entries' descriptions}): what the
    collection looks links up in, and the automatic entries it searches too."""
    where = f"GET {AREAS['dnsmasq']['general']['path']}"
    live_entries("dnsmasq", "general", responses)
    root = responses[AREAS["dnsmasq"]["general"]["path"]]["dnsmasq"]
    tags = root.get("dhcp_tags")
    tags = {} if tags == [] else tags
    if not isinstance(tags, dict) or any(not UUID.fullmatch(str(u)) or not isinstance(t, dict)
                                         or not isinstance(t.get("tag"), str) for u, t in tags.items()):
        sys.exit(f"{where}: unexpected answer (dnsmasq.dhcp_tags is not a list of named tags); nothing written")
    interfaces = root["interface"] or {}
    automatic = {}
    for name in ("ranges", "options"):
        entries = live_entries("dnsmasq", name, responses, automatic=True)
        dnsmasq_live_checks(name, entries)
        automatic[name] = {collection_text(e["description"]) for e in entries.values() if flag(e.get("is_automatic"))}
    return ({k: o["value"] for k, o in interfaces.items()}, {u: t["tag"] for u, t in tags.items()}, automatic)


def dnsmasq_tag_names(name, entries, items, tags):
    """The collection finds a tag by its name: each selected tag must be one on the router, named, and the only one of
    its name."""
    names = list(tags.values())
    for uuid, i in zip(entries, items):
        fields = ("set_tag", "tag") if name == "options" else ("set_tag",)
        for field in fields:
            chosen = i[field] if isinstance(i[field], list) else [i[field]] if i[field] else []
            if any(t not in tags or not tags[t].strip() or names.count(tags[t]) != 1 or tags[t] in tags
                   for t in chosen):
                sys.exit(f"GET {AREAS['dnsmasq'][name]['path']}: {name} entry {uuid}: a tag it selects is not on the "
                         "router, has no name, or shares its name with another tag; fix it in the UI, then export "
                         "again; nothing written")
            names_of = sorted(tags[t] for t in chosen)
            i[field] = names_of if isinstance(i[field], list) else (names_of or [""])[0]


def dnsmasq_link_errors(doc, interfaces, tags, automatic):
    """What the collection would fail to find, or find wrongly: an interface by its id (or another one's description),
    a tag by its name, an entry by its description (automatic entries count)."""
    errors, names = [], list(tags.values())
    used = [*doc["general"]["interfaces"], *doc["general"]["dhcp_disable_interfaces"]]
    for field in ("interfaces", "dhcp_disable_interfaces"):
        if any(k not in interfaces for k in doc["general"][field]):
            errors.append(f"general: {field} names an interface that is not on the router")
    for name in ("ranges", "options"):
        for i in doc[name]:
            if i["description"] in automatic[name]:
                errors.append(f"{name}: {i['description']}: an automatic entry on the router has this description, "
                              "and the collection could change that one; the state must not name it")
            for field in ("interface", "constructor") if name == "ranges" else ("interface",):
                used.append(i[field])
                if i[field] and i[field] not in interfaces:
                    errors.append(f"{name}: {i['description']}: its {field} is not an interface the collection can "
                                  "find on the router")
            chosen = [i["set_tag"]] * bool(i["set_tag"]) + i.get("tag", [])
            if any(names.count(t) != 1 for t in chosen):
                errors.append(f"{name}: {i['description']}: a tag it names is not on the router exactly once")
            if any(t in tags for t in chosen):
                errors.append(f"{name}: {i['description']}: a tag it names is another tag's UUID, and the collection "
                              "matches either; rename the tag in the UI")
    errors += [f"interface {k}: another interface's description is {k}, and the collection would pick that one; "
               "rename it in the UI" for k in sorted({k for k in used if k and any(
                   v == k and o != k for o, v in interfaces.items())})]
    return errors


def automatic_ranges(responses):
    """Automatic ranges, never managed, but they serve DHCP."""
    return [dnsmasq_range(e) for e in live_entries("dnsmasq", "ranges", responses, automatic=True).values()
            if flag(e.get("is_automatic"))]


def dhcp_served(general, ranges):
    """(interface, address family) pairs a range hands out addresses on (static, RA-only and stateless ranges don't),
    as far as the general settings let it."""
    if not general["enabled"]:
        return set()
    return {(r["interface"], "IPv6" if module_ip6(r["start_addr"]) else "IPv4") for r in ranges
            if "static" not in r["mode"] and not {"ra-only", "ra-stateless"} & set(r["ra_mode"])
            and r["interface"] not in general["dhcp_disable_interfaces"]
            and (not general["interfaces"] or r["interface"] in general["interfaces"])}


def dhcp_stops(live, want, automatic=()):
    """Applying never deletes a range, so the router's other ranges keep serving; automatic ranges serve too."""
    kept = [*want["ranges"], *(r for r in live["ranges"]
                               if r["description"] not in {w["description"] for w in want["ranges"]}), *automatic]
    problems = [f"general: the state turns {what}; do that in the UI"
                for field, what in (("enabled", "dnsmasq off (DNS and DHCP)"),
                                    ("dhcp_default_fw_rules", "the automatic DHCP firewall rules off"))
                if live["general"][field] and not want["general"][field]]
    problems += [f"general: would stop dynamic {family} DHCP on interface {k or '(blank)'} (dnsmasq off, the "
                 "interface left out or DHCP disabled on it, or its last such range moved or made static); do that "
                 "in the UI if you mean it"
                 for k, family in sorted(dhcp_served(live["general"], [*live["ranges"], *automatic])
                                         - dhcp_served(want["general"], kept))]
    return problems


def dnsmasq_live_checks(name, entries):
    """The collection runs int() on every numeric text it reads (all ranges, all options, the general settings), reads
    an option's code as a number, takes the first of several selected options, and finds an entry by its description,
    stripped of blanks and read as a number where it is one."""
    where = f"GET {AREAS['dnsmasq'][name]['path']}"
    for uuid, raw in entries.items():
        if any(isinstance(v, str) and collection_text(v) is None for v in raw.values()):
            sys.exit(f"{where}: {name} entry {uuid} has digits the collection can't read as a number; fix it in the "
                     "UI; nothing written")
        if bad := [f for f in DNSMASQ_SCALARS[name] if isinstance(raw[f], dict)
                   and sum(flag(o["selected"]) for o in raw[f].values()) > 1]:
            sys.exit(f"{where}: {name} entry {uuid} selects more than one {', '.join(bad)}; nothing written")
        if bad := [f for f in DNSMASQ_SCALARS[name] if raw[f] == []]:
            sys.exit(f"{where}: {name} entry {uuid} has an empty list for {', '.join(bad)}, which the collection "
                     "would never match; nothing written")
        if name != "general" and not flag(raw.get("is_automatic")) and (not raw["description"].strip()
                                  or collection_text(raw["description"]) != raw["description"]):
            sys.exit(f"{where}: {name} entry {uuid} has a blank description, or one the collection would read as "
                     "another number; fix it in the UI, then export again; nothing written")
        if name == "options" and any(not re.fullmatch(r"[0-9]*", selected(raw[f])) for f in ("option", "option6")):
            sys.exit(f"{where}: options entry {uuid} has an option code that is not a number; nothing written")


def nat_destination(raw):
    """A port forward as nat_destination reads it from the model: source/destination are flattened by live_entries."""
    out = {"description": raw["descr"], "enabled": not flag(raw["disabled"]), "sequence": number(raw["sequence"]),
           "interface": selected_keys(raw["interface"]), "ip_protocol": selected(raw["ipprotocol"]) or "any",
           "protocol": selected(raw["protocol"]), "no_port_forward": flag(raw["nordr"]), "target": raw["target"],
           "local_port": raw["local-port"], "pool_opts": selected(raw["poolopts"]), "log": flag(raw["log"]),
           "tag": raw["tag"], "tagged": raw["tagged"], "nat_reflection": selected(raw["natreflection"]),
           "associated_rule": selected(raw["pass"]), "categories": selected_values(raw["category"]),
           "sync": not flag(raw["nosync"])}
    for side in ("source", "destination"):
        out.update({f"{side}_invert": flag(raw[f"{side}.not"]), f"{side}_net": raw[f"{side}.network"],
                    f"{side}_port": raw[f"{side}.port"]})
    return out


def nat_source(raw):
    """An outbound NAT rule as nat_source reads it from its search answer (flat values)."""
    return {"description": raw["description"], "enabled": flag(raw["enabled"]), "sequence": number(raw["sequence"]),
            "no_nat": flag(raw["nonat"]), "interface": selected(raw["interface"]), "target": raw["target"],
            "target_port": number(raw["target_port"]), "ip_protocol": selected(raw["ipprotocol"]),
            "protocol": selected(raw["protocol"]), "source_invert": flag(raw["source_not"]),
            "source_net": raw["source_net"], "source_port": raw["source_port"],
            "destination_invert": flag(raw["destination_not"]), "destination_net": raw["destination_net"],
            "destination_port": raw["destination_port"], "log": flag(raw["log"]),
            "static_port": flag(raw["staticnatport"])}


def nat_errors(name, item):
    """The NAT modules' own checks of one rule, which stop a module run, check mode included, and the values they
    would rewrite or never match. Values are never echoed."""
    errors = []
    if not item["description"].strip():
        errors.append("blank description, and the collection finds a rule only by its description")
    if any(isinstance(v, str) and collection_text(v) != v for v in item.values()):
        errors.append("the collection would read a number in a text field as another number (leading zeros or "
                      "other digits)")
    for field, choices in NAT_CHOICES[name].items():
        if item[field] not in choices:
            errors.append(f"{field} is not one the module accepts")
    if item["sequence"] is not None and not 1 <= item["sequence"] <= NAT_SEQUENCE[name]:
        errors.append(f"sequence must be 1 to {NAT_SEQUENCE[name]} for the module")
    want = item["protocol"].lower() if name == "destination" else (
        "any" if item["protocol"].lower() == "any" else item["protocol"].upper())
    if item["protocol"] != want:
        errors.append("protocol is not in the case the module sends (lower for port forwards; upper, or any, for "
                      "outbound rules), so it would never converge")
    if name == "destination" and not item["target"].strip():
        errors.append("blank target, and the module refuses a port forward without one")
    for field in ("interface", "categories") if name == "destination" else ():
        if any(not v.strip() for v in item[field]) or len(set(item[field])) != len(item[field]):
            errors.append(f"{field} has a blank or repeated entry")
    if name == "source" and not item["interface"].strip():
        errors.append("blank interface, and the module refuses an outbound rule without one")
    if name == "source" and item["target_port"] is not None and not 1 <= item["target_port"] <= 65535:
        errors.append("target_port must be 1 to 65535")
    return errors


def nat_rows(responses, path):
    """{id: row} of a NAT search answer, automatic rows included: the module reads it whole, in one page."""
    answer = responses.get(path)
    rows = answer.get("rows") if isinstance(answer, dict) else None
    if not isinstance(rows, list) or type(answer.get("total")) is not int or answer["total"] != len(rows):
        sys.exit(f"GET {path}: unexpected answer (not one page of rows with its total); nothing written")
    if path == AREAS["nat"]["source"]["path"] and len(rows) > NAT_SEARCH_LIMIT:
        sys.exit(f"GET {path}: more than {NAT_SEARCH_LIMIT} rows (automatic ones count), and the module reads only "
                 f"the first {NAT_SEARCH_LIMIT}; nothing written")
    out = {}
    for n, row in enumerate(rows):
        if not isinstance(row, dict) or not isinstance(row.get("uuid"), str) or row["uuid"] in out:
            sys.exit(f"GET {path}: a row has no uuid of its own; nothing written")
        # The module skips a row whose is_automatic is truthy in Python, so "0" would hide a manual rule.
        if type(row.get("is_automatic", False)) is not bool:
            sys.exit(f"GET {path}: row {n} has a malformed is_automatic; nothing written")
        if not row.get("is_automatic") and not UUID.fullmatch(row["uuid"]):
            sys.exit(f"GET {path}: a manual row's uuid is not a UUID; nothing written")
        out[row["uuid"]] = row
    return out


def nat_options(path, maps, field):
    """The option keys every map lists alike; None when there is no map to read them from."""
    keys = [set(m or {}) - ({""} if field == "interface" else set()) for m in maps]
    if any(k != keys[0] for k in keys):
        sys.exit(f"GET {path}: the rules list different {field} options; nothing written")
    return keys[0] if keys else None


def nat_names(responses):
    """(interface ids, category names, {section: automatic rules' descriptions}, {section: protocols}) the collection
    and the router know: the option lists every port forward (and, for outbound protocols, every outbound rule's
    detail) carries. Interfaces and protocols are None when no rule shows them; categories are empty then."""
    path = AREAS["nat"]["destination"]["path"]
    entries = live_entries("nat", "destination", responses, automatic=True)
    if any(flag(e.get("is_automatic")) for e in entries.values()):
        sys.exit(f"GET {path}: an automatic rule in the port forwards' model, which the module would read as a manual "
                 "one; nothing written")
    interfaces = nat_options(path, [e["interface"] for e in entries.values()], "interface")
    categories = nat_options(path, [e["category"] for e in entries.values()], "category") or set()
    details = [responses[SNAT_DETAIL + u]["rule"]["protocol"]
               for u in live_entries("nat", "source", responses)]
    protocols = {"destination": nat_options(path, [e["protocol"] for e in entries.values()], "protocol"),
                 "source": nat_options(SNAT_DETAIL, [d for d in details if isinstance(d, dict)], "protocol")}
    manual = [r for r in nat_rows(responses, "/api/firewall/d_nat/search_rule").values() if not r.get("is_automatic")]
    if any(r["uuid"] not in entries or r.get("descr") != entries[r["uuid"]]["descr"] for r in manual):
        sys.exit("GET /api/firewall/d_nat/search_rule: a manual row is not a port forward of the model, or shows "
                 "another description; nothing written")
    automatic = {}
    for name, path, field in (("destination", "/api/firewall/d_nat/search_rule", "descr"),
                              ("source", AREAS["nat"]["source"]["path"], "description")):
        rows = nat_rows(responses, path).values()
        if any(not isinstance(r.get(field) if r.get("is_automatic") else r.get(field, ""), str) for r in rows):
            sys.exit(f"GET {path}: a row has a missing or malformed {field}; nothing written")
        automatic[name] = {r[field] for r in rows if r.get("is_automatic")} - {""}
    return interfaces, categories, automatic, protocols


def nat_live_checks(name, responses, entries):
    """The collection runs int() on every numeric text of every rule it reads, takes the first of several selected
    options, sends a category's name and checks it against the option keys, and sees manual outbound rules only in
    the hybrid and manual modes."""
    where = f"GET {AREAS['nat'][name]['path']}"
    for uuid, raw in entries.items():
        if any(isinstance(v, str) and collection_text(v) is None for v in raw.values()):
            sys.exit(f"{where}: {name} rule {uuid} has digits the collection can't read as a number; fix it in the UI; "
                     "nothing written")
        if bad := [f for f in NAT_SCALARS if isinstance(raw.get(f), dict)
                   and sum(flag(o["selected"]) for o in raw[f].values()) > 1]:
            sys.exit(f"{where}: {name} rule {uuid} selects more than one {', '.join(bad)}; nothing written")
        if bad := [f for f in NAT_SCALARS if raw.get(f) == []]:
            sys.exit(f"{where}: {name} rule {uuid} has an empty list for {', '.join(bad)}, which the collection "
                     "would never match; nothing written")
        if name == "destination" and any(raw.get(f"{side}.address", "") != "" for side in ("source", "destination")):
            sys.exit(f"{where}: destination rule {uuid} has a source or destination address, which the module "
                     "never reads or writes (it uses network); fix it in the UI; nothing written")
        if name == "destination" and selected(raw["ipprotocol"]) == "any":
            sys.exit(f"{where}: destination rule {uuid} has an IP protocol option named any, and the module sends "
                     "a blank for any; nothing written")
        if name == "destination" and any(flag(o["selected"]) and o["value"] != k
                                         for k, o in (raw["category"] or {}).items()):
            sys.exit(f"{where}: destination rule {uuid} has a category whose name is not its key, and the module "
                     "would send the name; nothing written")
        if name == "source" and not re.fullmatch(r"[0-9]*", raw["target_port"]):
            sys.exit(f"{where}: source rule {uuid} has a target port that is not a number (a range, a name or an "
                     "alias), which the module can't send; set a number in the UI; nothing written")
        if name == "source" and snat_detail_differs(raw, responses.get(SNAT_DETAIL + uuid)):
            sys.exit(f"GET {SNAT_DETAIL}{uuid}: the rule's detail, which the module compares, is missing or differs "
                     "from its search row; nothing written")
    if name == "source":
        general = responses.get("/api/firewall/source_nat/get")
        general = general.get("filter") if isinstance(general, dict) else None
        general = general.get("general") if isinstance(general, dict) else None
        mode = general.get("snat_mode") if isinstance(general, dict) else None
        if not option_map(mode) or mode == []:
            sys.exit("GET /api/firewall/source_nat/get: unexpected answer (no filter.general.snat_mode); "
                     "nothing written")
        if sum(flag(o["selected"]) for o in mode.values()) != 1 or selected(mode) not in NAT_MANUAL_MODES:
            sys.exit("GET /api/firewall/source_nat/get: outbound NAT is not in exactly one of hybrid or manual mode, "
                     "so the router may list no manual rule and the module can't find or write one; nothing written")


def snat_detail_differs(row, detail):
    """Whether get_rule, which the module overlays on a matching row before it compares, tells another story."""
    rule = detail.get("rule") if isinstance(detail, dict) else None
    if not isinstance(rule, dict) or rule.get("uuid", row["uuid"]) != row["uuid"]:
        return True
    for f in SNAT_FIELDS["bools"]:
        if rule.get(f) not in ("0", "1", "") or flag(rule[f]) != flag(row[f]):
            return True
    for f in SNAT_FIELDS["selects"]:
        v = rule.get(f)
        if not (isinstance(v, str) or option_map(v) and v != [] and sum(flag(o["selected"]) for o in v.values()) <= 1):
            return True
        if selected(v) != row[f]:
            return True
    return any(rule.get(f) != row[f] for f in SNAT_FIELDS["texts"])


def nat_link_errors(doc, interfaces, categories, automatic, protocols):
    """What the router would refuse at the write, after earlier writes went through, and descriptions an automatic
    rule shows too (the modules never read automatic rules, but the UI would show two rules of one name)."""
    errors = []
    for name in ("destination", "source"):
        for i in doc[name]:
            if i["description"] in automatic[name]:
                errors.append(f"{name}: {i['description']}: an automatic rule on the router has this description; "
                              "give the rule another one")
            chosen = i["interface"] if name == "destination" else [i["interface"]]
            if interfaces is not None and any(k not in interfaces for k in chosen):
                errors.append(f"{name}: {i['description']}: an interface it names is not on the router")
            if protocols[name] is not None and i["protocol"] not in protocols[name]:
                errors.append(f"{name}: {i['description']}: its protocol is not one the router offers")
    errors += [f"destination: {i['description']}: a category it names is not on the router"
               for i in doc["destination"] if categories and any(c not in categories for c in i["categories"])
               or not categories and i["categories"]]
    return errors


def nat_write_problems(live, want):
    """A linked filter rule the router would make or change on its own is done in the UI."""
    have = keyed("nat", "destination", live["destination"])
    problems = []
    for i in want["destination"]:
        old = have.get(i["description"])
        if old is None and i["associated_rule"] == "rule":
            problems.append(f"destination: {i['description']}: a new port forward with associated_rule rule, for which "
                            "the router would create a linked filter rule; create it in the UI")
        elif old is not None and old["associated_rule"] != i["associated_rule"]:
            problems.append(f"destination: {i['description']}: changes associated_rule (how its filter rule is made); "
                            "do that in the UI")
    return problems


def nat_row_room(responses, live, want):
    """The module reads only the first page of outbound rows, so the rows after this apply must fit in it."""
    rows = len(nat_rows(responses, AREAS["nat"]["source"]["path"]))
    new = len(keyed("nat", "source", want["source"]).keys() - keyed("nat", "source", live["source"]).keys())
    if rows + new > NAT_SEARCH_LIMIT:
        return [f"source: {new} new outbound rules would make {rows + new} rows (automatic ones count), and the module "
                f"reads only the first {NAT_SEARCH_LIMIT}; remove rules in the UI first"]
    return []


def nat_forwards(rule):
    """A port forward redirects traffic only when it is on and not a no-redirect exception."""
    return rule is not None and rule["enabled"] and not rule["no_port_forward"]


def nat_notes(live, want):
    """Port forwards the apply turns on, and linked filter rules that follow a change: shown, not refused."""
    have = keyed("nat", "destination", live["destination"])
    notes = []
    for i in want["destination"]:
        old = have.get(i["description"])
        if nat_forwards(i) and not nat_forwards(old):
            notes.append(f"destination: {i['description']}: OPENS a port forward that is off, a no-redirect exception or not on the router "
                         f"({i['protocol'] or 'any'} {i['destination_port'] or 'any port'} on "
                         f"{', '.join(i['interface']) or 'no interface'} to {i['target']})")
        if old is not None and diff("nat", {"destination": [old], "source": []}, {"destination": [i], "source": []}) \
                and old["associated_rule"] == "rule":
            notes.append(f"destination: {i['description']}: its registered filter rule changes with it")
    return notes


def wireguard_ids(interfaces):
    """The interface options (an option map, or id -> label) that are the WireGuard group, by id or label."""
    return {k for k, o in (interfaces or {}).items()
            if "wireguard" in f"{k} {o.get('value') if isinstance(o, dict) else o}".lower()}


def on_wireguard(raw):
    """A rule on the WireGuard interface group: it stays in the UI."""
    v = raw.get("interface")
    return isinstance(v, dict) and any(flag(v[k].get("selected")) for k in wireguard_ids(v))


def filter_rule(raw):
    """A filter rule as the rule module reads it from the model; one on the WireGuard group is skipped."""
    if on_wireguard(raw):
        return None
    out = {f: raw[f] for f in RULE_TEXTS}
    out.update({f: flag(raw[a]) for f, a in RULE_BOOLS.items()})
    out.update({f: number(raw[a]) for f, a in RULE_NUMBERS.items()})
    out.update({f: (selected_values if f == "categories" else selected_keys if f in RULE_LISTS else selected)(raw[a])
                for f, a in RULE_MAPS.items()})
    out["icmpv6_type"] = sorted(RULE_ICMP6.get(k, k) for k in out["icmpv6_type"])
    return out


def rule_errors(item):
    """The rule module's own checks of one rule, which stop a module run, check mode included, and the values it would
    rewrite or never match. Values are never echoed."""
    errors = []
    if not item["description"].strip():
        errors.append("blank description, and the collection finds a rule only by its description")
    if any(isinstance(v, str) and collection_text(v) != v for v in item.values()):
        errors.append("the collection would read a number in a text field as another number (leading zeros or "
                      "other digits)")
    errors += [f"{f} is not one the module accepts" for f, choices in RULE_CHOICES.items() if item[f] not in choices]
    errors += [f"{f} has an entry the module doesn't accept" for f, choices in RULE_MEMBERS.items()
               if not set(item[f]) <= choices]
    errors += [f"{f} has a blank or repeated entry" for f in RULE_LISTS
               if any(not v.strip() for v in item[f]) or len(set(item[f])) != len(item[f])]
    if item["sequence"] is not None and not 1 <= item["sequence"] <= 999999:
        errors.append("sequence must be 1 to 999999 for the module")
    errors += [f"{f} must not be below 0" for f in RULE_NUMBERS if item[f] is not None and item[f] < 0]
    if item["state_timeout"] is not None and item["state_timeout"] < 1:
        errors.append("state_timeout must be at least 1 for the module")
    if len({item["max_src_conn_rate"] is None, item["max_src_conn_rates"] is None, item["overload"] == ""}) > 1:
        errors.append("max_src_conn_rate, max_src_conn_rates and overload must be set together, or none of them "
                      "(the module refuses one without the others)")
    if (item["adaptive_start"] is None) != (item["adaptive_end"] is None):
        errors.append("adaptive_start and adaptive_end must be set together (the module refuses one alone)")
    if bool(item["tcp_flags"]) != bool(item["tcp_flags_clear"]):
        errors.append("tcp_flags and tcp_flags_clear must be set together (the module refuses one alone)")
    if not item["protocol"]:
        errors.append("blank protocol, and the router names every protocol any")
    if any("wireguard" in i.lower() for i in item["interface"]):
        errors.append("a rule on the WireGuard interface group stays in the UI")
    return errors


def rule_rows(responses):
    """{id: row} of the filter's search answer, automatic rows included, in one page."""
    answer = responses.get(RULE_ROWS)
    rows = answer.get("rows") if isinstance(answer, dict) else None
    if not isinstance(rows, list) or type(answer.get("total")) is not int or answer["total"] != len(rows):
        sys.exit(f"GET {RULE_ROWS}: unexpected answer (not one page of rows with its total); nothing written")
    out = {}
    for n, row in enumerate(rows):
        if not isinstance(row, dict) or not isinstance(row.get("uuid"), str) or row["uuid"] in out:
            sys.exit(f"GET {RULE_ROWS}: a row has no uuid of its own; nothing written")
        if type(row.get("is_automatic")) not in (bool, type(None)):
            sys.exit(f"GET {RULE_ROWS}: row {n} has a malformed is_automatic; nothing written")
        if not row.get("is_automatic") and not UUID.fullmatch(row["uuid"]):
            sys.exit(f"GET {RULE_ROWS}: a manual row's uuid is not a UUID; nothing written")
        if not isinstance(row.get("description", ""), (str, type(None))):
            sys.exit(f"GET {RULE_ROWS}: row {n} has a malformed description; nothing written")
        out[row["uuid"]] = row
    return out


def rule_names(responses):
    """({API field: {option key: name}} every rule lists alike, or None with no rule; automatic rules' descriptions;
    WireGuard group rules' descriptions, as the collection reads them). The search rows' manual rules must be the
    model's, as named there."""
    entries = live_entries("rules", "rules", responses, automatic=True)
    if any(flag(e.get("is_automatic")) for e in entries.values()):
        sys.exit(f"GET {AREAS['rules']['rules']['path']}: an automatic rule in the filter model, which the module "
                 "would find by its description as a manual one; nothing written")
    rows = rule_rows(responses)
    manual = {u: r for u, r in rows.items() if not r.get("is_automatic")}
    if manual.keys() != entries.keys() or any(r.get("description") != entries[u]["description"]
                                              for u, r in manual.items()):
        sys.exit(f"GET {RULE_ROWS}: the manual rows are not the rules of the model, or show other descriptions; "
                 "nothing written")
    options = {}
    for a in RULE_MAPS.values():
        maps = [{k: o["value"] for k, o in (e[a] or {}).items()} for e in entries.values()]
        if any(m != maps[0] for m in maps):
            sys.exit(f"GET {AREAS['rules']['rules']['path']}: the rules list different {a} options; nothing written")
        options[a] = maps[0] if maps else None
        if a in (RULE_MAPS[f] for f in RULE_LISTS) and any(re.search(r"[,\n]", k) for k in options[a] or {}):
            sys.exit(f"GET {AREAS['rules']['rules']['path']}: a {a} option's id holds a comma, which the module would "
                     "split when it sends it; nothing written")
    if len(wireguard_ids(options["interface"])) > 1:
        sys.exit(f"GET {AREAS['rules']['rules']['path']}: more than one interface option is named like the WireGuard "
                 "group, so the rules that stay in the UI can't be told apart; nothing written")
    names = list((options["categories"] or {}).values())
    if any(not n.strip() for n in names) or len(set(names)) != len(names):
        sys.exit(f"GET {AREAS['rules']['rules']['path']}: two categories share a name, or one has none, and the module "
                 "finds a category by its name; nothing written")
    automatic = {r.get("description") or "" for r in rows.values() if r.get("is_automatic")} - {""}
    return options, automatic, {collection_text(e["description"]) for e in entries.values() if on_wireguard(e)}


def rule_live_checks(entries):
    """The collection runs int() on every numeric text of every rule it reads, and takes the first of several selected
    options; the fields it never sends must be blank, since it can't see or set them."""
    where = f"GET {AREAS['rules']['rules']['path']}"
    for uuid, raw in entries.items():
        if any(isinstance(v, str) and collection_text(v) is None for v in raw.values()):
            sys.exit(f"{where}: rule {uuid} has digits the collection can't read as a number; fix it in the UI; "
                     "nothing written")
        if on_wireguard(raw):
            continue
        if any(k not in RULE_ICMP6 and flag(o["selected"]) for k, o in (raw["icmp6type"] or {}).items()):
            sys.exit(f"{where}: rule {uuid} selects an ICMPv6 type the module has no name for; nothing written")
        if bad := [a for f, a in RULE_MAPS.items() if f not in RULE_LISTS
                   and (raw[a] == [] or sum(flag(o["selected"]) for o in raw[a].values()) > 1)]:
            sys.exit(f"{where}: rule {uuid} selects more than one, or an empty list, for {', '.join(bad)}; "
                     "nothing written")
        if any(not isinstance(v, str) for k, v in raw.items() if k.startswith("%")):
            sys.exit(f"{where}: rule {uuid} has a display field that is not text; nothing written")
        if any(flag(o["selected"]) for o in (raw.get("received-on") or {}).values() if isinstance(o, dict)):
            sys.exit(f"{where}: rule {uuid} has a received-on interface, which the pinned rule module never sends; it "
                     "stays in the UI; nothing written")
        if any(flag((raw[RULE_MAPS[f]] or {}).get("", {}).get("selected")) for f in RULE_LISTS):
            sys.exit(f"{where}: rule {uuid} selects an option with a blank id, which the module would send as nothing; "
                     "nothing written")
        if unknown := [k for k in raw if k not in RULE_SENT | RULE_IGNORED | RULE_UNSENT.keys() and k[:1] != "%"]:
            sys.exit(f"{where}: rule {uuid} has {len(unknown)} fields this tool doesn't know, which the pinned rule "
                     "module never sends; nothing written")
        if any(raw[k] not in inactive if inactive else not option_map(raw[k]) or selected_keys(raw[k] or {})
               for k, inactive in RULE_UNSENT.items() if k in raw):
            sys.exit(f"{where}: rule {uuid} sets a field the pinned rule module never sends (received-on, nosync, "
                     "nopfsync, the UDP state timeouts or another), so it would never show as drift and a new rule "
                     "would lose it; it stays in the UI; nothing written")


def rule_link_errors(doc, options, automatic, wireguard):
    """What the router or the module would refuse at the write, after earlier writes went through, and descriptions
    the module would find on a rule it must not change."""
    errors = []
    for i in doc["rules"]:
        d = i["description"]
        if d in automatic:
            errors.append(f"rules: {d}: an automatic rule on the router has this description; give the rule another "
                          "one")
        if set(i["interface"]) & wireguard_ids(options["interface"]):
            errors.append(f"rules: {d}: a rule on the WireGuard interface group stays in the UI")
        if d in wireguard:
            errors.append(f"rules: {d}: a rule on the WireGuard interface group has this description, and the module "
                          "would change that rule; those stay in the UI")
        for f, a in RULE_MAPS.items():
            if options[a] is None:
                errors.append(f"rules: {d}: no rule on the router lists the options to check it against; create the "
                              "first rule in the UI, then export again")
                break
            known = set((options[a] or {}).values() if f == "categories" else options[a])
            chosen = [{v: k for k, v in RULE_ICMP6.items()}.get(v, v) for v in i[f]] if f == "icmpv6_type" else (
                i[f] if f in RULE_LISTS else [i[f]] if i[f] else [])
            if any(v not in known for v in chosen):
                errors.append(f"rules: {d}: {f}: a value it names is not on the router")
    return errors


def rule_baseline(responses, want):
    """The model as the plan read it, and the rules the apply must leave byte for byte as they are (WireGuard group
    rules and rules the state doesn't name), for the playbook to compare before and after its writes."""
    model = responses[AREAS["rules"]["rules"]["path"]]["filter"]["rules"]["rule"]
    named = {i["description"] for i in want["rules"]}
    return {"model": model, "creates": len(named - {r["description"] for r in (model or {}).values()}),
            "untouched": {u: r for u, r in (model or {}).items() if on_wireguard(r) or r["description"] not in named}}


def rule_summary(r):
    def side(s):
        return f"{'not ' if r[f'{s}_invert'] else ''}{r[f'{s}_net']}{':' + r[f'{s}_port'] if r[f'{s}_port'] else ''}"
    where = ", ".join(r["interface"]) or "any interface"
    return (f"{r['protocol'] or 'any'} from {side('source')} to {side('destination')} on "
            f"{'every interface except ' + where if r['int_not'] else where}")


def rule_notes(live, want):
    """Changes that can let traffic through: shown, not refused."""
    have = keyed("rules", "rules", live["rules"])
    notes = []
    for i in want["rules"]:
        old, d = have.get(i["description"]), i["description"]
        passes = [r is not None and r["enabled"] and r["action"] == "pass" for r in (old, i)]
        blocks = [r is not None and r["enabled"] and r["action"] != "pass" for r in (old, i)]
        moved = old is not None and any(sorted(old[f]) != sorted(i[f]) if isinstance(i[f], list) else old[f] != i[f]
                                        for f in RULE_MATCH)
        if passes[1] and not passes[0]:
            notes.append(f"rules: {d}: PASSES traffic: a pass rule that is new, off or blocking now passes "
                         f"({rule_summary(i)})")
        if blocks[0] and not blocks[1]:
            notes.append(f"rules: {d}: STOPS BLOCKING: an enabled {old['action']} rule is turned off or made a pass "
                         "rule")
        if moved and (all(passes) or all(blocks)):
            notes.append(f"rules: {d}: changes what an enabled {i['action']} rule matches or where it sits in the "
                         f"order; it may {'pass more' if all(passes) else 'block less'} ({rule_summary(i)})")
    return notes


def section(path, entries, normalize, key, required, optional=(), strings="", maps="", bools="", numbers="",
            single=False, rows=False, nested=(), kinds=None, extra=()):
    """The API's fields every live entry must have, since a missing or null one reads as off, blank or unlinked:
    strings are strings, maps option maps (each option a value and a selected 0 or 1), bools "0" or "1" (or blank
    for rows and nested entries, whose booleans have no default), numbers digits or blank. single: one settings
    object, not a list; rows: a search answer's rows; nested: sub-objects flattened as <name>.<field>; kinds: a
    state field's type where it differs from its name's elsewhere; extra: other paths the area reads."""
    return {"path": path, "entries": entries, "normalize": normalize, "key": key,
            "required": set(required.split()), "optional": set(optional), "strings": tuple(strings.split()),
            "maps": tuple(maps.split()), "bools": tuple(bools.split()), "numbers": tuple(numbers.split()),
            "single": single, "rows": rows, "nested": nested, "kinds": kinds or {}, "extra": extra}


# Sections in apply order: what a later one references must exist first.
AREAS = {
    "aliases": {"aliases": section(
        "/api/firewall/alias/get", ("alias", "aliases", "alias"), alias, ("name",),
        "name type content description categories statistics enabled",
        ("updatefreq_days", "path_expression", "interface"),
        "name description password updatefreq path_expression", "type content categories authtype interface",
        "counters enabled")},
    "unbound_hosts": {"hosts": section(
        "/api/unbound/settings/get", ("unbound", "hosts", "host"), unbound_host, ("hostname", "domain", "record_type"),
        "hostname domain record_type value description add_ptr enabled", ("prio",),
        "hostname domain server mx description", "rr", "addptr enabled", "mxprio")},
    "unbound_aliases": {"host_aliases": section(
        "/api/unbound/settings/get", ("unbound", "aliases", "alias"), unbound_alias, ("alias", "domain"),
        "alias domain target description enabled", (), "hostname domain description", "host", "enabled")},
    "unbound_forwards": {
        "forwards": section(
            "/api/unbound/settings/get", ("unbound", "dots", "dot"), unbound_forward, ("domain", "target"),
            "domain target port forward_tcp description enabled", (), "domain server description", "type",
            "enabled forward_tcp_upstream", "port"),
        "dots": section(
            "/api/unbound/settings/get", ("unbound", "dots", "dot"), unbound_dot, ("domain", "target"),
            "domain target port verify enabled", (), "domain server verify", "type", "enabled", "port"),
    },
    "wireguard": {
        "peers": section(
            "/api/wireguard/client/get", ("client", "clients", "client"), wg_peer, ("name",),
            "name enabled public_key allowed_ips server port keepalive servers", ("psk", "unlink_servers"),
            "name pubkey psk serveraddress", "tunneladdress servers", "enabled", "serverport keepalive"),
        "servers": section(
            "/api/wireguard/server/get", ("server", "servers", "server"), wg_server, ("name",),
            "name enabled public_key private_key port mtu dns_servers allowed_ips disable_routes gateway peers",
            ("unlink_peers",), "name pubkey privkey gateway", "dns tunneladdress peers carp_depend_on",
            "enabled disableroutes", "port mtu"),
    },
    "monit": {
        "tests": section("/api/monit/settings/get", ("monit", "test"), monit_test, ("name",),
                         "name type condition action path", (), "name condition path", "type action"),
        "services": section(
            "/api/monit/settings/get", ("monit", "service"), monit_service, ("name",),
            "name enabled type service_timeout interface tests depends pidfile match path address start stop "
            "polltime description", (),
            "name pidfile match path address start stop polltime description", "type interface tests depends",
            "enabled", "timeout"),
        "alerts": section("/api/monit/settings/get", ("monit", "alert"), monit_alert, ("recipient",),
                          "recipient enabled not_on events format reminder description", (),
                          "recipient format description", "events", "enabled noton", "reminder"),
    },
    "dnsmasq": {
        "ranges": section(
            "/api/dnsmasq/settings/get", ("dnsmasq", "dhcp_ranges"), dnsmasq_range, ("description",),
            "description interface set_tag start_addr end_addr subnet_mask constructor mode prefix_len lease_time "
            "domain_type domain sync ra_mode ra_priority ra_mtu ra_interval ra_router_lifetime", (),
            "description start_addr end_addr subnet_mask domain",
            "interface set_tag constructor mode domain_type ra_mode ra_priority", "nosync",
            "prefix_len lease_time ra_mtu ra_interval ra_router_lifetime"),
        "options": section(
            "/api/dnsmasq/settings/get", ("dnsmasq", "dhcp_options"), dnsmasq_option, ("description",),
            "description type option option6 interface tag set_tag value force", (), "description value",
            "type option option6 interface tag set_tag", "force"),
        "general": section(
            "/api/dnsmasq/settings/get", ("dnsmasq",), dnsmasq_general, (),
            "enabled interfaces dhcp_disable_interfaces add_mac regdhcpdomain dhcp_domain " + " ".join(
                [*DNSMASQ_FLAGS, *DNSMASQ_INVERTED, *(f"dhcp_{f}" for f in DNSMASQ_DHCP_FLAGS), "port",
                 "dns_forward_max", "cache_size", "local_ttl", "dhcp_lease_max", "dhcp_reply_delay"]), (),
            "regdhcpdomain dhcp.domain", "interface add_mac dhcp.no_interface",
            "enable " + " ".join([*DNSMASQ_FLAGS, *(a for a in DNSMASQ_INVERTED.values()),
                                  *(f"dhcp.{f}" for f in DNSMASQ_DHCP_FLAGS)]),
            "port dns_forward_max cache_size local_ttl dhcp.lease_max dhcp.reply_delay", single=True),
    },
    "nat": {
        "destination": section(
            "/api/firewall/d_nat/get", ("DNat", "rule"), nat_destination, ("description",),
            "description enabled sequence interface ip_protocol protocol source_invert source_net source_port "
            "destination_invert destination_net destination_port no_port_forward target local_port pool_opts log tag "
            "tagged nat_reflection associated_rule categories sync", (),
            "descr target local-port tag tagged source.network source.port destination.network destination.port",
            "interface ipprotocol protocol poolopts natreflection pass category",
            "disabled nordr log nosync source.not destination.not", "sequence", nested=("source", "destination"),
            kinds={"interface": "list", "tag": "str"}, extra=("/api/firewall/d_nat/search_rule",)),
        "source": section(
            "/api/firewall/source_nat/search_rule", (), nat_source, ("description",),
            "description enabled sequence no_nat interface target target_port ip_protocol protocol source_invert "
            "source_net source_port destination_invert destination_net destination_port log static_port", (),
            "description interface target target_port ipprotocol protocol source_net source_port destination_net "
            "destination_port", "", "enabled nonat source_not destination_not log staticnatport", "sequence",
            rows=True, extra=("/api/firewall/source_nat/get",)),
    },
    "rules": {"rules": section(
        "/api/firewall/filter/get", ("filter", "rules", "rule"), filter_rule, ("description",),
        " ".join([*RULE_TEXTS, *RULE_BOOLS, *RULE_NUMBERS, *RULE_MAPS]), (), " ".join(RULE_TEXTS),
        " ".join(RULE_MAPS.values()), " ".join(RULE_BOOLS.values()), " ".join(RULE_NUMBERS.values()),
        kinds={"interface": "list", "tag": "str", "prio": "str"}, extra=(RULE_ROWS,))},
}


def sort_key(area, name, spec):
    if (area, name) == ("aliases", "aliases"):
        return lambda i: (i["type"] == "networkgroup", i["name"])
    return lambda i: tuple(str(i[k]) for k in spec["key"])


def option_map(v):
    """PHP sends an empty map as []."""
    return v == [] or isinstance(v, dict) and all(
        isinstance(o, dict) and isinstance(o.get("value"), str) and str(o.get("selected")) in ("0", "1")
        for o in v.values())


def live_entries(area, name, responses, automatic=False):
    """{uuid: raw entry} of one section; anything unexpected stops the run. automatic: keep the automatic entries,
    checked the same way."""
    spec, where = AREAS[area][name], f"GET {AREAS[area][name]['path']}"
    entries = nat_rows(responses, spec["path"]) if spec["rows"] else responses.get(spec["path"])
    for k in spec["entries"]:
        if not isinstance(entries, dict) or k not in entries:
            sys.exit(f"{where}: unexpected answer (no {'.'.join(spec['entries'])}); nothing written")
        entries = entries[k]
    if spec["single"]:
        if (not isinstance(entries, dict) or not isinstance(entries.get("dhcp"), dict)
                or any("." in str(k) for k in entries)):
            sys.exit(f"{where}: unexpected answer ({'.'.join(spec['entries'])} is not one settings object); "
                     "nothing written")
        entries = {"settings": {**entries, **{f"dhcp.{k}": v for k, v in entries["dhcp"].items()}}}
    if entries == []:
        entries = {}
    if not isinstance(entries, dict):
        sys.exit(f"{where}: unexpected answer ({'.'.join(spec['entries'])} is not a list of entries)")
    out = {}
    for n, (uuid, raw) in enumerate(entries.items()):
        if not isinstance(raw, dict):
            sys.exit(f"{where}: entry {n} is not an object; nothing written")
        if spec["rows"] and raw.get("is_automatic"):
            if automatic:
                out[uuid] = raw
            continue
        if not spec["single"] and not UUID.fullmatch(str(uuid)):
            if area == "aliases" and raw.get("name") == uuid:
                continue
            sys.exit(f"{where}: an entry's key is not a UUID")
        if spec["nested"]:
            if any("." in str(k) for k in raw) or not all(isinstance(raw.get(n), dict) for n in spec["nested"]):
                sys.exit(f"{where}: entry {uuid} has no {' or '.join(spec['nested'])} object; nothing written")
            raw = {**raw, **{f"{n}.{k}": v for n in spec["nested"] for k, v in raw[n].items()}}
        if (not spec["rows"] and type(raw.get("is_automatic", "")) not in (str, int)
                or raw.get("is_automatic", "") not in AUTOMATIC):
            sys.exit(f"{where}: entry {uuid} has a malformed is_automatic; nothing written")
        if flag(raw.get("is_automatic")) and not automatic:
            continue
        if missing := [f for f in spec["strings"] + spec["maps"] + spec["bools"] + spec["numbers"] if f not in raw]:
            sys.exit(f"{where}: entry {uuid} has no {', '.join(missing)}; nothing written")
        if bad := [f for f in spec["strings"] if not isinstance(raw[f], str)] + [
                f for f in spec["maps"] if not option_map(raw[f]) or f in NAMED and raw[f] and any(
                    flag(o["selected"]) and not o["value"] for o in raw[f].values())] + [
                f for f in spec["bools"] if raw[f] not in ("0", "1", *[""] * bool(spec["rows"] or spec["nested"]))] + [
                f for f in spec["numbers"] if not (isinstance(raw[f], str) and re.fullmatch(r"[0-9]*", raw[f]))]:
            sys.exit(f"{where}: entry {uuid} has a malformed {', '.join(bad)}; nothing written")
        out[uuid] = raw
    return out


def host_names(responses):
    """{uuid: (hostname.domain, automatic)} of every host override, automatic ones included, in the API's order: the
    collection searches them all, and reads only their hostname and domain."""
    live_entries("unbound_hosts", "hosts", responses)
    spec = AREAS["unbound_hosts"]["hosts"]
    entries = responses[spec["path"]]
    for k in spec["entries"]:
        entries = entries[k]
    out = {}
    for uuid, h in (entries or {}).items():
        if not all(isinstance(h.get(f), str) for f in ("hostname", "domain")):
            sys.exit(f"GET {spec['path']}: entry {uuid} has a malformed hostname or domain; nothing written")
        out[uuid] = (f"{h['hostname']}.{h['domain']}", flag(h.get("is_automatic")))
    return out


def first_hosts(responses):
    """hostname.domain -> (uuid, automatic) of the first host override of that name: the one the collection picks."""
    out = {}
    for u, (fqdn, auto) in host_names(responses).items():
        out.setdefault(fqdn, (u, auto))
    return out


def collection_text(value):
    """The collection turns every numeric text into an int before it matches or compares; None where int() fails."""
    if not value.isnumeric():
        return value
    try:
        return str(int(value))
    except ValueError:
        return None


def automatic_aliases(responses):
    """The automatic aliases' hostname/domain as the collection matches them. The collection runs int() on every
    numeric text of every alias it reads, so one int() can't take stops the run."""
    entries = live_entries("unbound_aliases", "host_aliases", responses, automatic=True)
    for uuid, a in entries.items():
        if any(isinstance(v, str) and collection_text(v) is None for v in a.values()):
            sys.exit(f"GET {AREAS['unbound_aliases']['host_aliases']['path']}: host alias {uuid} has digits the "
                     "collection can't read as a number; fix it in the UI; nothing written")
    return {f"{collection_text(a['hostname'])}/{collection_text(a['domain'])}"
            for a in entries.values() if flag(a.get("is_automatic"))}


def host_alias_targets(responses, items):
    """The collection names an alias's host override as hostname.domain and picks the first override of that name,
    automatic ones included."""
    hosts, first, automatic = host_names(responses), first_hosts(responses), automatic_aliases(responses)
    where = f"GET {AREAS['unbound_aliases']['host_aliases']['path']}"
    for i in items:
        key = f"{i['alias']}/{i['domain']}"
        if any(collection_text(i[f]) != i[f] for f in ("alias", "domain", "description")):
            sys.exit(f"{where}: host alias {key}: a number with leading zeros (or other digits) in its hostname, domain "
                     "or description, which the collection would read as another number; fix it in the UI, then "
                     "export again; nothing written")
        if key in automatic:
            sys.exit(f"{where}: host alias {key} has an automatic alias of the same name, and the collection can't "
                     "tell them apart; rename one in the UI; nothing written")
        if not module_domain(i["domain"]):
            sys.exit(f"{where}: host alias {key}: the collection refuses its domain; fix it in the UI, then export "
                     "again; nothing written")
        if len(i["target"]) != 1 or i["target"][0] not in hosts or hosts[i["target"][0]][1]:
            sys.exit(f"{where}: host alias {key} doesn't point to exactly one managed host override; nothing written")
        fqdn = hosts[i["target"][0]][0]
        if first[fqdn][0] != i["target"][0]:
            sys.exit(f"{where}: host alias {key} points to a later record of {fqdn}, and the collection would move it "
                     "to the first (automatic ones count); point it at the first in the UI, then export again; "
                     "nothing written")
        i["target"] = fqdn


def normalize(area, responses):
    doc = {"area": area}
    for name, spec in AREAS[area].items():
        entries = live_entries(area, name, responses)
        items = [i for i in map(spec["normalize"], entries.values()) if i is not None]
        if area == "unbound_aliases":
            host_alias_targets(responses, items)
        if area == "unbound_forwards":
            forward_live_checks(name, responses, entries, items)
        if area == "dnsmasq":
            dnsmasq_live_checks(name, entries)
            if name != "general":
                dnsmasq_tag_names(name, entries, items, dnsmasq_names(responses)[1])
        if area == "nat":
            nat_live_checks(name, responses, entries)
        if area == "rules":
            rule_live_checks(entries)
        if any(malformed(i, spec["kinds"]) for i in items):
            sys.exit(f"GET {spec['path']}: a {name} entry has a malformed field; nothing written")
        seen = set()
        for i in items:
            key = "/".join(str(i[k]) for k in spec["key"])
            if key in seen:
                sys.exit(f"GET {spec['path']}: two {name} entries are both {key}, and the collection would change "
                         "only the first; rename or remove one in the UI; nothing written")
            seen.add(key)
        doc[name] = items[0] if spec["single"] else sorted(items, key=sort_key(area, name, spec))
    if area == "dnsmasq" and (errors := dnsmasq_link_errors(doc, *dnsmasq_names(responses))):
        sys.exit(f"GET {AREAS[area]['general']['path']}: {'; '.join(errors)}; fix it in the UI, then export again; "
                 "nothing written")
    if area == "nat" and (errors := nat_link_errors(doc, *nat_names(responses))):
        sys.exit(f"GET {AREAS[area]['destination']['path']}: {'; '.join(errors)}; fix it in the UI, then export "
                 "again; nothing written")
    if area == "rules" and (errors := rule_link_errors(doc, *rule_names(responses))):
        sys.exit(f"GET {AREAS[area]['rules']['path']}: {'; '.join(errors)}; fix it in the UI, then export again; "
                 "nothing written")
    return doc


def unmanaged_aliases(responses, live):
    """Aliases on the router the state may not name: built in, a plugin's, or with a login."""
    names = {raw.get("name") for raw in live_entries("aliases", "aliases", responses).values()}
    entries = responses["/api/firewall/alias/get"]["alias"]["aliases"]["alias"] or {}
    names |= {k for k in entries if not UUID.fullmatch(str(k))}
    return names - {a["name"] for a in live["aliases"]}


def malformed(item, kinds=None):
    def ok(field, v):
        kind = (kinds or {}).get(field)
        if kind is None and field in BOOLS:
            return isinstance(v, bool)
        if kind is None and field in NUMBERS:
            return v is None or type(v) is int
        if kind == "list" or kind is None and field in LISTS:
            return isinstance(v, list) and all(isinstance(x, str) for x in v)
        return isinstance(v, str) and (field not in KEYS or v == v.strip())
    return sorted(f for f, v in item.items() if not ok(f, v))


def dependency_order(services):
    """Each service after the managed services it depends on; graphlib.CycleError on a cycle."""
    names = {s["name"] for s in services}
    order = list(graphlib.TopologicalSorter({s["name"]: set(s["depends"]) & names for s in services}).static_order())
    return sorted(services, key=lambda s: order.index(s["name"]))


def is_ip(value):
    try:
        ipaddress.ip_address(value[1:-1] if value.startswith("[") else value)
    except ValueError:
        return False
    return True


def is_port(value):
    if value.strip() in ("any", ""):
        return True
    for part in value.split(":", 1):
        if not (part.isdecimal() and 1 <= int(part) <= 65535):
            try:
                socket.getservbyname(part)
            except OSError:
                return False
    return True


def as_int(value):
    try:
        return int(value)
    except ValueError:
        return 0


def is_network(value):
    if "-" in value:
        return all(map(is_ip, value.split("-", 1)))
    value = value.lstrip("!")
    try:
        return is_ip(value) or bool(ipaddress.ip_network(value, strict=False))
    except ValueError:
        return False


def fits(kind, value, names):
    """The collection's own check of one alias value, which stops a module run, check mode included."""
    if value in names:
        return True
    checks = {"port": is_port, "network": is_network, "networkgroup": lambda v: False,
              "host": lambda v: bool(MATCH_DOMAIN.match(v)) or all(is_ip(x.strip("!")) for x in v.split("-", 1)),
              "mac": lambda v: bool(re.match(r"^(?:[0-9a-fA-F]{2}:){1,5}[0-9a-fA-F]{2}$", v)),
              "asn": lambda v: 1 <= as_int(v) <= 4294967296,
              "dynipv6host": lambda v: is_ip(f"0000{v}"),
              **dict.fromkeys(URL_TYPES, lambda v: bool(MATCH_URL.match(v)))}
    return checks.get(kind, lambda v: True)(value)


def alias_content_errors(aliases, names, defer=False):
    """defer: a word may be an alias only the router has; the plan checks it against the router's names."""
    return [f"aliases: {a['name']}: content doesn't fit type {a['type']} for the collection; fix the type or content "
            "in the UI, then export again" for a in aliases
            if not all(fits(a["type"], v, names) or defer and re.fullmatch(r"[A-Za-z_]\w*", v)
                       for v in a["content"])]


def module_alias_names(responses, live, want=()):
    """The alias names the module accepts as content: the router's and the state's, minus the collection's builtins."""
    names = unmanaged_aliases(responses, live) | {a["name"] for a in [*live["aliases"], *want]}
    return {n for n in names if not COLLECTION_BUILTIN.match(n)}


def ip_or_blank(value):
    """The collection's test for a Monit address: blank, or an IP, maybe in brackets."""
    return not value.strip() or is_ip(value)


def path_changes(value, env):
    """Ansible's path type runs expandvars and expanduser on the value: an inline script must survive both."""
    expanded = re.sub(r"\$(\w+|\{([^}]*)\})", lambda m: env.get(m.group(2) or m.group(1), m.group(0)), value)
    return expanded != value or value.startswith("~")


def wireguard_errors(doc):
    """Keys present, and a link between two managed objects listed on both sides."""
    errors = []
    peers = {p.get("name"): p for p in doc["peers"]}
    servers = {s.get("name"): s for s in doc["servers"]}
    errors += [f"peers: {n}: no public key" for n, p in peers.items() if not p.get("public_key")]
    errors += [f"servers: {n}: no private key (export with --with-keys)" for n, s in servers.items()
               if not s.get("private_key")]
    for n, s in servers.items():
        for p in s.get("peers", []):
            if p in peers and n not in peers[p].get("servers", []):
                errors.append(f"servers: {n} lists peer {p}, but the peer doesn't list the instance")
    for n, p in peers.items():
        for s in p.get("servers", []):
            if s in servers and n not in servers[s].get("peers", []):
                errors.append(f"peers: {n} lists instance {s}, but the instance doesn't list the peer")
    return errors


def validate(area, doc, env=None):
    if area not in AREAS:
        return [f"unknown area {area!r}; managed: {', '.join(sorted(AREAS))}"]
    sections = AREAS[area]
    if not isinstance(doc, dict) or doc.get("area") != area or set(doc) != {"area", *sections}:
        return [f"not a {area} document: needs area: {area} and exactly {', '.join(sections)}"]
    env = os.environ if env is None else env
    errors = []
    for name, spec in sections.items():
        if not isinstance(doc[name], dict if spec["single"] else list):
            return [f"{name}: not {'a mapping' if spec['single'] else 'a list'}"]
        seen = {}
        for n, item in enumerate([doc[name]] if spec["single"] else doc[name]):
            where = name if spec["single"] else f"{name}[{n}]"
            if not isinstance(item, dict):
                return [f"{where}: not a mapping"]
            if missing := spec["required"] - item.keys():
                errors.append(f"{where}: missing {', '.join(sorted(missing))}")
            if extra := item.keys() - spec["required"] - spec["optional"]:
                errors.append(f"{where}: unmanaged fields {', '.join(sorted(extra))}")
            if bad := malformed(item, spec["kinds"]):
                errors.append(f"{where}: malformed {', '.join(bad)}")
                continue
            key = tuple(str(item.get(k)) for k in spec["key"])
            if key in seen and area == "unbound_forwards":
                errors.append(f"{where}: same domain and target as {name}[{seen[key]}]")
            elif key in seen and area in ("dnsmasq", "nat", "rules"):
                errors.append(f"{where}: same description as {name}[{seen[key]}]")
            elif key in seen:
                errors.append(f"{where}: duplicate {'/'.join(spec['key'])} {'/'.join(key)}")
            seen.setdefault(key, n)
            if area == "aliases":
                alias_name = str(item.get("name", ""))
                if (EXCLUDED_ALIAS.match(alias_name) or alias_name in BUILTIN_ALIASES
                        or item.get("type") not in ALIAS_TYPES):
                    errors.append(f"{where}: alias {alias_name} is built in or owned by a plugin")
            if area == "aliases" and any(credential_url(str(c)) for c in item.get("content", [])):
                errors.append(f"{where}: alias {item.get('name')}: a URL carries a login or a token; keep it in the UI")
            if (area == "aliases" and item.get("type") in ("urltable", "urljson")
                    and not str(item.get("updatefreq_days", "")).strip()):
                errors.append(f"{where}: blank refresh frequency, and the module would send its own default; "
                              "set it in the UI, then export again")
            if (area, name) == ("monit", "tests") and item.get("type") == "Custom":
                errors.append(f"{where}: a Custom test never converges (the router translates it); "
                              "keep it in the UI")
            if (area, name) == ("monit", "services") and not ip_or_blank(item.get("address", "")):
                errors.append(f"{where}: address must be an IP for the collection; set an IP in the UI, "
                              "then export again")
            if area == "unbound_hosts" and item.get("record_type") not in ("A", "AAAA", "MX"):
                errors.append(f"{where}: record_type must be A, AAAA or MX")
            if area == "unbound_aliases" and not item.get("target"):
                errors.append(f"{where}: no target (the host override's hostname.domain)")
            if area == "unbound_aliases" and isinstance(item.get("domain"), str) and not module_domain(item["domain"]):
                errors.append(f"{where}: the collection refuses domain {item['domain']}")
            if area == "unbound_aliases" and any(isinstance(item.get(f), str) and collection_text(item[f]) != item[f]
                                                 for f in ("alias", "domain", "description")):
                errors.append(f"{where}: the collection would read a number in alias, domain or description as "
                              "another number (leading zeros or other digits)")
            if area == "unbound_forwards" and not missing:
                errors += [f"{where}: {e}" for e in forward_errors(name, item)]
            if area == "dnsmasq" and not missing:
                errors += [f"{where}: {e}" for e in dnsmasq_errors(name, item)]
            if area == "nat" and not missing:
                errors += [f"{where}: {e}" for e in nat_errors(name, item)]
            if area == "rules" and not missing:
                errors += [f"{where}: {e}" for e in rule_errors(item)]
            for field in DEFAULTED_NUMBERS.get((area, name), ()):
                if field in item and item[field] is None:
                    errors.append(f"{where}: {field} is blank on the router, and the module would send its own "
                                  "default instead; set a value in the UI, then export again")
            for field in PATH_FIELDS.get((area, name), ()):
                if isinstance(item.get(field), str) and path_changes(item[field], env):
                    errors.append(f"{where}: {field} would be rewritten by Ansible's path handling "
                                  "(a $NAME set in your environment, or a leading ~)")
    if area == "aliases" and not errors:
        errors += alias_content_errors(doc["aliases"], {a["name"] for a in doc["aliases"]}, defer=True)
    if area == "wireguard" and not errors:
        errors += wireguard_errors(doc)
    if area == "unbound_forwards" and not errors:
        errors += [f"dots: {t}: an entry with no domain and one with a domain share this target, and the collection "
                   "finds the one with no domain by its target alone"
                   for t in catch_all_clashes(doc["dots"], {d["target"] for d in doc["dots"]})]
    if area == "monit" and not errors:
        try:
            dependency_order(doc["services"])
        except graphlib.CycleError:
            errors.append("services: depends has a cycle")
    return errors


def keyed(area, name, items):
    if AREAS[area][name]["single"]:
        return {"settings": items}
    return {"/".join(str(i[k]) for k in AREAS[area][name]["key"]): i for i in items}


def diff(area, live, want):
    lines = []
    for name in AREAS[area]:
        have, need = keyed(area, name, live[name]), keyed(area, name, want[name])
        lines += [f"{name}: only on the router: {k} (apply never deletes it)" for k in sorted(have.keys() - need.keys())]
        lines += [f"{name}: to create: {k}" for k in sorted(need.keys() - have.keys())]
        for k in sorted(have.keys() & need.keys()):
            for field in sorted((have[k].keys() | need[k].keys()) - LOCAL_FIELDS):
                a, b = (sorted(v) if isinstance(v, list) else v for v in (have[k].get(field), need[k].get(field)))
                if a == b:
                    continue
                if field in SECRET_FIELDS:
                    shown = "(secret differs)"
                elif field in HIDDEN_VALUES.get((area, name), ()) or (
                        field == "content" and URL_TYPES & {have[k].get("type"), need[k].get("type")}):
                    shown = "(changed; value not shown)"
                else:
                    shown = f"{json.dumps(a)} -> {json.dumps(b)}"
                lines.append(f"{name}: {k}: {field}: {shown}")
    return lines


def references(area, live, want):
    """(problems, {section: names whose check needs an object this run creates first})."""
    problems, deferred = [], {name: [] for name in AREAS[area]}
    for (a, name, field), (target, defers) in REFS.items():
        if a != area:
            continue
        on_router, in_state = keyed(area, target, live[target]), keyed(area, target, want[target])
        for item in want[name]:
            for ref in item[field]:
                if ref not in on_router and ref not in in_state:
                    problems.append(f"{name}: {item['name']}: {field} names {ref}, which is neither in the state "
                                    "nor on the router")
                elif ref not in on_router and defers and item["name"] not in deferred[name]:
                    deferred[name].append(item["name"])
    return problems, deferred


def memberships(doc):
    return ({(s["name"], p) for s in doc["servers"] for p in s["peers"]}
            | {(s, p["name"]) for p in doc["peers"] for s in p["servers"]})


def live_problems(area, live, want, unmanaged=(), names=()):
    """What applying `want` would break on the router as it is: checked before any write."""
    problems = [f"aliases: {a['name']} is on the router but not managed here (a login, a plugin's or built in); "
                "the state must not name it" for a in want.get("aliases", []) if a["name"] in unmanaged]
    problems += alias_content_errors(want.get("aliases", []), names)
    for a in want.get("host_aliases", []):
        key = f"{a['alias']}/{a['domain']}"
        if key in unmanaged:
            problems.append(f"host_aliases: {key} is an automatic alias on the router; the state must not name it")
        if a["target"] not in names:
            problems.append(f"host_aliases: {key}: target {a['target']} is not a host override on the router; "
                            "apply unbound_hosts first, or fix the target")
        elif names[a["target"]][1]:
            problems.append(f"host_aliases: {key}: the first host override named {a['target']} is automatic, and the "
                            "collection would point the alias at it")
    if area == "unbound_forwards":
        problems += [f"{name}: {w['domain']}/{w['target']}: the collection would find an automatic entry on the "
                     "router for it and change that; the state must not name it"
                     for name in ("forwards", "dots") for w in want[name]
                     if any(finds(name, w, a) for a in unmanaged[name])]
        problems += [f"dots: {t}: the router and the state together have an entry with no domain and one with a "
                     "domain for this target (automatic ones count); the collection finds the one with no domain by "
                     "its target alone, so it would change the wrong one, or the next export would stop"
                     for t in catch_all_clashes([*live["dots"], *want["dots"], *unmanaged["dots"]],
                                                {d["target"] for d in want["dots"]})]
    if area == "dnsmasq":
        problems += dnsmasq_link_errors(want, *names[:3]) + dhcp_stops(live, want, names[3])
    if area == "nat":
        problems += nat_link_errors(want, *names) + nat_write_problems(live, want)
    if area == "rules":
        problems += rule_link_errors(want, *names)
    custom = {t["name"] for t in live.get("tests", []) if t["type"] == "Custom"} if area == "monit" else set()
    problems += [f"tests: {t['name']} is a Custom test on the router, which stays in the UI; the state must not name it"
                 for t in want.get("tests", []) if t["name"] in custom]
    if area != "wireguard":
        return problems
    have_peers, want_peers = keyed(area, "peers", live["peers"]), keyed(area, "peers", want["peers"])
    want_servers = keyed(area, "servers", want["servers"])
    for n in sorted(have_peers.keys() & want_peers.keys()):
        if have_peers[n].get("psk") and not want_peers[n].get("psk"):
            problems.append(f"peers: {n}: the router has a PSK and the state has none (applying would wipe it)")
    for s, p in sorted(memberships(live)):
        if p in want_peers and s not in want_peers[p]["servers"] and s not in want_peers[p].get("unlink_servers", []):
            problems.append(f"peers: {p}: would leave instance {s}; list it in the peer's unlink_servers to mean it")
        if s in want_servers and p not in want_servers[s]["peers"] and p not in want_servers[s].get("unlink_peers", []):
            problems.append(f"servers: {s}: would unlink peer {p}; list it in unlink_peers to mean it")
    return problems


def credentials(path):
    if not path:
        sys.exit("set OPNSENSE_API_KEY_FILE to the API key file OPNsense gave you")
    p = Path(path).expanduser().resolve()
    if p.is_relative_to(REPO.resolve()):
        sys.exit(f"{p}: inside the repo; keep the API key file outside it")
    try:
        st = p.stat()
    except OSError:
        sys.exit(f"{p}: no such file")
    if not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o600:
        sys.exit(f"{p}: must be a regular file with mode 0600")
    pairs = dict(line.strip().split("=", 1) for line in p.read_text().splitlines() if "=" in line)
    if not pairs.get("key") or not pairs.get("secret"):
        sys.exit(f"{p}: needs key=... and secret=... lines")
    return pairs["key"], pairs["secret"]


def tls_context(ca_file=None, insecure=False):
    if insecure:
        print("WARNING: TLS verification is off", file=sys.stderr)
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        return ctx
    return ssl.create_default_context(cafile=ca_file)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """urllib would resend the Authorization header to wherever a redirect points."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def opener(context):
    return urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=context))


def fetch(host, port, path, auth, context):
    token = base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()
    req = urllib.request.Request(f"https://{host}:{port}{path}", method="GET",
                                 headers={"Authorization": f"Basic {token}", "Accept": "application/json"})
    try:
        with opener(context).open(req, timeout=30) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        sys.exit(f"GET {path}: HTTP {e.code}" + (" (redirects are refused)" if 300 <= e.code < 400 else ""))
    except urllib.error.URLError as e:
        sys.exit(f"GET {path}: {e.reason}")
    except ValueError:
        sys.exit(f"GET {path}: the answer is not JSON")


def fetch_area(area, ca_file=None, insecure=False):
    auth = credentials(os.environ.get("OPNSENSE_API_KEY_FILE"))
    host = os.environ.get("OPNSENSE_HOST")
    if not host:
        sys.exit("set OPNSENSE_HOST to the router's name on its certificate")
    port = int(os.environ.get("OPNSENSE_PORT") or 443)
    ctx = tls_context(ca_file or os.environ.get("OPNSENSE_CA_FILE") or None, insecure)
    paths = {p for spec in AREAS[area].values() for p in (spec["path"], *spec["extra"])}
    responses = {p: fetch(host, port, p, auth, ctx) for p in sorted(paths)}
    if area == "nat":
        details = [SNAT_DETAIL + u for u, r in nat_rows(responses, AREAS["nat"]["source"]["path"]).items()
                   if not r.get("is_automatic")]
        responses.update({p: fetch(host, port, p, auth, ctx) for p in details})
    return responses


def export(area, ca_file=None, insecure=False):
    responses = fetch_area(area, ca_file, insecure)
    doc = normalize(area, responses)
    if area == "aliases" and (errors := alias_content_errors(doc["aliases"], module_alias_names(responses, doc))):
        sys.exit("\n".join(errors))
    for t in [t for t in doc.get("tests", []) if t["type"] == "Custom"]:
        print(f"skipped test {t['name']}: a Custom test never converges; it stays in the UI", file=sys.stderr)
        doc["tests"].remove(t)
    if area == "rules" and (skipped := sum(map(on_wireguard, live_entries(area, "rules", responses).values()))):
        print(f"skipped {skipped} rules on the WireGuard interface group: they stay in the UI", file=sys.stderr)
    return doc


def has_secrets(doc):
    return any(item.get(f) for k, v in doc.items() if isinstance(v, list) for item in v for f in SECRET_FIELDS)


def sealed_for(text, recipient):
    """Only one key opens it: exactly this age recipient, and no other SOPS key provider."""
    try:
        meta = yaml.safe_load(text)["sops"]
    except (yaml.YAMLError, TypeError, KeyError):
        return False
    if not isinstance(meta, dict):
        return False
    age = meta.get("age")
    others = [k for k, v in meta.items() if k != "age" and v and (k in SOPS_PROVIDERS or isinstance(v, (list, dict)))]
    return (not others and isinstance(age, list) and len(age) == 1 and isinstance(age[0], dict)
            and age[0].get("recipient") == recipient)


def expected_recipient(path):
    """The admin key for opnsense/state; a read from OPNSENSE_STATE_DIR (tests) names its own."""
    if Path(path).resolve().parent == (HERE / "state").resolve():
        return admin_recipient()
    return os.environ.get("OPNSENSE_STATE_RECIPIENT") or sys.exit("set OPNSENSE_STATE_RECIPIENT with OPNSENSE_STATE_DIR")


def check_sealed(path):
    try:
        text = Path(path).read_text()
    except OSError:
        sys.exit(f"{path}: no such file")
    if not sealed_for(text, expected_recipient(path)):
        sys.exit(f"{path}: not encrypted to exactly the expected age key (and no other key); refusing to read it")


def decrypt(path):
    check_sealed(path)
    out = subprocess.run(["sops", "-d", "--input-type", "yaml", "--output-type", "binary", str(path)],
                         capture_output=True)
    if out.returncode:
        sys.exit(f"{path}: sops could not decrypt it")
    try:
        return json.loads(out.stdout)
    except ValueError:
        sys.exit(f"{path}: the decrypted blob is not JSON")


def admin_recipient():
    """The default rule (the one without a path_regex) in the repo's .sops.yaml."""
    rules = re.findall(r"^  - (path_regex: \S+.*\n    )?age: (\S+)", (REPO / ".sops.yaml").read_text(), re.M)
    return next(age for path, age in rules if not path)


def export_target(area):
    target = HERE / "state" / f"{area}.sops.yaml"
    if target.parent.is_symlink() or target.is_symlink() or target.parent.resolve() != HERE.resolve() / "state":
        sys.exit(f"{target}: state/ and its files must be plain files inside opnsense/")
    return target


def encrypt(path, text):
    """Encrypt in memory, check the result, and only then replace the target."""
    out = subprocess.run(["sops", "-e", "--filename-override", os.path.relpath(path, REPO), "--input-type", "binary",
                          "--output-type", "yaml", "/dev/stdin"], input=text.encode(), cwd=REPO, capture_output=True)
    if out.returncode:
        sys.exit(f"{path}: sops could not encrypt it; nothing changed")
    if not sealed_for(out.stdout.decode(), admin_recipient()):
        sys.exit(f"{path}: the new blob is not encrypted to exactly the admin key; nothing changed")
    path.parent.mkdir(parents=True, exist_ok=True)
    new = path.with_name(f".new-{path.name}")
    try:
        new.write_bytes(out.stdout)
        os.replace(new, path)
    finally:
        new.unlink(missing_ok=True)


def check(area, doc):
    if errors := validate(area, doc):
        sys.exit("\n".join(errors))
    return doc


def read_state(area):
    return check(area, decrypt(state_dir() / f"{area}.sops.yaml"))


def plan(area, want, ca_file=None, insecure=False):
    """What the playbooks print and check before any write; never a secret or a script."""
    responses = fetch_area(area, ca_file, insecure)
    live = normalize(area, responses)
    unmanaged = unmanaged_aliases(responses, live) if area == "aliases" else set()
    names = module_alias_names(responses, live, want["aliases"]) if area == "aliases" else set()
    if area == "unbound_aliases":
        unmanaged, names = automatic_aliases(responses), first_hosts(responses)
    if area == "unbound_forwards":
        unmanaged = automatic_dots(responses)
    if area == "dnsmasq":
        if errors := validate(area, live):
            sys.exit(f"GET {AREAS[area]['general']['path']}: the router fails the export's checks: "
                     f"{'; '.join(errors)}; fix it in the UI, then export again")
        names = (*dnsmasq_names(responses), automatic_ranges(responses))
    if area == "nat":
        if errors := validate(area, live):
            sys.exit(f"GET {AREAS[area]['destination']['path']}: the router fails the export's checks: "
                     f"{'; '.join(errors)}; fix it in the UI, then export again")
        names = nat_names(responses)
    if area == "rules":
        if errors := validate(area, live):
            sys.exit(f"GET {AREAS[area]['rules']['path']}: the router fails the export's checks: "
                     f"{'; '.join(errors)}; fix it in the UI, then export again")
        names = rule_names(responses)
    problems, deferred = references(area, live, want)
    notes = {"nat": nat_notes, "rules": rule_notes}.get(area)
    return {"changes": diff(area, live, want) + (notes(live, want) if notes else []),
            "problems": problems + live_problems(area, live, want, unmanaged, names)
            + (nat_row_room(responses, live, want) if area == "nat" else []),
            "servers": [s["name"] for s in live.get("servers", [])], "deferred": deferred,
            **(rule_baseline(responses, want) if area == "rules" else {})}


def feed(area):
    """The plan and the very state it checked, from one read, only into a pipe on fd 3, so a plain run can't print
    the plaintext."""
    try:
        mode = os.fstat(FEED_FD).st_mode
    except OSError:
        sys.exit("feed is for the playbooks only; use diff to look at the state")
    if not stat.S_ISFIFO(mode) or os.isatty(FEED_FD):
        sys.exit("feed is for the playbooks only; use diff to look at the state")
    doc = None
    try:
        doc = read_state(area)
        if area == "monit":
            doc["services"] = dependency_order(doc["services"])
        result = plan(area, doc)
    except SystemExit as e:
        result = {"changes": [], "problems": [str(e.code)], "servers": [], "deferred": {}}
    with os.fdopen(FEED_FD, "w") as out:
        out.write(json.dumps({"plan": result, "desired": doc}))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True, metavar="{export,diff}")
    ex = sub.add_parser("export", help="read the area from the router (GET only) and encrypt it into state/")
    df = sub.add_parser("diff", help="compare the router with the encrypted state; secrets are never shown")
    fd = sub.add_parser("feed")
    sealed = sub.add_parser("sealed")
    reseal = sub.add_parser("reseal")
    for p in (ex, df):
        p.add_argument("area", choices=sorted(AREAS))
        p.add_argument("--ca-file", help="CA bundle to trust (default: OPNSENSE_CA_FILE, else the system's)")
        p.add_argument("--insecure", action="store_true", help="skip TLS verification (never by default)")
    ex.add_argument("--stdout", action="store_true",
                    help="the Unbound areas only: print the plaintext instead; never redirect it into the repo")
    ex.add_argument("--with-keys", action="store_true",
                    help="include WireGuard private keys and PSKs (only into the encrypted file)")
    ex.add_argument("--allow-empty", action="store_true", help="let an empty section replace a non-empty one")
    for p in (fd, sealed, reseal):
        p.add_argument("area", choices=sorted(AREAS))
    a = ap.parse_args(argv)

    if a.cmd == "feed":
        return feed(a.area)
    if a.cmd == "sealed":
        return check_sealed(export_target(a.area))
    if a.cmd == "reseal":
        text = sys.stdin.read()
        try:
            doc = json.loads(text)
        except ValueError:
            sys.exit("STOP: not JSON, nothing written")
        check(a.area, doc)
        return encrypt(export_target(a.area), text)
    if a.cmd == "diff":
        result = plan(a.area, read_state(a.area), a.ca_file, a.insecure)
        lines = result["changes"] + [f"PROBLEM: {p}" for p in result["problems"]]
        print("\n".join(lines) or f"{a.area}: router matches the state")
        sys.exit(1 if lines else 0)
    if a.stdout and not a.area.startswith("unbound_"):
        sys.exit(f"--stdout is only for the Unbound areas: {a.area} can hold keys, scripts or URLs with a token")
    live = export(a.area, a.ca_file, a.insecure)
    if has_secrets(live) and not a.with_keys:
        sys.exit(f"{a.area} holds private keys or PSKs: re-run with --with-keys (they go only into the encrypted file)")
    text = json.dumps(check(a.area, live), indent=2, sort_keys=True) + "\n"
    if a.stdout:
        sys.stdout.write(text)
        return
    target = export_target(a.area)
    if target.exists() and not a.allow_empty:
        old = decrypt(target)
        if emptied := [n for n in AREAS[a.area] if old.get(n) and not live[n]]:
            sys.exit(f"{a.area}: the router has no {', '.join(emptied)} but the state does; "
                     "re-run with --allow-empty if that is right")
    encrypt(target, text)
    counts = ", ".join(f"{len(v)} {k}" for k, v in live.items() if isinstance(v, list))
    print(f"{a.area}: {counts} encrypted into {target}", file=sys.stderr)


if __name__ == "__main__":
    main()

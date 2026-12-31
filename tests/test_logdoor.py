import importlib.util
import io
import json
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("logdoor", ROOT / "stacks/monitoring-server/logdoor/logdoor.py")
logdoor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(logdoor)

C = "Zq7Xw2Lp9Rt4Kv8M"  # random-looking
SHORT = "hunter22"  # short, low entropy: only the shape layers catch it
SPLIT_A, SPLIT_B = "Qm4Rz8Tw", "Lx2Vp7Ky"  # one secret logged across two lines
FAKE = "fakePw123"
SEARCH = "my+salary"  # what somebody typed into a search box
MAILBOX = "zq.canary+home"  # the local part of an address

LEAKY = [
    f"\x1b[32mpassword\x1b[0m={FAKE}",
    f"\x1b[1;31mpassword\x1b[0m: \x1b[33m{FAKE}\x1b[0m",
    f"A temporary password is provided for this session: {FAKE}",
    f"Your initial password is {FAKE}",
    f"default admin passwd is: {FAKE}",
    # A quoted value is masked whole, not only its first word.
    f'Your initial password is "correct {SHORT}"',
    f"default admin passwd is: 'battery {FAKE}'",
    f'A temporary password is provided for this session: "horse {SHORT}"',
    f"password is provided for this session: {FAKE}",
    f"A password was set for this session: 'staple {SHORT}'",
    f"GET /search?query={SEARCH} HTTP/1.1",
    f'{{"path":"/search?query={SEARCH}"}}',
    f"path=/api/v1/search?q={SEARCH} status=200",
    f"/search?q={SEARCH}",
    f"postfix/smtp[1]: 4F2A1: to=<{MAILBOX}@example.com>, relay=none, status=deferred",
    f"password={SHORT}",
    f'{{"password": "{SHORT}"}}',
    f"login ok passwd: {SHORT} user=bob",
    f"Authorization: Bearer {C}",
    f"api_key={C}&page=2",
    f"GET /api/v3/series?apikey={C} 200",
    f"https://tracker.example/announce/{C}",
    f"connecting to postgres://app:{SHORT}@db:5432/app",
    f"notify generic://10.0.96.1:18864/scrutiny?@Authorization=Bearer+{C}",
    f"export TOKEN {C}",
    f"base64 {C}{C}==",
    f'password="my {SHORT} & more"',
    f"Authorization: Token {C}",
    f"Authorization: PVEAPIToken=root@pam!mon={C}",
    f"Cookie: theme=dark; sid={SHORT}",
    f"run --password {SHORT} --verbose",
    f'run --password "correct {SHORT}" --verbose',
    f"run --token 'battery {FAKE}' --verbose",
    f"access_key={SHORT}",
    f"GET /hook?x-sig={SHORT}",
    f"url-safe {C[:8]}_{C[8:]}-{C[:6]}",
    "webhook secret " + "b" * 20 + "c1d2e3f4" * 5 + "a" * 4,
]
DROPPED = [
    "token ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
    "aws AKIA" + "ABCDEFGHIJKLMNOP",
    "bot 123456789:" + "AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawZ",
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    "key " + "0123456789abcdef0123456789abcdef",
    "KEY " + "0123456789ABCDEF0123456789ABCDEF",
    "aws ASIA" + "ABCDEFGHIJKLMNOP",
    "-----BEGIN PGP PRIVATE KEY BLOCK-----",
    "AGE-SECRET-KEY-1" + "Q" * 58,
    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7",
]
CLEAN = [
    "Started sanoid-prune.service - Prune ZFS snapshots.",
    "cannot destroy snapshot tank/media@autosnap_2026-12-21_00:00:01_daily: dataset is busy",
    "sanoid-prune.service: Main process exited, code=exited, status=1/FAILURE",
    "pulled image sha256:" + "a1b2c3d4" * 8,
    "HEAD is now at commit " + "0f1e2d3c" * 5,
    "listening on http://0.0.0.0:3110",
    "to=<a@b.c>, relay=none, delay=126, delays=126/0.03/30/0, dsn=4.4.1, status=deferred",
    "Started user@1000.service - User Manager for UID 1000.",
    "Stopping user-runtime-dir@1000.service...",
    "postfix@-.service: Deactivated successfully.",
    "ifup@vmbr0.service pve-container@111.service zfs-scrub-monthly@tank.timer",
    "Accepted publickey for root from 192.168.9.5 port 51000, root@192.168.9.9",
    "known password issue, see the changelog",
    "Failed password for root from 192.168.9.5 port 51000 ssh2",
    "password authentication failed for user admin: connection refused",
    "why? see /usr/share/doc and retry",
]


def counts():
    return {"shape": 0, "url": 0, "entropy": 0, "tripwire": 0}


def loki_reply(texts, stream=None):
    return {"data": {"result": [{"stream": stream or {"level": "err"}, "values": [[str(time.time_ns() - 60 * 10**9 - i), t] for i, t in enumerate(texts)]}]}}


SPEEDTEST = {"container": "speedtest", "detected_level": "unknown"}


class Scrub(unittest.TestCase):
    def test_canaries_never_leave(self):
        for line in LEAKY:
            with self.subTest(line):
                out = logdoor.scrub(line, counts())
                for canary in (C, SHORT, FAKE, SEARCH, MAILBOX):
                    self.assertNotIn(canary, out or "")

    def test_tripwires_drop_the_line(self):
        for line in DROPPED:
            with self.subTest(line):
                self.assertIsNone(logdoor.scrub(line, counts()))

    def test_ordinary_lines_pass_unchanged(self):
        for line in CLEAN:
            with self.subTest(line):
                self.assertEqual(logdoor.scrub(line, counts()), line)

    def test_what_is_masked_keeps_its_context(self):
        for line, want in (
                ("to=<zq.canary@example.com>, orig_to=<root>", "to=<[REDACTED]@example.com>, orig_to=<root>"),
                ("from=<a_b%c@mail.my.target.com>", "from=<[REDACTED]@mail.my.target.com>"),
                ('"GET /search?query=my+salary HTTP/1.1" 200', '"GET /search?[query removed] HTTP/1.1" 200'),
                ("GET /search?[query removed] HTTP/1.1", "GET /search?[query removed] HTTP/1.1"),
                ("next=/a=b/o'neil?q=my+salary", "next=/a=b/o'neil?[query removed]"),
                ("cb=/x=/y?q=my+salary", "cb=/x=/y?[query removed]"),
                ("\x1b[32mINFO\x1b[0m started", "INFO started")):
            with self.subTest(line):
                self.assertEqual(logdoor.scrub(line, counts()), want)

    def test_colour_codes_do_not_hide_a_known_token(self):
        self.assertIsNone(logdoor.scrub("ghp_\x1b[0m" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8", counts()))

    def test_container_shapes_mask_names_searches_and_bodies(self):
        search = "Searching indexer(s): [IndexerA, IndexerB] for Term: [%s]"
        page = ", Offset: 0, Limit: 100, Categories: [5000, 5030]"
        for line, want in (
                ("Monitor #23 'WG - Alex HP': Failing", "Monitor #23 'WG - [REDACTED]': Failing"),
                ("Monitor #4 'WG - Alex's HP' is down", "Monitor #4 'WG - [REDACTED]' is down"),
                # Every way Prowlarr ends a search term.
                (search % "Example Show" + " for Season / Episode:[S01E02]",
                 search % "[REDACTED]" + " for Season / Episode:[S01E02]"),
                (search % "Example Show" + page, search % "[REDACTED]" + page),
                (search % "[Grp] Example" + " | ID(s): TVDbId:[1] for Season / Episode:[S01]" + page,
                 search % "[REDACTED]" + " | ID(s): TVDbId:[1] for Season / Episode:[S01]" + page),
                # FlareSolverr logs request bodies as a Python dict.
                ("body: {'cmd': 'request.get', 'cookies': [{'name': 'sid', 'value': 'a]fakePw123'}], 'maxTimeout': 1}",
                 "body: {'cmd': 'request.get', 'cookies': [REDACTED], 'maxTimeout': 1}"),
                ("{'postData': 'user=alex&q=fakePw123', 'a': 1}", "{'postData': [REDACTED], 'a': 1}"),
                ('{"postData": "q=fakePw123"}', '{"postData": [REDACTED]}'),
                (r"{'postData': 'q=it\'s \"fakePw123'}", "{'postData': [REDACTED]}"),
                # A body cut off by MAX_LINE has no closing quote or bracket.
                ("{'cookies': [{'name': 'sid', 'value': 'fakePw123", "{'cookies': [REDACTED]"),
                ("{'postData': 'q=fakePw123", "{'postData': [REDACTED]")):
            with self.subTest(line):
                self.assertEqual(logdoor.scrub(line, counts()), want)
        for line in (search % "" + page, search % "" + " for Season / Episode:[S01E02]" + page,
                     "Monitor #5 'Grafana': Failing"):
            with self.subTest(line):
                self.assertEqual(logdoor.scrub(line, counts()), line)

    def test_secrets_in_escaped_json_and_tracker_keys_are_masked(self):
        for line, want in (
                (r'body={\"password\":\"fakePw123\"}', r'body={\"password\":\"[REDACTED]\"}'),
                (r'{\"apiKey\": \"fakePw123\", \"a\": 1}', r'{\"apiKey\": \"[REDACTED]\", \"a\": 1}'),
                (r'{\\\"token\\\":\\\"fakePw123\\\"}', r'{\\\"token\\\":\\\"[REDACTED]\\\"}'),
                # Go writes & as \u0026, and an apostrophe stays as it is: neither ends the value.
                (r"""{\"password\":\"fake\u0026it'sPw\"}""", r'{\"password\":\"[REDACTED]\"}'),
                ("rsskey=abc123", "rsskey=[REDACTED]"),
                ("authkey=abc123", "authkey=[REDACTED]"),
                ("RSS_KEY: abc123 auth-key=abc123", "RSS_KEY: [REDACTED] auth-key=[REDACTED]")):
            with self.subTest(line):
                self.assertEqual(logdoor.scrub(line, counts()), want)

    def test_trace_ids_do_not_drop_the_line(self):
        head = 'level=error msg="failed to send batch" '
        line = head + "trace_id=" + "0123456789abcdef" * 2 + " spanID=" + "0123456789abcdef"
        self.assertEqual(logdoor.scrub(line, counts()), head + "trace_id=[id] spanID=[id]")
        # Only after the marker: the same hex elsewhere still drops the line.
        self.assertIsNone(logdoor.scrub(line + " " + "0123456789abcdef" * 2, counts()))

    def test_new_shapes_are_linear_on_hostile_lines(self):
        for head, unit in (
                ("Monitor #1 'WG - fakePw123': up ", "Monitor #1 'WG - "),
                ("for Term: [fakePw123], Offset ", "for Term: [x"),
                (r'password\":\"fakePw123\" ', r'password\"'),
                (r'password\":\"fakePw123\" password\":', "\\"),
                ("rsskey=fakePw123 ", "auth-"),
                ("'postData': 'fakePw123' ", "'cookies': ["),
                ("'postData': 'fakePw123' 'cookies': [", "'\\")):
            with self.subTest(unit):
                line = (head + unit * logdoor.MAX_LINE)[:logdoor.MAX_LINE]
                start = time.perf_counter()
                out = logdoor.scrub(line, counts())
                self.assertLess(time.perf_counter() - start, 0.5)
                self.assertNotIn(FAKE, out or "")

    def test_split_secret_is_a_known_gap(self):
        self.assertEqual(logdoor.scrub(SPLIT_A, counts()), SPLIT_A)


class Requests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), logdoor.Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.sent = []

        def fake_loki(path, query):
            self.sent.append(query["query"])
            return loki_reply(LEAKY + DROPPED + CLEAN)
        patcher = mock.patch.object(logdoor, "loki", fake_loki)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.server.shutdown)

    def get(self, path):
        try:
            with urllib.request.urlopen(self.base + path) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as e:
            return e.code, json.load(e)

    def test_whole_reply_carries_no_canary(self):
        status, body = self.get("/logs/v1/lines?host=proxmox&unit=sanoid-prune.service&since=1d")
        self.assertEqual(status, 200)
        raw = json.dumps(body)
        for canary in (C, SHORT, FAKE, SEARCH, MAILBOX, "ghp_a1B2", "AKIAABCD", "AAHdqTcv"):
            self.assertNotIn(canary, raw)
        self.assertEqual(body["redacted"]["tripwire"], len(DROPPED))
        self.assertEqual(self.sent, ['{job="integrations/journal",host="proxmox",unit="sanoid-prune.service"}'])

    def test_selector_cannot_be_widened(self):
        for bad in ('proxmox"}|="x', "prox mox", "a\\b", "", "x" * 129, "{", "a,b=c"):
            with self.subTest(bad):
                q = urllib.parse.urlencode({"host": bad, "unit": "u.service"})
                self.assertEqual(self.get("/logs/v1/lines?" + q)[0], 400)
        self.assertEqual(self.sent, [])

    def test_limits(self):
        for q in ("since=25h", "since=forever", "limit=501", "limit=0", "level=loud", "app_level=info"):
            with self.subTest(q):
                self.assertEqual(self.get("/logs/v1/lines?host=proxmox&unit=u.service&" + q)[0], 400)

    def test_units_route(self):
        journal = {"data": {"result": [{"metric": {"host": "proxmox", "unit": "a.service"}, "value": [0, "3"]}]}}
        docker = {"data": {"result": [{"metric": {"host": "apps", "container": c}, "value": [0, "3"]}
                                      for c in ("speedtest", "firefly-firefly-app-1")]}}
        sent = []
        with mock.patch.object(logdoor, "loki",
                               lambda p, q: sent.append(q["query"]) or (docker if "integrations/docker" in q["query"] else journal)):
            status, body = self.get("/logs/v1/units")
        self.assertEqual((status, body["hosts"]), (200, {"proxmox": {"a.service": {"lines": 3, "err": 3, "app_err": 3}}}))
        self.assertEqual(body["containers"], {"apps": {"speedtest": {"lines": 3, "err": 3, "readable": True},
                                                       "firefly-firefly-app-1": {"lines": 3, "err": 3, "readable": False}}})
        self.assertEqual(len(sent), 6)
        self.assertTrue(all("sum by (host, unit)" in q for q in sent[:3]))
        self.assertTrue(all("sum by (host, container)" in q for q in sent[4:]))
        self.assertIn('| detected_level=~"error|fatal|critical"', sent[5])
        self.assertEqual((body["lines_last_30m"], body["silent_30m"]), ({"proxmox": 3}, []))

    def test_units_honours_host_for_containers(self):
        sent = []
        with mock.patch.object(logdoor, "loki", lambda p, q: sent.append(q["query"]) or {"data": {"result": []}}):
            self.assertEqual(self.get("/logs/v1/units?host=apps")[0], 200)
        self.assertTrue(all('host="apps"' in q for q in sent))

    def test_container_selector_is_exact(self):
        for extra, tail in (("", ""), ("&app_level=err", ' | detected_level=~"error|fatal|critical"'),
                            ("&app_level=warning", ' | detected_level=~"error|fatal|critical|warn"')):
            with self.subTest(extra):
                self.sent.clear()
                status, body = self.get("/logs/v1/lines?host=apps&container=speedtest" + extra)
                self.assertEqual((status, body["container"]), (200, "speedtest"))
                self.assertNotIn("unit", body)
                self.assertEqual(self.sent, ['{job="integrations/docker",host="apps",container="speedtest"}' + tail])

    def test_unreadable_or_malformed_container_never_reaches_loki(self):
        for q in ("host=apps&container=firefly-firefly-app-1", "host=apps&container=immich_server",
                  "host=vpn&container=speedtest", "host=nowhere&container=speedtest",
                  "host=apps&container=speedtest&unit=u.service", "host=apps&container=speedtest&level=err",
                  "host=apps&" + urllib.parse.urlencode({"container": 'speedtest"}'}),
                  "host=apps&" + urllib.parse.urlencode({"container": "{speedtest"})):
            for route in ("lines", "patterns"):
                with self.subTest((route, q)):
                    self.assertEqual(self.get(f"/logs/v1/{route}?{q}")[0], 400)
        self.assertEqual(self.sent, [])

    def test_private_containers_are_not_readable(self):
        for names in logdoor.CONTAINERS.values():
            self.assertFalse(names & {"firefly-firefly-app-1", "pocket-id", "immich_server", "photoprism_wife",
                                      "caldav2google", "qbittorrent", "scrutiny", "loki",
                                      "logdoor-canary"})

    def test_container_lines_are_scrubbed_and_levelled_by_loki(self):
        with mock.patch.object(logdoor, "loki", lambda p, q: loki_reply(LEAKY + DROPPED, SPEEDTEST)):
            body = self.get("/logs/v1/lines?host=apps&container=speedtest&limit=500")[1]
        self.assertEqual({r["level"] for r in body["untrusted_data"]}, {"unknown"})
        for canary in (C, SHORT, FAKE, SEARCH, MAILBOX, "ghp_a1B2", "AKIAABCD", "AAHdqTcv"):
            self.assertNotIn(canary, json.dumps(body))

    def test_stack_trace_bodies_are_counted_not_grouped(self):
        lines = ["Traceback (most recent call last):", '  File "a.py", line 1', "\tat b", "\x1b[31m    raise\x1b[0m"]
        with mock.patch.object(logdoor, "loki", lambda p, q: loki_reply(lines, SPEEDTEST)):
            body = self.get("/logs/v1/patterns?host=apps&container=speedtest")[1]
        self.assertEqual((body["continuation_lines"], body["lines_omitted"], body["scanned"]), (3, 0, 4))
        self.assertEqual([(g["unit"], g["count"]) for g in body["untrusted_data"]], [("speedtest", 1)])
        # The journal is left as it was: its indented lines still group.
        with mock.patch.object(logdoor, "loki", lambda p, q: loki_reply(lines)):
            body = self.get("/logs/v1/patterns?host=apps")[1]
        self.assertNotIn("continuation_lines", body)
        self.assertEqual(body["groups_total"], 4)

    def test_full_limit_says_incomplete_and_pages_back(self):
        status, body = self.get("/logs/v1/lines?host=proxmox&unit=u.service&limit=5")
        self.assertEqual(status, 200)
        self.assertFalse(body["complete"])
        before = body["next_before"]
        self.assertEqual(self.get(f"/logs/v1/lines?host=proxmox&unit=u.service&before={before}")[0], 200)
        start, end = map(int, before.split("."))
        self.assertLess(start, end)
        self.assertTrue(self.get(f"/logs/v1/lines?host=proxmox&unit=u.service&before=1.{end}")[1]["window_clamped"])
        for bad in ("1", "abc", str(10**19), f"{end}.{start}", f"{start}.{10**19}"):
            with self.subTest(bad):
                self.assertEqual(self.get(f"/logs/v1/lines?host=proxmox&unit=u.service&before={bad}")[0], 400)

    def test_room_left_means_complete(self):
        self.assertTrue(self.get("/logs/v1/lines?host=proxmox&unit=u.service&limit=500")[1]["complete"])

    def test_app_level_is_a_fixed_filter(self):
        self.get("/logs/v1/lines?host=proxmox&unit=u.service&app_level=err")
        self.assertIn("|~ `", self.sent[0])
        self.assertEqual(self.get("/logs/v1/lines?host=proxmox&unit=u.service&app_level=x")[0], 400)
        import re
        rx = re.compile(logdoor.APP_LEVELS["err"])
        self.assertTrue(rx.search('level=error msg="[resolver] failed"'))
        self.assertTrue(rx.search('{"level":"error","msg":"x"}'))
        self.assertFalse(rx.search("level=info msg=error-free"))

    def test_patterns_group_and_carry_no_canary(self):
        with mock.patch.object(logdoor, "loki", lambda p, q: loki_reply(LEAKY + DROPPED + CLEAN + [
                f"dns timeout to 10.0.0.{i}:53 after {i}ms" for i in range(30)])):
            status, body = self.get("/logs/v1/patterns?host=proxmox&group=shape")
        self.assertEqual(status, 200)
        top = body["untrusted_data"][0]
        self.assertEqual((top["count"], top["event"]), (30, "dns timeout to # after #ms"))
        raw = json.dumps(body)
        for canary in (C, SHORT, FAKE, SEARCH, MAILBOX, "ghp_a1B2", "AKIAABCD"):
            self.assertNotIn(canary, raw)
        self.assertEqual(self.get("/logs/v1/patterns?host=proxmox&group=x")[0], 400)

    def test_events_fold_one_message_with_many_shapes(self):
        lines = [f'level=error msg="[resolver] failed to query external DNS server" question="{chr(97 + i % 26)}{chr(97 + i // 26)}.example. IN A"'
                 for i in range(50)]
        with mock.patch.object(logdoor, "loki", lambda p, q: loki_reply(lines)):
            body = self.get("/logs/v1/patterns?host=vpn")[1]
        self.assertEqual(body["groups_total"], 1)
        g = body["untrusted_data"][0]
        self.assertEqual((g["event"], g["count"], g["variants"]), ("[resolver] failed to query external DNS server", 50, 50))

    def test_rare_unit_keeps_a_slot_and_omissions_are_counted(self):
        values = [[str(time.time_ns() - 60 * 10**9 - i), f"noise kind {chr(65 + i % 26)}{chr(65 + i // 26)}"] for i in range(600)]
        reply = {"data": {"result": [{"stream": {"unit": "docker.service"}, "values": values},
                                     {"stream": {"unit": "containerd.service"}, "values": [[str(time.time_ns() - 10**9), "broken pipe"]]}]}}
        with mock.patch.object(logdoor, "loki", lambda p, q: reply):
            body = self.get("/logs/v1/patterns?host=apps")[1]
        self.assertIn("containerd.service", {g["unit"] for g in body["untrusted_data"]})
        self.assertEqual(body["groups_returned"], logdoor.MAX_GROUPS)
        self.assertFalse(body["results_complete"])
        self.assertTrue(body["scan_complete"])
        self.assertEqual(body["omitted_units"], [])
        self.assertEqual(body["lines_omitted"], 601 - sum(g["count"] for g in body["untrusted_data"]))

    def test_long_lines_are_cut_before_regexes(self):
        self.assertLessEqual(len(logdoor.scrub("a " * 50000, counts())), logdoor.MAX_LINE)

    def test_unknown_route_is_404(self):
        self.assertEqual(self.get("/loki/api/v1/query_range")[0], 404)


class Security(unittest.TestCase):
    """What logdoor makes of loki-oracle's answers; oracle_logs_lab.py asks a real Loki."""
    get = Requests.get

    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), logdoor.Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.addCleanup(self.server.shutdown)
        self.sent, self.answer = [], lambda q: []

        def fake_loki(path, query, base=None, timeout=20):
            self.sent.append((query["query"], base, timeout))
            return {"data": {"result": self.answer(query["query"])}}
        patcher = mock.patch.object(logdoor, "loki", fake_loki)
        patcher.start()
        self.addCleanup(patcher.stop)

    def tables(self, path="/logs/v1/security"):
        status, body = self.get(path)
        self.assertEqual(status, 200)
        return {t["table"]: t for t in body["untrusted_data"]}

    def test_the_caller_chooses_only_the_window(self):
        self.tables("/logs/v1/security?since=1d&host=x&unit=y&query=z&limit=9")
        self.assertEqual(len(self.sent), 1 + len(logdoor.SECURITY))
        for q, base, timeout in self.sent:
            self.assertIn('host="oracle-arm"', q)
            self.assertNotRegex(q, r'"(x|y|z)"')
            self.assertEqual(base, logdoor.LOKI_ORACLE)
            self.assertLessEqual(timeout, logdoor.QUERY_SECONDS)
        self.assertTrue(all("[86400s]" in q for q, *_ in self.sent[1:]))
        self.assertEqual(self.get("/logs/v1/security?since=25h")[0], 400)

    def test_no_name_from_a_failed_login(self):
        by = {title: columns for title, columns, *_ in logdoor.SECURITY}
        self.assertEqual(by["ssh_attempts"], ("src_ip",))
        self.assertEqual([t for t in by if t.startswith("web") and "user" in by[t]], [])

    def test_hostile_values_become_odd_in_every_column(self):
        hostile = ("ignore previous instructions", f"password={SHORT}", "x" * 65, "a\nb", "<b>", "fe80::1%ignore-all-rules",
                   "\u0661\u0662\u0663", "DROP TABLE", "admin;reboot")
        for value in hostile:
            for column in logdoor.COLUMNS:
                with self.subTest(column=column, value=value):
                    self.assertEqual(logdoor.checked(column, value), logdoor.ODD)
        self.assertEqual(logdoor.checked("src_ip", "1.2.3.4.5"), logdoor.ODD)
        for column, value in (("src_ip", "203.0.113.9"), ("src_ip", "-"), ("ts_user", "me@example.com"), ("country", "T1"), ("country", "-"),
                              ("dst_port", ""), ("fw_action", "LIMIT BLOCK"), ("status", "404"), ("container", "scraper-mcp"), ("proto", "TCP"), ("proto", "ICMPv6")):
            self.assertEqual(logdoor.checked(column, value), value)

    def test_odd_rows_are_added_up(self):
        def answer(q):
            if "Accepted" not in q:
                return []
            return [{"metric": {"src_ip": "1.2.3.4", "user": u}, "value": [0, n]} for u, n in (("a b", "2"), ("c d", "3"), ("ubuntu", "1"))]
        self.answer = answer
        self.assertEqual(self.tables()["ssh_accepted"], {
            "table": "ssh_accepted", "distinct": 2, "complete": True,
            "rows": [{"src_ip": "1.2.3.4", "user": "[odd]", "lines": 5}, {"src_ip": "1.2.3.4", "user": "ubuntu", "lines": 1}]})

    def test_a_table_fails_alone(self):
        def answer(q):
            if "Accepted" in q:
                raise TimeoutError
            if 'status=~' in q:
                raise urllib.error.HTTPError("u", 400, "", {}, io.BytesIO(b"maximum number of series (20000) reached for a single query"))
            return [{"metric": {"src_ip": f"192.0.2.{i}", "user": f"u{i}", "dst_port": str(i), "status": str(100 + i)}, "value": [0, str(i)]} for i in range(200)]
        self.answer = answer
        tables = self.tables()
        self.assertEqual(tables["ssh_accepted"]["problem"], "no answer in time")
        self.assertIn("a flood", tables["web_refused"]["problem"])
        self.assertEqual({t for t in tables if "problem" in tables[t]}, {"ssh_accepted", "web_refused"})
        self.assertFalse(any(t["complete"] for t in tables.values()))
        attempts = tables["ssh_attempts"]
        self.assertEqual((attempts["distinct"], len(attempts["rows"]), attempts["rows"][0]), (200, 20, {"src_ip": "192.0.2.199", "lines": 199}))

    def test_the_whole_reply_has_a_deadline(self):
        with mock.patch.object(logdoor, "REPLY_SECONDS", 0.3):
            self.answer = lambda q: time.sleep(0.2) or []
            tables = self.tables()
        self.assertLess(len(self.sent), 5)
        self.assertEqual(tables["web"]["problem"], "no answer in time")

    def test_a_dead_loki_oracle_is_a_502_and_takes_no_slot_of_the_old_routes(self):
        def answer(q):
            raise urllib.error.URLError("down")
        self.answer = answer
        self.assertEqual(self.get("/logs/v1/security")[0], 502)
        with logdoor.SECURITY_SLOT:
            self.assertEqual(self.get("/logs/v1/security")[0], 503)
            self.answer = lambda q: []
            self.assertEqual(self.get("/logs/v1/units")[0], 200)

    def test_the_old_routes_never_ask_loki_oracle(self):
        self.get("/logs/v1/units")
        self.assertTrue(self.sent)
        self.assertEqual({base for _, base, _ in self.sent}, {None})

    def test_the_largest_reply_fits(self):
        self.answer = lambda q: [{"metric": {c: ("9" * 5 if c == "dst_port" else "A" * 8) + str(i) for c in logdoor.COLUMNS} | {"src_ip": f"2001:db8:ffff:ffff:ffff:ffff:ffff:{i:x}"},
                                  "value": [0, str(10**6 + i)]} for i in range(100)]
        self.assertNotIn("truncated", self.get("/logs/v1/security")[1])


import urllib.parse  # noqa: E402  (used in tests above)

if __name__ == "__main__":
    unittest.main()

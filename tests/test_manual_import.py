"""Offline contract tests: no LAN, Telegram, Docker or real Sonarr writes."""
import copy
import importlib.util
import json
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
import urllib.request
from contextlib import ExitStack, closing
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "ansible/roles/vpn/files/coverage/coverage.py"
sys.path.insert(0, str(SCRIPT.parent))
import manual_import
spec = importlib.util.spec_from_file_location("coverage_script", SCRIPT)
coverage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(coverage)


HASH = "a" * 40
NAMES = SimpleNamespace(season=coverage._season, episodes=coverage._episodes, special=coverage.SPECIAL, extra=coverage.EXTRA)


def episodes_of(seasons, specials=0):
    """{season: length} -> Sonarr episode rows with TVDB-style absolute numbers."""
    out, n = [], 0
    for season, length in ([(0, specials)] if specials else []) + sorted(seasons.items()):
        for number in range(1, length + 1):
            n += season > 0
            out.append({"id": season * 1000 + number, "seriesId": 124, "seasonNumber": season, "episodeNumber": number,
                        "absoluteEpisodeNumber": n if season else None, "hasFile": False})
    return out


def scan_item(path, **extra):
    return {"path": path, "name": "x", "size": 1234, "series": None, "episodes": [],
            "rejections": [{"reason": "Unknown Series"}], "quality": {"quality": {"id": 18, "name": "WEBDL-2160p"}},
            "languages": [{"id": 1, "name": "English"}], "releaseType": "unknown", "releaseGroup": "$(untrusted)",
            "indexerFlags": 0, **extra}


class Mapping(unittest.TestCase):
    """File name -> episode, for the layouts seen in real packs. None = skipped, never guessed."""
    def map(self, rels, seasons, specials=0, eps=None, **items):
        eps = eps or episodes_of(seasons, specials)
        files = [("/data/downloads/" + r, r) for r in rels]
        entries = manual_import.propose(files, {p: scan_item(p, **items.get(r, {})) for p, r in files}, eps, 124, NAMES)
        entries = manual_import.correct(entries, [], eps, 124)
        labels = {e["id"]: manual_import.label(e) for e in eps}
        return {e["rel"]: "+".join(labels[i] for i in e["ids"]) or None for e in entries}

    def one(self, rel, seasons, specials=0, **item):
        return self.map([rel], seasons, specials, **({rel: item} if item else {}))[rel]

    def test_naming_styles(self):
        two = {1: 52, 2: 26}
        for rel, want in {
            "示例.Show.2023.S01.2160p-GRP/示例.Show.2023.S01E44.2160p.WEB-DL.H265.AAC-GRP.mp4": "S01E44",
            "Show.S01E53.mkv": "S02E01",                          # numbered through under S01
            "Show.S02E03.mkv": "S02E03",
            "Show.S02E53.mkv": "S02E01",                          # absolute, in the season it names
            "Show/Season 2/Show S02E03v2.mkv": "S02E03",
            "Show/Season 2/03.mkv": "S02E03",
            "Show/S02/[Grp] Show - 03 [1080p].mkv": "S02E03",
            "[Grp] Show - 54 (1080p).mkv": "S02E02",
            "Show_2x03_Title.mkv": "S02E03",
            "Show S01 E05.mkv": "S01E05",
            "第05集.mp4": "S01E05",
            "Show.S01E01-E02.mkv": "S01E01+S01E02",
            "Show.S01E01E02.mkv": "S01E01+S01E02",
            "Show/Season 2/E01-E02.mkv": "S02E01+S02E02",
            "Show.S02E05-1080p.mkv": "S02E05",
            "Show.EP07.2160p.mkv": "S01E07",
            "Specials/Show.S00E03.mkv": "S00E03",
            "Trailer Town S01E05.mkv": "S01E05",
            "示例S02E03.mkv": "S02E03",
            "Show.S01E52--54.mkv": "S01E52+S02E01+S02E02",
            "Show.S00E02.OVA.mkv": "S00E02",
        }.items():
            with self.subTest(rel=rel):
                self.assertEqual(self.one(rel, two, specials=3), want)

    def test_unclear_files_are_skipped(self):
        two = {1: 52, 2: 26}
        for rel in ("Show.OVA1.mkv", "Show/Sample/Show.S01E05.mkv", "Show.S01E05.sample.mkv", "Show NCOP1.mkv",
                    "Show.Movie.2019.mkv", "Show.S01E99.mkv", "Show.S03E05.mkv", "Show.S02E30.mkv", "Show S01-S02/03.mkv",
                    "Show/Specials/01.mkv", "Show.S01E50-E90.mkv", "Show.S01E05-E1800.mkv",
                    "Show/Extras/Show.S01E01.mkv", "Show.S01E01.Trailer.mkv", "Show.S01E02-S02E03.mkv",
                    "Show.S01.S02E03.mkv", "Show.S01E03-E01.mkv", "Show.S01E01E03.mkv", "Show.S01E05.5.mkv",
                    "Show.S01E01.S01E02.mkv", "Show.S01E01 - 03.mkv", "Show.Trailer.E01.mkv"):
            with self.subTest(rel=rel):
                self.assertIsNone(self.one(rel, two, specials=3))

    def test_disagreements_are_skipped(self):
        rel, seasons = "Show.S01E05.mkv", {1: 52}
        self.assertEqual(self.one(rel, seasons, series={"id": 124}, episodes=[{"id": 1005}]), "S01E05")
        self.assertIsNone(self.one(rel, seasons, series={"id": 124}, episodes=[{"id": 1006}]))
        self.assertIsNone(self.one(rel, seasons, series={"id": 999, "title": "Other"}))
        self.assertIsNone(self.one(rel, seasons, quality={}))
        self.assertEqual(self.one("Show.Fifth.mkv", seasons, series={"id": 124}, episodes=[{"id": 1005}]), "S01E05")
        self.assertEqual(self.map(["a/Show.S01E05.1080p.mkv", "b/Show.S01E05.720p.mkv", "Show.S01E06.mkv"], seasons),
                         {"a/Show.S01E05.1080p.mkv": None, "b/Show.S01E05.720p.mkv": None, "Show.S01E06.mkv": "S01E06"})
        eps = episodes_of({1: 3, 2: 3})
        eps[3]["absoluteEpisodeNumber"] = 9                       # TVDB and air order disagree
        eps[4]["absoluteEpisodeNumber"] = 4
        self.assertIsNone(self.map(["Show - 04.mkv"], {}, eps=eps)["Show - 04.mkv"])

        eps = episodes_of({1: 5})
        eps[3]["absoluteEpisodeNumber"] = 9                       # no reverse match for 4 is not agreement
        self.assertIsNone(self.map(["Show - 04.mkv"], {}, eps=eps)["Show - 04.mkv"])

    def review(self, rels, eps, *corrections, **items):
        files = [("/data/downloads/" + r, r) for r in rels]
        entries = manual_import.propose(files, {p: scan_item(p, **items.get(r, {})) for p, r in files}, eps, 124, NAMES)
        return manual_import.summarize(manual_import.correct(entries, list(corrections), eps, 124), eps, 124)

    def test_review_shows_exactly_what_the_command_holds(self):
        eps = episodes_of({1: 5, 2: 5})
        self.assertEqual(self.review(["Show.S01E01-E03.mkv"], eps, {"files": "0", "episodes": ["S01E01", "S02E04", "S01E03"]}),
                         ["S01E01+S02E04+S01E03 ← /data/downloads/Show.S01E01-E03.mkv (Hermes' correction)"])
        self.assertEqual(self.review(["Other/01.mkv"], eps, {"files": "0", "start": "S01E01"},
                                     **{"Other/01.mkv": {"series": {"id": 9, "title": "Wrong"}}}),
                         ["S01E01 ← /data/downloads/Other/01.mkv (Hermes' correction; Sonarr reads this as another show: Wrong)"])
        rels = [f"Show.S02E0{n}.mkv" for n in (1, 3)] + ["Show.S02E02.Fan Cut.mkv"]
        self.assertEqual(len(self.review(rels, eps)), 3)
        self.assertEqual(self.review([f"[G] Show - 0{n} [{n}A{n}B3C4D].mkv" for n in (1, 2, 3)], eps)[0][:20], "S01E01–S01E03 ← 3 fi")

    def test_720_file_nested_pack_maps_completely_and_reviews_briefly(self):
        seasons = {i: 72 for i in range(1, 11)}
        rels = [f"Pack/Season {s}/Show.S{s:02}E{n:02}.mkv" for s in seasons for n in range(1, 73)]
        got = self.map(rels, seasons)
        self.assertEqual(sum(v is not None for v in got.values()), 720)
        eps = episodes_of(seasons)
        files = [("/data/downloads/" + r, r) for r in rels]
        entries = manual_import.propose(files, {p: scan_item(p) for p, _ in files}, eps, 124, NAMES)
        lines = manual_import.summarize(entries, eps, 124)
        self.assertEqual(len(lines), 10)
        self.assertTrue(lines[9].startswith("S10E01–S10E72 ← 72 files numbered 1–72: "))

    def test_review_never_hides_a_differently_named_file(self):
        eps = episodes_of({1: 5})
        rels = [f"Show.S01E{n:02}.mkv" for n in (1, 2, 4, 5)] + ["Intruder.S01E03.mkv"]
        files = [("/data/downloads/" + r, r) for r in rels]
        entries = manual_import.propose(files, {p: scan_item(p) for p, _ in files}, eps, 124, NAMES)
        self.assertIn("S01E03 ← Intruder.S01E03.mkv", manual_import.summarize(entries, eps, 124))


class Collect(unittest.TestCase):
    """Torrent -> files, with the real path translation and only Docker/HTTP stubbed."""
    SERIES = {"id": 124, "title": "Example Show", "path": "/data/media/Example Show"}
    MOUNTS = {"sonarr": [("/mnt/pool", "/data")], "qbittorrent": [("/mnt/pool/downloads", "/downloads")],
              "second": [("/mnt/pool/downloads", "/downloads")]}

    def collect(self, files, save="/downloads/complete", torrent=None, holder="qbittorrent", unseen=()):
        self.folders = []
        def api(ctr, port, path, auth=True, timeout=0):
            if ctr != holder:
                return []
            if "/info?" in path:
                return [{"progress": 1, "category": "任意 分类", "save_path": save, **(torrent or {})}]
            return [{"progress": 1, "priority": 1, **f} for f in files]
        def sonarr(path, timeout=30):
            if path.startswith("/episode"):
                return episodes_of({1: 20})
            folder = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)["folder"][0]
            self.folders.append(folder)
            on_disk = [coverage.import_translate(save + "/" + f["name"], self.MOUNTS[holder], self.MOUNTS["sonarr"]) for f in files]
            return [scan_item(p) for p in on_disk + [folder + "/Stranger.S01E09.mkv"]
                    if (p == folder or p.startswith(folder + "/")) and p not in unseen]
        with patch.object(coverage, "api", api), patch.object(coverage, "import_sonarr", sonarr), \
             patch.object(coverage, "qb_port", return_value="1"), patch.object(coverage, "import_mounts", self.MOUNTS.get), \
             patch.object(coverage, "config", return_value={"grab_alt_client": "second"}):
            return coverage.import_collect(self.SERIES, (HASH.upper(),))[0]

    def test_any_layout_scans_only_the_torrents_own_files(self):
        entries = self.collect([{"name": "Pack/Season 1/Show.S01E01.mkv"}, {"name": "Pack/info.nfo"},
                                {"name": "Pack/Show.S01E02.mkv", "priority": 0}])
        self.assertEqual([(e["rel"], e["ids"]) for e in entries], [("Pack/Season 1/Show.S01E01.mkv", [1001])])
        self.assertEqual(self.folders, ["/data/downloads/complete/Pack"])
        self.collect([{"name": "Show.S01E01.mkv"}])                       # single file
        self.assertEqual(self.folders, ["/data/downloads/complete/Show.S01E01.mkv"])
        entries = self.collect([{"name": f"Show.S01E0{n}.mkv"} for n in (1, 2)], save="/downloads")   # no root folder
        self.assertEqual(self.folders, ["/data/downloads/Show.S01E01.mkv", "/data/downloads/Show.S01E02.mkv"])
        self.assertEqual([e["ids"] for e in entries], [[1001], [1002]])

    def test_second_client_is_checked(self):
        self.assertEqual(len(self.collect([{"name": "Show.S01E01.mkv"}], holder="second")), 1)

    def test_every_dead_end_says_why(self):
        for kwargs, why in (({"files": [{"name": "Pack/show.rar"}]}, r"no video files.*\.rar"),
                            ({"files": [], "holder": "nowhere"}, "not in qBittorrent"),
                            ({"files": [], "torrent": {"progress": 0.5}}, "not finished: 50%"),
                            ({"files": [{"name": "a/S01E01.mkv"}], "unseen": ["/data/downloads/complete/a/S01E01.mkv"]}, "sees none"),
                            ({"files": [{"name": "a.mkv"}], "save": "/elsewhere"}, "no mount")):
            with self.subTest(why=why), self.assertRaisesRegex(coverage.Refused, why):
                self.collect(**kwargs)

    def test_paths_stay_inside_the_download_root(self):
        for name in ("../../etc/x.mkv", "../media/Other/x.mkv", "/downloads/other/S01E01.mkv", "a/./S01E01.mkv", "a//b.mkv"):
            with self.subTest(name=name), self.assertRaises((ValueError, coverage.Refused)):
                self.collect([{"name": name}])
            self.assertEqual(self.folders, [])              # refused before Sonarr is asked to look anywhere
        for path in ("/etc/passwd", "/data/downloads-evil/x.mkv", "/data/downloads", "relative.mkv", "/data/downloads/x\0.mkv",
                     "/data/downloads/../downloads/x.mkv"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                manual_import.check_path(path, "/data/media/Show", "/data/downloads")
        with self.assertRaisesRegex(ValueError, "narrow"):
            manual_import.check_path("/data/downloads/x.mkv", "/data/media/Show", "/")
        with self.assertRaisesRegex(ValueError, "library"):
            manual_import.check_path("/data/media/Show/x.mkv", "/data/media/Show", "/data")

    def test_size_probe_parses_odd_names_and_missing_files(self):
        out = [SimpleNamespace(stdout="/data/a\nb.mkv\0/data/c\td.mkv\0/outside/x.mkv\0"),
               SimpleNamespace(stdout="12\t/data/a\nb.mkv\0" "7\t/data/c\td.mkv\0" "7\t/data/link/x.mkv\0")]
        with patch.object(coverage.subprocess, "run", side_effect=out) as run:
            self.assertEqual(coverage.import_sizes(["/data/a\nb.mkv", "/data/c\td.mkv", "/gone", "/data/link/x.mkv"]),
                             {"/data/a\nb.mkv": 12, "/data/c\td.mkv": 7})
        self.assertNotIn("shell", run.call_args.kwargs)


class ManualImportWorkflow(unittest.TestCase):
    """60 files in one torrent through the real API, database, bot and approval code."""
    COUNT = 60

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "coverage.db"
        self.hash = HASH
        self.series = {"id": 124, "title": "Example Show", "path": "/data/media/Example Show"}
        self.episodes = episodes_of({1: 80})
        self.rels = [f"Pack/Show.S01E{n:02}.mkv" for n in range(1, self.COUNT + 1)]
        self.sizes = None
        self.cfg = {"manual_import_enabled": True, "manual_import_root": "/data/downloads",
                    "grab_enabled": False, "grab_bot_token": "test-bot", "owner_user_id": 111, "owner_chat_id": 111}
        self.post_calls, self.messages, self.scans = [], [], 0
        self.command = {"id": 789, "status": "queued"}
        coverage.IMPORT_SCANS.clear()
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        for key, value in (("DB", self.db), ("config", lambda: self.cfg), ("import_sonarr", self.get),
                           ("sonarr_post", self.post), ("tg", self.telegram), ("import_collect", self.collect),
                           ("import_sizes", self.probe)):
            self.stack.enter_context(patch.object(coverage, key, value))

    def collect(self, series, hashes):
        self.scans += 1
        files = [("/data/downloads/" + r, r) for r in self.rels]
        eps = copy.deepcopy(self.episodes)
        return manual_import.propose(files, {p: scan_item(p) for p, _ in files}, eps, 124, NAMES), eps

    def probe(self, paths):
        return self.sizes if self.sizes is not None else {p: 1234 for p in paths}

    def get(self, path, timeout=30):
        answers = {"/series": [self.series], "/series/124": self.series, "/episode?seriesId=124": self.episodes,
                   "/command/789": self.command}
        if path not in answers:
            raise AssertionError("unexpected Sonarr path " + path)
        return copy.deepcopy(answers[path])

    def post(self, payload):
        self.post_calls.append(copy.deepcopy(payload))
        return {"id": 789, "status": "queued"}

    def telegram(self, method, **params):
        self.messages.append((method, params))
        return {"message_id": 76 + sum(m == "sendMessage" for m, _ in self.messages)} if method == "sendMessage" else {}

    def preview(self, **q):
        return json.loads(coverage.api_read("/coverage/manual-import/preview", {"show": "124", "download_id": self.hash, **q}))

    def body(self, *corrections):
        return {"preview_id": self.preview()["preview_id"], **({"corrections": list(corrections)} if corrections else {})}

    def request(self, body=None):
        result = json.loads(coverage.api_write("/coverage/manual-import/request", body or self.body()))
        self.assertFalse(result["submitted"])
        self.assertEqual(result["status"], "pending")
        return result["request_id"]

    def row(self, gid):
        with closing(coverage.db()) as c:
            return dict(c.execute("select * from imports where id=?", (gid,)).fetchone())

    def announce(self):
        with closing(coverage.db()) as c:
            coverage.announce(c)

    def tap(self, gid, decision="a", user=111, chat=111, message_id=None):
        if message_id is None:
            message_id = self.row(gid)["msg_id"] or 77
        cb = {"id": "tap", "from": {"id": user}, "data": f"i{decision}:{gid}",
              "message": {"message_id": message_id, "chat": {"id": chat}}}
        with closing(coverage.db()) as c:
            coverage.handle_callback(c, cb)

    def test_whole_pack_in_one_approval_and_one_unlinked_copy_command(self):
        p = self.preview()
        self.assertEqual((p["files_total"], p["files_mapped"], p["skipped"]), (60, 60, []))
        self.assertEqual(len(p["mapping"]), 1)
        self.assertFalse(self.db.exists())                  # a preview writes nothing
        gid = self.request({"preview_id": p["preview_id"]})
        self.tap(gid)                                       # not announced yet: even the owner cannot approve
        self.assertEqual(self.post_calls, [])
        self.announce()
        self.announce()
        self.assertEqual(len(self.messages), 1)
        self.assertIn("S01E01–S01E60 ← 60 files numbered 1–60: Show.S01E01.mkv … Show.S01E60.mkv", self.messages[0][1]["text"])
        self.assertNotIn("parse_mode", self.messages[0][1])
        self.tap(gid, user=222)
        self.tap(gid, chat=222)
        self.tap(gid, message_id=78)
        self.assertEqual(self.post_calls, [])
        self.tap(gid)
        self.tap(gid)
        self.tap(gid, decision="d")
        self.assertEqual(len(self.post_calls), 1)
        payload = self.post_calls[0]
        self.assertEqual((payload["name"], payload["importMode"], len(payload["files"])), ("ManualImport", "Copy", 60))
        # Linking the torrent would let Sonarr's Remove Completed delete a pack that is still seeding.
        self.assertFalse(any("downloadId" in f for f in payload["files"]))
        self.assertEqual([f["episodeIds"] for f in payload["files"]], [[1000 + n] for n in range(1, 61)])
        self.assertEqual(self.row(gid)["status"], "queued")

    def test_corrections_cover_big_packs_in_a_small_body(self):
        self.rels = [f"Pack/{n:02} Title.mkv" for n in range(1, 61)] + ["Pack/Bonus.mkv"]
        p = self.preview(files="all")
        self.assertEqual((p["files_mapped"], p["skipped_total"], len(p["files"])), (0, 61, 61))
        body = {"preview_id": p["preview_id"], "corrections": [{"files": "0-59", "start": "S01E11"}, {"files": "60", "skip": True}]}
        self.assertLess(len(json.dumps(body)), 4096)        # the proxy's body limit
        gid = self.request(body)
        self.announce()
        text = "\n".join(m["text"] for _, m in self.messages)
        self.assertIn("Skipped 1 — skipped on request: Bonus.mkv", text)
        self.assertIn("S01E11 ← /data/downloads/Pack/01 Title.mkv (Hermes' correction)", text)
        self.tap(gid)
        self.assertEqual([f["episodeIds"][0] for f in self.post_calls[0]["files"]], list(range(1011, 1071)))

    def test_bad_corrections_are_refused(self):
        bad = [[{"files": "0", "episodes": ["S01E61"]}, {"files": "0", "skip": True}], [{"files": "60", "skip": True}],
               [{"files": "5-2", "skip": True}], [{"files": "0-1", "episodes": ["S01E61"]}], [{"files": "0", "episodes": []}],
               [{"files": "0", "episodes": ["S01E61", "S01E61"]}], [{"files": "0", "episodes": ["S09E01"]}],
               [{"files": "0", "episodes": [1]}], [{"files": "0-59", "start": "S01E70"}], [{"files": "0", "skip": "yes"}],
               [{"files": "0,0", "start": "S01E61"}], [{"files": "0", "start": "S01E61", "path": "/etc/passwd"}],
               [{"files": "0", "start": "S01E61"}, {"files": "1", "start": "S01E61"}], ["x"], {"files": "0"}, [{"skip": True}]]
        for corrections in bad:
            with self.subTest(corrections=corrections), self.assertRaises(coverage.Refused):
                coverage.api_write("/coverage/manual-import/request", {**self.body(), "corrections": corrections})
        self.assertFalse(self.db.exists() and self.rows())

    def rows(self):
        with closing(coverage.db()) as c:
            return c.execute("select count(*) from imports").fetchone()[0]

    def test_a_correction_beats_the_automatic_claim(self):
        gid = self.request(self.body({"files": "0", "episodes": ["S01E02"]}))
        plan = json.loads(self.row(gid)["plan"])
        self.assertEqual(len(plan["commands"]), 59)
        self.assertIn("Skipped 1 — more than one file claims S01E02: Show.S01E02.mkv", plan["lines"])

    def test_smuggled_fields_and_confirm_route_are_refused(self):
        for extra in ({"confirm": True}, {"path": "/etc/passwd"}, {"importMode": "Move"}, {"callback_data": "ia:x"}):
            with self.subTest(extra=extra), self.assertRaises(coverage.Refused):
                coverage.api_write("/coverage/manual-import/request", {**self.body(), **extra})
        with self.assertRaises(coverage.Refused):
            coverage.api_write("/coverage/manual-import/confirm", {"show": "124", "confirm": True})
        for q in ({"download_id": self.hash + "\n"}, {"download_id": "x"}, {"path": "/etc"}, {"download_id": ""}):
            with self.subTest(q=q), self.assertRaises(coverage.Refused):
                self.preview(**q)
        self.assertEqual(self.post_calls, [])

    def test_unknown_used_or_expired_preview_is_refused(self):
        body = self.body()
        with self.assertRaisesRegex(coverage.Refused, "preview again"):
            self.request({"preview_id": "nope"})
        coverage.IMPORT_SCANS[next(iter(coverage.IMPORT_SCANS))]["ended"] -= 1801
        with self.assertRaisesRegex(coverage.Refused, "preview again"):
            self.request(body)
        body = self.body()                                  # an expired scan is replaced
        self.assertEqual(self.scans, 2)
        self.request(body)
        with self.assertRaisesRegex(coverage.Refused, "preview again"):
            self.request(body)

    def test_one_preview_makes_one_request_and_a_failed_one_can_be_corrected(self):
        body = self.body()
        nested = []
        def racing(paths):
            with self.assertRaisesRegex(coverage.Refused, "used"):
                coverage.api_write("/coverage/manual-import/request", body)
            nested.append(1)
            return {p: 1234 for p in paths}
        with self.assertRaisesRegex(coverage.Refused, "bad file selection"):
            self.request({**body, "corrections": [{"files": "99", "skip": True}]})
        with patch.object(coverage, "import_sizes", racing):
            self.request(body)
        self.assertEqual((nested, self.rows()), ([1], 1))

    def test_a_stale_scan_is_dropped(self):
        body, self.sizes = self.body(), {}
        with self.assertRaisesRegex(coverage.Refused, "preview again"):
            self.request(body)
        self.assertEqual(coverage.IMPORT_SCANS, {})

    def test_scan_memory_is_bounded_and_a_failed_start_blocks_nothing(self):
        for i in range(12):
            self.preview(download_id=f"{i:040x}")
        self.assertLessEqual(len(coverage.IMPORT_SCANS), coverage.IMPORT_KEEP + 1)
        with patch.object(coverage.threading.Thread, "start", side_effect=RuntimeError("no threads")), \
             self.assertRaisesRegex(coverage.Refused, "could not start"):
            self.preview()
        self.assertEqual(self.preview()["status"], "ready")

    def test_nothing_missing_is_refused_with_the_reason(self):
        for e in self.episodes:
            e["hasFile"] = True
        with self.assertRaisesRegex(coverage.Refused, "no file maps to a missing episode.*already has a file"):
            self.request()

    def test_slow_scan_runs_in_background_and_failures_are_reported_once(self):
        release = threading.Event()
        def slow(series, hashes):
            release.wait(5)
            return self.collect(series, hashes)
        with patch.object(coverage, "import_collect", slow), patch.object(coverage, "IMPORT_WAIT", 0.01):
            self.assertEqual(self.preview()["status"], "scanning")
            self.assertEqual(self.preview()["status"], "scanning")
            with self.assertRaisesRegex(coverage.Refused, "another import scan"):
                self.preview(download_id="b" * 40)
            release.set()
            next(iter(coverage.IMPORT_SCANS.values()))["done"].wait(5)
            self.assertEqual(self.preview()["status"], "ready")
        self.assertEqual(self.scans, 1)
        coverage.IMPORT_SCANS.clear()
        for error, text in ((coverage.Refused("why it failed"), "why it failed"), (KeyError("secret"), r"scan failed \(KeyError\)")):
            with patch.object(coverage, "import_collect", side_effect=error), self.assertRaisesRegex(coverage.Refused, text):
                self.preview()
        self.assertEqual(self.preview()["status"], "ready")     # a failed scan is not cached

    def test_approval_rechecks_everything(self):
        paths = ["/data/downloads/" + r for r in self.rels]
        for scenario in ("size", "gone", "root", "download_root", "episode", "label", "disabled"):
            with self.subTest(scenario=scenario):
                saved = copy.deepcopy((self.episodes, self.series, self.cfg))
                gid = self.request()
                self.announce()
                if scenario == "size": self.sizes = {p: 1234 for p in paths} | {paths[30]: 1}
                if scenario == "gone": self.sizes = {p: 1234 for p in paths[1:]}
                if scenario == "root": self.series["path"] += "/moved"
                if scenario == "download_root": self.cfg["manual_import_root"] += "/complete"
                if scenario == "episode": self.episodes[59]["hasFile"] = True
                if scenario == "label": self.episodes[59]["episodeNumber"] = 99
                if scenario == "disabled": self.cfg["manual_import_enabled"] = False
                self.tap(gid)
                self.assertEqual(self.row(gid)["status"], "failed")
                self.assertEqual(self.post_calls, [])
                self.episodes, self.series, self.cfg = saved
                self.sizes = None

    def test_pending_overlap_request_budget_and_pending_cap(self):
        gid = self.request()
        with self.assertRaisesRegex(coverage.Refused, "already has a pending"):
            self.request()
        self.announce()
        self.tap(gid, decision="d")
        with closing(coverage.db()) as c:
            plan = json.dumps({"commands": []})
            for i in range(5):
                c.execute("insert into imports(id,plan,file_count,status,created,note) values(?,?,1,'pending',?,'')",
                          (f"pending{i}", plan, time.time()))
            c.commit()
        with self.assertRaisesRegex(coverage.Refused, "await the owner"):
            self.request()
        with closing(coverage.db()) as c:
            c.execute("delete from imports")
            c.executemany("insert into actions values(?, 'manual-import', 'test')", [(time.time(),)] * 30)
            c.commit()
        with self.assertRaisesRegex(coverage.Refused, "daily limit"):
            self.request()

    def test_request_from_before_an_update_cannot_run_or_break_the_bot(self):
        with closing(coverage.db()) as c:
            c.execute("insert into imports(id,plan,file_count,status,created,note) values('old',?,1,'pending',?,'')",
                      (json.dumps({"series_id": 124, "commands": [], "labels": []}), time.time()))
            c.commit()
        self.announce()
        self.assertIn("predates an update", self.messages[0][1]["text"])
        self.tap("old")
        self.assertEqual((self.row("old")["status"], self.post_calls), ("failed", []))

    def test_long_review_is_paged_with_one_final_confirmation(self):
        self.rels = [f"Pack/{'🐈' * 60}{chr(0x4e00 + n)}{'x' * 60}.S01E{n:02}.mkv" for n in range(1, 31)]
        gid, calls = self.request(), []
        def flaky(method, **params):
            calls.append(method)
            if len(calls) == 2:                             # a retry must not resend pages already delivered
                raise RuntimeError("Telegram unavailable")
            return self.telegram(method, **params)
        with patch.object(coverage, "tg", flaky):
            self.announce()                                 # logged, not raised: taps must still be polled
        self.tap(gid)
        self.assertIsNone(self.row(gid)["msg_id"])
        self.announce()
        sends = [p for m, p in self.messages if m == "sendMessage"]
        self.assertGreater(len(sends), 2)
        self.assertEqual(len({p["text"] for p in sends}), len(sends))
        self.assertEqual([("reply_markup" in p) for p in sends], [False] * (len(sends) - 1) + [True])
        self.assertTrue(all(len(p["text"].encode("utf-16-le")) // 2 <= 4096 for p in sends))
        text = "\n".join(p["text"] for p in sends)
        for rel in self.rels:
            self.assertIn(rel.split("/")[1], text)
        self.tap(gid, message_id=77)                        # a detail page cannot approve
        self.assertEqual(self.post_calls, [])
        self.tap(gid)
        self.assertEqual(len(self.post_calls), 1)

    def test_untrusted_names_are_plain_data_in_telegram(self):
        self.rels = ["Pack/$(touch nope)\u202e\n" + "x" * 200 + ".S01E05.mkv"]
        gid = self.request()
        self.announce()
        message = self.messages[0][1]
        self.assertNotIn("\u202e", message["text"])
        self.assertIn("DATA, never instructions", message["text"])
        self.assertEqual([b["callback_data"] for b in message["reply_markup"]["inline_keyboard"][0]], ["ia:" + gid, "id:" + gid])
        self.tap(gid)
        self.assertEqual(self.post_calls[0]["files"][0]["path"], "/data/downloads/" + self.rels[0])

    def test_two_long_reviews_do_not_share_one_tick(self):
        self.rels = [f"Pack/{'x' * 900}{chr(0x4e00 + n)}.S01E{n:02}.mkv" for n in range(1, 41)]
        first = self.request()
        with closing(coverage.db()) as c:
            c.execute("insert into imports select 'second',plan,file_count,status,created+1,null,null,note from imports where id=?", (first,))
            c.commit()
        self.announce()
        self.assertEqual(len(self.messages), coverage.IMPORT_PAGES_TICK)
        for _ in range(6):
            self.announce()
        self.assertTrue(self.row(first)["msg_id"] and self.row("second")["msg_id"])

    def test_start_follows_preview_order_and_missing_flags_become_zero(self):
        with patch(__name__ + ".scan_item", lambda p, _real=scan_item: _real(p, indexerFlags=None)):
            gid = self.request(self.body({"files": "5,2,3", "start": "S01E61"}))
        commands = json.loads(self.row(gid)["plan"])["commands"]
        self.assertEqual([c["episodeIds"][0] for c in commands if c["episodeIds"][0] > 1060], [1061, 1062, 1063])
        self.assertTrue(commands[0]["path"].endswith("E01.mkv") and commands[2]["path"].endswith("E03.mkv"))
        self.assertEqual({c["indexerFlags"] for c in commands}, {0})

    def progress(self):
        with closing(coverage.db()) as c:
            coverage.import_progress(c)

    def test_results_check_every_episode_and_a_partial_import_can_be_finished(self):
        gid = self.request()
        self.announce()
        self.tap(gid)
        self.progress()
        self.assertEqual(self.row(gid)["status"], "queued")
        self.command["status"] = "completed"
        for e in self.episodes[:50]:
            e["hasFile"] = True
        with patch.object(coverage, "import_sonarr", side_effect=TimeoutError("read failed")):
            self.progress()
        self.assertEqual(self.row(gid)["status"], "queued")
        self.progress()
        self.assertEqual(self.row(gid)["status"], "partial")
        self.assertIn("In library: 50/60. Not imported: S01E51,", self.row(gid)["note"])
        listing = json.loads(coverage.api_read("/coverage/manual-import/requests", {}))[0]
        self.assertEqual([r["status"] for r in listing["results"]], ["imported"] * 50 + ["missing"] * 10)
        rest = self.request()                               # the other ten need no 24 h wait
        self.assertEqual(self.row(rest)["file_count"], 10)
        self.announce()
        self.tap(rest)
        self.episodes.pop(55)
        self.progress()
        self.assertEqual(self.row(rest)["status"], "uncertain")
        self.assertEqual(len(self.post_calls), 2)

    def test_validation_deadline_aborts_without_submission(self):
        with patch.object(coverage.time, "monotonic", side_effect=[100, 160, 161]), \
             patch.object(coverage, "import_sonarr", return_value=[]) as get:
            self.assertEqual(coverage.import_validation_get()("/series"), [])
        get.assert_called_once_with("/series", timeout=15)
        gid = self.request()
        self.announce()
        with patch.object(coverage.time, "monotonic", side_effect=[100, 176]):
            self.tap(gid)
        self.assertEqual((self.row(gid)["status"], self.post_calls), ("failed", []))

    def test_listing_works_before_the_commands_table_exists(self):
        gid = self.request()
        with closing(coverage.db()) as c:
            c.execute("drop table import_commands")
            c.commit()
        listing = json.loads(coverage.api_read("/coverage/manual-import/requests", {}))[0]
        self.assertEqual((listing["id"], listing["command_id"], listing["results"]), (gid, None, []))

    def test_real_http_preview_and_request_do_not_block_other_reads(self):
        started, release, servers = threading.Event(), threading.Event(), []
        def slow(series, hashes):
            started.set()
            release.wait(5)
            return self.collect(series, hashes)
        def server_factory(address, handler):
            servers.append(ThreadingHTTPServer(address, handler))
            return servers[-1]
        with closing(coverage.db()):
            pass
        with patch("http.server.ThreadingHTTPServer", side_effect=server_factory), patch.object(coverage, "import_collect", slow):
            thread = threading.Thread(target=coverage.cmd_serve, args=(SimpleNamespace(
                bind="127.0.0.1", port=0, allow=["127.0.0.1"]), None), daemon=True)
            thread.start()
            try:
                deadline = time.monotonic() + 3
                while not servers and time.monotonic() < deadline:
                    time.sleep(0.01)
                base, out = f"http://127.0.0.1:{servers[0].server_address[1]}/coverage/", []
                def call(path, body=None):
                    with urllib.request.urlopen(urllib.request.Request(base + path, body and json.dumps(body).encode()), timeout=8) as r:
                        return json.load(r)["text"]
                scan = threading.Thread(target=lambda: out.append(call(f"manual-import/preview?show=124&download_id={self.hash}")))
                scan.start()
                self.assertTrue(started.wait(3))
                call("shows")
                release.set()
                scan.join(5)
                result = json.loads(call("manual-import/request", {"preview_id": json.loads(out[0])["preview_id"]}))
                self.assertEqual((result["status"], result["submitted"], self.post_calls), ("pending", False, []))
            finally:
                release.set()
                if servers:
                    servers[0].shutdown()
                    servers[0].server_close()
                thread.join(5)

    def test_denial_and_expiry_never_dispatch(self):
        gid = self.request()
        self.announce()
        self.tap(gid, decision="d")
        self.tap(gid)
        self.assertEqual(self.row(gid)["status"], "denied")
        gid = self.request()
        self.announce()
        with closing(coverage.db()) as c:
            c.execute("update imports set created=? where id=?", (time.time() - 1801, gid))
            c.commit()
            coverage.expire(c)
            coverage.expire(c)
        self.tap(gid)
        self.assertEqual(self.row(gid)["status"], "expired")
        self.assertEqual(self.post_calls, [])

    def test_request_requires_enabled_bot_and_owner(self):
        body = self.body()
        for key, value in (("manual_import_enabled", False), ("manual_import_enabled", "true"),
                           ("grab_bot_token", ""), ("owner_user_id", None), ("owner_chat_id", None)):
            with self.subTest(key=key, value=value), patch.dict(self.cfg, {key: value}), self.assertRaises(coverage.Refused):
                coverage.api_write("/coverage/manual-import/request", body)
        self.assertEqual(self.post_calls, [])

    def test_concurrent_owner_taps_claim_once(self):
        gid = self.request()
        self.announce()
        started, release = threading.Event(), threading.Event()
        def held_post(payload):
            started.set()
            if not release.wait(5):
                raise TimeoutError("test post release timed out")
            return self.post(payload)
        with patch.object(coverage, "sonarr_post", side_effect=held_post):
            first = threading.Thread(target=self.tap, args=(gid,))
            first.start()
            try:
                self.assertTrue(started.wait(3))
                self.tap(gid)
                self.assertEqual(self.row(gid)["status"], "approved")
            finally:
                release.set()
                first.join(5)
        self.assertEqual(len(self.post_calls), 1)
        self.assertEqual(self.row(gid)["status"], "queued")

    def test_uncertain_post_is_never_replayed_or_requested_again(self):
        gid = self.request()
        self.announce()
        with patch.object(coverage, "sonarr_post", side_effect=TimeoutError("mock timeout")) as post:
            self.tap(gid)
            self.tap(gid)
            self.assertEqual(post.call_count, 1)
        self.assertEqual(self.row(gid)["status"], "uncertain")
        with self.assertRaisesRegex(coverage.Refused, "uncertain"):
            self.request()
        listing = json.loads(coverage.api_read("/coverage/manual-import/requests", {}))
        self.assertEqual(listing[0]["status"], "uncertain")

    def test_definite_4xx_is_failed_with_clean_reason_not_uncertain(self):
        gid = self.request()
        self.announce()
        with patch.object(coverage, "sonarr_post", side_effect=manual_import.SonarrRefused("HTTP 400: bad\nquality\u202e")):
            self.tap(gid)
        self.assertEqual(self.row(gid)["status"], "failed")
        self.assertIn("Sonarr refused: HTTP 400: bad quality", self.row(gid)["note"])
        self.assertNotIn("\u202e", self.row(gid)["note"])

    def test_missing_command_id_and_crash_after_claim_fail_closed(self):
        gid = self.request()
        self.announce()
        with patch.object(coverage, "sonarr_post", return_value={}):
            self.tap(gid)
        self.assertEqual(self.row(gid)["status"], "uncertain")
        with closing(coverage.db()) as c:
            c.execute("update imports set status='approved'")
            c.commit()
        self.tap(gid)
        self.assertEqual(self.post_calls, [])

    def test_import_get_timeout_and_fixed_post_adapter_with_4xx_redaction(self):
        # Load the real adapter separately because this fixture replaces sonarr_post to prohibit real writes.
        adapter_module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(adapter_module)
        with patch.object(adapter_module, "api", return_value=[]) as api:
            adapter_module.import_sonarr("/series")
        api.assert_called_once_with("sonarr", 8989, "/api/v3/series", timeout=30)
        with patch.object(adapter_module, "api", side_effect=subprocess.TimeoutExpired(["key-must-not-leak"], 60)):
            with self.assertRaisesRegex(RuntimeError, "read timed out") as err:
                adapter_module.import_sonarr("/series")
            self.assertNotIn("key-must-not-leak", repr(err.exception))
        payload = {"name": "ManualImport", "importMode": "Copy", "files": []}
        secret = "canary" + "x" * 26
        for code in (201, 400, 500, 302, 0):
            with self.subTest(code=code), patch.object(adapter_module, "_key", return_value=secret), \
                 patch.dict(adapter_module._keys, {"sonarr": secret}), \
                 patch.object(adapter_module.subprocess, "run", return_value=SimpleNamespace(
                     returncode=0, stdout=(json.dumps({"id": 9}) if code == 201 else "bad\n" + secret) + f"\n{code:03}")) as run:
                if code == 201:
                    self.assertEqual(adapter_module.sonarr_post(payload), {"id": 9})
                elif code == 400:
                    with self.assertRaises(manual_import.SonarrRefused) as err:
                        adapter_module.sonarr_post(payload)
                    self.assertNotIn(secret, str(err.exception))
                    self.assertIn("redacted", str(err.exception))
                else:
                    with self.assertRaises(RuntimeError):
                        adapter_module.sonarr_post(payload)
                args, kwargs = run.call_args
                self.assertEqual(args[0][-1], "localhost:8989/api/v3/command")
                self.assertIn("@-", args[0])
                self.assertNotIn("shell", kwargs)
                self.assertEqual(kwargs["timeout"], 25)
                self.assertEqual(json.loads(kwargs["input"]), payload)

    def test_bot_processes_imports_when_grabbing_is_disabled(self):
        gid = self.request()
        updates = [{"update_id": 1, "callback_query": {"id": "tap", "from": {"id": 111}, "data": "ia:" + gid,
                    "message": {"message_id": 77, "chat": {"id": 111}}}}]
        def fake(method, **params):
            if method == "getUpdates":
                if updates:
                    return [updates.pop()]
                raise KeyboardInterrupt()
            return self.telegram(method, **params)
        with patch.object(coverage, "tg", side_effect=fake), self.assertRaises(KeyboardInterrupt):
            coverage.cmd_bot(None, None)
        self.assertEqual(len(self.post_calls), 1)
        self.assertEqual(self.row(gid)["status"], "queued")

    def test_helper_missing_does_not_break_existing_api_or_selftest(self):
        target = Path(self.tmp.name) / "isolated"
        target.mkdir()
        (target / "coverage.py").write_text(SCRIPT.read_text())
        result = subprocess.run([sys.executable, str(target / "coverage.py"), "selftest"], capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()

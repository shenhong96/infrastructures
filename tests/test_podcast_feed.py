"""Tests for the private podcast feed (CT 125, media-feed): podcast-feed-sync behavior and the
Ansible/firewall/monitoring invariants that keep it isolated (docs/podcast-feed.md)."""
from __future__ import annotations

import contextlib
import datetime as dt
import errno
import gzip
import importlib.machinery
import importlib.util
import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest import mock

try:
    import yaml
    from jinja2 import Environment
except ImportError:  # ci always has both
    yaml = None

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "policy"))
import gate  # noqa: E402

HOST = ROOT / "ansible/roles/proxmox_host"
ROLE = ROOT / "ansible/roles/podcast_feed"

TEST_SLUG = "a" * 32
TEST_SECRET = "b" * 32
TEST_BASE_URL = f"https://media-feed.example.ts.net/{TEST_SLUG}"
FIXED_NOW = dt.datetime(2026, 12, 29, 12, 0, 0, tzinfo=dt.timezone.utc)


def load_module(name: str, script: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(script))
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


SYNC = load_module("podcast_feed_sync", HOST / "files/podcast-feed-sync")
PROM = load_module("podcast_feed_prom", HOST / "files/podcast_feed_prom.py")
sys.modules["podcast_feed_prom"] = PROM
LOG = load_module("podcast_feed_log", HOST / "files/podcast_feed_log.py")


class PodcastFeedSyncTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.books = self.base / "Books"
        self.feed = self.base / "podcast-feed"
        self.books.mkdir(mode=0o755)
        self.feed.mkdir(mode=0o755)
        os.chmod(self.books, 0o755)
        os.chmod(self.feed, 0o755)
        self.manifest = self.base / "manifest.toml"

    def tearDown(self):
        self.tmp.cleanup()

    def write_file(self, path: Path, data: bytes, mode: int = 0o644) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        os.chmod(path, mode)
        return path

    def write_manifest(self, text: str) -> Path:
        if "secret =" not in text:
            text = text.replace("[feed]", f'[feed]\nsecret = "{TEST_SECRET}"', 1)
        self.manifest.write_text(text, encoding="utf-8")
        return self.manifest

    def rss(self, book_id: int = 1) -> ET.Element:
        return ET.fromstring((self.feed / SYNC.feed_filename(TEST_SECRET, book_id)).read_bytes())

    def test_hardlinks_utf8_m4b_as_stable_ascii_hash_m4a_with_valid_rss(self):
        book_dir = self.books / "audio-book/sample-cjk"
        f1 = self.write_file(book_dir / "第1章.m4b", b"chapter-1-bytes")
        f2 = self.write_file(book_dir / "第2章.m4b", b"chapter-2-bytes-longer")
        f10 = self.write_file(book_dir / "第10章.m4b", b"chapter-10")
        self.write_file(book_dir / ".DS_Store", b"junk")

        self.write_manifest(
            f"""
            [feed]
            title = "Sample Feed"
            description = "Test feed"
            language = "zh-Hans"
            base_url = "{TEST_BASE_URL}/"

            [[books]]
            id = 1
            title = "示例书籍"
            source = "audio-book/sample-cjk"
            published = "2026-12-29"
            """
        )

        res = SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)
        self.assertEqual(res["episodes"], 3)
        self.assertEqual(res["linked"], 3)
        self.assertEqual(res["pruned"], 0)
        self.assertEqual(res["feeds_changed"], 1)
        self.assertTrue(res["index_changed"])

        self.assertEqual((self.feed / "index.html").read_bytes(), b"")
        self.assertEqual([p.name for p in self.feed.iterdir() if p.name.startswith(".") or p.name.endswith(".tmp")], [])

        ns = {
            "itunes": "http://www.itunes.com/dtds/podcast-1.0.dtd",
            "podcast": "https://podcastindex.org/namespace/1.0",
        }
        root = self.rss()
        ch = root.find("channel")
        self.assertEqual(ch.findtext("title"), "示例书籍")
        self.assertEqual(ch.findtext("itunes:type", namespaces=ns), "serial")
        self.assertEqual(ch.findtext("itunes:block", namespaces=ns), "yes")
        self.assertEqual(ch.findtext("podcast:locked", namespaces=ns), "yes")
        self.assertIsNone(ch.find("itunes:image", namespaces=ns))

        items = ch.findall("item")
        self.assertEqual(len(items), 3)
        self.assertEqual([i.findtext("title") for i in items], ["第10章", "第2章", "第1章"])

        by_title = {i.findtext("title"): i for i in items}
        for title, src in (("第1章", f1), ("第2章", f2), ("第10章", f10)):
            item = by_title[title]
            enc = item.find("enclosure")
            fname = enc.attrib["url"].rsplit("/", 1)[-1]
            self.assertRegex(fname, r"^b001-[0-9a-f]{24}\.m4a$")
            self.assertEqual(enc.attrib["type"], "audio/mp4")
            self.assertEqual(enc.attrib["length"], str(os.lstat(src).st_size))
            self.assertEqual(os.lstat(src).st_ino, os.lstat(self.feed / fname).st_ino)
            self.assertNotIn("ts.net", item.findtext("guid"))

        # Second run is completely idempotent.
        res2 = SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)
        self.assertEqual(res2["linked"], 0)
        self.assertEqual(res2["unchanged"], 3)
        self.assertEqual(res2["feeds_changed"], 0)
        self.assertFalse(res2["index_changed"])

    def test_inserting_chapter_preserves_existing_filenames_and_guids(self):
        book_dir = self.books / "b1"
        self.write_file(book_dir / "01-ch1.mp3", b"one")
        self.write_file(book_dir / "02-ch2.mp3", b"two")
        self.write_manifest(
            f"""
            [feed]
            title = "Feed"
            base_url = "{TEST_BASE_URL}"
            [[books]]
            id = 1
            title = "Book"
            source = "b1"
            published = "2026-12-28"
            """
        )
        SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)
        before = {
            i.findtext("title"): (i.findtext("guid"), i.find("enclosure").attrib["url"])
            for i in self.rss().findall("channel/item")
        }

        # Insert an intro BEFORE 01-ch1.mp3.
        self.write_file(book_dir / "00-intro.mp3", b"intro")
        SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)
        after = {
            i.findtext("title"): (i.findtext("guid"), i.find("enclosure").attrib["url"])
            for i in self.rss().findall("channel/item")
        }

        self.assertEqual(before["01-ch1"], after["01-ch1"])
        self.assertEqual(before["02-ch2"], after["02-ch2"])
        self.assertIn("00-intro", after)

    def test_future_published_date_rejected_and_dates_never_exceed_now(self):
        self.write_file(self.books / "b1/01.mp3", b"a")
        self.write_file(self.books / "b1/02.mp3", b"b")
        self.write_manifest(
            f"""
            [feed]
            title = "Feed"
            base_url = "{TEST_BASE_URL}"
            [[books]]
            id = 1
            title = "Future"
            source = "b1"
            published = "2026-12-30"
            """
        )
        with self.assertRaisesRegex(SYNC.SyncError, "in the future"):
            SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)

        # Published today: all episode timestamps must be <= FIXED_NOW (never in the future).
        self.write_manifest(
            f"""
            [feed]
            title = "Feed"
            base_url = "{TEST_BASE_URL}"
            [[books]]
            id = 1
            title = "Today"
            source = "b1"
            published = "2026-12-29"
            """
        )
        SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)
        items = self.rss().findall("channel/item")
        dates = [dt.datetime.strptime(i.findtext("pubDate"), "%a, %d %b %Y %H:%M:%S GMT").replace(tzinfo=dt.timezone.utc) for i in items]
        self.assertTrue(all(d <= FIXED_NOW for d in dates))
        self.assertGreater(dates[0], dates[1])  # ep 2 is newer than ep 1

    def test_two_phase_validation_leaves_feed_untouched_on_second_book_error(self):
        self.write_file(self.books / "b1/01.mp3", b"a")
        self.write_manifest(
            f"""
            [feed]
            title = "Feed"
            base_url = "{TEST_BASE_URL}"
            [[books]]
            id = 1
            title = "Good"
            source = "b1"
            published = "2026-12-28"
            [[books]]
            id = 2
            title = "Missing"
            source = "does-not-exist"
            published = "2026-12-29"
            """
        )
        with self.assertRaisesRegex(SYNC.SyncError, "does not exist"):
            SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)
        self.assertEqual(list(self.feed.iterdir()), [])

    def test_supports_over_999_episodes_in_one_book(self):
        book_dir = self.books / "big"
        for i in range(1, 1005):
            self.write_file(book_dir / f"ep-{i:04d}.mp3", b"x")
        self.write_manifest(
            f"""
            [feed]
            title = "Feed"
            base_url = "{TEST_BASE_URL}"
            [[books]]
            id = 1
            title = "Big Book"
            source = "big"
            published = "2026-12-28"
            """
        )
        res = SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)
        self.assertEqual(res["episodes"], 1004)
        self.assertEqual(res["warnings"], [])

    def test_failed_feed_write_keeps_the_files_the_live_feed_points_at(self):
        for name in ("a.mp3", "b.mp3"):
            self.write_file(self.books / "book" / name, name.encode())
        self.write_manifest(
            f"""
            [feed]
            title = "Feed"
            base_url = "{TEST_BASE_URL}"
            [[books]]
            id = 1
            title = "Book"
            source = "book"
            published = "2026-12-28"
            """
        )
        SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)
        before = {p.name for p in self.feed.iterdir()}
        (self.books / "book/b.mp3").unlink()
        write = SYNC.atomic_write_public

        def full_disk(path, content, dry_run):
            if path.suffix == ".xml":
                raise OSError(errno.ENOSPC, "full")
            return write(path, content, dry_run)

        with mock.patch.object(SYNC, "atomic_write_public", side_effect=full_disk):
            with self.assertRaises(OSError):
                SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)
        self.assertEqual({p.name for p in self.feed.iterdir()}, before)
        self.assertEqual(SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)["pruned"], 1)

    def test_unicode_circled_digit_and_xml_control_chars_and_placeholder_url(self):
        # Circled digit ② and fullwidth １ next to ASCII digits must not crash natural_key;
        # control chars must be stripped from XML.
        book_dir = self.books / "weird"
        self.write_file(book_dir / "②\x07ch1.mp3", b"abc")
        self.write_file(book_dir / "１-ch2.mp3", b"def")
        self.write_manifest(
            f"""
            [feed]
            title = "Feed"
            base_url = "{TEST_BASE_URL}"
            [[books]]
            id = 1
            title = "Bo\\bok"
            source = "weird"
            published = "2026-12-28"
            """
        )
        SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)
        root = self.rss()
        self.assertEqual(root.findtext("channel/title"), "Book")
        self.assertEqual(sorted(i.findtext("title") for i in root.findall("channel/item")), ["②ch1", "１-ch2"])

        # Unreadable subfolder must fail loudly instead of silently dropping episodes.
        unreadable = book_dir / "locked"
        unreadable.mkdir()
        self.write_file(unreadable / "01.mp3", b"secret")
        os.chmod(unreadable, 0o000)
        try:
            with self.assertRaisesRegex(SYNC.SyncError, "cannot read directory"):
                SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)
        finally:
            os.chmod(unreadable, 0o755)
            (unreadable / "01.mp3").unlink()
            unreadable.rmdir()

        # Placeholder <32-hex-token> URL must be rejected.
        self.write_manifest(
            """
            [feed]
            title = "Feed"
            base_url = "https://media-feed.example.ts.net/<32-hex-token>"
            [[books]]
            id = 1
            title = "Book"
            source = "weird"
            published = "2026-12-28"
            """
        )
        with self.assertRaisesRegex(SYNC.SyncError, "32-lowercase-hex-token"):
            SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)

    def test_prunes_removed_books_and_keeps_active_books(self):
        self.write_file(self.books / "b1/01.mp3", b"a")
        self.write_file(self.books / "b2/01.mp3", b"b")
        self.write_manifest(
            f"""
            [feed]
            title = "Feed"
            base_url = "{TEST_BASE_URL}"
            [[books]]
            id = 1
            title = "One"
            source = "b1"
            published = "2026-12-28"
            [[books]]
            id = 2
            title = "Two"
            source = "b2"
            published = "2026-12-29"
            """
        )
        SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)
        b1_files = [p.name for p in self.feed.glob("b001-*.mp3")]
        b2_files = [p.name for p in self.feed.glob("b002-*.mp3")]
        self.assertEqual(len(b1_files), 1)
        self.assertEqual(len(b2_files), 1)

        self.write_manifest(
            f"""
            [feed]
            title = "Feed"
            base_url = "{TEST_BASE_URL}"
            [[books]]
            id = 1
            title = "One"
            source = "b1"
            published = "2026-12-28"
            """
        )
        res = SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)
        self.assertEqual(res["pruned"], 2)  # audio and feed
        self.assertTrue((self.feed / b1_files[0]).exists())
        self.assertFalse((self.feed / b2_files[0]).exists())

    def test_rejects_traversal_symlinks_dotfiles_and_non_world_readable(self):
        self.write_manifest(
            f"""
            [feed]
            title = "Feed"
            base_url = "{TEST_BASE_URL}"
            [[books]]
            id = 1
            title = "Escape"
            source = "../outside"
            published = "2026-12-29"
            """
        )
        with self.assertRaisesRegex(SYNC.SyncError, "forbidden component"):
            SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)

        outside = self.write_file(self.base / "secret.mp3", b"secret")
        book_dir = self.books / "symbook"
        book_dir.mkdir()
        (book_dir / "01.mp3").symlink_to(outside)
        self.write_manifest(
            f"""
            [feed]
            title = "Feed"
            base_url = "{TEST_BASE_URL}"
            [[books]]
            id = 1
            title = "Sym"
            source = "symbook"
            published = "2026-12-29"
            """
        )
        with self.assertRaisesRegex(SYNC.SyncError, "symlink"):
            SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)

        self.write_file(self.books / "ok/01.mp3", b"ok")
        self.write_file(self.feed / ".secret", b"oops")
        self.write_manifest(
            f"""
            [feed]
            title = "Feed"
            base_url = "{TEST_BASE_URL}"
            [[books]]
            id = 1
            title = "OK"
            source = "ok"
            published = "2026-12-29"
            """
        )
        with self.assertRaisesRegex(SYNC.SyncError, "dotfile"):
            SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)
        (self.feed / ".secret").unlink()

        priv = self.write_file(self.books / "priv/01.mp3", b"priv", mode=0o640)
        self.write_manifest(
            f"""
            [feed]
            title = "Feed"
            base_url = "{TEST_BASE_URL}"
            [[books]]
            id = 1
            title = "Priv"
            source = "priv"
            published = "2026-12-29"
            """
        )
        with self.assertRaisesRegex(SYNC.SyncError, "world-readable"):
            SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)
        SYNC.sync(self.manifest, self.books, self.feed, fix_perms=True, now=FIXED_NOW)
        self.assertTrue(stat.S_IMODE(os.lstat(priv).st_mode) & stat.S_IROTH)

    def test_exdev_and_dry_run(self):
        self.write_file(self.books / "ok/01.mp3", b"audio")
        self.write_manifest(
            f"""
            [feed]
            title = "Feed"
            base_url = "{TEST_BASE_URL}"
            [[books]]
            id = 1
            title = "OK"
            source = "ok"
            published = "2026-12-29"
            """
        )
        with mock.patch("os.link", side_effect=OSError(errno.EXDEV, "Invalid cross-device link")):
            with self.assertRaisesRegex(SYNC.SyncError, "EXDEV"):
                SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)
        self.assertEqual([p.name for p in self.feed.iterdir()], ["index.html"])
        (self.feed / "index.html").unlink()

        res = SYNC.sync(self.manifest, self.books, self.feed, dry_run=True, now=FIXED_NOW)
        self.assertEqual(res["linked"], 1)
        self.assertEqual(list(self.feed.iterdir()), [])

    def test_parent_dir_symlink_swap_between_phases_blocks_chmod_and_publish(self):
        outside_dir = self.base / "outside"
        outside_file = self.write_file(outside_dir / "01.mp3", b"private-outside", mode=0o600)
        book_dir = self.books / "swapbook"
        self.write_file(book_dir / "01.mp3", b"legit", mode=0o640)
        self.write_manifest(
            f"""
            [feed]
            title = "Feed"
            base_url = "{TEST_BASE_URL}"
            [[books]]
            id = 1
            title = "Swap"
            source = "swapbook"
            published = "2026-12-28"
            """
        )

        orig_fix = SYNC.fix_world_readable_at

        def swap_then_fix(books_root, rel_parts, expected_dev_ino):
            # Attacker swaps parent directory `swapbook` for a symlink to outside_dir before phase 2.
            (book_dir / "01.mp3").unlink()
            book_dir.rmdir()
            book_dir.symlink_to(outside_dir)
            return orig_fix(books_root, rel_parts, expected_dev_ino)

        with mock.patch.object(SYNC, "fix_world_readable_at", side_effect=swap_then_fix):
            with self.assertRaisesRegex(SYNC.SyncError, "symlinked or non-directory"):
                SYNC.sync(self.manifest, self.books, self.feed, fix_perms=True, now=FIXED_NOW)

        # Outside file permissions must remain untouched (0600) and nothing published to feed_dir.
        self.assertEqual(stat.S_IMODE(os.lstat(outside_file).st_mode), 0o600)
        self.assertEqual([p.name for p in self.feed.iterdir()], ["index.html"])

    def test_feed_dir_rejects_subfolders_and_stray_files_and_cleans_stale_tmps(self):
        self.write_file(self.books / "ok/01.mp3", b"audio")
        self.write_manifest(
            f"""
            [feed]
            title = "Feed"
            base_url = "{TEST_BASE_URL}"
            [[books]]
            id = 1
            title = "OK"
            source = "ok"
            published = "2026-12-28"
            """
        )
        # Subfolder in feed_dir must be rejected.
        sub = self.feed / "subdir"
        sub.mkdir()
        with self.assertRaisesRegex(SYNC.SyncError, "non-regular entry"):
            SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)
        sub.rmdir()

        # Stray file in feed_dir must be rejected.
        stray = self.write_file(self.feed / "notes.txt", b"leak")
        with self.assertRaisesRegex(SYNC.SyncError, "unexpected file"):
            SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)
        stray.unlink()

        # Stale sync temp file from an interrupted prior run is cleaned up.
        stale = self.write_file(self.feed / "feed.xml.tmp", b"partial")
        stale_book = self.write_file(self.feed / f"b001-{'0' * 24}.xml.tmp", b"partial")
        res = SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)
        self.assertFalse(stale.exists())
        self.assertFalse(stale_book.exists())
        self.assertGreaterEqual(res["pruned"], 1)


    def test_each_book_gets_its_own_feed_with_names_nobody_can_derive_from_the_token(self):
        for name in ("b1", "b2"):
            self.write_file(self.books / name / "01.mp3", name.encode())
        self.write_file(self.feed / "b001-0123456789ab.mp3", b"single-feed version")
        self.write_file(self.feed / "feed.xml", b"single-feed version")
        books = "".join(
            f'[[books]]\nid = {i}\ntitle = "T{i}"\nsource = "b{i}"\npublished = "2026-12-28"\n' for i in (1, 2)
        )
        head = f'[feed]\nbase_url = "{TEST_BASE_URL}"\n'
        self.write_manifest(head + books)
        res = SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)
        self.assertEqual((res["feeds"], res["feeds_changed"], res["pruned"]), (2, 2, 2))
        self.assertFalse((self.feed / "feed.xml").exists())
        first, second = self.rss(1), self.rss(2)
        self.assertEqual([r.findtext("channel/title") for r in (first, second)], ["T1", "T2"])
        self.assertEqual([len(r.findall("channel/item")) for r in (first, second)], [1, 1])
        keys = set()
        for i, r in enumerate((first, second), start=1):
            name = r.find("channel/item/enclosure").attrib["url"].removeprefix(TEST_BASE_URL + "/")
            self.assertTrue((self.feed / name).is_file())
            keys.add(name.split("-")[1])
            link = r.find("channel/{http://www.w3.org/2005/Atom}link").attrib["href"]
            self.assertEqual(link, f"{TEST_BASE_URL}/{SYNC.feed_filename(TEST_SECRET, i)}")
        self.assertEqual(len(keys), 2)  # same file name in both books, different key
        self.assertNotIn(SYNC.feed_filename(TEST_SECRET, 2).encode(), ET.tostring(first))
        before = {p.name for p in self.feed.iterdir()}

        self.write_manifest(head.replace("[feed]", f'[feed]\nsecret = "{"c" * 32}"') + books)
        SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)
        self.assertEqual(before & {p.name for p in self.feed.iterdir()}, {"index.html"})

        for bad in ('""', '"short"', f'"{TEST_SLUG}"', "1" * 32):
            self.write_manifest(head.replace("[feed]", f"[feed]\nsecret = {bad}") + books)
            with self.assertRaisesRegex(SYNC.SyncError, "feed.secret"):
                SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)

    def test_remove_from_titles_cleans_titles_and_keeps_identity(self):
        for name in ("01 One-tag.mp3", "-tag.mp3", "\x07-tag.mp3"):
            self.write_file(self.books / "b1" / name, b"a")
        book = '[[books]]\nid = 1\ntitle = "T"\nsource = "b1"\npublished = "2026-12-28"\n'
        head = f'[feed]\nbase_url = "{TEST_BASE_URL}"\n'
        self.write_manifest(head + book)
        SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)
        guids = {i.findtext("guid") for i in self.rss().iter("item")}
        self.write_manifest(head + 'remove_from_titles = ["-tag"]\n' + book)
        SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)
        items = list(self.rss().iter("item"))
        self.assertIn("01 One", [i.findtext("title") for i in items])
        self.assertTrue(all(i.findtext("title") for i in items))
        self.assertEqual({i.findtext("guid") for i in items}, guids)
        self.write_manifest(head + 'remove_from_titles = "-tag"\n' + book)
        with self.assertRaisesRegex(SYNC.SyncError, "remove_from_titles"):
            SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)

    def test_book_details_publish_without_links_folder_names_tags_or_image_metadata(self):
        def seg(marker, body):
            return b"\xff" + bytes([marker]) + (len(body) + 2).to_bytes(2, "big") + body

        def chunk(kind, body):
            return len(body).to_bytes(4, "big") + kind + body + b"crc!"

        scan = seg(0xDA, b"hdr") + b"pixels\xff\x00\xff\xd0more"
        jfif, table, eoi = seg(0xE0, b"JFIF\0"), seg(0xDB, b"q"), b"\xff\xd9"
        jpeg = b"\xff\xd8" + jfif + seg(0xE1, b"Exif secret") + seg(0xE2, b"MPF\0secret") + table + scan
        jpeg += seg(0xFE, b"secret") + scan + eoi
        png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", b"i") + chunk(b"tEXt", b"secret") + chunk(b"IDAT", b"d") + chunk(b"IEND", b"")
        itunes = "{http://www.itunes.com/dtds/podcast-1.0.dtd}"
        self.write_file(self.books / "Shelf/b1/01.mp3", b"a")
        self.write_manifest(
            f'[feed]\nbase_url = "{TEST_BASE_URL}"\nrelease_tags = ["GRP"]\n[[books]]\nid = 1\ntitle = "T"\n'
            'source = "Shelf/b1"\npublished = "2026-12-28"\n'
        )

        def publish(cover_name, cover, **meta):
            for name in SYNC.COVER_NAMES:
                (self.books / "Shelf/b1" / name).unlink(missing_ok=True)
            self.write_file(self.books / "Shelf/b1" / cover_name, cover)
            self.write_file(self.books / "Shelf/b1/metadata.json", json.dumps(meta).encode())
            res = SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)
            ch = self.rss().find("channel")
            image = ch.find(itunes + "image")
            covers = [q for q in self.feed.iterdir() if q.suffix in (".jpg", ".png")]
            self.assertEqual([f"{TEST_BASE_URL}/{q.name}" for q in covers], [] if image is None else [image.attrib["href"]])
            return ch.findtext(itunes + "author"), ch.findtext("description"), [q.read_bytes() for q in covers], res["warnings"]

        text = "一个足够长的故事简介，讲的是一个人和一座城，还有很多年以后的事。"
        author, description, covers, warnings = publish(
            "cover.jpg", jpeg + b"secret" + eoi, authors=["shelf", "sh\x00elf", "作者", "G\x00RP-x"],
            description=f"<p>{text}</p>\ud800\uffffht\x00tps://a.example/x?y=1 见 files.example.org/z",
        )
        self.assertEqual((author, description, warnings), ("作者", f"{text} 见", []))
        self.assertEqual(covers, [b"\xff\xd8" + jfif + table + scan + scan + eoi])

        first_name = next(q.name for q in self.feed.iterdir() if q.suffix == ".jpg")
        publish("cover.jpg", jpeg.replace(b"pixels", b"PIXELS"))
        self.assertFalse((self.feed / first_name).exists())  # a new image gets a new URL

        start = time.monotonic()
        SYNC.book_details({"description": "a." * 200_000 + "!"}, ("b",), [])
        self.assertLess(time.monotonic() - start, 5)

        with self.assertRaises(SYNC.SyncError):
            SYNC.strip_image_metadata(png[:-12] + chunk(b"IEND", b"secret"))

        author, description, covers, warnings = publish("cover.png", png + b"secret", authors=["Shelf"], description=text + "grp")
        self.assertEqual((author, description, warnings), (None, "T", []))
        self.assertEqual(len(covers), 1)
        self.assertNotIn(b"secret", covers[0])

        author, description, covers, warnings = publish("cover.jpg", b"not an image", authors="x", description="短")
        self.assertEqual((author, description, covers, len(warnings)), (None, "T", [], 1))

        self.write_file(self.books / "Shelf/b1/metadata.json", b"{broken")
        res = SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)
        self.assertEqual(len(res["warnings"]), 2)

        (self.books / "Shelf/b1/cover.jpg").unlink()
        (self.books / "Shelf/b1/cover.jpg").symlink_to(self.write_file(self.base / "outside.jpg", jpeg))
        with self.assertRaisesRegex(SYNC.SyncError, "symlink"):
            SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)

    def test_links_match_the_published_feeds(self):
        self.write_file(self.books / "b1/01.mp3", b"a")
        self.write_manifest(
            f'[feed]\nbase_url = "{TEST_BASE_URL}"\n[[books]]\nid = 1\ntitle = "T"\nsource = "b1"\npublished = "2026-12-28"\n'
        )
        SYNC.sync(self.manifest, self.books, self.feed, now=FIXED_NOW)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(SYNC.main(["--manifest", str(self.manifest), "--links"]), 0)
        title, url = out.getvalue().rstrip("\n").split("\t")
        self.assertEqual(title, "T")
        self.assertEqual(url, f"{TEST_BASE_URL}/{SYNC.feed_filename(TEST_SECRET, 1)}")
        self.assertTrue((self.feed / url.rsplit("/", 1)[-1]).is_file())


class PodcastFeedOrderTests(unittest.TestCase):
    def test_equal_natural_keys_sort_the_same_in_any_directory_order(self):
        real = os.listdir
        orders = []
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "book").mkdir()
            for name in ("1.mp3", "01.mp3", "2.mp3"):
                (Path(td) / "book" / name).write_bytes(b"x")
            for reverse in (False, True):
                with mock.patch.object(SYNC.os, "listdir", lambda p, r=reverse: sorted(real(p), reverse=r)):
                    found, _ = SYNC.collect_audio_rel_parts(Path(td).resolve(), ("book",))
                orders.append([parts[-1] for parts in found])
        self.assertEqual(orders, [["01.mp3", "1.mp3", "2.mp3"]] * 2)


class PodcastFeedHealthPromTests(unittest.TestCase):
    def test_funnel_serving_json_checks_without_exposing_token(self):
        good = json.dumps({
            "AllowFunnel": {"media-feed.example.ts.net:443": True},
            "Web": {"media-feed.example.ts.net:443": {"Handlers": {f"/{TEST_SLUG}/": {"Path": "/srv/feed"}}}},
        })
        self.assertTrue(PROM.funnel_serving(good))
        self.assertFalse(PROM.funnel_serving("{}"))
        self.assertFalse(PROM.funnel_serving(json.dumps({"AllowFunnel": {"x": False}, "Web": {"x": {"Handlers": {"/a/": {}}}}})))
        self.assertFalse(PROM.funnel_serving("not-json"))
        self.assertFalse(PROM.funnel_serving(json.dumps({"AllowFunnel": {"x": True}, "Web": {"y": {"Handlers": {"/a/": {}}}}})))

        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "podcast-feed.prom"
            with mock.patch.multiple(PROM, OUT=dest, check_up=lambda: 1):
                PROM.main()
            body = dest.read_text()
            self.assertIn("homelab_podcast_feed_up 1\n", body)
            self.assertNotIn(TEST_SLUG, body)

    def test_hostile_json_reads_as_down(self):
        for raw in ("", "[]", "null", "[" * 100_000, "9" * 5000, "\ufffd"):
            self.assertFalse(PROM.funnel_serving(raw))
            self.assertFalse(PROM.node_online(raw))

    def test_node_must_be_running_and_online(self):
        self.assertTrue(PROM.node_online('{"BackendState": "Running", "Self": {"Online": true}}'))
        for raw in (
            '{"BackendState": "Stopped", "Self": {"Online": true}}',
            '{"BackendState": "Running", "Self": {"Online": false}}',
            '{"BackendState": "Running", "Self": null}',
        ):
            self.assertFalse(PROM.node_online(raw))

    def test_needs_a_readable_book_feed_and_an_empty_index(self):
        with tempfile.TemporaryDirectory() as td:
            feeds = Path(td)
            index, feed = feeds / "index.html", feeds / f"b001-{'0' * 24}.xml"
            index.touch()
            index.chmod(0o644)
            (feeds / "backup.xml").write_text("<rss/>")
            self.assertFalse(PROM.feed_published(feeds))
            feed.symlink_to(feeds / "backup.xml")
            self.assertFalse(PROM.feed_published(feeds))
            feed.unlink()
            feed.touch()
            feed.chmod(0o644)
            self.assertFalse(PROM.feed_published(feeds))
            feed.write_text("<rss/>")
            self.assertTrue(PROM.feed_published(feeds))
            for path in (feed, index):
                path.chmod(0o600)
                self.assertFalse(PROM.feed_published(feeds))
                path.chmod(0o644)
            index.unlink()
            self.assertFalse(PROM.feed_published(feeds))

    def test_guest_output_is_capped_decoded_and_timed_out(self):
        with tempfile.TemporaryDirectory() as td:
            pct = Path(td) / "pct"
            pct.write_text('#!/bin/sh\n[ "$4 $5 $6 $7" = "timeout -k 2 10" ] || exit 97\nshift 7\nexec "$@"\n')
            pct.chmod(0o755)
            with mock.patch.dict(os.environ, {"PATH": f"{td}:{os.environ['PATH']}"}):
                self.assertEqual(PROM.run_pct(["echo", "active"]), (0, "active\n"))
                self.assertEqual(PROM.run_pct(["printf", "\\377"]), (0, "\ufffd"))
                self.assertEqual(PROM.run_pct(["false"])[0], 1)
                self.assertEqual(PROM.run_pct(["yes"]), (1, ""))
                self.assertEqual(PROM.run_pct(["sleep", "30"], timeout=1), (1, ""))

    def test_health_unit_caps_memory(self):
        unit = (HOST / "files/podcast-feed-health.service").read_text().splitlines()
        self.assertIn("MemoryMax=256M", unit)
        self.assertIn("MemorySwapMax=0", unit)


IPHONE = "AppleCoreMedia/1.0.0.22B83 (iPhone; U; CPU OS 18_1 like Mac OS X; en_us)"
GEO_ROWS = "1.0.0.0\t1.0.0.255\t64500\tMY\tHOME-NET evil.example Ltd\n2.0.0.0\t2.0.0.255\t64501\tFR\tAWAY\n" \
           "3.0.0.0\t3.0.0.255\t0\tNone\tNot routed\n2001:db8::\t2001:db8:ffff:ffff:ffff:ffff:ffff:ffff\t64502\tMY\tSIX\n"


class PodcastFeedLogTests(unittest.TestCase):
    NOW = dt.datetime(2026, 12, 31, 12, 0).timestamp()  # a Thursday, local time

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.guest = self.dir / "guest"
        self.guest.mkdir()
        self.store = self.dir / "store"
        self.store.mkdir()
        self.feeds = self.dir / "feeds"
        self.feeds.mkdir()
        with gzip.open(self.store / "ip2asn.tsv.gz", "wt") as f:
            f.write(GEO_ROWS)
        os.utime(self.store / "ip2asn.tsv.gz", (self.NOW, self.NOW))
        self.sent = []
        self.fail_delete = False
        nginx = subprocess.Popen(["sh", "-c", "trap : USR1; echo ready; while :; do sleep 0.1; done"], stdout=subprocess.PIPE)
        self.addCleanup(nginx.stdout.close)
        self.addCleanup(nginx.wait)
        self.addCleanup(nginx.kill)
        nginx.stdout.readline()
        (self.dir / "nginx.pid").write_text(f"{nginx.pid}\n")
        for patch in (
            mock.patch.multiple(LOG, STORE=self.store, FEED_DIR=self.feeds, PROM_OUT=self.dir / "podcast-log.prom",
                                send=self.sent.append, run_pct=self.run_pct),
            mock.patch.object(LOG.urllib.request, "urlopen", side_effect=OSError("no network in tests")),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            patch.__enter__()
            self.addCleanup(patch.__exit__, None, None, None)

    def run_pct(self, args, timeout=15, limit=0):
        """The real shell commands, on a folder that stands in for the guest's."""
        self.assertEqual(args[:4], ["runuser", "-u", "podweb", "--"])
        if self.fail_delete and args[4] == "rm":
            return 1, ""
        cmd = [a.replace("/var/log/podcast-web", str(self.guest)).replace("sleep 1", "true")
               .replace("/run/podcast-web/nginx.pid", str(self.dir / "nginx.pid")) for a in args[4:]]
        run = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
        return run.returncode, run.stdout

    def log(self, count=1, now=None, **fields):
        base = {"t": f"{now or self.NOW:.3f}", "ip": "1.0.0.7", "ua": IPHONE, "m": "GET", "s": "206", "b": "5000", "r": "bytes=0-"}
        with open(self.guest / "access.log", "a") as f:
            for i in range(count):
                f.write(json.dumps({**base, "p": f"/b001-{i:024x}.m4a", **fields}) + "\n")

    def pull(self, now=None):
        LOG.pull(now or self.NOW)

    def state(self):
        return json.loads((self.store / "state.json").read_text())

    def arm(self):
        """Past the two weeks without alerts, with MY as the normal country."""
        LOG.save_state({**LOG.load_state(self.NOW), "started": self.NOW - 15 * LOG.DAY, "countries": ["MY"]})
        self.sent.clear()

    def test_lines_are_moved_to_the_host_once(self):
        self.log(3)
        self.pull()
        self.assertEqual(list(self.guest.iterdir()), [])
        events = list(LOG.stored_events(0))
        self.assertEqual([e["net"] for e in events], ["AS64500 HOME-NET evil_example Ltd"] * 3)
        self.pull()
        self.assertEqual(len(list(LOG.stored_events(0))), 3)
        self.assertIn("homelab_podcast_log_unsent 0\n", (self.dir / "podcast-log.prom").read_text())

    def test_a_batch_that_could_not_be_deleted_is_not_stored_twice(self):
        self.log(2)
        self.fail_delete = True
        with self.assertRaises(SystemExit):
            self.pull()
        self.assertFalse((self.dir / "podcast-log.prom").exists())
        self.fail_delete = False
        self.log(1)
        self.pull()
        self.assertEqual(len(list(LOG.stored_events(0))), 2)
        self.pull()
        self.assertEqual(len(list(LOG.stored_events(0))), 3)

    def test_an_empty_leftover_does_not_stop_the_log(self):
        (self.guest / "access.log.1").touch()
        self.log()
        self.pull()
        self.assertEqual(len(list(LOG.stored_events(0))), 1)

    def test_the_old_log_is_kept_until_nginx_lets_go_of_it(self):
        pid = (self.dir / "nginx.pid").read_text()
        (self.dir / "nginx.pid").write_text("")
        self.log()
        for _ in range(2):
            with self.assertRaises(SystemExit):
                self.pull()
        self.assertFalse((self.dir / "podcast-log.prom").exists())
        (self.dir / "nginx.pid").write_text(pid)
        self.pull()
        self.assertEqual(len(list(LOG.stored_events(0))), 1)

    def test_a_flood_fills_neither_disk_nor_summary(self):
        self.arm()
        with mock.patch.multiple(LOG, MAX_DAY_FILE=5000, MAX_NAMES=5, MAX_FILES=7):
            self.log(100)
            self.pull()
            self.assertIn(", 7 audio files", LOG.digest(self.NOW))
            self.assertLess(LOG.log_file(self.NOW).stat().st_size, 5500)
            self.assertIn("today's log is full", self.sent[0])
        counter = LOG.collections.Counter()
        with mock.patch.object(LOG, "MAX_NAMES", 2):
            for name in "aabcde":
                LOG.tally(counter, name)
        self.assertEqual(counter, {"a": 2, "b": 1, "others": 3})

    def test_alerts_survive_a_failed_delete(self):
        self.arm()
        self.log(ip="2.0.0.1")
        self.fail_delete = True
        for _ in range(2):
            with self.assertRaises(SystemExit):
                self.pull()
        self.assertEqual(len(self.sent), 1)

    def test_a_broken_network_table_is_not_fatal(self):
        db = self.store / "ip2asn.tsv.gz"
        db.write_bytes(db.read_bytes()[:10] + b"\xff" * 50)
        self.assertEqual(LOG.locate({"1.0.0.0"}, db), {})

    def test_hostile_lines_are_dropped_or_cleaned(self):
        self.log(ua="x\u202e\x1b[31m" + "y" * 500, ip="100.64.0.9")
        self.log(ip="not-an-ip")
        self.log(s="9" * 5000)
        self.log(t="nan")
        self.log(b="9" * 400)
        with open(self.guest / "access.log", "ab") as f:
            f.write(b"\xff\n[]\nnull\n" + b"[" * 100_000 + b"\n")
        self.pull()
        events = list(LOG.stored_events(0))
        self.assertEqual([e["t"] for e in events], [self.NOW] * 2)
        self.assertEqual(events[0]["net"], "own tailnet")
        self.assertTrue(events[0]["ua"].isprintable())
        self.assertLessEqual(len(events[0]["ua"]), 200)

    def test_networks_come_from_the_offline_table(self):
        found = LOG.locate({"1.0.0.0", "2.0.0.255", "2001:db8::1", "3.0.0.1", "9.9.9.9"}, self.store / "ip2asn.tsv.gz")
        self.assertEqual({ip: v[:2] for ip, v in found.items()},
                         {"1.0.0.0": (64500, "MY"), "2.0.0.255": (64501, "FR"), "2001:db8::1": (64502, "MY")})
        self.assertEqual(LOG.locate({"1.0.0.0"}, self.store / "missing"), {})

    def test_no_alert_in_the_first_two_weeks(self):
        self.log(60, ip="2.0.0.1", ua="curl/8.0")
        self.pull()
        self.assertEqual(self.sent, [])
        self.assertEqual(self.state()["countries"], ["FR"])

    def test_normal_listening_is_quiet(self):
        self.arm()
        for ua in (IPHONE, "Podcasts/4025.1 CFNetwork/1568 Darwin/24.1.0", "%E6%92%AD%E5%AE%A2/4025.1 CFNetwork/1568", "atc/1.0 watchOS/11.1"):
            self.log(30, ua=ua)
        self.pull()
        self.assertEqual(self.sent, [])

    def test_each_sign_of_misuse_alerts_once(self):
        self.arm()
        self.log(41, ip="2.0.0.1", ua="www.evil.example/1.0")
        self.log(6, s="404", b="0", p="/x")
        for i in range(6):
            self.log(s="404", b="0", p=f"/missing-{i}")
        self.pull()
        self.assertEqual(len(self.sent), 1)
        for part in ("new country: FR", "www_evil_example", "41 different audio files", "7 files that don't exist"):
            self.assertIn(part, self.sent[0])
        self.log(41, ip="2.0.0.1", ua="curl/8.0", now=self.NOW + 600)
        self.pull(self.NOW + 600)
        self.assertEqual(len(self.sent), 1)

    def test_an_unsent_message_is_kept_and_counted(self):
        self.arm()
        self.log(ip="2.0.0.1")
        with mock.patch.object(LOG, "send", side_effect=OSError("https://api.telegram.org/botSECRET/")), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            self.pull()
        self.assertNotIn("SECRET", err.getvalue())
        self.assertIn("homelab_podcast_log_unsent 1\n", (self.dir / "podcast-log.prom").read_text())
        self.pull()
        self.assertEqual(len(self.sent), 1)

    def test_summary_goes_out_once_on_sunday_evening(self):
        feed = self.feeds / f"b001-{'0' * 24}.xml"
        feed.write_text("<rss><channel><title>Sample Book One</title></channel></rss>")
        sunday = dt.datetime(2027, 1, 3, 18, 2).timestamp()
        self.log(3, now=sunday - 3600)
        self.log(b="2", now=sunday - 3600, p=f"/b001-{99:024x}.m4a")
        self.pull(sunday - 3600)
        self.assertEqual(self.sent, [])
        for later in (0, 300, 5 * 3600):
            self.pull(sunday + later)
        self.assertEqual(len(self.sent), 1)
        for part in ("4 requests", "Sample Book One: 3 files", "AppleCoreMedia (4)", "iPhone 18_1 (4)", "MY (4)", "1 addresses"):
            self.assertIn(part, self.sent[0])
        self.pull(sunday + 7 * LOG.DAY)
        self.assertEqual(len(self.sent), 2)

    def test_a_missed_sunday_is_made_up_while_the_container_is_down(self):
        self.pull()
        monday = dt.datetime(2027, 1, 4, 9, 0).timestamp()
        with mock.patch.object(LOG, "run_pct", lambda *a, **k: (1, "")):
            for later in (0, 300):
                with self.assertRaises(SystemExit):
                    self.pull(monday + later)
        self.assertEqual(self.sent, ["Podcast feed, last 7 days: nobody used it."])

    def test_dying_while_storing_loses_and_doubles_nothing(self):
        self.arm()
        self.log(ip="1.0.0.7")
        self.pull()
        self.log(3, ip="2.0.0.1")
        with mock.patch.object(LOG, "find_alerts", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.pull()
        self.assertEqual(len(list(LOG.stored_events(0))), 4)
        self.pull()
        self.assertEqual(len(list(LOG.stored_events(0))), 4)
        self.assertEqual(len(self.sent), 1)

    def test_unsent_messages_stay_few_on_disk(self):
        state = LOG.load_state(self.NOW)
        state["pending"] = [str(i) for i in range(50)]
        LOG.save_state(state)
        self.assertEqual(self.state()["pending"], [str(i) for i in range(30, 50)])

    def test_history_is_deleted_after_thirty_days(self):
        self.log()
        self.pull()
        self.pull(self.NOW + 30 * LOG.DAY)
        self.assertEqual(len(list(self.store.glob("*.jsonl"))), 1)
        self.pull(self.NOW + 31 * LOG.DAY)
        self.assertEqual(list(self.store.glob("*.jsonl")), [])


@unittest.skipIf(yaml is None, "needs PyYAML and Jinja2")
class PodcastFeedInfraInvariants(unittest.TestCase):
    def setUp(self):
        self.inventory = yaml.safe_load((ROOT / "ansible/inventory.yml").read_text())["all"]["children"]
        self.ct = self.inventory["containers"]["hosts"]["podcast_feed"]

    def test_container_is_minimal_unprivileged_read_only_and_laptop_only(self):
        pct = self.ct["pct"]
        self.assertEqual(self.ct["vmid"], 125)
        self.assertEqual(self.ct["container_connection"], "pct")
        self.assertEqual(pct["unprivileged"], "1")
        self.assertEqual(pct["ostype"], "debian")
        self.assertEqual(pct["hostname"], "media-feed")
        self.assertEqual(pct["mp0"], "/mnt/storage/podcast-feed,mp=/srv/feed,ro=1")
        self.assertEqual(pct["nameserver"], "1.1.1.1 1.0.0.1")
        self.assertIn("firewall=1", pct["net0"].split(","))
        self.assertNotIn("lxc.cgroup2.devices.allow", pct)
        self.assertNotIn("lxc.mount.entry", pct)
        self.assertIn("podcast_feed", self.inventory["skip_inside"]["hosts"])
        self.assertNotIn("podcast_feed", self.inventory["tailscale"]["hosts"])
        self.assertIn("podcast_feed", gate.LAPTOP_TAGS)
        limit = yaml.safe_load((ROOT / "ansible/roles/semaphore/defaults/main.yml").read_text())["semaphore_apply_limit"]
        self.assertIn("!podcast_feed", limit.split(":"))

    def test_firewall_drops_all_inbound_private_ipv4_and_all_ipv6(self):
        text = (HOST / "files/125.fw").read_text()
        for line in (
            "enable: 1",
            "policy_in: DROP",
            "policy_out: DROP",
            "macfilter: 1",
            "ipfilter: 1",
            "dhcp: 0",
            "ndp: 0",
            "radv: 0",
        ):
            self.assertIn(line, text.splitlines())
        ip = re.search(r"ip=([0-9.]+)/", self.ct["pct"]["net0"]).group(1)
        self.assertEqual(text.split("[IPSET ipfilter-net0]")[1].split("[RULES]")[0].split(), [ip])
        rules = [
            r.removesuffix(" -log nolog")
            for r in text.split("[RULES]")[1].splitlines()
            if r.strip() and not r.strip().startswith("#")
        ]
        self.assertEqual(
            rules,
            [
                "OUT DROP -dest 0.0.0.0/8,10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,172.16.0.0/12,192.168.0.0/16,224.0.0.0/4,240.0.0.0/4",
                "OUT DROP -dest ::/0",
                "OUT ACCEPT -p udp",
                "OUT ACCEPT -p tcp -dport 53,80,443",
            ],
        )

    def test_host_podcast_feed_tag_runs_only_its_own_tasks(self):
        imports = yaml.safe_load((HOST / "tasks/main.yml").read_text())
        tagged = [t["ansible.builtin.import_tasks"] for t in imports if "host_podcast_feed" in str(t.get("tags", ""))]
        self.assertEqual(tagged, ["podcast_feed.yml"])
        text = (HOST / "tasks/podcast_feed.yml").read_text()
        self.assertIn("mountpoint -q /mnt/storage", text)
        self.assertIn("/etc/pve/firewall/125.fw", text)
        self.assertIn("/mnt/storage/podcast-feed/index.html", text)
        self.assertIn("/usr/local/sbin/podcast-feed-sync", text)
        self.assertIn("- podcast_feed_prom.py", text)
        self.assertIn("- podcast_feed_log.py", text)
        self.assertIn("podcast-feed-health.timer", text)
        self.assertIn("podcast-feed-log.timer", text)
        self.assertNotIn("tags:", text)
        alerts = (ROOT / "stacks/monitoring-server/alerts.yml").read_text()
        self.assertIn("alert: PodcastFeedDown", alerts)
        self.assertIn("homelab_podcast_feed_up", alerts)

    def test_role_hardens_tailscaled_as_non_root_and_evaluates_funnel_status_json(self):
        defaults = yaml.safe_load((ROLE / "defaults/main.yml").read_text())
        tasks = yaml.safe_load((ROLE / "tasks/main.yml").read_text())
        text = (ROLE / "tasks/main.yml").read_text()
        dropin = (ROLE / "files/tailscaled-hardening.conf").read_text()
        unattended = (ROLE / "files/51unattended-upgrades-tailscale").read_text()

        names = [t.get("name") for t in tasks]
        for early in (
            "Unattended-upgrades includes Tailscale repo",
            "Dedicated unprivileged user for tailscaled",
            "Tailscaled runs in userspace-networking mode",
            "Tailscaled systemd hardening drop-in",
        ):
            self.assertLess(names.index(early), names.index("Tailscale package installed"))
        self.assertIn("media-types", defaults["podcast_feed_packages"])
        self.assertIn("openssh-server", text)
        self.assertIn("--tun=userspace-networking", (ROLE / "files/tailscaled.default").read_text())
        self.assertIn("origin=Tailscale,codename=trixie", unattended)
        self.assertIn("--force-confold", unattended)
        for line in (
            "User=podfeed",
            "Group=podfeed",
            "StateDirectory=tailscale",
            "CacheDirectory=tailscale",
            "RuntimeDirectory=tailscale",
            "ProtectSystem=strict",
            "CapabilityBoundingSet=",
        ):
            self.assertIn(line, dropin.splitlines())
        # Must not manually chown /var/lib/tailscale back to root.
        self.assertNotIn("/var/lib/tailscale", text)
        # Must lock off Tailscale SSH and verify tag:public-feed, empty index.html, and Proxmox firewall.
        self.assertIn("RunSSH", text)
        self.assertIn("--ssh=false", text)
        self.assertIn("install_recommends: false", text)
        self.assertIn("pve-firewall status", text)
        self.assertIn("firewall/options --output-format json", text)
        gate_task = next(t for t in tasks if t["name"] == "Require active default-drop Proxmox firewall before exposing Funnel")
        checks = " ".join(gate_task["ansible.builtin.assert"]["that"])
        self.assertIn("'firewall=1' in", checks)
        self.assertIn("proxmox_host/files/125.fw", checks)
        self.assertIn("podcast_feed_ts_tags == [podcast_feed_tag]", text)
        self.assertIn("podcast_feed_index_stat.stat.size == 0", text)

        # Evaluate the real Jinja2 changed_when expression from the Funnel check task
        # against what Tailscale stores for a proxy mount (no trailing slash).
        funnel_task = next(t for t in tasks if t.get("name") == "Check Funnel serve configuration")
        env = Environment()
        env.filters["from_json"] = json.loads
        env.filters["dict2items"] = lambda d: [{"key": k, "value": v} for k, v in d.items()]

        def eval_changed(payload: dict) -> bool:
            live = payload
            handlers = [v["Handlers"] for v in live.get("Web", {}).values()]
            allowed = list(live.get("AllowFunnel", {}).values())
            expr = env.compile_expression(funnel_task["changed_when"])
            return bool(
                expr(
                    podcast_feed_funnel_live=live,
                    podcast_feed_handlers=handlers,
                    podcast_feed_allowed=allowed,
                    podcast_feed_token=TEST_SLUG,
                    podcast_feed_web_socket=defaults["podcast_feed_web_socket"],
                )
            )

        socket = f"unix:{defaults['podcast_feed_web_socket']}"
        good_payload = {
            "TCP": {"443": {"HTTPS": True}},
            "Web": {"media-feed.example.ts.net:443": {"Handlers": {f"/{TEST_SLUG}": {"Proxy": socket}}}},
            "AllowFunnel": {"media-feed.example.ts.net:443": True},
        }
        self.assertFalse(eval_changed(good_payload))
        # The old folder mount or an extra root handler must trigger a reset/re-apply.
        bad_old_mount = {
            "TCP": {"443": {"HTTPS": True}},
            "Web": {"media-feed.example.ts.net:443": {"Handlers": {f"/{TEST_SLUG}/": {"Path": "/srv/feed"}}}},
            "AllowFunnel": {"media-feed.example.ts.net:443": True},
        }
        self.assertTrue(eval_changed(bad_old_mount))
        bad_extra_handler = {
            "TCP": {"443": {"HTTPS": True}},
            "Web": {
                "media-feed.example.ts.net:443": {
                    "Handlers": {f"/{TEST_SLUG}": {"Proxy": socket}, "/": {"Proxy": "http://127.0.0.1:80"}}
                }
            },
            "AllowFunnel": {"media-feed.example.ts.net:443": True},
        }
        self.assertTrue(eval_changed(bad_extra_handler))

        # Every task that generates/reads the token or invokes tailscale status/prefs/funnel must set no_log: true.
        secret_tasks = {
            "Generate 128-bit secret Funnel path token once",
            "Read secret Funnel path token",
            "Validate Funnel path token format (32 hex chars)",
            "Tailscale status",
            "Extract Tailscale backend state and tags",
            "Verify live Tailscale prefs (no routes, no CorpDNS, no SSH, bland hostname)",
            "Check Funnel serve configuration",
            "Reset stale Funnel handlers before applying the clean mount",
            "Expose nginx under secret token path via Funnel",
        }
        seen = set()
        for task in tasks:
            name = task.get("name", "")
            if name in secret_tasks:
                seen.add(name)
                self.assertTrue(task.get("no_log"), f"missing no_log on task: {name}")
        self.assertEqual(seen, secret_tasks)

    def test_nginx_has_only_a_unix_socket_and_starts_hardened(self):
        conf = (ROLE / "files/nginx.conf").read_text()
        unit = (ROLE / "files/nginx-hardening.conf").read_text().splitlines()
        defaults = yaml.safe_load((ROLE / "defaults/main.yml").read_text())
        names = [t["name"] for t in yaml.safe_load((ROLE / "tasks/main.yml").read_text())]
        self.assertEqual(re.findall(r"^\s*listen .*", conf, re.M), [f"        listen unix:{defaults['podcast_feed_web_socket']};"])
        log_format = conf[conf.index("log_format"):conf.index("server {")]
        for private in ("referer", "$host", "$http_host", "$request_uri", '"$request"'):
            self.assertNotIn(private, log_format)
        self.assertIn("\nerror_log stderr emerg;\n", conf)
        self.assertIn("\nthread_pool default threads=4;", conf)
        self.assertNotRegex(conf, r"(?m)^\s*(return|if) ")
        for line in ("User=podweb", "Group=podfeed", "RuntimeDirectoryMode=0750", "PrivateNetwork=yes", "CapabilityBoundingSet=",
                     "RestrictAddressFamilies=AF_UNIX", "ProtectSystem=strict", "NoNewPrivileges=yes"):
            self.assertIn(line, unit)
        for early in ("Nginx config", "Nginx systemd hardening drop-in"):
            self.assertLess(names.index(early), names.index("Nginx package installed"))
        self.assertLess(names.index("Nginx answers on its socket before Funnel points at it"),
                        names.index("Expose nginx under secret token path via Funnel"))

    def test_no_telemetry_or_backup_expected_from_ct_125(self):
        hosts = self.inventory["containers"]["hosts"]
        tasks = yaml.safe_load((HOST / "tasks/monitoring.yml").read_text())
        content = next(t for t in tasks if t["name"] == "Expected machines and backups")["ansible.builtin.copy"]["content"]
        out = Environment().from_string(content.replace(") %}", ") | list %}")).render(
            groups={"containers": list(hosts)}, hostvars=hosts
        )
        self.assertNotIn('"podcast_feed"', out)
        self.assertNotIn('"125"', out)


if __name__ == "__main__":
    unittest.main()

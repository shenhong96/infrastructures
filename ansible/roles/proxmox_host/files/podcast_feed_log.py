#!/usr/bin/env python3
"""Who uses the podcast feed: takes CT 125's access log, keeps it 30 days here, and tells the owner on Telegram.

  podcast_feed_log.py pull     (timer) take new log lines, alert, and send the weekly summary when due
  podcast_feed_log.py digest   print the summary of the last 7 days; sends nothing

The log is written by an internet-facing guest: every field is checked and shortened before it is stored.
"""
from __future__ import annotations

import bisect
import collections
import datetime as dt
import fcntl
import gzip
import hashlib
import ipaddress
import json
import math
import os
import re
import socket
import sys
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

from podcast_feed_prom import FEED_DIR, run_pct, write_prom

STORE = Path("/var/lib/podcast-feed")
TELEGRAM = Path("/etc/podcast-feed/telegram.json")  # {"token": "...", "chat_id": 123}, 0600, not in git
PROM_OUT = Path("/var/lib/node_exporter/textfile/podcast-log.prom")
GEO_URL = "https://iptoasn.com/data/ip2asn-combined.tsv.gz"  # public domain, no account

DAY = 86400
KEEP_DAYS = 30
LEARN_DAYS = 14  # no alerts at first; countries seen meanwhile count as normal
BULK_FILES = 40  # different audio files within an hour
MISSING_PATHS = 5  # different missing files within 10 minutes
MAX_BATCH = 8 * 1024 * 1024
MAX_GEO = 64 * 1024 * 1024
MAX_GEO_TEXT = 256 * 1024 * 1024
MAX_PENDING = 20

AS_WEB = ["runuser", "-u", "podweb", "--"]
# Rename, let nginx open a new file, then read the old one. It is deleted only after it is stored here.
TAKE = f"""cd /var/log/podcast-web || exit 1
if [ ! -e access.log.1 ]; then
  [ -s access.log ] || exit 0
  mv access.log access.log.1 || exit 1
  kill -USR1 "$(cat /run/podcast-web/nginx.pid)" && sleep 1
fi
head -c {MAX_BATCH} access.log.1"""
DROP = ["rm", "-f", "/var/log/podcast-web/access.log.1"]

FILE_RE = re.compile(r"/(b[0-9]{3})-[0-9a-f]{24}\.(xml|m4a|mp3|jpg|png)")
# Apple Podcasts sends its name in the phone's language, percent-encoded; streaming is AppleCoreMedia, a Watch is atc.
APPLE_RE = re.compile(r"(Podcasts?|%E6%92%AD%E5%AE%A2|播客|AppleCoreMedia|atc|iTunes)/", re.IGNORECASE)
DEVICE_RE = re.compile(r"\((iPhone|iPad|iPod touch|Macintosh|Apple TV|HomePod|Apple Watch)[^)]*?(?:OS|OS X) ([0-9_.]{1,12})")
DARWIN_RE = re.compile(r"Darwin/([0-9.]{1,12})")
TAILNET = [ipaddress.ip_network(n) for n in ("100.64.0.0/10", "fd7a:115c:a1e0::/48")]


def plain(text: str, size: int) -> str:
    """Letters, digits and a few signs, with no dots: Telegram would turn a name into a link."""
    return re.sub(r"[^\w /-]", "_", text)[:size].strip()


def parse_line(line: str, now: float) -> dict | None:
    try:
        raw = json.loads(line)
        ip = str(ipaddress.ip_address(raw["ip"]))
        when, status, size = float(raw["t"]), int(raw["s"]), int(raw["b"])
        agent, path, span = raw["ua"], raw["p"], raw["r"]
    except (ValueError, KeyError, TypeError, OverflowError, RecursionError):
        return None
    if not all(isinstance(v, str) for v in (agent, path, span)) or not 100 <= status <= 599 or size < 0:
        return None
    if not math.isfinite(when) or not now - KEEP_DAYS * DAY < when < now + 300:
        when = now

    def clean(text: str, limit: int) -> str:
        return "".join(c for c in text if c.isprintable())[:limit]

    return {"t": when, "ip": ip, "ua": clean(agent, 200), "p": clean(path, 100), "s": status, "b": size, "r": clean(span, 40)}


def app_name(agent: str) -> str:
    return plain(urllib.parse.unquote(agent.split("/", 1)[0]), 30) or "no name"


def device_name(agent: str) -> str | None:
    if m := DEVICE_RE.search(agent):
        return f"{m[1]} {m[2].replace('.', '_')}"
    if m := DARWIN_RE.search(agent):
        return f"Darwin {m[1].replace('.', '_')}"
    return None


def audio_file(event: dict) -> str | None:
    """The file's path when the request read audio; players first ask for 2 bytes to test the server."""
    m = FILE_RE.fullmatch(event["p"])
    return event["p"] if m and m[2] in ("m4a", "mp3") and event["s"] in (200, 206) and event["b"] > 2 else None


def locate(ips: set[str], db: Path) -> dict[str, tuple[int, str, str]]:
    """ip -> (AS number, country, network name), from one pass over the offline table."""
    wanted: dict[int, list[bytes]] = {4: [], 16: []}
    for ip in ips:
        raw = ipaddress.ip_address(ip).packed
        wanted[len(raw)].append(raw)
    for raws in wanted.values():
        raws.sort()
    found = {}
    try:
        with gzip.open(db, "rt", encoding="utf-8", errors="replace") as rows:
            for row in rows:
                start, end, asn, country, name = row.rstrip("\n").split("\t", 4)
                family = socket.AF_INET6 if ":" in start else socket.AF_INET
                low, high = socket.inet_pton(family, start), socket.inet_pton(family, end)
                raws = wanted[len(low)]
                i = bisect.bisect_left(raws, low)
                while i < len(raws) and raws[i] <= high:
                    if int(asn):
                        found[str(ipaddress.ip_address(raws[i]))] = (
                            int(asn), country if re.fullmatch("[A-Z]{2}", country) else "", plain(name, 40))
                    i += 1
    except (OSError, EOFError, ValueError) as e:
        print(f"network table not usable: {e}", file=sys.stderr)
    return found


def refresh_geo(db: Path, state: dict, now: float) -> None:
    if db.exists() and now - db.stat().st_mtime < 7 * DAY or now - state["geo_try"] < DAY:
        return
    state["geo_try"] = now
    save_state(state)  # first, so a download that hangs costs one run a day
    tmp = db.with_suffix(".tmp")
    try:
        with urllib.request.urlopen(GEO_URL, timeout=30) as r:
            body = r.read(MAX_GEO + 1)
        if len(body) > MAX_GEO:
            raise ValueError("too large")
        tmp.write_bytes(body)
        rows = size = 0
        with gzip.open(tmp) as f:
            while chunk := f.read(1 << 20):
                rows += chunk.count(b"\n")
                size += len(chunk)
                if size > MAX_GEO_TEXT:
                    raise ValueError("too large unpacked")
        if rows < 100_000:
            raise ValueError(f"only {rows} rows")
        os.replace(tmp, db)
    except (OSError, EOFError, ValueError) as e:
        print(f"network table not refreshed: {e}", file=sys.stderr)
        tmp.unlink(missing_ok=True)


def load_state(now: float) -> dict:
    state = {"started": now, "last_batch": "", "last_digest": 0, "geo_try": 0, "countries": [], "alerted": {}, "pending": []}
    try:
        state.update(json.loads((STORE / "state.json").read_text()))
    except FileNotFoundError:
        pass
    return state


def save_state(state: dict) -> None:
    tmp = STORE / "state.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, STORE / "state.json")


def log_file(when: float) -> Path:
    return STORE / f"{dt.date.fromtimestamp(when)}.jsonl"


def append_events(events: list[dict], now: float) -> None:
    with open(log_file(now), "a", encoding="utf-8") as f:
        f.writelines(json.dumps(e, ensure_ascii=False) + "\n" for e in events)
        f.flush()
        os.fsync(f.fileno())


def prune(now: float) -> None:
    oldest = log_file(now - KEEP_DAYS * DAY).name
    for path in STORE.glob("????-??-??.jsonl"):
        if path.name < oldest:
            path.unlink()


def stored_events(since: float):
    """Files are named by the day the lines arrived here, which is never before the request."""
    for path in sorted(STORE.glob("????-??-??.jsonl")):
        if path.name >= log_file(since).name:
            with open(path, encoding="utf-8") as f:
                for line in f:
                    try:
                        event = json.loads(line)
                    except ValueError:  # cut short by a crash
                        continue
                    if event["t"] >= since:
                        yield event


def find_alerts(new: list[dict], state: dict, now: float) -> list[str]:
    countries = {e["cc"] for e in new if e["cc"]} - set(state["countries"])
    state["countries"] = sorted(countries | set(state["countries"]))
    if now - state["started"] < LEARN_DAYS * DAY:
        return []
    alerts = []

    def once_a_day(key: str, text: str) -> None:
        if now - state["alerted"].get(key, 0) >= DAY:
            state["alerted"][key] = now
            alerts.append(text)

    if countries:
        alerts.append(f"used from a new country: {', '.join(sorted(countries))}")
    if apps := sorted({app_name(e["ua"]) for e in new if not APPLE_RE.match(e["ua"])}):
        once_a_day("app", f"used by something other than Apple Podcasts: {', '.join(apps[:5])}")
    if new:
        recent = list(stored_events(now - 3600))
        files = {audio_file(e) for e in recent} - {None}
        if len(files) > BULK_FILES:
            once_a_day("bulk", f"{len(files)} different audio files read within an hour")
        missing = {e["p"] for e in recent if e["s"] == 404 and e["t"] >= now - 600}
        if len(missing) > MISSING_PATHS:
            once_a_day("missing", f"{len(missing)} files that don't exist asked for within 10 minutes")
    return alerts


def book_title(book: str) -> str:
    for path in FEED_DIR.glob(f"{book}-*.xml"):
        try:
            return ET.parse(path).findtext("channel/title") or book
        except (OSError, ET.ParseError):
            pass
    return book


def digest(now: float) -> str:
    apps, others, devices, networks, countries = (collections.Counter() for _ in range(5))
    books, addresses = collections.defaultdict(set), collections.defaultdict(set)
    total = size = missing = 0
    for e in stored_events(now - 7 * DAY):
        total += 1
        size += e["b"]
        missing += e["s"] == 404
        (apps if APPLE_RE.match(e["ua"]) else others)[app_name(e["ua"])] += 1
        if device := device_name(e["ua"]):
            devices[device] += 1
        networks[e["net"]] += 1
        addresses[e["net"]].add(e["ip"])
        if e["cc"]:
            countries[e["cc"]] += 1
        if path := audio_file(e):
            books[path[1:5]].add(path)
    if not total:
        return "Podcast feed, last 7 days: nobody used it."

    def top(counter: collections.Counter) -> str:
        more = len(counter) - 8
        return ", ".join(f"{k} ({n})" for k, n in counter.most_common(8)) + (f", and {more} more" if more > 0 else "") or "none"

    lines = ["Podcast feed, last 7 days", f"{total} requests, {size / 1e9:.1f} GB, {sum(map(len, books.values()))} audio files", ""]
    for book, files in sorted(books.items(), key=lambda kv: -len(kv[1]))[:10]:
        lines.append(f"• {book_title(book)[:60]}: {len(files)} files")
    lines += [
        "",
        f"Apple apps: {top(apps)}",
        f"Other apps: {top(others)}",
        f"Devices: {top(devices)}",
        f"Countries: {top(countries)}",
        "Networks:",
        *(f"• {net}: {n} requests, {len(addresses[net])} addresses" for net, n in networks.most_common(8)),
    ]
    if len(networks) > 8:
        lines.append(f"• and {len(networks) - 8} more")
    if missing:
        lines.append(f"Files that don't exist: {missing} requests")
    return "\n".join(lines)


def send(text: str) -> None:
    conf = json.loads(TELEGRAM.read_text())
    body = json.dumps({"chat_id": conf["chat_id"], "text": text[:4000], "link_preview_options": {"is_disabled": True}})
    req = urllib.request.Request(f"https://api.telegram.org/bot{conf['token']}/sendMessage", body.encode(),
                                 {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as r:
        r.read(65536)


def flush_messages(state: dict) -> None:
    del state["pending"][:-MAX_PENDING]
    while state["pending"]:
        try:
            send(state["pending"][0])
        except Exception as e:  # the type only: a message could hold the bot token
            print(f"Telegram message not sent, will retry: {type(e).__name__} {getattr(e, 'code', '')}", file=sys.stderr)
            return
        state["pending"].pop(0)
        save_state(state)


def take_events(state: dict, now: float) -> list[dict]:
    rc, text = run_pct([*AS_WEB, "sh", "-c", TAKE], limit=MAX_BATCH + 1024)
    if rc != 0:
        sys.exit("could not read the access log in CT 125")
    if not text:
        return []
    batch = hashlib.sha256(text.encode()).hexdigest()
    events = []
    if batch != state["last_batch"]:  # the same batch again means the last run stopped before the delete below
        lines = text.splitlines()
        events = [e for line in lines if (e := parse_line(line, now))]
        if len(events) < len(lines):
            print(f"{len(lines) - len(events)} unreadable log lines dropped", file=sys.stderr)
        if not text.endswith("\n"):
            print("the log was longer than one batch; the rest is lost", file=sys.stderr)
        where = locate({e["ip"] for e in events}, STORE / "ip2asn.tsv.gz")
        for e in events:
            asn, e["cc"], name = where.get(e["ip"], (0, "", ""))
            inside = any(ipaddress.ip_address(e["ip"]) in net for net in TAILNET)
            e["net"] = f"AS{asn} {name}" if asn else "own tailnet" if inside else "unknown network"
        append_events(events, now)
        state["last_batch"] = batch
        save_state(state)
    if run_pct([*AS_WEB, *DROP])[0] != 0:
        sys.exit("could not delete the stored log in CT 125")
    return events


def pull(now: float) -> None:
    state = load_state(now)
    refresh_geo(STORE / "ip2asn.tsv.gz", state, now)
    events = take_events(state, now)
    if alerts := find_alerts(events, state, now):
        state["pending"].append("Podcast feed: " + "\n".join(alerts)
                                + "\nIf that isn't the listener, change the token (docs/podcast-feed.md).")
    local = dt.datetime.fromtimestamp(now)
    if local.weekday() == 6 and local.hour >= 18 and now - state["last_digest"] > DAY:
        state["last_digest"] = now
        state["pending"].append(digest(now))
    save_state(state)
    flush_messages(state)
    prune(now)
    write_prom(PROM_OUT, (
        "# HELP homelab_podcast_log_unsent Telegram messages about the podcast feed that could not be sent yet.\n"
        "# TYPE homelab_podcast_log_unsent gauge\n"
        f"homelab_podcast_log_unsent {len(state['pending'])}\n"
    ))


def main(argv: list[str]) -> int:
    if argv not in (["pull"], ["digest"]):
        print(__doc__, file=sys.stderr)
        return 2
    os.umask(0o077)
    STORE.mkdir(mode=0o700, exist_ok=True)
    if argv == ["digest"]:
        print(digest(time.time()))
        return 0
    with open(STORE / "lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        pull(time.time())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

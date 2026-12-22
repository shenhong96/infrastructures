"""Pure mapping and validation for Sonarr imports; only the owner-approved bot dispatches writes.

A torrent's own file list decides what may be imported, Sonarr's folder scan supplies quality and
language, and this module maps each file to episodes. A file it cannot map with certainty is
skipped with a reason, never guessed.
"""
import posixpath
import re
from pathlib import Path

HASH_RE = re.compile(r"[0-9a-fA-F]{40}")
LABEL_RE = re.compile(r"S(\d{1,4})E(\d{1,4})", re.I)
NO_NUMBER = "no episode number in the name"
RELEASE_TYPES = {"unknown", "singleEpisode", "multiEpisode", "seasonPack"}
VIDEO = re.compile(r"\.(mkv|mp4|m4v|avi|ts|m2ts|webm|mov|flv|rmvb|wmv|mpg|mpeg)$", re.I)
SAMPLE = re.compile(r"(?:^|[\s._\[(-])sample(?:$|[\s._\])-])", re.I)
SEASON_RANGE = re.compile(r"\bS\d{1,2}\s*[-+~]\s*S?\d{1,2}\b|\bSeasons?\s*\d{1,2}\s*[-+~&]\s*\d{1,2}|第\s*\S{1,3}\s*[-~至到]\s*\S{1,3}\s*季", re.I)

EXTRAS_DIR = re.compile(r"(?:extras?|specials?|featurettes?|trailers?|bonus|menus?|sps?|ovas?|oads?|ncop|nced|samples?)", re.I)
# One whole marker: "S01E05", "E05-07", "S01E01E02", "S01E01-S01E03". The groups are read again for numbers.
MARKER = re.compile(r"(?<![A-Za-z0-9])(?:S\d{1,2})?EP?\d{1,4}(?:\s?-?\s?(?:S\d{1,2})?EP?\d{1,4})*(?:-\d{1,4}(?![\dpi]))?(?![A-Za-z\d])", re.I)
SEASONS = re.compile(r"\bS(\d{1,2})(?=E|\b)|\bSeason\s*(\d{1,2})|第\s*(\d{1,2})\s*季", re.I)


class SonarrRefused(Exception):
    """Sonarr returned a definite HTTP 4xx; no command was queued."""


def parse_hashes(text):
    hashes = str(text).upper().split(",")
    if not all(HASH_RE.fullmatch(h) for h in hashes):
        raise ValueError("download_id must be 40-character torrent info hashes, comma-separated")
    if len(hashes) > 100:
        raise ValueError("at most 100 torrents per preview")
    return tuple(sorted(set(hashes)))


def check_path(path, series_root, download_root):
    """A source must sit inside the download root and outside the show's library folder."""
    def inside(p, root):
        return Path(p).is_relative_to(posixpath.normpath(root))
    if not all(isinstance(r, str) and r.startswith("/") and posixpath.normpath(r) != "/" for r in (series_root, download_root)):
        raise ValueError("configure a narrow manual_import_root in Sonarr's container namespace")
    if (not isinstance(path, str) or not path.startswith("/") or len(path) > 4096 or "\x00" in path
            or ".." in Path(path).parts):
        raise ValueError("unsafe file path")
    path = posixpath.normpath(path)
    if not inside(path, download_root) or path == posixpath.normpath(download_root) or inside(path, series_root):
        raise ValueError("a file is outside the download root or already in the library")
    return path


def label(e):
    return f"S{e['seasonNumber']:02}E{e['episodeNumber']:02}"


def natural(text):
    return [int(p) if p.isdecimal() else p.lower() for p in re.split(r"(\d+)", text)]


class Layout:
    """One series' episodes, looked up by label or absolute number."""
    def __init__(self, episodes, series_id):
        ok = [e for e in episodes if isinstance(e, dict) and e.get("seriesId") == series_id
              and all(type(e.get(k)) is int and e[k] >= 0 for k in ("id", "seasonNumber", "episodeNumber"))]
        self.all = sorted(ok, key=lambda e: (e["seasonNumber"], e["episodeNumber"]))
        self.regular = [e for e in self.all if e["seasonNumber"] > 0]
        self.label = {(e["seasonNumber"], e["episodeNumber"]): e for e in self.all}
        self.id = {e["id"]: e for e in self.all}
        self.last = {}
        for e in self.all:
            self.last[e["seasonNumber"]] = e["episodeNumber"]
        self.absolute = {}
        for e in self.regular:
            self.absolute.setdefault(e.get("absoluteEpisodeNumber"), []).append(e)

    def by_absolute(self, n):
        """Air order and TVDB's own absolute number must agree when both exist."""
        air = self.regular[n - 1] if 0 < n <= len(self.regular) else None
        tvdb = self.absolute.get(n, [])
        if len(tvdb) > 1 or (tvdb and air is not tvdb[0]) or (air and air.get("absoluteEpisodeNumber") not in (None, n)):
            return None
        return air


def _marker(stem):
    """(first, last, season or None, text after it) of the one episode marker, None if there is none, or a skip reason."""
    found = list(MARKER.finditer(stem))
    if not found:
        return None
    if len({m[0].lower() for m in found}) > 1:
        return "more than one episode marker in the name"
    m = found[0]
    nums = [int(n) for n in re.findall(r"(?:EP?|-)(\d{1,4})", m[0], re.I)]
    if nums != sorted(set(nums)) or ("-" not in m[0] and nums[-1] - nums[0] != len(nums) - 1):
        return "episode range in the name is unclear"
    rest = stem[m.end():]
    if re.match(r"\.\d(?!\d)", rest):
        return "half episode: needs a correction"
    if re.match(r"\s*-\s*\d{1,3}(?![\dA-Za-z])", rest):                # "S01E01 - 03": a range or a title?
        return "episode range in the name is unclear"
    seasons = {int(n) for n in re.findall(r"S(\d{1,2})E", m[0], re.I)}
    if len(seasons) > 1:
        return "more than one season in the name"
    return nums[0], nums[-1], min(seasons, default=None), rest


def read_name(rel, names):
    """File path inside the torrent -> (first, last, season, season_unclear), or a skip reason."""
    parts = rel.split("/")
    def tidy(t):
        t = re.sub(r"-{2,}", "-", t.replace("_", " "))
        t = re.sub(r"\b(S\d{1,2})[\s.]*-?[\s.]*(EP?\d)", r"\1\2", t, flags=re.I)   # "S01.E05", "S01 - E05"
        t = re.sub(r"\b(\d{1,2})x(\d{2,3})\b", r"S\1E\2", t)                        # "1x05"
        return re.sub(r"(\d)v\d\b", r"\1", t)                                       # "05v2"
    raw, folders = parts[-1].rsplit(".", 1)[0], parts[:-1]
    stem = tidy(raw).strip()
    if any(SAMPLE.search(p) for p in (raw, *folders)):
        return "sample"
    mark = _marker(stem)
    if isinstance(mark, str):
        return mark
    own = mark[2] if mark else None                 # the marker's season counts even right after CJK text
    special = own == 0
    if names.special.search(stem) and not special:
        return "special: needs a correction"
    if not special and any(EXTRAS_DIR.fullmatch(tidy(f).strip()) for f in folders):
        return "inside a specials/extras folder: needs a correction"
    if names.extra.search(mark[3] if own is not None else stem):
        return "looks like an extra (opening, ending, preview)"
    if len({int(next(filter(None, m))) for m in SEASONS.findall(stem)} | ({own} if mark and own is not None else set())) > 1:
        return "more than one season in the name"
    ep = mark[:2] if mark else names.episodes(stem)
    if ep is None and re.fullmatch(r"\d{1,4}", stem):
        ep = (int(stem), int(stem))
    if ep is None:
        return NO_NUMBER
    season = names.season(stem) if own is None else own
    for folder in reversed(folders) if season is None else ():
        folder = tidy(folder)
        if SEASON_RANGE.search(folder):
            return (*ep, None, True)
        if names.special.search(folder) or re.search(r"\bspecials?\b|\bextras?\b", folder, re.I):
            return "inside a specials/extras folder: needs a correction"
        season = names.season(folder)
        if season is not None:
            break
    return (*ep, season, False)


def resolve(first, last, season, unclear, layout):
    """Episode list, or a skip reason. Season 1 and unmarked numbers beyond the season are absolute."""
    nums = range(first, last + 1)
    if len(nums) > 200:
        return "episode range is implausible"
    if season is not None and all((season, n) in layout.label for n in nums):
        return [layout.label[season, n] for n in nums]
    if unclear:
        return "multi-season pack without a season on this file"
    if season == 0 or (season or 0) > 1 and first <= layout.last.get(season, first):
        return "that season/episode is not in Sonarr"
    eps = [layout.by_absolute(n) for n in nums]
    if None in eps:
        return "episode number is not in Sonarr, or its absolute number is ambiguous"
    if (season or 0) > 1 and any(e["seasonNumber"] != season for e in eps):
        return "season and episode number contradict each other"
    return eps


def _blocker(item):
    """Metadata Sonarr's command needs; a file without it cannot be imported even with a correction."""
    q = item.get("quality")
    if not isinstance(q, dict) or not isinstance(q.get("quality"), dict) or type(q["quality"].get("id")) is not int:
        return "Sonarr could not read its quality"
    if type(item.get("size")) is not int or item["size"] <= 0:
        return "Sonarr reports no file size"
    return None


def propose(files, scanned, episodes, series_id, names):
    """files: [(path, rel)] videos of the torrents; scanned: {path: Sonarr item}. -> entries, natural order."""
    layout, entries = Layout(episodes, series_id), []
    for path, rel in sorted(dict(files).items(), key=lambda f: natural(f[1])):
        item = scanned.get(path)
        e = {"path": path, "rel": rel, "ids": [], "num": None, "skip": None, "fixed": False, "doubt": None, "item": item}
        entries.append(e)
        if item is None or _blocker(item):
            e["item"], e["skip"] = None, _blocker(item) if item else "Sonarr does not list this file"
            continue
        read = read_name(rel, names)
        got = read if isinstance(read, str) else resolve(*read, layout)
        if not isinstance(read, str):
            e["num"] = read[:2]
        suggested = item.get("series") if isinstance(item.get("series"), dict) else {}
        other = suggested.get("id") is not None and suggested["id"] != series_id
        theirs = [] if other else [x.get("id") for x in item.get("episodes") or [] if isinstance(x, dict)]
        theirs = [layout.id[i] for i in theirs if i in layout.id]
        if other:
            got = e["doubt"] = f"Sonarr reads this as another show: {suggested.get('title')}"
        elif read == NO_NUMBER and theirs:
            got = theirs
        elif not isinstance(got, str) and theirs and {x["id"] for x in theirs} != {x["id"] for x in got}:
            got = e["doubt"] = f"name reads {'+'.join(map(label, got))}, Sonarr reads {'+'.join(map(label, theirs))}"
        if not isinstance(got, str) and any(x.get("hasFile") is not False for x in got):
            got = f"{'+'.join(map(label, got))} already has a file"
        if isinstance(got, str):
            e["skip"] = got
        else:
            e["ids"] = [x["id"] for x in got]
    return entries


def _indices(text, count):
    out = []
    for part in str(text).split(","):
        m = re.fullmatch(r"\s*(\d{1,6})(?:-(\d{1,6}))?\s*", part)
        a, b = (int(m[1]), int(m[2] or m[1])) if m else (1, 0)
        if not a <= b < count:
            raise ValueError(f"bad file selection {part!r}: use preview indices such as \"3\" or \"0-51\"")
        out += range(a, b + 1)
    return sorted(out)


def _episode(text, layout):
    m = LABEL_RE.fullmatch(text) if isinstance(text, str) else None
    e = layout.label.get((int(m[1]), int(m[2]))) if m else None
    if not e:
        raise ValueError(f"no such episode in Sonarr: {str(text)[:20]!r}")
    return e


def correct(entries, corrections, episodes, series_id):
    """Apply the agent's corrections, then drop every clash. Returns new entries; the owner sees the result."""
    layout, entries = Layout(episodes, series_id), [dict(e) for e in entries]
    if not isinstance(corrections, list):
        raise ValueError("corrections must be a list")
    for c in corrections:
        if not isinstance(c, dict) or len(c) != 2 or "files" not in c or not set(c) & {"start", "episodes", "skip"}:
            raise ValueError('each correction is {"files": "0-51", and one of "start": "S02E01", "episodes": ["S00E01"], "skip": true}')
        chosen = [entries[i] for i in _indices(c["files"], len(entries))]
        if any(e["fixed"] for e in chosen) or len({e["path"] for e in chosen}) != len(chosen):
            raise ValueError("a file appears in more than one correction")
        if "skip" in c:
            if c["skip"] is not True:
                raise ValueError("skip must be true")
            for e in chosen:
                e.update(ids=[], skip="skipped on request", fixed=True)
            continue
        if any(e["item"] is None for e in chosen):
            raise ValueError("a corrected file cannot be imported: " + next(e["skip"] for e in chosen if e["item"] is None))
        if "episodes" in c:
            if len(chosen) != 1 or not isinstance(c["episodes"], list) or not c["episodes"]:
                raise ValueError("episodes takes one file and a non-empty list; use start for a run of files")
            runs = [[_episode(x, layout) for x in c["episodes"]]]
        else:
            first = _episode(c["start"], layout)
            pool = layout.regular if first["seasonNumber"] else [e for e in layout.all if not e["seasonNumber"]]
            at, runs = pool.index(first), []
            for e in chosen:                                # a file named E01-E02 takes two episodes
                n = e["num"][1] - e["num"][0] + 1 if e["num"] else 1
                runs.append(pool[at:at + n])
                at += n
                if len(runs[-1]) != n:
                    raise ValueError("the correction runs past the last episode in Sonarr")
        for e, eps in zip(chosen, runs):
            taken = next((x for x in eps if x.get("hasFile") is not False), None)
            if taken:
                raise ValueError(f"{label(taken)} already has a file")
            if len({x["id"] for x in eps}) != len(eps):
                raise ValueError("an episode is listed twice")
            e.update(ids=[x["id"] for x in eps], skip=None, fixed=True)
    claims = {}
    for e in entries:
        for i in e["ids"]:
            claims.setdefault(i, []).append(e)
    for i, rivals in claims.items():
        fixed = [e for e in rivals if e["fixed"]]
        if len(fixed) > 1:
            raise ValueError(f"two corrections claim {label(layout.id[i])}")
        for e in rivals if len(rivals) > 1 else ():
            if not e["fixed"]:
                e.update(ids=[], skip=f"more than one file claims {label(layout.id[i])}")
    return entries


def _follows(a, b):
    """Two paths are the same but for the episode number (and a CRC tag), so one line may stand for both."""
    ta, tb = (re.split(r"(\d+)", re.sub(r"\[[0-9A-Fa-f]{8}\]", "", e["rel"])) for e in (a, b))
    pairs = set(zip(a["num"], b["num"]))
    return len(ta) == len(tb) and all(x == y or (i % 2 and (int(x), int(y)) in pairs) for i, (x, y) in enumerate(zip(ta, tb)))


def summarize(entries, episodes, series_id):
    """Review lines. Files share a line only when path, season and numbering all advance together."""
    layout, runs = Layout(episodes, series_id), []
    for e in sorted((e for e in entries if e["ids"]), key=lambda e: min(natural(label(layout.id[i])) for i in e["ids"])):
        eps = [layout.id[i] for i in e["ids"]]
        a = eps[0]
        straight = all((x["seasonNumber"], x["episodeNumber"]) == (a["seasonNumber"], a["episodeNumber"] + n) for n, x in enumerate(eps))
        plain = straight and e["num"] and e["num"][1] - e["num"][0] == len(eps) - 1
        key = (a["seasonNumber"], a["episodeNumber"] - e["num"][0], e["fixed"], e["doubt"]) if plain else None
        last = runs[-1] if runs else None
        if key and last and last["key"] == key and last["b"]["episodeNumber"] + 1 == a["episodeNumber"] and _follows(last["files"][-1], e):
            last["b"] = eps[-1]
            last["files"].append(e)
        else:
            runs.append({"key": key, "a": a, "b": eps[-1], "files": [e], "eps": eps, "straight": straight})
    lines = []
    for r in runs:
        files, span = r["files"], f"{label(r['a'])}–{label(r['b'])}"
        name = lambda e: e["path"] if e["fixed"] else posixpath.basename(e["rel"])
        note = " (Hermes' correction" + (f"; {files[0]['doubt']}" if files[0]["doubt"] else "") + ")" if files[0]["fixed"] else ""
        if len(files) == 1:
            to = span if r["straight"] and len(r["eps"]) > 1 else "+".join(map(label, r["eps"]))
            lines.append(f"{to} ← {name(files[0])}{note}")
        else:
            lines.append(f"{span} ← {len(files)} files numbered {files[0]['num'][0]}–{files[-1]['num'][1]}{note}: "
                         f"{name(files[0])} … {name(files[-1])}")
    return lines


def skipped(entries, names=10):
    """Skip lines grouped by reason, so nothing is dropped silently."""
    groups = {}
    for e in entries:
        if not e["ids"]:
            groups.setdefault(e["skip"], []).append(posixpath.basename(e["rel"]))
    return [f"Skipped {len(v)} — {why}: " + ", ".join(v[:names]) + (f" (+{len(v) - names} more)" if len(v) > names else "")
            for why, v in groups.items()]


def build(entries, series, episodes, download_root, hashes):
    """The immutable plan the owner approves. No downloadId is sent: Sonarr then never links the import
    to the torrent, so its Remove Completed setting cannot delete a pack that is still seeding."""
    layout, chosen = Layout(episodes, series["id"]), [e for e in entries if e["ids"]]
    if not chosen:
        raise ValueError("no file maps to a missing episode: " + "; ".join(skipped(entries, 3))[:600])
    commands = []
    for e in chosen:
        item, release = e["item"], e["item"].get("releaseType")
        languages = [x for x in item.get("languages") or [] if isinstance(x, dict) and type(x.get("id")) is int]
        commands.append({"path": check_path(e["path"], series["path"], download_root), "seriesId": series["id"],
                         "episodeIds": e["ids"], "quality": item["quality"],
                         "languages": languages or [{"id": 0, "name": "Unknown"}],
                         "releaseGroup": item.get("releaseGroup"), "indexerFlags": item.get("indexerFlags") or 0,
                         "releaseType": release if release in RELEASE_TYPES else "unknown"})
    return {"series_id": series["id"], "series": series["title"], "series_root": series["path"],
            "download_root": posixpath.normpath(download_root), "download_ids": list(hashes), "commands": commands,
            "sizes": [e["item"]["size"] for e in chosen],
            "labels": [[label(layout.id[i]) for i in e["ids"]] for e in chosen],
            "lines": summarize(entries, episodes, series["id"]) + skipped(entries)}


def verify(plan, sonarr_get, sizes_of, download_root):
    """Cheap recheck at request and again after the tap. Returns the only payload the bot may send."""
    series = sonarr_get("/series/" + str(plan["series_id"]))
    if (not isinstance(series, dict) or series.get("id") != plan["series_id"] or series.get("path") != plan["series_root"]
            or posixpath.normpath(download_root) != plan["download_root"]):
        raise ValueError("Sonarr's series folder or the download root changed; preview again")
    layout = Layout(sonarr_get("/episode?seriesId=" + str(plan["series_id"])) or [], plan["series_id"])
    for file, labels in zip(plan["commands"], plan["labels"], strict=True):
        eps = [layout.id.get(i) for i in file["episodeIds"]]
        if None in eps or [label(e) for e in eps] != labels:
            raise ValueError("Sonarr's episode numbering changed; preview again")
        if any(e.get("hasFile") is not False for e in eps):
            raise ValueError(f"{'+'.join(labels)} got a file since the preview; preview again")
        check_path(file["path"], plan["series_root"], download_root)
    sizes = sizes_of([f["path"] for f in plan["commands"]])
    if [sizes.get(f["path"]) for f in plan["commands"]] != plan["sizes"]:
        raise ValueError("a source file changed or disappeared; preview again")
    return {"name": "ManualImport", "importMode": "Copy", "files": plan["commands"]}


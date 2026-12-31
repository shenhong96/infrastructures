#!/usr/bin/env python3
"""Export CT 125 podcast feed health (feed published, node online, Funnel configured) for node-exporter.

Never writes the secret Funnel path token or hostname to disk.
"""
from __future__ import annotations

import json
import os
import re
import select
import stat
import subprocess
import sys
import time
from pathlib import Path

OUT = Path("/var/lib/node_exporter/textfile/podcast-feed.prom")
FEED_DIR = Path("/mnt/storage/podcast-feed")
FEED_RE = re.compile(r"b[0-9]{3}-[0-9a-f]{24}\.xml")
VMID = "125"
MAX_OUTPUT = 256 * 1024  # bytes of one command's output held in memory; the guest writes it


def run_pct(args: list[str], timeout: int = 15, limit: int = MAX_OUTPUT) -> tuple[int, str]:
    """Run a command in the guest. Its output is untrusted: past `limit` bytes the read stops and fails.

    Killing pct leaves the command running in the guest, so the inner timeout ends it there.
    """
    deadline = time.monotonic() + timeout
    try:
        proc = subprocess.Popen(
            ["pct", "exec", VMID, "--", "timeout", "-k", "2", "10", *args],
            bufsize=0,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except OSError:
        return 1, ""
    out = bytearray()
    with proc:
        try:
            while len(out) <= limit:
                left = deadline - time.monotonic()
                if left <= 0 or not select.select([proc.stdout], [], [], left)[0]:
                    break
                chunk = proc.stdout.read(65536)
                if not chunk:
                    proc.wait(max(0, deadline - time.monotonic()))
                    return proc.returncode, out.decode(errors="replace")
                out += chunk
        except subprocess.TimeoutExpired:
            pass
        finally:
            proc.kill()
    return 1, ""


def parse_object(raw_json: str) -> dict:
    try:
        data = json.loads(raw_json)
    except (ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def node_online(raw_json: str) -> bool:
    data = parse_object(raw_json)
    node = data.get("Self")
    return data.get("BackendState") == "Running" and isinstance(node, dict) and node.get("Online") is True


def public_size(path: Path) -> int:
    """Size of a regular file the unprivileged guest can read, else -1."""
    try:
        info = path.lstat()
    except OSError:
        return -1
    return info.st_size if stat.S_ISREG(info.st_mode) and info.st_mode & stat.S_IROTH else -1


def feed_published(feed_dir: Path) -> bool:
    # Without a readable index.html the web server lists every feed name.
    if public_size(feed_dir / "index.html") != 0:
        return False
    try:
        names = os.listdir(feed_dir)
    except OSError:
        return False
    return any(FEED_RE.fullmatch(name) and public_size(feed_dir / name) > 0 for name in names)


def funnel_serving(raw_json: str) -> bool:
    data = parse_object(raw_json)
    allowed = data.get("AllowFunnel")
    web = data.get("Web")
    if not isinstance(allowed, dict) or not isinstance(web, dict):
        return False
    return any(
        allowed.get(host) is True and isinstance(site, dict) and isinstance(site.get("Handlers"), dict) and site["Handlers"]
        for host, site in web.items()
    )


def check_up() -> int:
    if not feed_published(FEED_DIR):
        return 0
    rc, out = run_pct(["systemctl", "is-active", "tailscaled", "nginx"])
    if rc != 0 or out.split() != ["active", "active"]:
        return 0
    rc, out = run_pct(["tailscale", "status", "--json", "--peers=false"])
    if rc != 0 or not node_online(out):
        return 0
    rc, out = run_pct(["tailscale", "funnel", "status", "--json"])
    return int(rc == 0 and funnel_serving(out))


def write_prom(dest: Path, content: str) -> None:
    tmp = dest.with_suffix(".prom.tmp")
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
    try:
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, dest)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def main() -> int:
    write_prom(OUT, (
        "# HELP homelab_podcast_feed_up 1 when a book feed is published, nginx runs in CT 125, it is online on the tailnet and Funnel is configured.\n"
        "# TYPE homelab_podcast_feed_up gauge\n"
        f"homelab_podcast_feed_up {check_up()}\n"
    ))
    return 0


if __name__ == "__main__":
    sys.exit(main())

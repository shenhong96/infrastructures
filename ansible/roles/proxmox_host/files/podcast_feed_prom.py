#!/usr/bin/env python3
"""Export CT 125 podcast feed health (tailscaled active + Funnel serving) for node-exporter.

Never writes the secret Funnel path token or hostname to disk.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

OUT = Path("/var/lib/node_exporter/textfile/podcast-feed.prom")
VMID = "125"


def run_pct(args: list[str], timeout: int = 15) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            ["pct", "exec", VMID, "--", *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout
    except (OSError, subprocess.TimeoutExpired):
        return 1, ""


def funnel_serving(raw_json: str) -> bool:
    try:
        data = json.loads(raw_json or "{}")
    except json.JSONDecodeError:
        return False
    if not isinstance(data, dict):
        return False
    allowed = data.get("AllowFunnel")
    web = data.get("Web")
    if not isinstance(allowed, dict) or not any(v is True for v in allowed.values()):
        return False
    if not isinstance(web, dict):
        return False
    return any(
        isinstance(site, dict) and isinstance(site.get("Handlers"), dict) and len(site["Handlers"]) > 0
        for site in web.values()
    )


def check_up() -> int:
    rc, out = run_pct(["systemctl", "is-active", "tailscaled"])
    if rc != 0 or out.strip() != "active":
        return 0
    rc, out = run_pct(["tailscale", "funnel", "status", "--json"])
    if rc != 0:
        return 0
    return 1 if funnel_serving(out) else 0


def write_metric(dest: Path, value: int) -> None:
    content = (
        "# HELP homelab_podcast_feed_up 1 when CT 125 tailscaled is active and Funnel is serving.\n"
        "# TYPE homelab_podcast_feed_up gauge\n"
        f"homelab_podcast_feed_up {value}\n"
    )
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
    write_metric(OUT, check_up())
    return 0


if __name__ == "__main__":
    sys.exit(main())

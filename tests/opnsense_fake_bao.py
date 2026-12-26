"""A fake `bao kv get|put` that keeps each entry in a file of $FAKE_BAO_DIR."""
import json
import os
import sys
from pathlib import Path

SCRIPT = f"#!/bin/sh\nexec {sys.executable} {Path(__file__).resolve()} \"$@\"\n"


def install(folder):
    """The environment in which `bao` is this fake."""
    (folder / "bin").mkdir()
    (folder / "bin/bao").write_text(SCRIPT)
    (folder / "bin/bao").chmod(0o755)
    (folder / "kv").mkdir()
    return {"PATH": f"{folder}/bin:{os.environ['PATH']}", "FAKE_BAO_DIR": str(folder / "kv")}


def put(folder, area, text, version=1):
    (folder / "kv" / area).write_text(json.dumps({"state": text, "version": version}))


def get(folder, area):
    entry = json.loads((folder / "kv" / area).read_text())
    return entry["state"], entry["version"]


def main(argv):
    if os.environ.get("FAKE_BAO_DOWN"):
        sys.exit("Error making API request: connection refused")
    path = Path(os.environ["FAKE_BAO_DIR"]) / argv[-2 if argv[1] == "put" else -1].removeprefix("home/opnsense/")
    entry = json.loads(path.read_text()) if path.exists() else {"version": 0}
    if argv == ["kv", "get", "-mount=kv", "-format=json", f"home/opnsense/{path.name}"]:
        if not entry["version"]:
            sys.exit(f"No value found at kv/data/home/opnsense/{path.name}")
        print(json.dumps({"data": {"data": {"state": entry["state"]}, "metadata": {"version": entry["version"]}}}))
    elif argv == ["kv", "put", "-mount=kv", f"-cas={entry['version']}", f"home/opnsense/{path.name}", "state=-"]:
        path.write_text(json.dumps({"state": sys.stdin.read(), "version": entry["version"] + 1}))
    else:
        sys.exit(f"refused: {argv}")


if __name__ == "__main__":
    main(sys.argv[1:])

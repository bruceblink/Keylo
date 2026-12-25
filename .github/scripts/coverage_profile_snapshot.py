"""Read-only phase diagnostics for the CI LLVM coverage profiles.

The coverage report remains the authoritative parser and gate. This helper
records metadata, never modifies or filters any profile, and reads no payload
beyond the raw magic and version prefix.
"""

import argparse
import json
from pathlib import Path


def snapshot(directory):
    profiles = {}
    for path in sorted(directory.glob("*.profraw")):
        if path.is_symlink() or not path.is_file():
            continue
        try:
            with path.open("rb") as profile:
                header = profile.read(16)
            stat = path.stat()
        except FileNotFoundError:
            profiles[path.name] = {"vanished_during_snapshot": True}
            continue
        profiles[path.name] = {
            "bytes": stat.st_size,
            "mtime_ns": stat.st_mtime_ns,
            "header_hex": header.hex(),
        }
    return profiles


def record(directory, state_file, phase):
    previous = json.loads(state_file.read_text()) if state_file.exists() else {}
    current = snapshot(directory)
    print(json.dumps({"coverage_phase": phase, "profile_count": len(current)}))
    for name, metadata in current.items():
        if previous.get(name) != metadata:
            print(json.dumps({"profile": name, **metadata}))
    for name in sorted(previous.keys() - current.keys()):
        print(json.dumps({"profile": name, "removed": True}))
    state_file.write_text(json.dumps(current))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("state_file", type=Path)
    parser.add_argument("phase")
    args = parser.parse_args()
    record(args.directory, args.state_file, args.phase)

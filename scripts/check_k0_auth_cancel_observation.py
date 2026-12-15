"""Static lifecycle marker parsing and isolated cancellation patch checks."""
from pathlib import Path
import re

from check_k0_runtime_baseline import run

PATCH = Path(__file__).with_name("k0_auth_cancel_observation.patch")
PHASES = ("entered", "user_lookup_pending", "user_lookup_completed",
          "session_insert_pending", "session_insert_completed", "returned_success")


def validate_source(source, revision, base):
    if not re.fullmatch(r"[0-9a-f]{40}", base or ""):
        raise RuntimeError("need full frozen base SHA")
    if run(["git", "rev-list", "--parents", "-n", "1", revision], cwd=source).split() != [revision, base]:
        raise RuntimeError("auth lifecycle source must be a single isolated patch commit")
    diff = run(["git", "diff", "--binary", "--full-index", "--unified=0", "--no-color",
                "--no-ext-diff", "--no-renames", base, revision], cwd=source)
    if diff != PATCH.read_text().strip():
        raise RuntimeError("auth lifecycle source differs from tracked patch")


def read_markers(path, offset):
    with path.open("rb") as file:
        file.seek(offset)
        lines = file.read().decode("utf-8", errors="replace").splitlines()
    events = []
    for line in lines:
        if not line.startswith("K0_AUTH_LIFECYCLE "):
            continue
        match = re.fullmatch(r"K0_AUTH_LIFECYCLE (phase|drop)=([a-z_]+)", line)
        if not match or match[2] not in PHASES:
            raise RuntimeError("unrecognized lifecycle marker")
        events.append(f"{match[1]}:{match[2]}")
    return events


def verify_lifecycle(stage, before_release, after_release, control):
    # Read the full ordered window. A drop at a pending phase means the Rust
    # handler future's local guard was destroyed before the awaited call returned.
    pending = "user_lookup_pending" if stage == "before_user_lookup" else "session_insert_pending"
    prefix = [f"phase:{p}" for p in PHASES[:PHASES.index(pending)+1]]
    if before_release not in (prefix, prefix + [f"drop:{pending}"]):
        raise RuntimeError("unexpected lifecycle markers while controlled lock held")
    if after_release[:len(before_release)] != before_release:
        raise RuntimeError("lifecycle log history changed")
    if after_release != prefix + [f"drop:{pending}"]:
        raise RuntimeError("expected pending handler guard to be dropped in bounded observation")
    expected = [f"phase:{p}" for p in PHASES] + ["drop:returned_success"]
    if control != expected:
        raise RuntimeError("normal login control did not complete all handler phases")
    return {"pending_phase":pending, "drop_before_lock_release":before_release[-1].startswith("drop:"),
            "markers_before_lock_release":before_release, "markers_after_lock_release":after_release,
            "positive_control_markers":control}

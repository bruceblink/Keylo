#!/usr/bin/env python3
"""Validate a same-commit Fly candidate and its GitHub Actions provenance."""
import argparse
import json
import re
from pathlib import Path


def require(condition, message):
    if not condition:
        raise ValueError(message)


def positive_id(value):
    require(isinstance(value, str) and re.fullmatch(r"[1-9][0-9]*", value), "Invalid run ID")
    return int(value)


def validate_run(run, current, artifacts, sha, run_id):
    requested = positive_id(run_id)
    require(run["id"] == requested and run["workflow_id"] == current["workflow_id"], "Wrong workflow run")
    require(run["event"] == "workflow_dispatch" and run["head_branch"] == "main"
            and run["head_sha"] == sha and run["status"] == "completed"
            and run["conclusion"] == "success", "Candidate run is not a successful main dispatch for this commit")
    attempt = run["run_attempt"]
    require(type(attempt) is int and attempt > 0, "Invalid run attempt")
    name = f"keylo-candidate-{requested}-{attempt}"
    matches = [artifact for artifact in artifacts if artifact["name"] == name]
    require(len(matches) == 1, "Missing or duplicate candidate artifact")
    artifact = matches[0]
    require(not artifact["expired"] and artifact["workflow_run"]["id"] == requested
            and artifact["workflow_run"]["head_sha"] == sha, "Candidate artifact provenance mismatch")
    return attempt


def validate_candidate(candidate, sha, version, repository, run_id, attempt):
    require(re.fullmatch(r"[a-f0-9]{40}", sha), "Invalid commit SHA")
    require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?", version), "Invalid version")
    repository = repository.lower()
    require(re.fullmatch(r"[a-z0-9_.-]+/[a-z0-9_.-]+", repository), "Invalid repository")
    run_id = positive_id(run_id)
    attempt = positive_id(attempt)
    require(set(candidate) == {"sha", "version", "image", "candidate_tag", "index_digest",
                               "amd64_digest", "run_id", "run_attempt"}, "Unexpected candidate fields")
    require(type(candidate["run_id"]) is int and type(candidate["run_attempt"]) is int,
            "Invalid candidate run identifiers")
    require(candidate["sha"] == sha and candidate["version"] == version
            and candidate["image"] == f"ghcr.io/{repository}"
            and candidate["run_id"] == run_id and candidate["run_attempt"] == attempt
            and candidate["candidate_tag"] == f"candidate-{sha}-{run_id}-{attempt}", "Candidate identity mismatch")
    for field in ("index_digest", "amd64_digest"):
        require(isinstance(candidate[field], str) and re.fullmatch(r"sha256:[a-f0-9]{64}", candidate[field]),
                "Invalid candidate digest")
    return candidate


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("verify-run")
    for name in ("run", "current", "artifacts", "sha", "run-id"):
        run.add_argument("--" + name, required=True)
    for command in ("create", "validate"):
        sub = commands.add_parser(command)
        for name in ("file", "sha", "version", "repository", "run-id", "run-attempt"):
            sub.add_argument("--" + name, required=True)
        if command == "create":
            sub.add_argument("--index-digest", required=True)
            sub.add_argument("--amd64-digest", required=True)
    args = parser.parse_args()
    if args.command == "verify-run":
        print(validate_run(read_json(args.run), read_json(args.current), read_json(args.artifacts), args.sha, args.run_id))
        return
    if args.command == "create":
        candidate = {"sha": args.sha, "version": args.version, "image": "ghcr.io/" + args.repository.lower(),
                     "candidate_tag": f"candidate-{args.sha}-{args.run_id}-{args.run_attempt}",
                     "index_digest": args.index_digest, "amd64_digest": args.amd64_digest,
                     "run_id": int(args.run_id), "run_attempt": int(args.run_attempt)}
    else:
        candidate = read_json(args.file)
    validate_candidate(candidate, args.sha, args.version, args.repository, args.run_id, args.run_attempt)
    if args.command == "create":
        Path(args.file).write_text(json.dumps(candidate, indent=2) + "\n", encoding="utf-8")
    else:
        for key in ("image", "candidate_tag", "index_digest", "amd64_digest"):
            print(f"{key}={candidate[key]}")


if __name__ == "__main__":
    main()

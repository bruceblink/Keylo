#!/usr/bin/env python3
"""Verify the deployed Keylo image, Fly addresses and Cloudflare HTTP responses."""

import argparse
import ipaddress
import json
import re
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

APP = "keylo"
ORIGIN = "https://keylo.likanug.top"
USER_AGENT = "Keylo deployment verification/3.0.1 (+https://github.com/bruceblink/Keylo)"
DIGEST = re.compile(r"sha256:[a-f0-9]{64}")


def fly_json(*arguments):
    """Read Fly output without exposing machine configuration or credentials."""
    result = subprocess.run(
        ["flyctl", *arguments, "--app", APP, "--json"],
        capture_output=True, text=True, check=False, timeout=30,
    )
    if result.returncode != 0:
        raise ValueError("Fly query failed")
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise ValueError("Fly query returned invalid JSON") from error


def verify_addresses(addresses):
    parsed = [ipaddress.ip_address(item["Address"]) for item in addresses]
    if any(address.version == 4 for address in parsed):
        raise ValueError("Fly app has a public IPv4 address")
    if not any(address.version == 6 and address.is_global for address in parsed):
        raise ValueError("Fly app has no public IPv6 address")


def verify_machine(machines, index_digest, platform_digest):
    if len(machines) != 1 or machines[0].get("state") != "started":
        raise ValueError("Expected one started Fly machine")
    machine = machines[0]
    digest = machine.get("image_ref", {}).get("digest")
    if digest not in {index_digest, platform_digest}:
        raise ValueError("Fly machine image does not match the accepted candidate")
    checks = machine.get("checks", [])
    if not checks or any(check.get("status") != "passing" for check in checks):
        raise ValueError("Fly machine health checks are not passing")
    return machine["id"]


def get_public_json(path):
    request = urllib.request.Request(
        ORIGIN + path, headers={"User-Agent": USER_AGENT, "Cache-Control": "no-cache"},
    )
    try:
        response = urllib.request.urlopen(request, timeout=12)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        if not response.headers.get("cf-ray"):
            raise ValueError("Response did not pass through Cloudflare")
        body = response.read(65537)
        if len(body) > 65536:
            raise ValueError("Public response exceeds the size limit")
        try:
            return response.status, json.loads(body)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ValueError("Public response is not JSON") from error


def verify_responses(health, readiness, bootstrap):
    health_status, health_body = health
    if health_status != 200 or health_body.get("status") != "ok" or health_body.get("service") != APP:
        raise ValueError("Public liveness check failed")
    ready_status, ready_body = readiness
    bootstrap_status, bootstrap_body = bootstrap
    if bootstrap_status != 200 or bootstrap_body.get("mode") != "saas-platform":
        raise ValueError("Public bootstrap check failed")
    if not all(bootstrap_body.get(key) is True for key in ("mfa_setup_available", "mfa_setup_required")):
        raise ValueError("Administrator MFA setup is not available and required")
    if bootstrap_body.get("public_url") != ORIGIN:
        raise ValueError("Bootstrap public URL does not match the deployment")
    checks = ready_body.get("checks", {})
    if ready_body.get("service") != APP or checks.get("database") != "ok":
        raise ValueError("Public readiness did not confirm PostgreSQL")
    setup = checks.get("setup", {})
    if (ready_status == 503 and ready_body.get("error_code") == "setup_incomplete"
            and setup.get("completed") is False and bootstrap_body.get("installation") == "setup_required"):
        return "pending"
    if (ready_status == 200 and ready_body.get("status") == "ok"
            and setup.get("completed") is True and bootstrap_body.get("installation") == "ready"):
        return "completed"
    raise ValueError("Public readiness and installation states disagree")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--digest", required=True)
    parser.add_argument("--platform-digest", required=True)
    parser.add_argument("--candidate-tag", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-f0-9]{40}", args.sha):
        parser.error("Invalid source commit")
    if not all(DIGEST.fullmatch(value) for value in (args.digest, args.platform_digest)):
        parser.error("Invalid image digest")
    if not re.fullmatch(rf"candidate-{args.sha}-[0-9]+-[0-9]+", args.candidate_tag):
        parser.error("Invalid candidate tag")

    for attempt in range(18):
        try:
            verify_addresses(fly_json("ips", "list"))
            machine_id = verify_machine(
                fly_json("machine", "list"), args.digest, args.platform_digest,
            )
            setup = verify_responses(
                get_public_json("/healthz"), get_public_json("/readyz"),
                get_public_json("/api/v1/bootstrap"),
            )
            evidence = {
                "sha": args.sha, "digest": args.digest, "candidate_tag": args.candidate_tag,
                "fly_machine_id": machine_id, "platform_digest": args.platform_digest, "setup": setup,
            }
            args.output.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
            print(f"Fly machine {machine_id} and Cloudflare responses verified; installation {setup}.")
            return
        except (ValueError, KeyError, TypeError, OSError, subprocess.TimeoutExpired) as error:
            if attempt == 17:
                raise SystemExit(f"Deployment verification failed: {error}") from error
            print(f"Deployment verification attempt {attempt + 1} failed: {error}", flush=True)
            time.sleep(10)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Run bounded preflight checks against a digest-pinned Keylo candidate.

The preflight uses an isolated Compose project. It first verifies the remote
image index, runs the existing disposable production Compose matrix, and then
starts the same candidate in a resource-limited standalone container for the
loopback latency and public safety probe. It never changes a deployment or
contacts a non-loopback HTTP endpoint.
"""

from __future__ import annotations

import argparse
import json
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Sequence


ROOT = Path(__file__).resolve().parents[1]
RUNTIME_PROBE = ROOT / "scripts" / "check_runtime_candidate.py"
PRODUCTION_MATRIX = ROOT / "scripts" / "check_production_compose.py"
PROJECT_PYTHON = ROOT / ".venv" / "bin" / "python"
IMAGE_PATTERN = re.compile(r"^[a-z0-9][a-z0-9./_-]*@sha256:[0-9a-f]{64}$")
DEFAULT_STARTUP_TIMEOUT = 90
DEFAULT_PRODUCTION_TIMEOUT = 900
DEFAULT_REQUESTS = 20
DEFAULT_REQUEST_TIMEOUT = 2.0
DEFAULT_P95_LIMIT = 1_000.0
DEFAULT_MAX_LIMIT = 2_000.0
RESOURCE_LIMITS = {"cpus": "1.0", "memory": "512m"}


class PreflightError(RuntimeError):
    """A stable, non-sensitive preflight failure."""


def validate_image_ref(image: str) -> str:
    """Require a lower-case registry reference pinned to a SHA-256 digest."""

    if not IMAGE_PATTERN.fullmatch(image):
        raise ValueError("image must be a lower-case digest-pinned reference")
    return image


def _run_command(
    command: Sequence[str],
    *,
    timeout: float,
    label: str,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a command while keeping command output out of diagnostics."""

    try:
        result = subprocess.run(
            list(command),
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as error:
        raise PreflightError(f"{label} command is unavailable") from error
    except subprocess.TimeoutExpired as error:
        raise PreflightError(f"{label} exceeded its {int(timeout)} second timeout") from error
    if result.returncode != 0:
        raise PreflightError(f"{label} failed with exit code {result.returncode}")
    return result


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


def _compose_file(image: str, port: int) -> str:
    """Render an isolated standalone service with fixed resource limits."""

    mfa_key = secrets.token_urlsafe(32)
    database_password = secrets.token_hex(32)
    return f"""services:
  postgres:
    image: postgres:17-alpine
    restart: unless-stopped
    environment:
      POSTGRES_USER: keylo
      POSTGRES_PASSWORD: {database_password}
      POSTGRES_DB: keylo
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U keylo -d keylo"]
      interval: 2s
      timeout: 3s
      retries: 30
  keylo:
    image: {image}
    platform: linux/amd64
    restart: unless-stopped
    mem_limit: {RESOURCE_LIMITS['memory']}
    cpus: {RESOURCE_LIMITS['cpus']}
    environment:
      SERVER_ADDR: 0.0.0.0
      SERVER_PORT: "2345"
      ENVIRONMENT: development
      ALLOW_INSECURE_INTERNAL_HTTP: "true"
      DATABASE_URL: postgres://keylo:{database_password}@postgres:5432/keylo
      RUN_DATABASE_MIGRATIONS: "true"
      OIDC_PUBLIC_ISSUER: http://127.0.0.1:{port}
      MFA_SECRET_KEY: "{mfa_key}"
      ENABLE_SETUP_WIZARD: "false"
      LOG_TO_FILE: "false"
      RUST_LOG: keylo=info
    depends_on:
      postgres:
        condition: service_healthy
    ports:
      - "127.0.0.1:{port}:2345"
    healthcheck:
      test: ["CMD", "/app/keylo", "healthcheck"]
      interval: 2s
      timeout: 3s
      retries: 15
      start_period: 2s
"""


def inspect_image(image: str, timeout: float = 60.0) -> dict[str, Any]:
    """Verify the candidate index has one amd64 image and an attestation."""

    validate_image_ref(image)
    raw = _run_command(
        ["docker", "buildx", "imagetools", "inspect", "--raw", image],
        timeout=timeout,
        label="candidate image inspection",
    ).stdout
    try:
        document = json.loads(raw)
    except json.JSONDecodeError as error:
        raise PreflightError("candidate image inspection returned invalid JSON") from error
    manifests = document.get("manifests")
    if not isinstance(manifests, list):
        raise PreflightError("candidate image is not an OCI index")
    platform_manifests = [
        manifest
        for manifest in manifests
        if isinstance(manifest, dict)
        and manifest.get("platform") == {"architecture": "amd64", "os": "linux"}
    ]
    if len(platform_manifests) != 1:
        raise PreflightError("candidate image must contain one linux/amd64 manifest")
    attestations = [
        manifest
        for manifest in manifests
        if isinstance(manifest, dict)
        and isinstance(manifest.get("annotations"), dict)
        and manifest["annotations"].get("vnd.docker.reference.type")
        == "attestation-manifest"
    ]
    if not attestations:
        raise PreflightError("candidate image is missing an attestation manifest")
    return {"platform": "linux/amd64", "attestation": "present"}


def _compose_command(project: str, directory: Path) -> list[str]:
    return [
        "docker",
        "compose",
        "--project-name",
        project,
        "--project-directory",
        str(directory),
        "-f",
        str(directory / "compose.yml"),
    ]


def _python_executable() -> str:
    """Use the repository environment when it supplies Compose dependencies."""

    return str(PROJECT_PYTHON) if PROJECT_PYTHON.is_file() else sys.executable


def _run_runtime_probe(
    base_url: str,
    requests: int,
    request_timeout: float,
    p95_limit: float,
    max_limit: float,
) -> dict[str, Any]:
    result = _run_command(
        [
            _python_executable(),
            str(RUNTIME_PROBE),
            base_url,
            "--requests",
            str(requests),
            "--timeout",
            str(request_timeout),
            "--p95-ms",
            str(p95_limit),
            "--max-ms",
            str(max_limit),
        ],
        timeout=max(30.0, requests * request_timeout + 30.0),
        label="candidate loopback probe",
    )
    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise PreflightError("candidate loopback probe returned invalid JSON") from error
    if not isinstance(report, dict) or report.get("result") != "passed":
        raise PreflightError("candidate loopback probe did not pass")
    return report


def run_preflight(
    image: str,
    *,
    startup_timeout: int = DEFAULT_STARTUP_TIMEOUT,
    production_timeout: int = DEFAULT_PRODUCTION_TIMEOUT,
    requests: int = DEFAULT_REQUESTS,
    request_timeout: float = DEFAULT_REQUEST_TIMEOUT,
    p95_limit: float = DEFAULT_P95_LIMIT,
    max_limit: float = DEFAULT_MAX_LIMIT,
) -> dict[str, Any]:
    """Run image, production Compose and standalone loopback checks."""

    validate_image_ref(image)
    if startup_timeout <= 0 or production_timeout <= 0:
        raise ValueError("timeouts must be positive")
    if not 10 <= requests <= 100:
        raise ValueError("requests must be between 10 and 100")
    if not 0 < request_timeout <= 10:
        raise ValueError("request timeout must be greater than zero and at most 10 seconds")
    if not 0 < p95_limit <= max_limit:
        raise ValueError("latency budgets must be positive and ordered")

    started = time.perf_counter()
    image_report = inspect_image(image)
    _run_command(
        [_python_executable(), str(PRODUCTION_MATRIX), "--image", image],
        timeout=production_timeout,
        label="production Compose matrix",
    )

    port = _free_loopback_port()
    project = "keylo-preflight-" + secrets.token_hex(6)
    with tempfile.TemporaryDirectory(prefix=project + "-") as temporary:
        directory = Path(temporary)
        (directory / "compose.yml").write_text(_compose_file(image, port), encoding="utf-8")
        compose = _compose_command(project, directory)
        try:
            _run_command(
                compose + ["up", "-d", "--wait", "--wait-timeout", str(startup_timeout)],
                timeout=startup_timeout + 30,
                label="standalone candidate startup",
                cwd=directory,
            )
            runtime = _run_runtime_probe(
                f"http://127.0.0.1:{port}", requests, request_timeout, p95_limit, max_limit
            )
        finally:
            _run_command(
                compose + ["down", "-v", "--remove-orphans"],
                timeout=60,
                label="standalone candidate cleanup",
                cwd=directory,
            )

    elapsed = time.perf_counter() - started
    return {
        "result": "passed",
        "scope": "isolated-candidate-preflight",
        "image": image,
        "image_checks": image_report,
        "production_compose_matrix": "passed",
        "standalone_runtime": runtime,
        "resource_limits": RESOURCE_LIMITS,
        "startup_timeout_seconds": startup_timeout,
        "elapsed_seconds": round(elapsed, 3),
        "boundary": (
            "isolated development PostgreSQL; local candidate evidence only, "
            "not a production SLA or deployment acceptance"
        ),
    }


def _write_report(path: str | None, report: dict[str, Any]) -> None:
    if path is None:
        return
    try:
        with open(path, "x", encoding="utf-8") as output:
            json.dump(report, output, ensure_ascii=False, indent=2)
            output.write("\n")
    except OSError as error:
        raise PreflightError(f"cannot write preflight report: {type(error).__name__}") from error


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="digest-pinned GHCR candidate image")
    parser.add_argument("--startup-timeout", type=int, default=DEFAULT_STARTUP_TIMEOUT)
    parser.add_argument("--production-timeout", type=int, default=DEFAULT_PRODUCTION_TIMEOUT)
    parser.add_argument("--requests", type=int, default=DEFAULT_REQUESTS)
    parser.add_argument("--request-timeout", type=float, default=DEFAULT_REQUEST_TIMEOUT)
    parser.add_argument("--p95-ms", type=float, default=DEFAULT_P95_LIMIT)
    parser.add_argument("--max-ms", type=float, default=DEFAULT_MAX_LIMIT)
    parser.add_argument("--json", dest="report_path")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        report = run_preflight(
            args.image,
            startup_timeout=args.startup_timeout,
            production_timeout=args.production_timeout,
            requests=args.requests,
            request_timeout=args.request_timeout,
            p95_limit=args.p95_ms,
            max_limit=args.max_ms,
        )
        _write_report(args.report_path, report)
    except (PreflightError, ValueError) as error:
        print(f"candidate preflight failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

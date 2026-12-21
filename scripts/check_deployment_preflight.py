#!/usr/bin/env python3
"""Validate digest-pinned deployment inputs without changing a deployment."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Sequence


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_COMPOSE = ROOT / "docker-compose.yml"
DEFAULT_DEPLOYMENT = ROOT / "docs" / "operations" / "DEPLOYMENT.md"
DEFAULT_RELEASE_POLICY = ROOT / "docs" / "operations" / "RELEASE_POLICY.md"
IMAGE_PATTERN = re.compile(r"^ghcr\.io/bruceblink/keylo@sha256:[0-9a-f]{64}$")
TAG_PATTERN = re.compile(r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$")
OVERLAY_IMAGE = "${KEYLO_IMAGE:?Set an approved image digest}"
STALE_MARKERS = (
    "尚未创建 Tag 或 GitHub Release",
    "当前计划的 v3.0.0-rc.2 仍未发布",
    "尚未创建 Tag、GitHub Release、GHCR candidate",
)


class PreflightError(RuntimeError):
    """A stable, non-sensitive deployment preflight failure."""


def validate_tag(tag: str) -> str:
    if not TAG_PATTERN.fullmatch(tag):
        raise ValueError("tag is not a valid release tag")
    return tag


def validate_image(image: str) -> str:
    if not IMAGE_PATTERN.fullmatch(image):
        raise ValueError("image must be a lower-case digest-pinned GHCR reference")
    return image


def _read_text(path: Path, label: str) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError as error:
        raise PreflightError(f"{label} is unavailable") from error


def _require_text(text: str, marker: str, label: str) -> None:
    if marker not in text:
        raise PreflightError(f"{label} is missing required deployment contract")


def validate_compose_contract(compose_text: str) -> dict[str, str]:
    """Check the runtime/migration role split and required secret boundaries."""

    for marker in (
        "  keylo:",
        "  keylo-migrate:",
        'RUN_DATABASE_MIGRATIONS: "false"',
        'RUN_DATABASE_MIGRATIONS: "true"',
        "DATABASE_RUNTIME_ROLE: ${DATABASE_RUNTIME_ROLE:-keylo_runtime}",
        "/run/secrets/.database_runtime_password.enc",
        "/run/secrets/.database_password.enc",
        "condition: service_completed_successfully",
        "condition: service_healthy",
        'test: ["CMD", "/app/keylo", "healthcheck"]',
    ):
        _require_text(compose_text, marker, "production Compose")
    return {"runtime_role": "keylo_runtime", "migration_role": "keylo_migrator"}


def validate_release_overlay(overlay_text: str) -> None:
    """Require the release overlay to remove local builds and use one digest input."""

    if overlay_text.count("build: !reset null") != 2:
        raise PreflightError("release overlay must disable builds for both services")
    if overlay_text.count(OVERLAY_IMAGE) != 2:
        raise PreflightError("release overlay must pin both services to KEYLO_IMAGE")
    if "keylo-local:dev" in overlay_text or ":latest" in overlay_text:
        raise PreflightError("release overlay must not use a local or floating image")


def render_release_overlay() -> str:
    return f"""services:
  keylo:
    build: !reset null
    image: {OVERLAY_IMAGE}
  keylo-migrate:
    build: !reset null
    image: {OVERLAY_IMAGE}
"""


def validate_documentation(
    deployment: str,
    release_policy: str,
    tag: str,
    image: str,
) -> None:
    digest = image.rsplit("@", 1)[1]
    for marker in (tag, digest, "生产部署未执行", "keylo_runtime", "keylo_migrator", "备份", "恢复"):
        _require_text(deployment, marker, "deployment guide")
    for marker in ("生产部署另按", "镜像 digest", "GitHub Release", "Cosign"):
        _require_text(release_policy, marker, "release policy")
    for marker in STALE_MARKERS:
        if marker in deployment:
            raise PreflightError("deployment guide contains a stale release status")


def _run_command(command: Sequence[str], timeout: float) -> None:
    try:
        result = subprocess.run(
            list(command),
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as error:
        raise PreflightError("docker compose command is unavailable") from error
    except subprocess.TimeoutExpired as error:
        raise PreflightError("docker compose config exceeded its timeout") from error
    if result.returncode != 0:
        raise PreflightError("docker compose config rejected the deployment overlay")


def validate_compose_config(
    compose_path: Path,
    image: str,
    timeout: float = 30.0,
) -> None:
    """Render Compose config with safe placeholder values; do not start services."""

    with tempfile.TemporaryDirectory(prefix="keylo-deployment-preflight-") as directory:
        temporary = Path(directory)
        overlay = temporary / "compose.release.yml"
        env_file = temporary / ".env"
        overlay.write_text(render_release_overlay(), encoding="utf-8")
        env_file.write_text(
            "\n".join(
                (
                    f"KEYLO_IMAGE={image}",
                    "OIDC_PUBLIC_ISSUER=https://identity.example.test",
                    "MFA_SECRET_KEY=deployment-preflight-placeholder",
                    "ADMIN_CLIENT_ID=cli-admin-root",
                    "ENVIRONMENT=production",
                )
            )
            + "\n",
            encoding="utf-8",
        )
        _run_command(
            [
                "docker",
                "compose",
                "--project-directory",
                str(ROOT),
                "--env-file",
                str(env_file),
                "-f",
                str(compose_path),
                "-f",
                str(overlay),
                "config",
                "--quiet",
            ],
            timeout,
        )


def _write_report(path: str | None, report: dict[str, Any]) -> None:
    if path is None:
        return
    try:
        with open(path, "x", encoding="utf-8") as output:
            json.dump(report, output, ensure_ascii=False, indent=2)
            output.write("\n")
    except OSError as error:
        raise PreflightError(f"cannot write deployment preflight report: {type(error).__name__}") from error


def run_preflight(
    tag: str,
    image: str,
    *,
    compose_path: Path = DEFAULT_COMPOSE,
    deployment_path: Path = DEFAULT_DEPLOYMENT,
    release_policy_path: Path = DEFAULT_RELEASE_POLICY,
    compose_timeout: float = 30.0,
) -> dict[str, Any]:
    validate_tag(tag)
    validate_image(image)
    if compose_timeout <= 0:
        raise ValueError("compose timeout must be positive")
    compose_text = _read_text(compose_path, "production Compose")
    deployment = _read_text(deployment_path, "deployment guide")
    release_policy = _read_text(release_policy_path, "release policy")
    roles = validate_compose_contract(compose_text)
    validate_release_overlay(render_release_overlay())
    validate_documentation(deployment, release_policy, tag, image)
    validate_compose_config(compose_path, image, compose_timeout)
    return {
        "result": "passed",
        "scope": "non-destructive-deployment-preflight",
        "tag": tag,
        "image": image,
        "roles": roles,
        "compose_config": "passed",
        "production_deployment": "not-executed",
        "data_migration": "not-executed",
        "rollback_window": "requires-independent-authorization",
        "boundary": "configuration and release-input checks only; no production connection or deployment",
    }


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--image", required=True)
    parser.add_argument("--compose", type=Path, default=DEFAULT_COMPOSE)
    parser.add_argument("--deployment", type=Path, default=DEFAULT_DEPLOYMENT)
    parser.add_argument("--release-policy", type=Path, default=DEFAULT_RELEASE_POLICY)
    parser.add_argument("--compose-timeout", type=float, default=30.0)
    parser.add_argument("--json", dest="report_path")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        report = run_preflight(
            args.tag,
            args.image,
            compose_path=args.compose,
            deployment_path=args.deployment,
            release_policy_path=args.release_policy,
            compose_timeout=args.compose_timeout,
        )
        _write_report(args.report_path, report)
    except (PreflightError, ValueError) as error:
        print(f"deployment preflight failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

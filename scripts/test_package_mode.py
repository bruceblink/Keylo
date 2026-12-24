#!/usr/bin/env python3
"""Offline tests for image rootfs package mode verification."""

from __future__ import annotations

import io
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import verify_package_mode as package_mode
from verify_package_mode import verify_package_mode


ROOT = Path(__file__).resolve().parents[1]


class PackageModeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.rootfs = Path(self.temporary.name) / "rootfs.tar"

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _write_rootfs(self, frontend: bool) -> None:
        files = {
            "app/keylo": (b"ELF", 0o755),
            "etc/ssl/certs/ca-certificates.crt": (b"certificates", 0o644),
            "etc/localtime": (b"timezone", 0o644),
        }
        if frontend:
            files.update(
                {
                    "app/web/dist/index.html": (
                        b'<script type="module" src="/setup/assets/index-AbCdEf12.js"></script>'
                        b'<link rel="stylesheet" href="/setup/assets/index-1234abcd.css">',
                        0o644,
                    ),
                    "app/web/dist/assets/index-AbCdEf12.js": (b"export {}", 0o644),
                    "app/web/dist/assets/index-1234abcd.css": (b"body{}", 0o644),
                }
            )
        with tarfile.open(self.rootfs, "w") as archive:
            for name, (data, mode) in files.items():
                member = tarfile.TarInfo(name)
                member.mode = mode
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))

    def test_backend_accepts_minimal_runtime_without_frontend(self) -> None:
        self._write_rootfs(frontend=False)
        verify_package_mode(self.rootfs, "backend")

    def test_backend_rejects_frontend_files(self) -> None:
        self._write_rootfs(frontend=True)
        with self.assertRaisesRegex(ValueError, "backend package contains frontend"):
            verify_package_mode(self.rootfs, "backend")

    def test_bundled_requires_index_and_hashed_assets(self) -> None:
        self._write_rootfs(frontend=True)
        verify_package_mode(self.rootfs, "bundled")

    def test_bundled_rejects_backend_only_rootfs(self) -> None:
        self._write_rootfs(frontend=False)
        with self.assertRaisesRegex(ValueError, "missing app/web/dist/index.html"):
            verify_package_mode(self.rootfs, "bundled")

    def test_compose_uses_one_mode_for_service_and_migration_images(self) -> None:
        compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        target = "      target: ${KEYLO_PACKAGE_MODE:-backend}"
        for service in ("keylo", "keylo-migrate"):
            block = (
                f"  {service}:\n    build:\n      context: .\n"
                f"      dockerfile: Dockerfile\n{target}"
            )
            with self.subTest(service=service):
                self.assertIn(block, compose)
        environment = (ROOT / ".env.example").read_text(encoding="utf-8")
        self.assertIn("KEYLO_PACKAGE_MODE=backend", environment)

    def test_image_verifier_fails_when_its_container_cannot_be_removed(self) -> None:
        self._write_rootfs(frontend=False)

        def fake_docker(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            if args[1] == "create":
                return subprocess.CompletedProcess(args, 0, stdout="owned-id\n", stderr="")
            if args[1] == "inspect":
                return subprocess.CompletedProcess(args, 0, stdout="created\n", stderr="")
            if args[1] == "export":
                Path(args[3]).write_bytes(self.rootfs.read_bytes())
                return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
            if args[1] == "rm":
                if kwargs.get("check") is True:
                    raise subprocess.CalledProcessError(
                        1, args, output="", stderr="remove failed"
                    )
                return subprocess.CompletedProcess(args, 1, stdout="", stderr="remove failed")
            self.fail(f"unexpected Docker command: {args[1]}")

        with patch("verify_package_mode.subprocess.run", side_effect=fake_docker):
            with self.assertRaises(subprocess.CalledProcessError):
                package_mode.verify_image_mode("example:test", "backend")


if __name__ == "__main__":
    unittest.main(verbosity=2)

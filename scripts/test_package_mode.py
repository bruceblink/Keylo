#!/usr/bin/env python3
"""Offline tests for the Keylo runtime image verifier."""

from __future__ import annotations

import io
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import verify_package_mode as package_mode

ROOT = Path(__file__).resolve().parents[1]


class PackageModeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.rootfs = Path(self.temporary.name) / "rootfs.tar"

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def write_rootfs(self, extra: dict[str, tuple[bytes, int]] | None = None) -> None:
        files = {
            "app/keylo": (b"ELF", 0o755),
            "etc/ssl/certs/ca-certificates.crt": (b"certificates", 0o644),
            "etc/localtime": (b"timezone", 0o644),
        }
        files.update(extra or {})
        with tarfile.open(self.rootfs, "w") as archive:
            for name, (data, mode) in files.items():
                member = tarfile.TarInfo(name)
                member.mode = mode
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))

    def test_accepts_minimal_runtime(self) -> None:
        self.write_rootfs()
        package_mode.verify_package_mode(self.rootfs)

    def test_rejects_frontend_files(self) -> None:
        for name in ("app/web/dist/index.html", "app/dist/index.js", "app/assets/main.css"):
            with self.subTest(name=name):
                self.write_rootfs({name: (b"frontend", 0o644)})
                with self.assertRaisesRegex(ValueError, "contains frontend"):
                    package_mode.verify_package_mode(self.rootfs)

    def test_requires_executable_and_runtime_files(self) -> None:
        self.write_rootfs({"app/keylo": (b"ELF", 0o644)})
        with self.assertRaisesRegex(ValueError, "executable app/keylo"):
            package_mode.verify_package_mode(self.rootfs)

    def test_compose_uses_backend_for_service_and_migration(self) -> None:
        compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        for service in ("keylo", "keylo-migrate"):
            block = f"  {service}:\n    build:\n      context: .\n      dockerfile: Dockerfile\n      target: backend"
            with self.subTest(service=service):
                self.assertIn(block, compose)
        self.assertNotIn("KEYLO_PACKAGE_MODE", compose)

    def test_image_verifier_fails_when_its_container_cannot_be_removed(self) -> None:
        self.write_rootfs()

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
                    raise subprocess.CalledProcessError(1, args, output="", stderr="remove failed")
                return subprocess.CompletedProcess(args, 1, stdout="", stderr="remove failed")
            self.fail(f"unexpected Docker command: {args[1]}")

        with patch("verify_package_mode.subprocess.run", side_effect=fake_docker):
            with self.assertRaises(subprocess.CalledProcessError):
                package_mode.verify_image_mode("example:test")


if __name__ == "__main__":
    unittest.main(verbosity=2)

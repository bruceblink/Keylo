#!/usr/bin/env python3
"""Offline tests for the Keylo runtime image verifier."""

from __future__ import annotations

import io
from pathlib import Path
import subprocess
import sys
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
            "usr/share/licenses/keylo/LICENSE": (b"AGPL", 0o644),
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

    def test_requires_project_license_file(self) -> None:
        self.write_rootfs()
        with tarfile.open(self.rootfs, "r") as archive:
            files = {member.name: archive.extractfile(member).read()
                     for member in archive.getmembers()}
        with tarfile.open(self.rootfs, "w") as archive:
            for name, data in files.items():
                if name == "usr/share/licenses/keylo/LICENSE":
                    continue
                member = tarfile.TarInfo(name)
                member.mode = 0o755 if name == "app/keylo" else 0o644
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
        with self.assertRaisesRegex(ValueError, "missing required runtime file"):
            package_mode.verify_package_mode(self.rootfs)

    def test_extracts_only_verified_binary_without_overwriting(self) -> None:
        self.write_rootfs()
        output = self.rootfs.parent / "keylo"
        package_mode.verify_package_mode(self.rootfs, output)
        self.assertEqual(output.read_bytes(), b"ELF")
        self.assertTrue(output.stat().st_mode & 0o111)
        output.write_bytes(b"existing")
        with self.assertRaises(FileExistsError):
            package_mode.verify_package_mode(self.rootfs, output)
        self.assertEqual(output.read_bytes(), b"existing")

    def test_invalid_rootfs_and_failed_copy_leave_no_output(self) -> None:
        output = self.rootfs.parent / "keylo"
        self.rootfs.write_bytes(b"invalid archive")
        with self.assertRaises(tarfile.TarError):
            package_mode.verify_package_mode(self.rootfs, output)
        self.assertFalse(output.exists())
        self.write_rootfs({"app/web/index.html": (b"web", 0o644)})
        with self.assertRaisesRegex(ValueError, "contains frontend"):
            package_mode.verify_package_mode(self.rootfs, output)
        self.assertFalse(output.exists())
        self.write_rootfs()
        with patch("verify_package_mode.shutil.copyfileobj", side_effect=OSError("copy failed")):
            with self.assertRaisesRegex(OSError, "copy failed"):
                package_mode.verify_package_mode(self.rootfs, output)
        self.assertEqual(list(self.rootfs.parent.iterdir()), [self.rootfs])

    def test_rejects_unsafe_paths_before_extracting(self) -> None:
        output = self.rootfs.parent / "keylo"
        for name in ("../app/keylo", "/app/keylo", "app/../keylo"):
            with self.subTest(name=name):
                self.write_rootfs({name: (b"unsafe", 0o755)})
                with self.assertRaisesRegex(ValueError, "unsafe rootfs"):
                    package_mode.verify_package_mode(self.rootfs, output)
                self.assertFalse(output.exists())

    def test_image_extraction_uses_stopped_container_and_removes_it(self) -> None:
        self.write_rootfs()
        output = self.rootfs.parent / "keylo"
        commands = []

        def fake_docker(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            commands.append(args[1])
            if args[1] == "create":
                return subprocess.CompletedProcess(args, 0, stdout="owned-id\n", stderr="")
            if args[1] == "inspect":
                return subprocess.CompletedProcess(args, 0, stdout="created\n", stderr="")
            if args[1] == "export":
                Path(args[3]).write_bytes(self.rootfs.read_bytes())
            return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

        with patch("verify_package_mode.subprocess.run", side_effect=fake_docker):
            package_mode.verify_image_mode("example@sha256:digest", output)
        self.assertEqual(commands, ["create", "inspect", "export", "rm"])
        self.assertEqual(output.read_bytes(), b"ELF")

    def test_cli_supports_rootfs_with_and_without_output(self) -> None:
        self.write_rootfs()
        script = ROOT / "scripts/verify_package_mode.py"
        output = self.rootfs.parent / "keylo"
        for extra in ([], ["--binary-output", str(output)]):
            result = subprocess.run([sys.executable, str(script), "--rootfs", str(self.rootfs), *extra],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(output.read_bytes(), b"ELF")
        result = subprocess.run([sys.executable, str(script), "--rootfs", str(self.rootfs),
                                 "--binary-output", str(output)], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(output.read_bytes(), b"ELF")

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
                package_mode.verify_image_mode("example:test", self.rootfs.parent / "keylo")
        self.assertFalse((self.rootfs.parent / "keylo").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)

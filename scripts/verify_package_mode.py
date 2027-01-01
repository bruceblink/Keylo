#!/usr/bin/env python3
"""Verify the backend runtime image from an exported root filesystem."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile


def extract_binary(archive: tarfile.TarFile, member: tarfile.TarInfo, output: Path) -> None:
    """Publish a complete executable without replacing an existing file."""
    source = archive.extractfile(member)
    if source is None:
        raise ValueError("rootfs binary cannot be read")
    temporary = None
    try:
        with source, tempfile.NamedTemporaryFile(dir=output.parent, prefix=".keylo-", delete=False) as target:
            temporary = Path(target.name)
            shutil.copyfileobj(source, target)
            target.flush()
            os.fchmod(target.fileno(), 0o755)
        # A hard link in the same directory atomically refuses an existing path.
        os.link(temporary, output)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def verify_package_mode(rootfs: Path, binary_output: Path | None = None) -> None:
    with tarfile.open(rootfs, mode="r:*") as archive:
        members: dict[str, tarfile.TarInfo] = {}
        for member in archive.getmembers():
            name = member.name.removeprefix("./")
            if name.startswith("/") or ".." in Path(name).parts:
                raise ValueError(f"unsafe rootfs member path: {member.name}")
            if name in members:
                raise ValueError(f"duplicate rootfs member: {name}")
            members[name] = member

        binary = members.get("app/keylo")
        if binary is None or not binary.isfile() or not binary.mode & 0o111:
            raise ValueError("rootfs is missing an executable app/keylo")
        for required in ("etc/ssl/certs/ca-certificates.crt", "etc/localtime",
                         "usr/share/licenses/keylo/LICENSE"):
            if required not in members or not members[required].isfile():
                raise ValueError(f"rootfs is missing required runtime file: {required}")

        # The Console is deployed independently. Reject packaged browser files.
        for name in members:
            if (name == "app/web" or name.startswith("app/web/") or
                    (name.startswith("app/") and Path(name).suffix.lower() in
                     {".html", ".htm", ".js", ".mjs", ".css"})):
                raise ValueError(f"runtime package contains frontend files: {name}")
        if binary_output is not None:
            extract_binary(archive, binary, binary_output)


def verify_image_mode(image: str, binary_output: Path | None = None) -> None:
    with tempfile.TemporaryDirectory(prefix="keylo-package-check-") as directory:
        rootfs = Path(directory) / "rootfs.tar"
        created = subprocess.run(
            ["docker", "create", image], check=True, capture_output=True, text=True
        )
        container_id = created.stdout.strip()
        if not container_id:
            raise ValueError("docker create returned no container ID")
        try:
            status = subprocess.run(
                ["docker", "inspect", "--format", "{{.State.Status}}", container_id],
                check=True, capture_output=True, text=True,
            ).stdout.strip()
            if status != "created":
                raise ValueError("package verifier container is not stopped")
            subprocess.run(
                ["docker", "export", "--output", str(rootfs), container_id],
                check=True, capture_output=True, text=True,
            )
        except BaseException:
            subprocess.run(["docker", "rm", container_id], check=False, capture_output=True, text=True)
            raise
        subprocess.run(["docker", "rm", container_id], check=True, capture_output=True, text=True)
        verify_package_mode(rootfs, binary_output)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--rootfs", type=Path, help="docker export tar archive")
    source.add_argument("--image", help="local Docker image or digest reference")
    parser.add_argument("--binary-output", type=Path, help="new file for the verified app/keylo executable")
    args = parser.parse_args()
    try:
        if args.image:
            verify_image_mode(args.image, args.binary_output)
        else:
            verify_package_mode(args.rootfs, args.binary_output)
    except (OSError, subprocess.CalledProcessError, tarfile.TarError, ValueError) as error:
        print(f"runtime package verification failed: {error}", file=sys.stderr)
        return 1
    print("runtime package verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

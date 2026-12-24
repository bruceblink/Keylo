#!/usr/bin/env python3
"""Verify the selected Keylo package mode from an exported image rootfs."""

from __future__ import annotations

import argparse
from html.parser import HTMLParser
from pathlib import Path
import posixpath
import re
import subprocess
import sys
import tarfile
import tempfile
from urllib.parse import unquote, urlsplit


class FrontendAssets(HTMLParser):
    """Collect local JavaScript and stylesheet references from the app shell."""

    def __init__(self) -> None:
        super().__init__()
        self.javascript: list[str] = []
        self.stylesheets: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        if tag == "script" and attributes.get("src"):
            self.javascript.append(attributes["src"] or "")
        if tag == "link" and "stylesheet" in (attributes.get("rel") or "").lower().split():
            if attributes.get("href"):
                self.stylesheets.append(attributes["href"] or "")


def read_member(archive: tarfile.TarFile, member: tarfile.TarInfo) -> bytes:
    stream = archive.extractfile(member)
    if stream is None:
        raise ValueError(f"rootfs member is not a readable file: {member.name}")
    return stream.read()


def asset_member_name(reference: str) -> str | None:
    parsed = urlsplit(reference)
    if parsed.scheme or parsed.netloc:
        return None
    path = unquote(parsed.path)
    if path.startswith("/setup/assets/"):
        path = path.removeprefix("/setup/")
    elif path.startswith("/assets/"):
        path = path.removeprefix("/")
    elif path.startswith("assets/"):
        pass
    else:
        return None
    normalized = posixpath.normpath(path)
    if normalized.startswith("../") or normalized == "..":
        raise ValueError("frontend asset reference escapes web/dist")
    return "app/web/dist/" + normalized


def verify_frontend(archive: tarfile.TarFile, members: dict[str, tarfile.TarInfo]) -> None:
    index = members.get("app/web/dist/index.html")
    if index is None or not index.isfile() or index.size == 0:
        raise ValueError("bundled package is missing app/web/dist/index.html")

    parser = FrontendAssets()
    parser.feed(read_member(archive, index).decode("utf-8"))
    references = {
        "javascript": parser.javascript,
        "stylesheet": parser.stylesheets,
    }
    for asset_type, paths in references.items():
        if not paths:
            raise ValueError(f"bundled frontend has no local {asset_type} asset reference")
        verified_local_asset = False
        for reference in paths:
            member_name = asset_member_name(reference)
            if member_name is None:
                continue
            verified_local_asset = True
            member = members.get(member_name)
            if member is None or not member.isfile() or member.size == 0:
                raise ValueError(f"bundled frontend asset is missing: {member_name}")
            if not re.search(r"-[A-Za-z0-9_-]{8,}\.(?:js|css)$", member_name):
                raise ValueError(f"frontend asset name is not content-hashed: {member_name}")
        if not verified_local_asset:
            raise ValueError(f"bundled frontend has no packaged local {asset_type} asset")


def verify_package_mode(rootfs: Path, mode: str) -> None:
    if mode not in {"backend", "bundled"}:
        raise ValueError("mode must be backend or bundled")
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
        for required in ("etc/ssl/certs/ca-certificates.crt", "etc/localtime"):
            if required not in members or not members[required].isfile():
                raise ValueError(f"rootfs is missing required runtime file: {required}")

        web_members = [name for name in members if name.startswith("app/web/")]
        if mode == "backend" and web_members:
            raise ValueError("backend package contains frontend files")
        if mode == "bundled":
            verify_frontend(archive, members)


def verify_image_mode(image: str, mode: str) -> None:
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
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            if status != "created":
                raise ValueError("package verifier container is not stopped")
            subprocess.run(
                ["docker", "export", "--output", str(rootfs), container_id],
                check=True,
                capture_output=True,
                text=True,
            )
            verify_package_mode(rootfs, mode)
        except BaseException:
            subprocess.run(
                ["docker", "rm", container_id],
                check=False,
                capture_output=True,
                text=True,
            )
            raise
        subprocess.run(
            ["docker", "rm", container_id],
            check=True,
            capture_output=True,
            text=True,
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--rootfs", type=Path, help="docker export tar archive")
    source.add_argument("--image", help="local Docker image or digest reference")
    parser.add_argument("--mode", required=True, choices=("backend", "bundled"))
    args = parser.parse_args()
    try:
        if args.image:
            verify_image_mode(args.image, args.mode)
        else:
            verify_package_mode(args.rootfs, args.mode)
    except (
        OSError,
        subprocess.CalledProcessError,
        tarfile.TarError,
        UnicodeDecodeError,
        ValueError,
    ) as error:
        print(f"package mode verification failed: {error}", file=sys.stderr)
        return 1
    print(f"package mode verified: {args.mode}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

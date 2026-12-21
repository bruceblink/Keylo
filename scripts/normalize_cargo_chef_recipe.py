#!/usr/bin/env python3
"""Normalize cargo-chef's dependency skeleton for the Cargo 1.100 toolchain.

Cargo-chef copies the package edition onto every generated target. Cargo 1.100
warns about target-level edition fields because the package edition is the
authoritative setting. The dependency skeleton also has intentionally empty
targets, so Cargo reports every dependency as unused while warming the cache.
This helper changes only the generated recipe. The source Cargo.toml keeps the
normal package-level edition and the regular unused-dependency diagnostics.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

TARGET_SECTIONS = frozenset({
    "[lib]",
    "[[bin]]",
    "[[example]]",
    "[[test]]",
    "[[bench]]",
})


def normalize_manifest(contents: str) -> str:
    lines = contents.splitlines()
    normalized: list[str] = []
    in_target_section = False

    for line in lines:
        stripped = line.strip()
        if stripped.startswith("["):
            in_target_section = stripped in TARGET_SECTIONS
        if in_target_section and stripped.startswith("edition ="):
            continue
        normalized.append(line)

    if "[package]" in normalized and "[lints.cargo]" not in normalized:
        normalized.extend(["", "[lints.cargo]", 'unused_dependencies = "allow"'])

    return "\n".join(normalized).rstrip() + "\n"


def normalize_recipe(path: Path) -> None:
    recipe = json.loads(path.read_text(encoding="utf-8"))
    manifests = recipe.get("skeleton", {}).get("manifests")
    if not isinstance(manifests, list) or not manifests:
        raise ValueError("cargo-chef recipe has no skeleton manifests")

    for manifest in manifests:
        contents = manifest.get("contents")
        if not isinstance(contents, str):
            raise ValueError("cargo-chef recipe manifest has no text contents")
        manifest["contents"] = normalize_manifest(contents)

    path.write_text(
        json.dumps(recipe, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {Path(sys.argv[0]).name} RECIPE_JSON")
    normalize_recipe(Path(sys.argv[1]))

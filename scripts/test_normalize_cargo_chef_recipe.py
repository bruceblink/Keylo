#!/usr/bin/env python3
"""Tests for the cargo-chef recipe warning workaround."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent
SCRIPT = ROOT / "normalize_cargo_chef_recipe.py"
FIXTURE = ROOT / "fixtures" / "normalize_cargo_chef_recipe.json"
SPEC = importlib.util.spec_from_file_location("normalize_cargo_chef_recipe", SCRIPT)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("Unable to load normalize_cargo_chef_recipe.py")
normalizer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(normalizer)


class NormalizeCargoChefRecipeTests(unittest.TestCase):
    def test_recipe_keeps_package_edition_and_removes_target_editions(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            recipe_path = Path(directory) / "recipe.json"
            recipe_path.write_bytes(FIXTURE.read_bytes())

            normalizer.normalize_recipe(recipe_path)

            recipe = json.loads(recipe_path.read_text(encoding="utf-8"))
            contents = recipe["skeleton"]["manifests"][0]["contents"]
            self.assertIn('[package]\nname = "demo"\nedition = "2021"', contents)
            self.assertIn('[[bin]]\nname = "demo"\npath = "src/main.rs"', contents)
            self.assertNotIn('[[bin]]\nname = "demo"\npath = "src/main.rs"\nedition', contents)
            self.assertNotIn('[[test]]\nname = "smoke"\npath = "tests/smoke.rs"\nedition', contents)
            self.assertIn('[lints.cargo]\nunused_dependencies = "allow"', contents)
            self.assertEqual(recipe["lock_file"], "unchanged")


if __name__ == "__main__":
    unittest.main()

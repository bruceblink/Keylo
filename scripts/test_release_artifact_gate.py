#!/usr/bin/env python3
"""Offline tests for the release artifact manifest gate."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("release_artifact_gate.py")
WORKFLOW = Path(__file__).parents[1] / ".github" / "workflows" / "release.yml"
SPEC = importlib.util.spec_from_file_location("release_artifact_gate", SCRIPT)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("Unable to load release_artifact_gate.py")
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)


TAG = "v3.0.0-rc.2"
SOURCE_SHA = "a" * 40
IMAGE = "ghcr.io/bruceblink/keylo"
DIGEST = "sha256:" + "b" * 64
ISSUER = gate.SIGNATURE_ISSUER
IDENTITY = f"https://github.com/bruceblink/Keylo/.github/workflows/release.yml@refs/tags/{TAG}"


class ReleaseArtifactGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name)
        self._write("keylo-sbom.json", {"schemaVersion": "2.2", "bomFormat": "CycloneDX"})
        self._write("keylo-provenance.json", {"predicateType": "https://slsa.dev/provenance/v1"})
        self._write(
            "keylo-signature.json",
            [
                {
                    "critical": {
                        "identity": {"docker-manifest-digest": DIGEST},
                        "image": {"docker-manifest-digest": DIGEST},
                    },
                    "optional": {"Issuer": ISSUER, "Subject": IDENTITY},
                }
            ],
        )
        self.manifest = gate.build_manifest(
            tag=TAG,
            source_sha=SOURCE_SHA,
            image_reference=IMAGE,
            image_digest=DIGEST,
            platform="linux/amd64",
            signature_issuer=ISSUER,
            signature_identity=IDENTITY,
            sbom_path=self.directory / "keylo-sbom.json",
            provenance_path=self.directory / "keylo-provenance.json",
            signature_path=self.directory / "keylo-signature.json",
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _write(self, name: str, value: object) -> None:
        (self.directory / name).write_text(
            json.dumps(value, sort_keys=True) + "\n", encoding="utf-8"
        )

    def test_build_and_verify_manifest_is_deterministic(self) -> None:
        self.assertEqual(gate.validate_manifest(self.manifest), self.manifest)
        gate.validate_artifact_files(self.manifest, self.directory)
        self.assertEqual(self.manifest["version"], "3.0.0-rc.2")
        self.assertEqual(
            self.manifest["signature"]["subject_digest"], self.manifest["image"]["digest"]
        )
        self.assertEqual(
            [item["name"] for item in self.manifest["artifacts"]],
            ["keylo-sbom.json", "keylo-provenance.json", "keylo-signature.json"],
        )

    def test_release_workflow_publishes_and_verifies_manifest_asset(self) -> None:
        workflow = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn(
            "ref: ${{ github.event_name == 'workflow_dispatch' && format('refs/tags/{0}', inputs.release_tag) || github.ref }}",
            workflow,
        )
        self.assertIn('python3 scripts/release_gate.py "$RELEASE_TAG"', workflow)
        self.assertNotIn('GITHUB_REF="refs/tags/$RELEASE_TAG"', workflow)
        self.assertIn('source_sha="${{ steps.version.outputs.sha }}"', workflow)
        self.assertIn('steps.version.outputs.deploy_run', workflow)
        self.assertIn('steps.version.outputs.deploy_attempt', workflow)
        self.assertIn('existing_candidate_tag:', workflow)
        self.assertNotIn('docker/build-push-action', workflow)
        self.assertIn('Download and verify the accepted Fly candidate', workflow)
        self.assertIn('gh run download "$DEPLOY_RUN"', workflow)
        self.assertIn('--name "fly-acceptance-$DEPLOY_ATTEMPT"', workflow)
        self.assertIn('.sha == $sha and .candidate_tag == $tag', workflow)
        self.assertIn('docker buildx imagetools inspect --format', workflow)
        self.assertIn('test "$actual" = "$digest"', workflow)
        self.assertIn('"$EXISTING_CANDIDATE_TAG" != "$CANDIDATE_TAG"', workflow)
        self.assertNotIn('package_mode:', workflow)
        self.assertNotIn('KEYLO_PACKAGE_MODE', workflow)
        self.assertIn(
            'git show "$GITHUB_SHA:scripts/verify_package_mode.py" > "$RUNNER_TEMP/verify_package_mode.py"',
            workflow,
        )
        self.assertIn(
            '"$RUNNER_TEMP/verify_package_mode.py" --image "$ref"',
            workflow,
        )
        self.assertNotIn("Package mode:", workflow)
        self.assertIn('if ! verify_signature; then', workflow)
        self.assertIn('cosign sign --yes "$ref"', workflow)
        self.assertIn('git show "$GITHUB_SHA:scripts/release_artifact_gate.py"', workflow)
        self.assertIn('python3 "$RUNNER_TEMP/release_artifact_gate.py" build', workflow)
        self.assertIn('"$RUNNER_TEMP/keylo-artifact-manifest.json"', workflow)
        self.assertIn(
            '["keylo-artifact-manifest.json","keylo-provenance.json",'
            '"keylo-sbom.json","keylo-signature.json"]',
            workflow,
        )
        self.assertIn("Artifact manifest asset: keylo-artifact-manifest.json", workflow)

    def test_workflow_extracts_and_verifies_release_assets_before_and_after_publish(self) -> None:
        workflow = WORKFLOW.read_text(encoding="utf-8")
        extract = workflow.index('--binary-output "$binary"')
        checksums = workflow.index('sha256sum --check SHA256SUMS')
        promote = workflow.index("Promote verified digest")
        publish = workflow.index("- name: Publish GitHub Release")
        self.assertLess(extract, checksums)
        self.assertLess(checksums, promote)
        self.assertLess(promote, publish)
        self.assertIn('binary="keylo-${VERSION}-linux-amd64"', workflow)
        self.assertIn('"$binary" --version', workflow)
        self.assertIn('gh release download "$TAG"', workflow)
        self.assertIn('cmp "$RUNNER_TEMP/release-assets/SHA256SUMS"', workflow)
        self.assertIn('sha256sum --check SHA256SUMS', workflow)
        self.assertIn('length == 7', workflow)
        self.assertIn('cp LICENSE "$assets/"', workflow)
        self.assertIn('"$assets/LICENSE"', workflow)
        self.assertIn('"LICENSE"] | sort', workflow)
        self.assertIn('Corresponding source: https://github.com/%s/tree/%s', workflow)
        self.assertIn('keylo-artifact-manifest.json', workflow)
        self.assertIn('cosign verify --certificate-identity', workflow)
        self.assertIn('Recovery must use the accepted Fly candidate', workflow)
        self.assertLess(workflow.index('gh run download "$DEPLOY_RUN"'), extract)
        self.assertLess(workflow.index('if ! verify_signature; then'), promote)
        self.assertIn('Immutable image tag already exists', workflow)

    @unittest.skipUnless(shutil.which("sha256sum"), "requires sha256sum")
    def test_public_checksum_check_rejects_modified_downloads(self) -> None:
        workflow = WORKFLOW.read_text(encoding="utf-8")
        start = workflow.index('          cmp "$RUNNER_TEMP/release-assets/SHA256SUMS"')
        end = workflow.index('          python3 "$RUNNER_TEMP/release_artifact_gate.py" verify', start)
        commands = workflow[start:end]
        assets = self.directory / "release-assets"
        download = self.directory / "release-download"
        assets.mkdir()
        download.mkdir()
        names = ["keylo-3.0.0-linux-amd64", "keylo-artifact-manifest.json",
                 "keylo-sbom.json", "keylo-provenance.json", "keylo-signature.json",
                 "LICENSE"]
        for name in names:
            (assets / name).write_bytes(name.encode())
            shutil.copyfile(assets / name, download / name)
        sums = "".join(f"{hashlib.sha256((assets / name).read_bytes()).hexdigest()}  {name}\n"
                       for name in names)
        (assets / "SHA256SUMS").write_text(sums, encoding="utf-8")
        (download / "SHA256SUMS").write_text(sums, encoding="utf-8")

        def verify() -> int:
            return subprocess.run(["bash", "-euo", "pipefail", "-c", commands],
                                  env={**os.environ, "RUNNER_TEMP": str(self.directory),
                                       "download": str(download)},
                                  capture_output=True).returncode

        self.assertEqual(verify(), 0)
        (download / names[0]).write_bytes(b"modified binary")
        self.assertNotEqual(verify(), 0)
        shutil.copyfile(assets / names[0], download / names[0])
        (download / "LICENSE").write_bytes(b"modified license")
        self.assertNotEqual(verify(), 0)
        shutil.copyfile(assets / "LICENSE", download / "LICENSE")
        (download / "SHA256SUMS").write_text("modified checksums\n", encoding="utf-8")
        self.assertNotEqual(verify(), 0)

    def test_manifest_rejects_version_source_digest_and_platform_mismatches(self) -> None:
        cases = [
            ({"version": "3.0.0"}, "manifest.version"),
            ({"source_sha": "A" * 40}, "manifest.source_sha"),
            ({"image": {"digest": "sha256:" + "C" * 64}}, "manifest.image.digest"),
            ({"image": {"platform": "linux/arm64"}}, "manifest.image.platform"),
        ]
        for changes, message in cases:
            candidate = copy.deepcopy(self.manifest)
            if "image" in changes:
                candidate["image"].update(changes["image"])
            else:
                candidate.update(changes)
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValueError, message):
                    gate.validate_manifest(candidate)

    def test_manifest_rejects_unknown_sensitive_fields_and_artifact_shape_changes(self) -> None:
        candidate = copy.deepcopy(self.manifest)
        candidate["admin_secret"] = "must never be recorded"
        with self.assertRaisesRegex(ValueError, "invalid field set"):
            gate.validate_manifest(candidate)

        candidate = copy.deepcopy(self.manifest)
        candidate["artifacts"] = candidate["artifacts"][:-1]
        with self.assertRaisesRegex(ValueError, "exactly"):
            gate.validate_manifest(candidate)

    def test_manifest_rejects_signature_identity_issuer_and_digest_mismatches(self) -> None:
        for field, value, message in (
            ("issuer", "https://example.invalid", "issuer"),
            ("identity", IDENTITY.replace(TAG, "v3.0.0"), "identity"),
            ("subject_digest", "sha256:" + "c" * 64, "subject_digest"),
        ):
            candidate = copy.deepcopy(self.manifest)
            candidate["signature"][field] = value
            with self.subTest(field=field):
                with self.assertRaisesRegex(ValueError, message):
                    gate.validate_manifest(candidate)

        self._write(
            "keylo-signature.json",
            [
                {
                    "critical": {"identity": {"docker-manifest-digest": "sha256:" + "c" * 64}},
                    "optional": {"Issuer": ISSUER, "Subject": IDENTITY},
                }
            ],
        )
        candidate = copy.deepcopy(self.manifest)
        tampered_hash = hashlib.sha256(
            (self.directory / "keylo-signature.json").read_bytes()
        ).hexdigest()
        candidate["signature"]["artifact_sha256"] = tampered_hash
        for artifact in candidate["artifacts"]:
            if artifact["name"] == "keylo-signature.json":
                artifact["sha256"] = tampered_hash
        with self.assertRaisesRegex(ValueError, "different image digest"):
            gate.validate_artifact_files(candidate, self.directory)

    def test_signature_must_reference_the_image_digest(self) -> None:
        self._write(
            "keylo-signature.json",
            [{"optional": {"Issuer": ISSUER, "Subject": IDENTITY}}],
        )
        candidate = copy.deepcopy(self.manifest)
        signature_hash = hashlib.sha256(
            (self.directory / "keylo-signature.json").read_bytes()
        ).hexdigest()
        candidate["signature"]["artifact_sha256"] = signature_hash
        for artifact in candidate["artifacts"]:
            if artifact["name"] == "keylo-signature.json":
                artifact["sha256"] = signature_hash
        with self.assertRaisesRegex(ValueError, "lacks a docker-manifest-digest"):
            gate.validate_artifact_files(candidate, self.directory)

    def test_signature_accepts_missing_optional_identity_with_mixed_case_digest_fields(self) -> None:
        self._write(
            "keylo-signature.json",
            [
                {
                    "Critical": {
                        "Identity": {"Docker-manifest-digest": DIGEST},
                        "Image": {"Docker-manifest-digest": DIGEST},
                    }
                }
            ],
        )
        rebuilt = gate.build_manifest(
            tag=TAG,
            source_sha=SOURCE_SHA,
            image_reference=IMAGE,
            image_digest=DIGEST,
            platform="linux/amd64",
            signature_issuer=ISSUER,
            signature_identity=IDENTITY,
            sbom_path=self.directory / "keylo-sbom.json",
            provenance_path=self.directory / "keylo-provenance.json",
            signature_path=self.directory / "keylo-signature.json",
        )
        self.assertEqual(rebuilt["signature"]["subject_digest"], DIGEST)

    def test_signature_rejects_present_but_incorrect_optional_identity_fields(self) -> None:
        for field, value, message in (
            ("ISSUER", "https://example.invalid", "issuer"),
            ("sUbJeCt", IDENTITY.replace(TAG, "v3.0.0"), "workflow identity"),
        ):
            with self.subTest(field=field):
                self._write(
                    "keylo-signature.json",
                    [
                        {
                            "CrItIcAl": {
                                "ImAgE": {"DoCkEr-MaNiFeSt-DiGeSt": DIGEST}
                            },
                            "OpTiOnAl": {field: value},
                        }
                    ],
                )
                with self.assertRaisesRegex(ValueError, message):
                    gate.build_manifest(
                        tag=TAG,
                        source_sha=SOURCE_SHA,
                        image_reference=IMAGE,
                        image_digest=DIGEST,
                        platform="linux/amd64",
                        signature_issuer=ISSUER,
                        signature_identity=IDENTITY,
                        sbom_path=self.directory / "keylo-sbom.json",
                        provenance_path=self.directory / "keylo-provenance.json",
                        signature_path=self.directory / "keylo-signature.json",
                    )

    def test_build_rejects_missing_or_empty_metadata_documents(self) -> None:
        (self.directory / "keylo-provenance.json").unlink()
        with self.assertRaisesRegex(ValueError, "does not exist"):
            gate.build_manifest(
                tag=TAG,
                source_sha=SOURCE_SHA,
                image_reference=IMAGE,
                image_digest=DIGEST,
                platform="linux/amd64",
                signature_issuer=ISSUER,
                signature_identity=IDENTITY,
                sbom_path=self.directory / "keylo-sbom.json",
                provenance_path=self.directory / "keylo-provenance.json",
                signature_path=self.directory / "keylo-signature.json",
            )

        self._write("keylo-provenance.json", {})
        with self.assertRaisesRegex(ValueError, "non-empty JSON object"):
            gate.build_manifest(
                tag=TAG,
                source_sha=SOURCE_SHA,
                image_reference=IMAGE,
                image_digest=DIGEST,
                platform="linux/amd64",
                signature_issuer=ISSUER,
                signature_identity=IDENTITY,
                sbom_path=self.directory / "keylo-sbom.json",
                provenance_path=self.directory / "keylo-provenance.json",
                signature_path=self.directory / "keylo-signature.json",
            )

    def test_verify_rejects_tampered_file_hash(self) -> None:
        (self.directory / "keylo-sbom.json").write_text(
            json.dumps({"schemaVersion": "2.2", "bomFormat": "tampered"}) + "\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "hash does not match"):
            gate.validate_artifact_files(self.manifest, self.directory)

    def test_manifest_artifact_hashes_are_sha256_values(self) -> None:
        for artifact in self.manifest["artifacts"]:
            path = self.directory / artifact["name"]
            self.assertEqual(
                artifact["sha256"], hashlib.sha256(path.read_bytes()).hexdigest()
            )


if __name__ == "__main__":
    unittest.main()

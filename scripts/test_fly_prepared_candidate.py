#!/usr/bin/env python3
"""Offline tests for Fly candidate provenance and identity checks."""
import unittest
from pathlib import Path

import fly_prepared_candidate as candidate

SHA = "a" * 40
VERSION = "3.1.0-rc.1"
REPOSITORY = "bruceblink/Keylo"


def run_data():
    return {"id": 42, "workflow_id": 7, "event": "workflow_dispatch", "head_branch": "main",
            "head_sha": SHA, "status": "completed", "conclusion": "success", "run_attempt": 2}


def artifact_data():
    return {"name": "keylo-candidate-42-2", "expired": False,
            "workflow_run": {"id": 42, "head_sha": SHA}}


def candidate_data():
    return {"sha": SHA, "version": VERSION, "image": "ghcr.io/bruceblink/keylo",
            "candidate_tag": f"candidate-{SHA}-42-2", "index_digest": "sha256:" + "b" * 64,
            "amd64_digest": "sha256:" + "c" * 64, "run_id": 42, "run_attempt": 2}


class PreparedCandidateTests(unittest.TestCase):
    def test_valid_provenance(self):
        self.assertEqual(candidate.validate_run(run_data(), {"workflow_id": 7}, [artifact_data()], SHA, "42"), 2)
        self.assertEqual(candidate.validate_candidate(candidate_data(), SHA, VERSION, REPOSITORY, "42", "2"),
                         candidate_data())

    def test_rejects_wrong_run_or_artifact(self):
        for key, value in (("id", 43), ("workflow_id", 8), ("head_branch", "feature"),
                           ("head_sha", "d" * 40), ("event", "push"), ("status", "in_progress"),
                           ("conclusion", "failure"), ("run_attempt", 0)):
            run = run_data() | {key: value}
            with self.subTest(key=key), self.assertRaises(ValueError):
                candidate.validate_run(run, {"workflow_id": 7}, [artifact_data()], SHA, "42")
        for artifact in (artifact_data() | {"expired": True}, artifact_data() | {"name": "other"},
                         artifact_data() | {"workflow_run": {"id": 42, "head_sha": "d" * 40}}):
            with self.assertRaises(ValueError):
                candidate.validate_run(run_data(), {"workflow_id": 7}, [artifact], SHA, "42")
        with self.assertRaises(ValueError):
            candidate.validate_run(run_data(), {"workflow_id": 7}, [artifact_data()] * 2, SHA, "42")

    def test_rejects_unbound_coordinates(self):
        for key, value in (("sha", "d" * 40), ("version", "3.1.0"), ("image", "ghcr.io/other/keylo"),
                           ("candidate_tag", "latest"), ("run_id", 43), ("run_attempt", 1),
                           ("index_digest", "sha256:bad"), ("amd64_digest", "sha256:" + "G" * 64)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                candidate.validate_candidate(candidate_data() | {key: value}, SHA, VERSION, REPOSITORY, "42", "2")
        with self.assertRaises(ValueError):
            candidate.validate_candidate(candidate_data() | {"extra": "value"}, SHA, VERSION, REPOSITORY, "42", "2")

    def test_rejects_invalid_run_id(self):
        for value in ("", "0", "01", "42;echo", "-1"):
            with self.assertRaises(ValueError):
                candidate.positive_id(value)

    def test_workflow_keeps_deployment_evidence_and_pins_prepared_digest(self):
        workflow = (Path(__file__).parents[1] / ".github/workflows/fly-deploy.yml").read_text(encoding="utf-8")
        for required in ("'Build Keylo Candidate'", "'Deploy And Verify Keylo On Fly'",
                         "scripts/release_gate.py --pre-deploy", "scripts/fly_prepared_candidate.py verify-run",
                         'docker buildx imagetools create --tag "$IMAGE:$DEPLOY_TAG" "$IMAGE@$DIGEST"',
                         'flyctl deploy --app keylo', '"$IMAGE@$DIGEST"', 'fly-acceptance-${{ github.run_attempt }}'):
            self.assertIn(required, workflow)
        self.assertEqual(workflow.count("FLY_API_TOKEN: ${{ secrets.FLY_API_TOKEN }}"), 2)


if __name__ == "__main__":
    unittest.main()

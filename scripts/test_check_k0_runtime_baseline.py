"""Unit checks for the manual K0 baseline runner; no Docker required."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, call, patch

import check_k0_runtime_baseline as baseline
import check_k0_keystone_schema as keystone
import check_k0_sqlx_pool_failure as pool_probe
import check_k0_sqlx_connection_failure as connection_probe
import check_k0_database_roles as roles
import check_k0_sqlx_tls as tls_probe
import check_k0_sqlx_transport as transport_probe
import check_k0_lock_observation_overhead as overhead
import check_k0_auth_cancel_observation as lifecycle
import check_k0_pg_cancel_wire as wire
import check_k0_login_relay_diagnostic as diagnostic
import check_k0_heartbeat as heartbeat
import check_k0_wire_evidence as wire_evidence
import check_k0_sqlx_commit_ack as commit_ack
import check_k0_single_session_cancel as single_cancel
import check_k0_auth_commit_ack as auth_commit
import check_k0_auth_commit_evidence as auth_evidence
import check_k0_performance_calibration as calibration
import check_k0_performance_calibration_evidence as calibration_evidence
import check_k0_archived_aa as archived_aa
import check_k0_performance_holdout as holdout
import check_k0_unknown_login_diagnostic as unknown_diagnostic


class CalibrationTests(unittest.TestCase):
    runner_hash = "a" * 64

    def arms(self):
        import hashlib
        import copy
        base = {key: "fixture" for key in calibration.PROVENANCE}
        base.update(schema_version=1, keylo_sha=calibration.BASE, runner_sha256=self.runner_hash,
                    runtime_binary_sha256="b"*64, images=baseline.IMAGES, concurrency=4,
                    database_pool_size=10, fixture_cleanup_confirmed=True,
                    lock_probe={"blocking_observed": True, "http_status": 401},
                    security_checks={"lock_threshold": 5, "malformed_counter": "denied_then_recovered",
                                     "redis_outage_requests": 5, "redis_outage_denied": 5, "redis_recovery": True},
                    trials=[dict(seed=seed, count=100, http_status={"200": 80, "401": 20},
                                 throughput_rps=50, elapsed_seconds=2, lock_wait_sample_count=10,
                                 lock_wait_positive_samples=0, lock_wait_max_backends=0,
                                 **{key: dict(count=count, p50_ms=1, p95_ms=10, p99_ms=20)
                                    for key, count in calibration.COUNTS.items()})
                            for seed in baseline.SEEDS])
        arms = [{"block": block, "label": label, "result": copy.deepcopy(base)}
                for block, order in enumerate(calibration.ORDER, 1) for label in order]
        for arm in arms:
            self.rehash(arm)
        return arms

    def rehash(self, arm):
        import hashlib
        raw = (json.dumps(arm["result"], indent=2, sort_keys=True, allow_nan=False) + "\n").encode()
        arm["raw_sha256"] = hashlib.sha256(raw).hexdigest()

    def test_identical_pairs_pass_without_claiming_approved_thresholds(self):
        result = calibration.evaluate(self.arms(), self.runner_hash)
        self.assertEqual((result["fixture_runs"], result["paired_trials"],
                          result["measured_workload_requests"]), (8, 12, 2400))
        self.assertTrue(result["within_proposed_noise_budget"])
        self.assertFalse(result["thresholds_approved"])
        self.assertFalse(result["production_slo"])

    def test_outlier_retained_even_when_median_is_unchanged(self):
        arms = self.arms()
        arms[0]["result"]["trials"][0]["all"]["p99_ms"] = 60
        self.rehash(arms[0])
        result = calibration.evaluate(arms, self.runner_hash)
        self.assertEqual(len(result["pairs"]), 12)
        self.assertEqual(result["summary"]["mixed_p99"]["median_symmetric_ratio"], 1)
        self.assertEqual(result["summary"]["mixed_p99"]["worst_symmetric_ratio"], 3)
        self.assertFalse(result["within_proposed_noise_budget"])

    def test_rejects_incomplete_or_reordered_arms(self):
        arms = self.arms()
        for broken in (arms[:-1], list(reversed(arms))):
            with self.assertRaisesRegex(ValueError, "arm order"):
                calibration.evaluate(broken, self.runner_hash)

    def test_rejects_different_binary_or_fixture_controls(self):
        for key, value in (("runtime_binary_sha256", "c"*64), ("fixture_cleanup_confirmed", False),
                           ("database_pool_size", 1), ("runner_sha256", "c"*64)):
            with self.subTest(key=key):
                arms = self.arms()
                arms[1]["result"][key] = value
                self.rehash(arms[1])
                with self.assertRaises(ValueError):
                    calibration.evaluate(arms, self.runner_hash)

    def test_rejects_wrong_seed_counts_or_percentiles(self):
        for key, value in (("seed", 0), ("count", 99), ("throughput_rps", 100),
                           ("all", {"count": 100, "p50_ms": 10, "p95_ms": 2, "p99_ms": 1})):
            with self.subTest(key=key):
                arms = self.arms()
                arms[1]["result"]["trials"][0][key] = value
                self.rehash(arms[1])
                with self.assertRaises(ValueError):
                    calibration.evaluate(arms, self.runner_hash)

    def test_offline_verification_replays_all_raw_files_and_noise_outcome(self):
        import hashlib
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            self.runner_hash = hashlib.sha256(Path(baseline.__file__).read_bytes()).hexdigest()
            arms = self.arms()
            arms[0]["result"]["trials"][0]["all"]["p99_ms"] = 60
            self.rehash(arms[0])
            for arm in arms:
                baseline.publish(directory / f"block-{arm['block']}-{arm['label']}.json", arm["result"])
            result = directory / "result.json"
            baseline.publish(result, calibration.evaluate(arms, self.runner_hash))
            digest = hashlib.sha256(result.read_bytes()).hexdigest()
            scripts = Path(calibration.__file__).parent
            verified = calibration_evidence.verify(directory, digest, scripts)
            self.assertTrue(verified["evidence_complete"])
            self.assertFalse(verified["within_proposed_noise_budget"])
            with self.assertRaisesRegex(ValueError, "independent job evidence"):
                calibration_evidence.verify(directory, "0"*64, scripts)
            (directory / "block-1-A.json").unlink()
            with self.assertRaises(FileNotFoundError):
                calibration_evidence.verify(directory, digest, scripts)

    def test_archive_replays_without_independent_arm_files(self):
        import hashlib
        with tempfile.TemporaryDirectory() as root:
            archive = Path(root) / "archive.json"
            self.runner_hash = hashlib.sha256(Path(baseline.__file__).read_bytes()).hexdigest()
            arms = self.arms()
            arms[0]["result"]["trials"][0]["all"]["p99_ms"] = 60
            self.rehash(arms[0])
            data = calibration.evaluate(arms, self.runner_hash)
            baseline.publish(archive, data)
            expected = hashlib.sha256(archive.read_bytes()).hexdigest()
            result = archived_aa.verify_archive(archive, expected, Path(calibration.__file__).parent)
            self.assertTrue(result["evidence_complete"])
            self.assertFalse(result["within_proposed_noise_budget"])
            self.assertEqual(result["paired_trials"], 12)
            with self.assertRaisesRegex(ValueError, "trusted result digest"):
                archived_aa.verify_archive(archive, "0"*64, Path(calibration.__file__).parent)
            data["arms"].pop()
            archive.unlink()
            baseline.publish(archive, data)
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            with self.assertRaisesRegex(ValueError, "exact archived calibration replay failed"):
                archived_aa.verify_archive(archive, digest, Path(calibration.__file__).parent)

    def test_rejects_altered_arm_digest(self):
        arms = self.arms()
        arms[0]["raw_sha256"] = "0"*64
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            calibration.evaluate(arms, self.runner_hash)


class PerformanceHoldoutTests(unittest.TestCase):
    def arms(self, runner_hash=CalibrationTests.runner_hash):
        arms = CalibrationTests().arms()
        for arm in arms:
            arm["result"].update(keylo_sha=holdout.BASE, runner_sha256=runner_hash)
            arm["raw_sha256"] = holdout.canonical_digest(arm["result"])
        return arms

    def set_unknown(self, arms, arm_index, seed_index, p95):
        arm = arms[arm_index]
        result = arm["result"]["trials"][seed_index]["login_unknown"]
        result.update(p95_ms=p95, p99_ms=max(p95,result["p99_ms"]))
        arm["raw_sha256"] = holdout.canonical_digest(arm["result"])

    def test_absolute_candidate_does_not_rewrite_old_ratio_decision(self):
        arms = self.arms()
        for i, arm in enumerate(arms):
            if arm["label"] == "B":
                for seed in range(3):
                    self.set_unknown(arms, i, seed, 15)
        result = holdout.evaluate(arms, CalibrationTests.runner_hash)
        self.assertFalse(result["within_original_ratio_budget"])
        self.assertTrue(result["within_proposed_holdout_budget"])
        self.assertEqual(result["summary"][holdout.UNKNOWN]["median_absolute_difference_ms"],5)
        self.assertEqual(result["paired_trials"],12)
        self.assertFalse(result["thresholds_approved"])

    def test_worst_absolute_guard_keeps_single_outlier(self):
        arms = self.arms()
        self.set_unknown(arms, 0, 0, 31)
        result = holdout.evaluate(arms, CalibrationTests.runner_hash)
        self.assertFalse(result["within_proposed_holdout_budget"])
        self.assertEqual(result["summary"][holdout.UNKNOWN]["worst_absolute_difference_ms"],21)

    def test_unchanged_throughput_and_latency_guards(self):
        arms = self.arms()
        arms[0]["result"]["trials"][0]["all"]["p99_ms"] = 60
        arms[0]["raw_sha256"] = holdout.canonical_digest(arms[0]["result"])
        self.assertFalse(holdout.evaluate(arms, CalibrationTests.runner_hash)["within_proposed_holdout_budget"])

    def test_rejects_old_source_in_holdout_and_diagnostic_profile(self):
        for change in ({"keylo_sha": calibration.BASE},{"kind":"disposable_unknown_login_profile"}):
            arms = self.arms()
            arms[0]["result"].update(change)
            arms[0]["raw_sha256"] = holdout.canonical_digest(arms[0]["result"])
            with self.subTest(change=change),self.assertRaises(ValueError):
                holdout.evaluate(arms, CalibrationTests.runner_hash)

    def test_replay_rejects_missing_raw_arm_or_changed_result(self):
        import hashlib
        with tempfile.TemporaryDirectory() as root:
            path=Path(root)
            runner_hash=hashlib.sha256(Path(baseline.__file__).read_bytes()).hexdigest()
            arms=self.arms(runner_hash)
            for arm in arms:
                baseline.publish(path/f"block-{arm['block']}-{arm['label']}.json",arm["result"])
            result=path/"result.json"
            baseline.publish(result,holdout.evaluate(arms,runner_hash))
            digest=hashlib.sha256(result.read_bytes()).hexdigest()
            self.assertTrue(holdout.verify(path,digest)["evidence_complete"])
            with self.assertRaisesRegex(ValueError,"trusted CI log"):
                holdout.verify(path,"0"*64)
            (path/"block-1-A.json").unlink()
            with self.assertRaises(FileNotFoundError):
                holdout.verify(path,digest)


class UnknownLoginDiagnosticTests(unittest.TestCase):
    def arms(self):
        arms = CalibrationTests().arms()
        for arm in arms:
            result = arm["result"]
            profile = unknown_diagnostic.PROFILES[arm["label"]]
            result.update(kind="disposable_unknown_login_profile", profile=profile)
            for trial in result["trials"]:
                trial["unknown_login_samples_ms"] = [1] * 10 + [5] * 8 + [10, 20]
                if profile == "without_measured_success":
                    trial.pop("login_ok")
                    trial["readyz"]["count"] = 50
            arm["raw_sha256"] = unknown_diagnostic.digest(result)
        return arms

    def test_matched_position_replacement_only(self):
        jobs = baseline.workload(baseline.SEEDS[0], [f"fixture-{i}" for i in range(8)])
        self.assertEqual(unknown_diagnostic.profile_jobs(jobs, "mixed"), jobs)
        control = unknown_diagnostic.profile_jobs(jobs, "without_measured_success")
        self.assertEqual(len(control), 100)
        self.assertEqual(sum(a != b for a, b in zip(jobs, control)), 20)
        for a, b in zip(jobs, control):
            self.assertEqual(b, ("readyz", None, 200) if a[0] == "login_ok" else a)

    def test_replays_absolute_and_relative_outcomes(self):
        arms = self.arms()
        trial = arms[0]["result"]["trials"][0]
        trial["unknown_login_samples_ms"][-2:] = [15, 30]
        trial["login_unknown"].update(p95_ms=15, p99_ms=30)
        arms[0]["raw_sha256"] = unknown_diagnostic.digest(arms[0]["result"])
        result = unknown_diagnostic.evaluate(arms, CalibrationTests.runner_hash)
        self.assertEqual(result["measured_workload_requests"], 2400)
        self.assertEqual(result["pairs"][0]["mixed_minus_control_ms"], 5)
        self.assertEqual(result["pairs"][0]["mixed_over_control"], 1.5)
        self.assertEqual(result["summary"]["mixed_slower_pairs"], 1)
        self.assertEqual(result["summary"]["equal_pairs"], 11)
        self.assertFalse(result["thresholds_approved"])

    def test_rejects_sample_loss_and_wrong_profiles(self):
        for mutation in ("sample", "profile", "summary", "unexpected_login"):
            arms = self.arms()
            result = arms[1]["result"]
            if mutation == "sample":
                result["trials"][0]["unknown_login_samples_ms"].pop()
            elif mutation == "profile":
                result["profile"] = "mixed"
            elif mutation == "summary":
                result["trials"][0]["login_unknown"]["p95_ms"] = 9
            else:
                result["trials"][0]["login_ok"] = {"count": 20}
            arms[1]["raw_sha256"] = unknown_diagnostic.digest(result)
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                unknown_diagnostic.evaluate(arms, CalibrationTests.runner_hash)

    def test_rounding_enclosure_accepts_actual_short_control_and_rejects_tamper(self):
        # Real failed control retained in the evidence, not a new throughput budget.
        for elapsed, rate in ((.0486, 2058.926), (.0344, 2906.417), (.038, 2628.262),
                              (1.2155, 82.268), (2, 50)):
            with self.subTest(elapsed=elapsed, rate=rate):
                self.assertTrue(unknown_diagnostic.rounded_throughput_consistent(100, elapsed, rate))
        for elapsed, rate in ((.038, 2627), (.038, 2640), (2, 50.1), (0, 50),
                              (.038, float("nan")), (-.038, 2628.262)):
            with self.subTest(elapsed=elapsed, rate=rate):
                self.assertFalse(unknown_diagnostic.rounded_throughput_consistent(100, elapsed, rate))

    def test_profile_rejects_throughput_outside_rounding_enclosure(self):
        arms = self.arms()
        trial = arms[1]["result"]["trials"][0]
        trial.update(elapsed_seconds=.038, throughput_rps=2640)
        arms[1]["raw_sha256"] = unknown_diagnostic.digest(arms[1]["result"])
        with self.assertRaisesRegex(ValueError, "published rounding intervals"):
            unknown_diagnostic.evaluate(arms, CalibrationTests.runner_hash)

    def test_offline_diagnostic_requires_independent_digest_and_every_raw_arm(self):
        import hashlib
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            runner_hash = hashlib.sha256(Path(baseline.__file__).read_bytes()).hexdigest()
            arms = self.arms()
            for arm in arms:
                arm["result"]["runner_sha256"] = runner_hash
                arm["raw_sha256"] = unknown_diagnostic.digest(arm["result"])
                baseline.publish(directory / f"block-{arm['block']}-{arm['label']}.json", arm["result"])
            path = directory / "result.json"
            baseline.publish(path, unknown_diagnostic.evaluate(arms, runner_hash))
            expected = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertTrue(unknown_diagnostic.verify(directory, expected)["evidence_complete"])
            with self.assertRaisesRegex(ValueError, "independent job evidence"):
                unknown_diagnostic.verify(directory, "0"*64)
            raw = directory / "block-1-A.json"
            raw.write_text(raw.read_text() + "\n")
            with self.assertRaisesRegex(ValueError, "arm digest mismatch"):
                unknown_diagnostic.verify(directory, expected)
            raw.unlink()
            with self.assertRaises(FileNotFoundError):
                unknown_diagnostic.verify(directory, expected)

    def test_rejects_incomplete_or_mismatched_provenance(self):
        arms = self.arms()
        with self.assertRaises(ValueError):
            unknown_diagnostic.evaluate(arms[:-1], CalibrationTests.runner_hash)
        arms[1]["result"]["runtime_binary_sha256"] = "c" * 64
        arms[1]["raw_sha256"] = unknown_diagnostic.digest(arms[1]["result"])
        with self.assertRaises(ValueError):
            unknown_diagnostic.evaluate(arms, CalibrationTests.runner_hash)


class BaselineTests(unittest.TestCase):
    def test_auth_commit_denial_matches_frozen_public_error_not_internal_detail(self):
        expected = {"code": 1006, "error": "database_error", "message": "Database error"}
        good = auth_commit.verify_auth_denial((500, expected, 1.0))
        self.assertTrue(all(v is True for k,v in good.items() if k != "status"))
        for body in (dict(expected, error="Failed to create refresh session"),
                     dict(expected, message="synthetic-private-diagnostic"),
                     dict(expected, access_token="synthetic-private-diagnostic"),
                     dict(expected, refresh_token="synthetic-private-diagnostic"),
                     dict(expected, code=1006.0)):
            with self.subTest(body_kind=list(body)), self.assertRaises(RuntimeError):
                auth_commit.verify_auth_denial((500, body, 1.0))
            summary = auth_commit.denial_summary((500, body, 1.0))
            self.assertNotIn("synthetic-private-diagnostic", json.dumps(summary))
        with self.assertRaises(RuntimeError):
            auth_commit.verify_auth_denial((200, expected, 1.0))

    def test_failed_auth_commit_diagnostic_is_published_but_cannot_pass_cli(self):
        with tempfile.TemporaryDirectory() as root:
            target = Path(root) / "failure.json"
            result = dict(kind="disposable_failed_auth_commit_ack", all_controls_passed=False,
                          fixture_cleanup_confirmed=True,
                          diagnostic=auth_commit.failed_diagnostic([], 1, "before_commit",
                              "public_error_contract_mismatch",
                              dict(response=auth_commit.denial_summary((500, {}, 1.0)))))
            argv = ["runner", "--source", root, "--expected-sha", "a"*40,
                    "--observation-base-sha", "b"*40, "--auth-cancel-observation",
                    "--auth-commit-ack", "--confirm-disposable-local-docker", "--output", str(target)]
            with patch("sys.argv", argv), patch.object(baseline, "benchmark", return_value=result), \
                    patch("builtins.print"), self.assertRaises(SystemExit) as exit:
                baseline.main()
            self.assertEqual(exit.exception.code, 1)
            self.assertEqual(json.loads(target.read_text()), result)

    def test_auth_commit_cut_requires_session_phase_two_insert_acks_and_exact_commit(self):
        for arm in ("before_commit", "after_commit"):
            cut = auth_commit.CutState(arm)
            self.assertFalse(cut.frontend(b"Q", b"COMMIT\0", []))
            self.assertFalse(cut.backend(b"C", b"INSERT 0 1\0", []))
            self.assertFalse(cut.frontend(b"Q", b"COMMIT WORK\0", auth_commit.PENDING))
            with self.assertRaises(RuntimeError):
                cut.frontend(b"Q", b"COMMIT\0", auth_commit.PENDING)
            for _ in range(2):
                self.assertFalse(cut.backend(b"C", b"INSERT 0 1\0", auth_commit.PENDING))
            self.assertIs(cut.frontend(b"Q", b"COMMIT\0", auth_commit.PENDING),
                          arm == "before_commit")
            if arm == "after_commit":
                self.assertFalse(cut.backend(b"C", b"ROLLBACK\0", auth_commit.PENDING))
                self.assertTrue(cut.backend(b"C", b"COMMIT\0", auth_commit.PENDING))
            self.assertEqual(cut.report(), dict(inserts=2,
                commit_forwarded=arm == "after_commit",
                cut="commit_not_forwarded" if arm == "before_commit" else "commit_complete_not_forwarded"))

    def auth_commit_rows(self):
        rows = []
        for i, arm in enumerate(auth_commit.ARMS, 1):
            before = arm == "before_commit"
            n = 0 if before else 1
            rows.append(dict(trial=i, arm=arm, wire=dict(inserts=2, commit_forwarded=not before,
                             cut="commit_not_forwarded" if before else "commit_complete_not_forwarded"),
                             initial=auth_commit.state(0, 0), after_cut=auth_commit.state(n, 1),
                             after_recovery=auth_commit.state(n+1, 2),
                             markers=auth_commit.PENDING+["drop:session_insert_pending"],
                             http_status=500, credential_fields_absent=True, public_error_contract=True,
                             old_backend_exited=True,
                             new_backend=True, readiness=200, recovery_status=200,
                             recovery_markers=auth_commit.SUCCESS, http_ms=12.0))
        return rows

    def test_auth_commit_verify_rejects_lost_ack_as_rollback_or_credential_delivery(self):
        import copy
        rows = self.auth_commit_rows()
        auth_commit.verify_trials(rows)
        for index,key,value in ((1,"after_cut",auth_commit.state(0,1)),
                (0,"credential_fields_absent",False),(0,"public_error_contract",False),
                (0,"new_backend",False),
                (1,"markers",auth_commit.SUCCESS),(1,"http_ms",float("nan"))):
            bad=copy.deepcopy(rows)
            bad[index][key]=value
            with self.subTest(index=index,key=key),self.assertRaises(RuntimeError):
                auth_commit.verify_trials(bad)

    def test_auth_commit_offline_verifier_checks_digest_provenance_complete_windows_and_state(self):
        import copy
        import hashlib

        scripts = Path(__file__).resolve().parent
        def window(label, elapsed, count):
            return dict(window=label, elapsed_ms=elapsed, intersecting_intervals=count,
                        disturbed_intervals=0, max_interval_ms=20,
                        max_disturbed_overlap_ms=0, timing_disturbed=False)
        rows = [window("all_trials", 1500, 80)] + [
            window(f"trial_{i}_{suffix}", 100, 6)
            for i in range(1,7) for suffix in ("fault_http","recovery")]
        data = dict(kind="disposable_auth_commit_ack", schema_version=1,
                    fixture_cleanup_confirmed=True, observation_base_sha=auth_evidence.BASE,
                    source_tree_sha=auth_evidence.TREE, cargo_lock_sha256=auth_evidence.LOCK,
                    database_migrations=46, database_pool_size=1, session_policy="multi_session",
                    images=baseline.IMAGES, postgres_version="17.12", redis_version="8.6.2",
                    rustc="rustc 1.100.1 (synthetic)", keylo_sha="a"*40,
                    runtime_binary_sha256="b"*64, trials=self.auth_commit_rows(),
                    wire_totals=dict(startup=7,cancel=0,invalid=0,relay_error=0),
                    heartbeat=dict(schema_version=1,target_interval_ms=20,
                        disturbed_interval_ms=250,samples=101,heartbeat_cpu_ms=20,
                        application_affinity=[0,1,2,3],heartbeat_affinity=[0,1,2,3],
                        shares_application_cpus=True,windows=rows))
        for key,path in auth_evidence.PROVENANCE.items():
            data[key] = hashlib.sha256((scripts/path).read_bytes()).hexdigest()
        raw = json.dumps(data).encode()
        digest = hashlib.sha256(raw).hexdigest()
        summary = auth_evidence.verify_raw(raw,digest,scripts)
        self.assertEqual(summary,dict(complete=True,clean_timing=True,baseline_state_matched=True,
            trials=6,fixture_cleanup_confirmed=True,before_commit_zero_pairs=3,after_commit_one_pair=3))
        with self.assertRaises(RuntimeError):
            auth_evidence.verify_raw(raw+b" ",digest,scripts)
        for key,value in (("kind","disposable_failed_auth_commit_ack"),
                          ("fixture_cleanup_confirmed",False),("runner_sha256","0"*64),
                          ("wire_totals",dict(startup=6,cancel=0,invalid=0,relay_error=0))):
            with self.subTest(key=key),self.assertRaises(RuntimeError):
                auth_evidence.verify(dict(data,**{key:value}),scripts)
        missing=copy.deepcopy(data)
        missing["heartbeat"]["windows"].pop()
        with self.assertRaises(RuntimeError):
            auth_evidence.verify(missing,scripts)
        partial=copy.deepcopy(data)
        partial["trials"][1]["after_cut"]=auth_commit.state(0,1)
        with self.assertRaises(RuntimeError):
            auth_evidence.verify(partial,scripts)
        disturbed=copy.deepcopy(data)
        for w in disturbed["heartbeat"]["windows"][:2]:
            w.update(disturbed_intervals=1,timing_disturbed=True,
                     max_interval_ms=300,max_disturbed_overlap_ms=30)
        self.assertFalse(auth_evidence.verify(disturbed,scripts)["clean_timing"])

    def test_auth_commit_framing_rejects_invalid_length(self):
        import asyncio
        import struct

        async def frame(body):
            reader = asyncio.StreamReader()
            reader.feed_data(body)
            reader.feed_eof()
            return await auth_commit.read_frame(reader)

        payload=b"COMMIT\0"
        header=b"Q"+struct.pack("!I",len(payload)+4)
        self.assertEqual(asyncio.run(frame(header+payload)),(header,payload))
        for size in (0,3,auth_commit.MAX_FRAME+1):
            with self.assertRaises(ValueError):
                asyncio.run(frame(b"Q"+struct.pack("!I",size)))

    def test_published_auth_commit_evidence_preserves_ambiguous_durable_state(self):
        import hashlib

        path = Path(__file__).resolve().parents[1] / "docs/design/fixtures/K0_AUTH_COMMIT_ACK.json"
        raw = path.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "be5619d39efc1db0539d4a6ab99a69f607c2bdc5f712edc4ecc11ec09e8028c0")
        data = json.loads(raw)
        self.assertEqual(data["kind"],"disposable_auth_commit_ack")
        self.assertIs(data["fixture_cleanup_confirmed"],True)
        auth_commit.verify_trials(data["trials"])
        self.assertTrue(auth_evidence.verify_heartbeat(data["heartbeat"],data["trials"]))
        self.assertEqual(data["wire_totals"],dict(startup=7,cancel=0,invalid=0,relay_error=0))
        for row in data["trials"]:
            with self.subTest(trial=row["trial"]):
                n = 0 if row["arm"]=="before_commit" else 1
                self.assertEqual(row["after_cut"],auth_commit.state(n,1))
                self.assertEqual(row["after_recovery"],auth_commit.state(n+1,2))
                self.assertEqual(row["http_status"],500)
                self.assertIs(row["credential_fields_absent"],True)
                self.assertIs(row["public_error_contract"],True)

    def test_published_single_takeover_evidence_preserves_partial_side_effects(self):
        import hashlib

        path = Path(__file__).resolve().parents[1] / "docs/design/fixtures/K0_SINGLE_SESSION_CANCEL.json"
        raw = path.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "7f86f787ef737ea0e80adc2cd1c100ac07ac9f472d3dcbca72740cd479d18c28")
        data = json.loads(raw)
        self.assertIs(data["fixture_cleanup_confirmed"], True)
        self.assertEqual(data["session_policy"], "single_user_session")
        self.assertEqual(data["observation_base_sha"], "55b7ea758d1892a84533fc4485d16e11a7ebec2f")
        single_cancel.verify_trials(data["trials"])
        for i, row in enumerate(data["trials"]):
            with self.subTest(trial=row["trial"]):
                self.assertIs(row["still_blocked_before_release"], True)
                self.assertEqual(row["state_after_release"], single_cancel.state(
                    1, 1, 0, 1 if i < 3 else 2, 1, 0 if i < 3 else 1))
                self.assertEqual(row["old_refresh_status"], 401)
                self.assertEqual(row["recovery_login_status"], 200)
        windows = data["heartbeat"]["windows"]
        self.assertEqual([w["window"] for w in windows], ["all_trials"] + [
            f"trial_{i}_{suffix}" for i in range(1, 7)
            for suffix in ("disconnect_observation", "recovery_controls")])
        self.assertEqual(data["heartbeat"]["samples"], 1261)
        self.assertEqual(windows[0]["max_interval_ms"], 20.318)
        self.assertTrue(all(w["timing_disturbed"] is False
                            and w["disturbed_intervals"] == 0 for w in windows))

    def test_single_takeover_cancel_distinguishes_revoked_old_session_and_recovery(self):
        import copy
        trials=[]
        for i,stage in enumerate(single_cancel.STAGES,1):
            early=i<=3
            before=single_cancel.state(1,1,1,1,0,0) if early else single_cancel.state(1,1,0,2,1,1)
            blocked=before.copy() if early else {k:v for k,v in before.items() if k not in ("token_rows","active_pairs")}
            markers=[f"phase:{p}" for p in lifecycle.PHASES[:3 if early else 4]]+[f"drop:{'user_lookup_completed' if early else 'session_insert_pending'}"]
            trials.append(dict(trial=i,stage=stage,initial_state=single_cancel.state(1,1,1,1,0,0),
                ordinary_login_conflict=409,blocked_before_disconnect=True,client_socket_closed=True,
                state_while_blocked=blocked,still_blocked_before_release=True,held_ms=1010,post_release_ms=2010,
                markers_before_release=markers,markers_after_release=markers.copy(),state_after_release=before,
                readiness_after_release=200,old_refresh_status=200 if early else 401,recovery_login_status=200,
                state_after_recovery=single_cancel.state(2,3,1,2,1,1) if early else single_cancel.state(2,2,1,3,1,1)))
        single_cancel.verify_trials(trials)
        late_autocommit=copy.deepcopy(trials)
        late_autocommit[0].update(state_after_release=single_cancel.state(1,1,0,1,1,0),
            old_refresh_status=401,state_after_recovery=single_cancel.state(2,2,1,2,1,0))
        single_cancel.verify_trials(late_autocommit)
        for index,key,value in ((3,"old_refresh_status",200),(0,"old_refresh_status",401),
             (3,"state_after_release",single_cancel.state(2,2,1,2,1,1)),
             (3,"state_while_blocked",single_cancel.state(1,1,0,2,1,1)),
             (0,"markers_after_release",[]),(0,"held_ms",float("inf"))):
            bad=copy.deepcopy(trials)
            bad[index][key]=value
            with self.subTest(index=index,key=key),self.assertRaises(RuntimeError):
                single_cancel.verify_trials(bad)

    def test_commit_ack_probe_requires_distinct_server_outcomes_despite_client_io_error(self):
        import copy
        def arm(injection, rows):
            return dict(commit_error="IoUnexpectedEof",error_ms=0.5,injection=injection,
                        independent_rows_after_cut=rows,original_backend_exited=True,
                        fresh_backend=True,same_pool_reusable=True,uncommitted_row_invisible=True)
        data = dict(max_connections=1,acquire_timeout_ms=3000,direct_commit_control=True,
                    trials=[dict(trial=i,before_commit=arm("commit_not_forwarded",0),
                                 after_commit=arm("commit_complete_not_forwarded",1)) for i in range(1,6)])
        commit_ack.verify_results(data)
        for branch,key,value in (("after_commit","independent_rows_after_cut",0),
                                 ("before_commit","independent_rows_after_cut",1),
                                 ("after_commit","injection","commit_not_forwarded"),
                                 ("after_commit","same_pool_reusable",False),
                                 ("before_commit","commit_error","success"),
                                 ("after_commit","error_ms",float("nan"))):
            bad = copy.deepcopy(data)
            bad["trials"][0][branch][key]=value
            with self.subTest(branch=branch,key=key),self.assertRaises(RuntimeError):
                commit_ack.verify_results(bad)
        with self.assertRaises(RuntimeError):
            commit_ack.verify_results(dict(data,direct_commit_control=False))

    def test_commit_ack_probe_source_rejects_non_example_diff(self):
        with patch.object(commit_ack, "run", side_effect=["revision", "", "revision base", "M\tsrc/lib.rs"]):
            with self.assertRaisesRegex(RuntimeError,"other than isolated example"):
                commit_ack.validate_source(Path("."),"revision","base")

    def wire_evidence_fixture(self):
        import copy
        import hashlib
        windows = []
        def row(label, elapsed):
            return dict(window=label, elapsed_ms=elapsed, intersecting_intervals=(elapsed+19)//20,
                        max_interval_ms=20, disturbed_intervals=0, max_disturbed_overlap_ms=0,
                        timing_disturbed=False)
        windows.append(row("all_trials", 24000))
        trials = []
        counts = dict(startup=0, cancel=0, invalid=0, relay_error=0)
        for i in range(1, 7):
            stage = "before_user_lookup" if i <= 3 else "before_session_insert"
            pending = "user_lookup_pending" if i <= 3 else "session_insert_pending"
            markers = [f"phase:{p}" for p in lifecycle.PHASES[:lifecycle.PHASES.index(pending)+1]] + [f"drop:{pending}"]
            state = dict(sessions=0, token_rows=0, active_pairs=0, success_audits=0 if i <= 3 else 1)
            control = {k:v+1 for k,v in state.items()}
            trials.append(dict(trial=i, stage=stage, blocked_before_disconnect=True,
                client_socket_closed=True, still_waiting_before_release=True,
                audit_before_disconnect=state["success_audits"], samples=35,
                post_release_observation_ms=2005, healthz_during_lock=200,
                readiness_after_release=200, positive_control_login=200,
                state_after_disconnect_release=state, state_after_positive_control=control,
                wire_observation=dict(before_release=counts.copy(), after_readiness=counts.copy(),
                    disconnect_observation_ms=1010, readiness_elapsed_ms=4, same_backend_after_readiness=True,
                    original_backend_present_after_readiness=True, ready_status=200),
                handler_lifecycle=lifecycle.verify_lifecycle(stage,markers,markers,diagnostic.EXPECTED),
                normal_login_diagnostic=dict(outcome="response",status=200,credential=True,elapsed_ms=400,
                    markers=[dict(marker=m,observed_ms=j) for j,m in enumerate(diagnostic.EXPECTED)],
                    state_counts=control.copy(),samples=5,max_sample_gap_ms=100,process_cpu_ms=350)))
            for suffix, elapsed in (("disconnect_observation",1010),("recovery_login_http",400),("recovery_login_observation",500)):
                windows.append(row(f"trial_{i}_{suffix}",elapsed))
        data = dict(kind="disposable_auth_cancel_wire_observation",schema_version=1,
            fixture_cleanup_confirmed=True,observation_base_sha=wire_evidence.BASE,source_tree_sha=wire_evidence.TREE,
            database_migrations=46,database_pool_size=1,session_policy="multi_session",images=baseline.IMAGES,
            rustc="rustc 1.100.1 (test)", keylo_sha="a"*40,runtime_binary_sha256="b"*64,
            cargo_lock_sha256=wire_evidence.LOCK,wire_control_before=copy.deepcopy(wire_evidence.CONTROL),
            wire_control_after=copy.deepcopy(wire_evidence.CONTROL),wire_totals=dict(startup=3,cancel=2,invalid=0,relay_error=0),
            trials=trials,heartbeat=dict(schema_version=1,target_interval_ms=20,disturbed_interval_ms=250,
                samples=1500,heartbeat_cpu_ms=15,application_affinity=[0,1,2,3],heartbeat_affinity=[4],
                shares_application_cpus=False,windows=windows))
        scripts = Path(__file__).parent
        for key, path in {
            "runner_sha256":"check_k0_runtime_baseline.py", "wire_helper_sha256":"check_k0_pg_cancel_wire.py",
            "heartbeat_helper_sha256":"check_k0_heartbeat.py","patch_sha256":"k0_auth_cancel_observation.patch",
            "helper_sha256":"check_k0_auth_cancel_observation.py",
        }.items():
            data[key] = hashlib.sha256((scripts/path).read_bytes()).hexdigest()
        return data

    def test_offline_wire_acceptance_checks_complete_provenance_and_controls(self):
        import copy
        data = self.wire_evidence_fixture()
        scripts = Path(__file__).parent
        result = wire_evidence.verify(data, scripts)
        self.assertTrue(result["complete"] and result["clean_timing"] and result["baseline_state_matched"])
        for key, value in (("fixture_cleanup_confirmed",False),("source_tree_sha","bad"),
                           ("runner_sha256","bad"),("wire_control_after",None),("trials",data["trials"][:-1]),
                           ("kind","disposable_failed_auth_cancel_wire_diagnostic"),("cargo_lock_sha256","f"*64)):
            with self.subTest(key=key),self.assertRaises(RuntimeError):
                wire_evidence.verify(dict(data,**{key:value}),scripts)
        bad = copy.deepcopy(data)
        bad["heartbeat"]["windows"].pop()
        with self.assertRaises(RuntimeError):
            wire_evidence.verify(bad,scripts)
        bad = copy.deepcopy(data)
        bad["wire_totals"]["cancel"] = 1
        with self.assertRaises(RuntimeError):
            wire_evidence.verify(bad,scripts)

    def test_offline_wire_disturbed_timing_is_not_clean_acceptance(self):
        data = self.wire_evidence_fixture()
        data["heartbeat"]["windows"][0].update(timing_disturbed=True,disturbed_intervals=1,
            max_interval_ms=300,max_disturbed_overlap_ms=300)
        report = wire_evidence.verify(data,Path(__file__).parent)
        self.assertTrue(report["complete"])
        self.assertFalse(report["clean_timing"])

    def test_heartbeat_distinguishes_overlapping_and_disjoint_gaps(self):
        ms = 1_000_000
        samples = [t*ms for t in (0, 20, 40, 340, 360, 380)]
        rows = heartbeat.summarize(samples, [("clean", 1*ms, 40*ms),
                                             ("overlap", 30*ms, 50*ms),
                                             ("after", 340*ms, 379*ms)])
        self.assertFalse(rows[0]["timing_disturbed"])
        self.assertTrue(rows[1]["timing_disturbed"])
        self.assertEqual(rows[1]["max_interval_ms"], 300)
        self.assertEqual(rows[1]["max_disturbed_overlap_ms"], 10)
        self.assertFalse(rows[2]["timing_disturbed"])

    def test_heartbeat_rejects_uncovered_or_invalid_samples(self):
        for samples, windows in (([0, 20], [("late", 1, 21)]),
                                 ([0, 20], [("empty", 10, 10)]),
                                 ([0, 20, 20], [("duplicate", 1, 20)]),
                                 ([0, -1], [("regression", 0, 1)])):
            with self.subTest(samples=samples, windows=windows), self.assertRaises(RuntimeError):
                heartbeat.summarize(samples, windows)

    def test_heartbeat_child_covers_live_window_and_is_reaped(self):
        import os
        import time
        with heartbeat.Heartbeat(sorted(os.sched_getaffinity(0))[:1]) as sampler:
            start = time.monotonic_ns()
            time.sleep(.08)
            sampler.mark("live", start)
        self.assertEqual(sampler.process.returncode, 0)
        self.assertEqual([w["window"] for w in sampler.report["windows"]], ["all_trials", "live"])
        self.assertGreaterEqual(sampler.report["samples"], 2)
        self.assertGreaterEqual(sampler.report["windows"][1]["elapsed_ms"], 80)

    def test_heartbeat_child_reaped_on_experiment_exception(self):
        import os
        with self.assertRaisesRegex(ValueError, "fixture failed"):
            with heartbeat.Heartbeat(sorted(os.sched_getaffinity(0))[:1]) as sampler:
                raise ValueError("fixture failed")
        self.assertEqual(sampler.process.returncode, 0)
        self.assertIsNone(sampler.report)

    def test_relay_diagnostic_keeps_timeouts_distinct_from_success(self):
        import copy
        good = dict(outcome="response", status=200, credential=True, elapsed_ms=22,
                    max_sample_gap_ms=10, process_cpu_ms=12, samples=2,
                    markers=[{"marker": name, "observed_ms": index}
                             for index, name in enumerate(diagnostic.EXPECTED)],
                    state_counts=dict(sessions=1, token_rows=1, active_pairs=1, success_audits=1))
        trials = [dict(trial=i, arm=arm, startup_ms=100,
                       registration=dict(outcome="response", status=200, credential=False, elapsed_ms=12),
                       login=copy.deepcopy(good)) for i, arm in enumerate(diagnostic.ORDER, 1)]
        self.assertTrue(diagnostic.verify_trials(trials))
        trials[1]["login"].update(outcome="timeout", status=None, credential=None, elapsed_ms=12000)
        self.assertFalse(diagnostic.verify_trials(trials))
        trials[1]["login"]["credential"] = True
        with self.assertRaises(RuntimeError):
            diagnostic.verify_trials(trials)

    def test_relay_diagnostic_rejects_success_without_state_and_ordered_markers(self):
        import copy
        good = dict(outcome="response", status=200, credential=True, elapsed_ms=22,
                    max_sample_gap_ms=10, process_cpu_ms=12, samples=2,
                    markers=[{"marker": name, "observed_ms": index}
                             for index, name in enumerate(diagnostic.EXPECTED)],
                    state_counts=dict(sessions=1, token_rows=1, active_pairs=1, success_audits=1))
        trials = [dict(trial=i, arm=arm, startup_ms=100,
                       registration=dict(outcome="response", status=200, credential=False, elapsed_ms=12),
                       login=copy.deepcopy(good)) for i, arm in enumerate(diagnostic.ORDER, 1)]
        for mode in ("count", "marker", "arm"):
            bad = copy.deepcopy(trials)
            if mode == "count":
                bad[0]["login"]["state_counts"]["sessions"] = 0
            elif mode == "marker":
                bad[0]["login"]["markers"].pop()
            else:
                bad[0]["arm"] = "relay"
            with self.assertRaises(RuntimeError):
                diagnostic.verify_trials(bad)

    def test_failed_wire_diagnostic_cannot_claim_success_or_complete_trials(self):
        import copy
        counts = dict(startup=0, cancel=0, invalid=0, relay_error=0)
        obs = dict(before_release=counts, after_readiness=counts,
                   disconnect_observation_ms=1000, readiness_elapsed_ms=3,
                   same_backend_after_readiness=True, original_backend_present_after_readiness=True,
                   ready_status=200)
        data = dict(failed_trial=1, stage="before_user_lookup", completed_trials=[],
                    wire_observation=obs, normal_login_diagnostic=dict(outcome="timeout",
                    status=None, credential=None, elapsed_ms=12000, samples=100,
                    max_sample_gap_ms=150, process_cpu_ms=1000))
        wire.verify_failed_wire_diagnostic(data)
        for change in ("trial", "success", "sequence"):
            bad = copy.deepcopy(data)
            if change == "trial":
                bad["failed_trial"] = 2
            elif change == "success":
                bad["normal_login_diagnostic"].update(outcome="response", status=200, credential=True)
            else:
                bad["stage"] = "before_session_insert"
            with self.assertRaises(RuntimeError):
                wire.verify_failed_wire_diagnostic(bad)

    def test_wire_cached_binary_requires_full_isolated_build_provenance(self):
        evidence = dict(kind="disposable_instrumented_auth_cancel_observation",
                        fixture_cleanup_confirmed=True, keylo_sha="rev", source_tree_sha="tree",
                        runtime_binary_sha256="binary", rustc="rust", observation_base_sha="base",
                        patch_sha256="patch", cargo_lock_sha256="lock", binary_origin="locked release build")
        args = ("rev", "tree", "binary", "rust", "base", "patch", "lock")
        baseline.verify_cached_auth_wire_binary(evidence, *args)
        for key in evidence:
            with self.assertRaises(RuntimeError):
                baseline.verify_cached_auth_wire_binary(dict(evidence, **{key: None}), *args)

    def test_wire_classifier_accepts_only_complete_supported_header_types(self):
        import struct
        self.assertEqual(wire.classify_header(struct.pack("!II", 16, wire.CANCEL)), "cancel")
        self.assertEqual(wire.classify_header(struct.pack("!II", 32, wire.STARTUP)), "startup")
        for packet in (b"", struct.pack("!II", 8, wire.CANCEL),
                       struct.pack("!II", 8, 80877103), struct.pack("!II", 10001, wire.STARTUP)):
            with self.subTest(packet=packet), self.assertRaises(ValueError):
                wire.classify_header(packet)

    def test_wire_proxy_forwards_complete_cancel_and_counts_only_type(self):
        import socket
        import struct
        import threading
        packet = struct.pack("!IIII", 16, wire.CANCEL, 42, 123)
        seen = []
        with socket.socket() as server:
            server.bind(("127.0.0.1", 0))
            server.listen()
            server.settimeout(5)
            def receive():
                client, _ = server.accept()
                with client:
                    client.settimeout(5)
                    received = b""
                    while len(received) < 16:
                        chunk = client.recv(16 - len(received))
                        if not chunk:
                            break
                        received += chunk
                    seen.append(received)
            receiver = threading.Thread(target=receive, daemon=True)
            receiver.start()
            proxy = wire.WireProxy(server.getsockname()[1])
            try:
                with socket.create_connection(("127.0.0.1", proxy.listen_port), timeout=5) as client:
                    client.sendall(packet[:3])
                    client.sendall(packet[3:])
                    # libpq waits for server EOF without first sending FIN.
                    self.assertEqual(client.recv(1), b"")
                receiver.join(5)
                self.assertEqual(seen, [packet])
                self.assertEqual(proxy.snapshot(), dict(startup=0, cancel=1, invalid=0, relay_error=0))
            finally:
                proxy.close()

    def test_wire_delta_rejects_unknown_invalid_or_regressing_counts(self):
        zero = dict(startup=0, cancel=0, invalid=0, relay_error=0)
        self.assertEqual(wire.delta(zero, dict(zero, cancel=1))["cancel"], 1)
        for bad in (dict(zero, startup=-1), dict(zero, invalid=1), dict(zero, relay_error=1), dict(zero, extra=0)):
            with self.assertRaises(RuntimeError):
                wire.delta(zero, bad)

    def test_wire_result_requires_readiness_and_consistent_backend_observation(self):
        import copy
        zero = dict(startup=0, cancel=0, invalid=0, relay_error=0)
        good = dict(before_release=zero, after_readiness=dict(zero, startup=1),
                    disconnect_observation_ms=1001, readiness_elapsed_ms=20,
                    same_backend_after_readiness=False, original_backend_present_after_readiness=False,
                    ready_status=200)
        wire.verify_wire_trial(good)
        for changes in (dict(ready_status=503), dict(disconnect_observation_ms=999),
                        dict(readiness_elapsed_ms=float("nan")), dict(same_backend_after_readiness=True),
                        dict(before_release=dict(zero, cancel=1))):
            bad = copy.deepcopy(good)
            bad.update(changes)
            with self.assertRaises(RuntimeError):
                wire.verify_wire_trial(bad)

    def test_workload_is_repeatable_and_has_expected_mix(self):
        accounts = [f"user-{i}" for i in range(8)]
        first = baseline.workload(baseline.SEEDS[0], accounts)
        self.assertEqual(first, baseline.workload(baseline.SEEDS[0], accounts))
        self.assertNotEqual(first, baseline.workload(baseline.SEEDS[1], accounts))
        self.assertEqual(len(first), 100)
        self.assertEqual(baseline.Counter(row[0] for row in first),
                         {"login_ok": 20, "login_unknown": 20, "readyz": 30, "jwks": 30})

    def test_percentiles_and_metrics(self):
        self.assertEqual(baseline.percentile([40, 10, 30, 20], .50), 20)
        self.assertEqual(baseline.percentile([40, 10, 30, 20], .99), 40)
        with self.assertRaises(ValueError):
            baseline.percentile([], .95)
        rows = [("login_ok", 200, 2.0), ("login_unknown", 401, 4.0)]
        result = baseline.metrics(rows, 1.0)
        self.assertEqual(result["throughput_rps"], 2)
        self.assertEqual(result["http_status"], {"200": 1, "401": 1})
        self.assertEqual(result["all"]["p99_ms"], 4)
        with self.assertRaises(ValueError):
            baseline.metrics(rows, 0)

    def test_credential_assertions_fail_closed(self):
        baseline.assert_response((200, {"access_token": "synthetic"}, 1), 200, True)
        baseline.assert_response((401, {}, 1), 401)
        for row, status, credential in [
            ((429, {"access_token": "synthetic"}, 1), 429, False),
            ((200, {}, 1), 200, True),
            ((503, {}, 1), 429, False),
        ]:
            with self.assertRaises(RuntimeError):
                baseline.assert_response(row, status, credential)

    def test_http_pool_denials_require_public_error_and_no_token_fields(self):
        body = {"code": 1006, "error": "database_error", "message": "Database error"}
        self.assertEqual(baseline.verify_http_pool_denial((500, body, 30000), 500,
                         "database_error")["http_status"], 500)
        ready = {"error_code": "database_not_ready"}
        self.assertEqual(baseline.verify_http_pool_denial((503, ready, 2000), 503,
                         "database_not_ready")["http_status"], 503)
        for status, payload, error in [
            (500, dict(body, refresh_token=None), "database_error"),
            (500, dict(body, message="private connection detail"), "database_error"),
            (503, {"error_code": "redis_not_ready"}, "database_not_ready"),
            (503, dict(ready, id_token="synthetic"), "database_not_ready"),
        ]:
            with self.assertRaises(RuntimeError):
                baseline.verify_http_pool_denial((status, payload, 2000), status, error)

    def test_cached_http_binary_requires_exact_verified_source_and_binary(self):
        evidence = {"kind": "disposable_public_schema_catalog", "fixture_cleanup_confirmed": True,
                    "keylo_sha": "commit", "source_tree_sha": "tree",
                    "runtime_binary_sha256": "digest", "rustc": "toolchain"}
        baseline.verify_cached_http_binary(evidence, "commit", "tree", "digest", "toolchain")
        for key in evidence:
            with self.assertRaises(RuntimeError):
                baseline.verify_cached_http_binary(dict(evidence, **{key: None}),
                                                   "commit", "tree", "digest", "toolchain")

    def test_role_catalog_rejects_inconsistent_relation_inventory(self):
        session = {"current_role": "postgres", "login_role": "postgres"}
        results = [[(session,)], [({"name": "postgres"},)], [], [({"owner": "postgres"},)],
                   [({"owner": "postgres"},)], [({"name": "users", "kind": "r"},)], [], []]
        def connection():
            conn = Mock()
            conn.execute.side_effect = [Mock(fetchall=Mock(return_value=rows)) for rows in results]
            return conn
        self.assertEqual(roles.collect_role_catalog(connection(), ["users"])["session"], session)
        with self.assertRaises(RuntimeError):
            roles.collect_role_catalog(connection(), ["users", "unexpected"])

    def test_fixture_timeout_is_applied_to_docker_commands_without_shortening_explicit_limit(self):
        docker = baseline.Docker(False, "synthetic", 300)
        with patch.object(baseline, "run") as run:
            docker.call("info")
            docker.call("run", timeout=120)
            docker.call("run", timeout=600)
        self.assertEqual([c.kwargs["timeout"] for c in run.call_args_list], [300, 300, 600])

    def test_cleanup_only_removes_owned_containers(self):
        docker = baseline.Docker(False, "synthetic")
        docker.call = Mock(side_effect=["owned-a\nowned-b", "", "", ""])
        docker.cleanup()
        self.assertEqual(docker.call.call_args_list, [
            call("ps", "-aq", "--filter", "label=keylo.k0.fixture=synthetic"),
            call("rm", "-f", "-v", "owned-a"),
            call("rm", "-f", "-v", "owned-b"),
            call("ps", "-aq", "--filter", "label=keylo.k0.fixture=synthetic"),
        ])

    def test_cleanup_failure_is_not_suppressed(self):
        docker = baseline.Docker(False, "synthetic")
        docker.owned = Mock(side_effect=[["a"], ["a"]])
        docker.call = Mock()
        with self.assertRaisesRegex(RuntimeError, "remain"):
            docker.cleanup()

    def test_publication_does_not_replace_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "result.json"
            baseline.publish(target, {"complete": True})
            self.assertEqual(json.loads(target.read_text()), {"complete": True})
            with self.assertRaises(FileExistsError):
                baseline.publish(target, {"complete": False})
            self.assertEqual(json.loads(target.read_text()), {"complete": True})
            self.assertEqual(list(Path(directory).iterdir()), [target])

    def test_publication_does_not_leave_partial_file(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "result.json"
            with self.assertRaises(ValueError):
                baseline.publish(target, {"invalid": float("nan")})
            self.assertFalse(target.exists())
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_ports_are_distinct(self):
        ports = baseline.reserve_ports()
        self.assertEqual(len(set(ports)), 3)
        self.assertTrue(all(0 < port < 65536 for port in ports))

    def test_readiness_timeout_is_an_error(self):
        with patch.object(baseline.time, "monotonic", side_effect=[0, 1]):
            with self.assertRaisesRegex(RuntimeError, "not confirmed"):
                baseline.poll(lambda: False, timeout=.1)

    def test_acquire_parser_uses_only_sqlx_success_fields(self):
        log = (
            "2026-12-15T00:00:00Z INFO sqlx::pool::acquire: acquired connection acquired_after_secs=0.001\n"
            "2026-12-15T00:00:01Z WARN sqlx::pool::acquire: slow acquired connection acquired_after_secs=2.5 slow_acquire_threshold_secs=2\n"
            "2026-12-15T00:00:02Z INFO unrelated: acquired_after_secs=123 secret=private-fixture\n"
            "\x1b[32m2026-12-15T00:00:03Z INFO\x1b[0m sqlx::pool::acquire: acquired connection acquired_after_secs=1e-3\n"
        )
        self.assertEqual(baseline.acquisition_durations(log), {
            "count": 3, "min_ms": 1.0, "max_ms": 2500.0,
            "p50_ms": 1.0, "p95_ms": 2500.0, "p99_ms": 2500.0})
        self.assertEqual(baseline.acquisition_durations("unrelated"), {"count": 0})
        with self.assertRaises(ValueError):
            baseline.acquisition_durations("sqlx::pool::acquire: acquired_after_secs=nan")
        with self.assertRaises(ValueError):
            baseline.acquisition_durations("sqlx::pool::acquire: acquired_after_secs=-0.1")

    def test_lock_parser_does_not_count_partial_wait_or_other_sessions(self):
        lines = [
            "2026-12-15 00:00:00.000 UTC [123] keylo-k0-runtime LOG: process 123 still waiting for AccessShareLock on relation 1 after 20.1 ms",
            "2026-12-15 00:00:00.125 UTC [123] keylo-k0-runtime LOG: process 123 acquired AccessShareLock on relation 1 after 125.4 ms",
            "2026-12-15 00:00:00.130 UTC [125] keylo-k0-observer LOG: process 125 acquired AccessShareLock on relation 1 after 555.0 ms",
            "DETAIL: secret=private-fixture",
        ]
        self.assertEqual(baseline.lock_durations(lines), {
            "completed": {"count": 1, "min_ms": 125.4, "max_ms": 125.4,
                          "p50_ms": 125.4, "p95_ms": 125.4, "p99_ms": 125.4},
            "still_waiting_events": 1,
        })
        self.assertEqual(baseline.lock_durations(lines, 999), {"completed": {"count": 0},
                                                               "still_waiting_events": 0})
        self.assertEqual(baseline.lock_durations(lines, 123), baseline.lock_durations(lines))
        self.assertEqual(baseline.lock_durations([]), {"completed": {"count": 0},
                                                       "still_waiting_events": 0})

    def test_short_lock_parser_separates_calibration_and_threshold_buckets(self):
        def line(app, action, value, pid=123):
            return (f"2026-12-15 00:00:00.000 UTC [{pid}] {app} LOG: "
                    f"process {pid} {action} AccessShareLock on relation 1 after {value} ms")
        lines = [line(baseline.APP_NAME, "still waiting for", 1.0),
                 line(baseline.APP_NAME, "acquired", 1.234),
                 line(baseline.APP_NAME, "acquired", 19.999),
                 line(baseline.APP_NAME, "acquired", 20.0),
                 line(baseline.CALIBRATION_APP, "acquired", 5.0),
                 line("keylo-k0-observer", "acquired", 7.0)]
        data = baseline.short_lock_durations(lines)
        self.assertEqual(data["completed_below_20_ms"]["count"], 2)
        self.assertEqual(data["completed_below_20_ms"]["min_ms"], 1.234)
        self.assertEqual(data["completed_at_or_above_20_ms"]["count"], 1)
        self.assertEqual(data["still_waiting_events"], 1)
        calibration = baseline.short_lock_durations(lines, baseline.CALIBRATION_APP, 123)
        self.assertEqual(calibration["completed_below_20_ms"]["count"], 1)
        self.assertEqual(baseline.short_lock_durations(lines, expected_pid=999),
                         baseline.short_lock_durations([]))

    def test_hot_account_workload_uses_one_user_without_changing_mix(self):
        jobs = baseline.short_lock_workload(baseline.SEEDS[0], ["one"], "hot_account")
        self.assertEqual([user for kind, user, _ in jobs if kind == "login_ok"], ["one"] * 20)
        self.assertEqual(baseline.Counter(kind for kind, _, _ in jobs),
                         {"login_ok": 20, "login_unknown": 20, "readyz": 30, "jwks": 30})
        with self.assertRaises(ValueError):
            baseline.short_lock_workload(baseline.SEEDS[0], ["one", "two"], "hot_account")

    def test_short_lock_trial_validation_preserves_zero_and_rejects_invalid_duration(self):
        trials = []
        for index, seed in enumerate(baseline.SEEDS):
            for profile, workers, actual_seed in (("mixed", 4, seed), ("hot_account", 12, seed + 100)):
                trials.append({"round": index + 1, "seed": actual_seed, "profile": profile,
                               "concurrency": workers, "count": 100,
                               "http_status": {"200": 80, "401": 20},
                               "natural_lock_observation": baseline.short_lock_durations([])})
        baseline.verify_short_lock_trials(trials)
        trials[0]["natural_lock_observation"]["completed_below_20_ms"] = {
            "count": 1, "min_ms": 20, "p50_ms": 20, "p95_ms": 20, "p99_ms": 20, "max_ms": 20}
        with self.assertRaises(RuntimeError):
            baseline.verify_short_lock_trials(trials)

    def test_valid_disconnect_validation_distinguishes_state_and_control(self):
        import copy
        trials = []
        for i in range(1, 7):
            state = dict(sessions=1, token_rows=1, active_pairs=1, success_audits=1)
            trials.append(dict(trial=i, stage="before_user_lookup" if i <= 3 else "before_session_insert",
                blocked_before_disconnect=True, client_socket_closed=True, audit_before_disconnect=0 if i <= 3 else 1,
                samples=30, still_waiting_before_release=True, post_release_observation_ms=2001.0,
                state_after_disconnect_release=state,
                healthz_during_lock=200, readiness_after_release=200, positive_control_login=200,
                state_after_positive_control={k:v+1 for k,v in state.items()}))
        baseline.verify_valid_disconnect_trials(trials)
        for change in ("active_pairs", "audit_before_disconnect", "positive_control_login"):
            invalid = copy.deepcopy(trials)
            if change == "active_pairs":
                invalid[0]["state_after_disconnect_release"][change] = 0
            else:
                invalid[0][change] = 500
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                baseline.verify_valid_disconnect_trials(invalid)
        # A cancelled request with no state side effect is also a valid
        # observation, not a requirement for the frozen historical runtime.
        trials[0]["state_after_disconnect_release"] = {k:0 for k in
            trials[0]["state_after_disconnect_release"]}
        trials[0]["state_after_positive_control"] = {k:1 for k in
            trials[0]["state_after_positive_control"]}
        baseline.verify_valid_disconnect_trials(trials)

    def test_paired_observation_balanced_schedule_and_workload(self):
        pairs = overhead.schedule()
        self.assertEqual(len(pairs), 12)
        for i in range(0, len(pairs), 2):
            a, b = pairs[i:i+2]
            self.assertEqual(a[:2], b[:2])
            self.assertNotEqual(a[2], b[2])
        self.assertEqual(sum(pairs[i][2] for i in range(0,12,2)), 3)
        off = overhead.jobs_for(pairs[0][1], "user-a", "off")
        on = overhead.jobs_for(pairs[0][1], "user-b", "on")
        self.assertEqual([(k,s) for k,_,s in off], [(k,s) for k,_,s in on])
        self.assertTrue(set(n for k,n,_ in off if k=="login_unknown").isdisjoint(
            n for k,n,_ in on if k=="login_unknown"))

    def test_paired_observer_intervals_and_validation(self):
        import copy
        interval = overhead.gaps_summary([10.0, 10.2, 75.0])
        self.assertEqual(interval["gaps_at_or_above_50ms"], 1)
        self.assertEqual(interval["max_ms"], 75)
        with self.assertRaises(RuntimeError):
            overhead.gaps_summary([])
        trials = []
        for pair, seed, enabled in overhead.schedule():
            lock = baseline.short_lock_durations([])
            lock["still_waiting_events"] = int(enabled)
            trials.append(dict(pair=pair, seed=seed, log_lock_waits=enabled, concurrency=12,
                count=100, http_status={"200":80,"401":20}, throughput_rps=60,
                all={"p99_ms":900}, keylo_cpu_seconds=6, observer_tick_intervals=interval,
                natural_lock_log_events=lock))
        overhead.verify_trials(trials)
        invalid = copy.deepcopy(trials)
        invalid[0]["natural_lock_log_events"]["still_waiting_events"] = 1
        with self.assertRaises(RuntimeError):
            overhead.verify_trials(invalid)

    def test_auth_lifecycle_observation_distinguishes_pending_drop_from_success(self):
        control = [f"phase:{p}" for p in lifecycle.PHASES] + ["drop:returned_success"]
        for stage, index in (("before_user_lookup", 1), ("before_session_insert", 3)):
            prefix = [f"phase:{p}" for p in lifecycle.PHASES[:index+1]]
            cancelled = prefix + [f"drop:{lifecycle.PHASES[index]}"]
            self.assertTrue(lifecycle.verify_lifecycle(stage, cancelled, cancelled, control)["drop_before_lock_release"])
            self.assertFalse(lifecycle.verify_lifecycle(stage, prefix, cancelled, control)["drop_before_lock_release"])
            with self.assertRaises(RuntimeError):
                lifecycle.verify_lifecycle(stage, prefix, control, control)
            with self.assertRaises(RuntimeError):
                lifecycle.verify_lifecycle(stage, prefix, cancelled, cancelled)

    def test_lifecycle_parser_only_exports_static_markers(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "log"
            path.write_text("private unrelated line\nK0_AUTH_LIFECYCLE phase=entered\n"
                            "K0_AUTH_LIFECYCLE drop=user_lookup_pending\n")
            self.assertEqual(lifecycle.read_markers(path, 0), ["phase:entered", "drop:user_lookup_pending"])
            path.write_text("K0_AUTH_LIFECYCLE phase=unexpected\n")
            with self.assertRaises(RuntimeError):
                lifecycle.read_markers(path, 0)

    def test_lifecycle_source_rejects_wrong_diff(self):
        sha, base = "a" * 40, "b" * 40
        with patch.object(lifecycle, "run", side_effect=[sha + " " + base, "different patch"]):
            with self.assertRaisesRegex(RuntimeError, "differs from tracked patch"):
                lifecycle.validate_source(Path("."), sha, base)

    def test_log_history_must_be_append_only(self):
        self.assertEqual(baseline.new_log_lines(["start"], ["start", "event"]), ["event"])
        with self.assertRaisesRegex(RuntimeError, "history changed"):
            baseline.new_log_lines(["start"], ["different"])

    def test_observe_requires_acquisition_events(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "log"
            path.write_text("unrelated\n")
            docker = Mock()
            docker.logs.return_value = []
            with self.assertRaisesRegex(RuntimeError, "no successful"):
                baseline.observe_end(docker, "pg", path, (0, []))

    def test_observation_source_rejects_wrong_parent_or_patch(self):
        with patch.object(baseline, "run", return_value="different parent"):
            with self.assertRaisesRegex(RuntimeError, "one isolated patch"):
                baseline.validate_observation_source(Path("."), "a" * 40, "b" * 40)
        with patch.object(baseline, "run", side_effect=[
                "a" * 40 + " " + "b" * 40, "different patch"]):
            with self.assertRaisesRegex(RuntimeError, "does not match"):
                baseline.validate_observation_source(Path("."), "a" * 40, "b" * 40)

    def test_schema_catalog_consistent_fixture_inventory(self):
        sql = Mock(side_effect=[
            [("users", "r", False, False)],
            [("users", 1, "id", "uuid", True, "", "", None)],
            [("users", "users_pkey", "p", True, False, False, "PRIMARY KEY (id)")],
            [("users", "users_pkey", True, True, True, "CREATE UNIQUE INDEX users_pkey")],
            [],
        ])
        result = baseline.collect_catalog(sql, ["users"])
        self.assertEqual(result["columns"][0]["column"], "id")
        self.assertEqual(result["constraints"][0]["type"], "p")
        self.assertTrue(result["indexes"][0]["valid"])
        self.assertEqual(result["policies"], [])
        self.assertEqual(sql.call_count, 5)

    def test_schema_catalog_rejects_inconsistent_or_empty_catalog(self):
        for tables, columns, expected in [
            ([], [], []),
            ([("users", "r", False, False)], [], ["users"]),
            ([("users", "r", False, False)],
             [("other", 1, "id", "uuid", True, "", "", None)], ["users"]),
            ([("users", "r", False, False)], [], ["other"]),
        ]:
            with self.subTest(tables=tables, expected=expected):
                with self.assertRaises(RuntimeError):
                    baseline.collect_catalog(Mock(side_effect=[tables, columns, [], [], []]), expected)
        with self.assertRaisesRegex(RuntimeError, "row shape"):
            baseline.collect_catalog(Mock(return_value=[("users",)]), ["users"])

    def test_keystone_migrations_are_exact_and_ignore_formatter(self):
        with patch.object(keystone, "run", return_value=(
                "priv/repo/migrations/.formatter.exs\n"
                "priv/repo/migrations/20260101000002_b.exs\n"
                "priv/repo/migrations/20260101000001_a.exs")):
            self.assertEqual(keystone.migration_versions(Path(".")),
                             [20260101000001, 20260101000002])
        for text in ("", "priv/repo/migrations/untracked.exs",
                     "priv/repo/migrations/20260101000001_a.exs\n"
                     "priv/repo/migrations/20260101000001_b.exs"):
            with patch.object(keystone, "run", return_value=text):
                with self.assertRaises(RuntimeError):
                    keystone.migration_versions(Path("."))

    def test_keystone_ledger_requires_exact_version_set(self):
        keystone.verify_ledger([1, 2], [1, 2])
        for expected, actual in [([1, 2], [1]), ([1, 2], [1, 3]),
                                 ([1, 2], [1, 2, 3]), ([], [])]:
            with self.assertRaises(RuntimeError):
                keystone.verify_ledger(expected, actual)

    def test_keystone_fixture_env_does_not_inherit_external_settings(self):
        with patch.dict(keystone.os.environ, {
                "DATABASE_URL": "unrelated", "POSTGRES_HOST": "external",
                "POSTGRES_PASSWORD": "private", "MIX_TEST_PARTITION": "2",
                "PHX_SERVER": "true", "MIX_ENV": "prod", "PATH": "/usr/bin"},
                clear=True):
            env = keystone.migration_env(Path("/private-fixture"), Path("/mix"),
                                         Path("/hex"), 12345, "fixture", "synthetic")
        self.assertEqual(env["POSTGRES_HOST"], "127.0.0.1")
        self.assertEqual(env["POSTGRES_PASSWORD"], "synthetic")
        self.assertEqual(env["MIX_ENV"], "test")
        self.assertEqual(env["POSTGRES_PORT"], "12345")
        for key in ("DATABASE_URL", "MIX_TEST_PARTITION", "PHX_SERVER"):
            self.assertNotIn(key, env)

    def test_pool_failure_validation_requires_all_real_probe_invariants(self):
        result = {"max_connections": 1, "acquire_timeout_ms": 500, "cancel_hold_ms": 50,
                  "trials": [{"trial": i,
                              "pool_exhaustion": {"outcome": "PoolTimedOut", "elapsed_ms": 500.1, "reusable": True},
                              "pending_cancellation": {"outcome": "cancelled", "elapsed_from_pending_ms": 50.1, "reusable": True},
                              "closed_pool": {"outcome": "PoolClosed", "elapsed_ms": 0.1}}
                             for i in range(1, 6)]}
        pool_probe.verify_results(result)
        result["trials"][0]["pending_cancellation"]["elapsed_from_pending_ms"] = 49.9
        with self.assertRaises(RuntimeError):
            pool_probe.verify_results(result)
        result["trials"][0]["pending_cancellation"]["elapsed_from_pending_ms"] = 50.1
        result["trials"][0]["pool_exhaustion"]["reusable"] = False
        with self.assertRaises(RuntimeError):
            pool_probe.verify_results(result)

    def test_disconnect_observation_accepts_both_actual_outcomes(self):
        trials = [{"trial": i, "blocked_before_disconnect": True,
                   "client_socket_closed": True, "samples": 3, "observation_ms": 2001.0,
                   "cleared_while_lock_held": False, "first_clear_observed_ms": None,
                   "still_waiting_before_release": True, "healthz_during_lock": 200,
                   "readiness_after_release": 200, "valid_login_after_release": 200}
                  for i in range(1, 4)]
        baseline.verify_http_disconnect_trials(trials)
        trials[0].update(cleared_while_lock_held=True, first_clear_observed_ms=30.0,
                         observation_ms=30.0, still_waiting_before_release=False)
        baseline.verify_http_disconnect_trials(trials)
        trials[0]["still_waiting_before_release"] = True
        with self.assertRaises(RuntimeError):
            baseline.verify_http_disconnect_trials(trials)

    def test_connection_failure_requires_observed_fault_and_fresh_backend(self):
        result = {"max_connections": 1, "acquire_timeout_ms": 500,
                  "trials": [{"trial": i,
                              "handshake_timeout": {"outcome": "PoolTimedOut", "elapsed_ms": 500.1,
                                                    "startup_packet_observed": True, "same_pool_reusable": True},
                              "post_permit_cancellation": {"outcome": "cancelled", "cancel_join_ms": 0.1,
                                                           "after_connect_observed": True, "fresh_backend": True,
                                                           "same_pool_reusable": True}}
                             for i in range(1, 6)]}
        connection_probe.verify_results(result)
        result["trials"][0]["post_permit_cancellation"]["fresh_backend"] = False
        with self.assertRaises(RuntimeError):
            connection_probe.verify_results(result)
        result["trials"][0]["post_permit_cancellation"]["fresh_backend"] = True
        result["trials"][0]["handshake_timeout"]["elapsed_ms"] = 499.9
        with self.assertRaises(RuntimeError):
            connection_probe.verify_results(result)

    def test_tls_probe_requires_observed_handshake_and_verified_recovery(self):
        import copy
        expected = dict(wrong_ca_rejected=True, wrong_ca_outcome="IoInvalidDataUnknownIssuer",
                        ssl_refusal_rejected=True,
                        refusal_no_plaintext=True, client_hello_observed=True,
                        stall_outcome="PoolTimedOut", stall_elapsed_ms=501.0,
                        same_pool_verified_tls_reusable=True, pg_stat_ssl=True, proxy_close="eof")
        data = {"max_connections": 1, "acquire_timeout_ms": 500,
                "trials": [{"trial": i, "result": expected.copy()} for i in range(1, 6)]}
        tls_probe.verify_results(data)
        for key, value in expected.items():
            invalid = copy.deepcopy(data)
            invalid["trials"][0]["result"][key] = False if value is True else (
                "unexpected" if isinstance(value, str) else 499.9)
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                tls_probe.verify_results(invalid)
        invalid = copy.deepcopy(data)
        invalid["trials"][0]["result"]["stall_elapsed_ms"] = float("nan")
        with self.assertRaises(RuntimeError):
            tls_probe.verify_results(invalid)

    def test_tls_probe_source_rejects_non_example_diff(self):
        sha, base = "a" * 40, "b" * 40
        with patch.object(tls_probe, "run", side_effect=[
                sha, "", sha + " " + base, "M\tsrc/db/mod.rs"]):
            with self.assertRaisesRegex(RuntimeError, "other than isolated example"):
                tls_probe.validate_source(Path("."), sha, base)

    def test_transport_probe_requires_actual_disconnect_and_rollback(self):
        import copy
        expected = dict(blocked_before_cut=True, query_error="IoUnexpectedEof",
                        error_ms=0.5, still_blocked_after_cut_before_release=True,
                        original_backend_exited_after_release=True, fresh_backend=True,
                        same_pool_reusable=True, uncommitted_marker_absent=True,
                        proxy_close="eof")
        data = {"max_connections": 1, "acquire_timeout_ms": 3000,
                "trials": [{"trial": i, "result": expected.copy()} for i in range(1, 6)]}
        transport_probe.verify_results(data)
        for key, value in expected.items():
            invalid = copy.deepcopy(data)
            invalid["trials"][0]["result"][key] = (
                "unknown" if isinstance(value, str) else -1 if key == "error_ms" else 1)
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                transport_probe.verify_results(invalid)
        data["trials"][0]["result"]["still_blocked_after_cut_before_release"] = False
        transport_probe.verify_results(data)

    def test_transport_probe_source_rejects_non_example_diff(self):
        sha, base = "a" * 40, "b" * 40
        with patch.object(transport_probe, "run", side_effect=[
                sha, "", sha + " " + base, "M\tsrc/db/mod.rs"]):
            with self.assertRaisesRegex(RuntimeError, "other than isolated example"):
                transport_probe.validate_source(Path("."), sha, base)

    def test_pool_probe_source_rejects_non_example_diff(self):
        sha, base = "a" * 40, "b" * 40
        with patch.object(pool_probe, "run", side_effect=[
                sha, "", sha + " " + base, "M\tsrc/db/mod.rs"]):
            with self.assertRaisesRegex(RuntimeError, "other than isolated example"):
                pool_probe.validate_source(Path("."), sha, base)

    def test_command_failure_does_not_expose_stderr(self):
        failed = Mock(returncode=7, stdout="", stderr="private-fixture-value")
        with patch.object(baseline.subprocess, "run", return_value=failed):
            with self.assertRaisesRegex(RuntimeError, r"fake failed \(exit 7\)") as error:
                baseline.run(["fake"])
        self.assertNotIn("private-fixture-value", str(error.exception))


if __name__ == "__main__":
    unittest.main()

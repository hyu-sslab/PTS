#!/usr/bin/env python3
"""Accounting and health regression tests."""

import importlib.util
import contextlib
import csv
import io
import json
from pathlib import Path
import struct
import tempfile
import time
import unittest
from unittest import mock


SPEC = importlib.util.spec_from_file_location("trp_retention", Path(__file__).with_name("trp-retention-x86.py"))
RETENTION = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RETENTION)


class RetentionTests(unittest.TestCase):
    def test_source_snapshot_preserves_untracked_files_and_hashes_saved_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "checkout"
            output = Path(temporary) / "results"
            filename = "arch/x86_pts/pts_retention.c"
            original = source / filename
            original.parent.mkdir(parents=True)
            original.write_bytes(b"untracked detector source\n")
            hashes = RETENTION.snapshot_sources(source, output)
            saved = output / "source" / filename
            self.assertEqual(saved.read_bytes(), original.read_bytes())
            self.assertEqual(hashes, {filename: RETENTION.sha256_file(saved)})
            original.write_bytes(b"later edit\n")
            self.assertEqual(saved.read_bytes(), b"untracked detector source\n")
            self.assertNotEqual(hashes[filename], RETENTION.sha256_file(original))

    def test_source_snapshot_allows_missing_other_architecture(self):
        with tempfile.TemporaryDirectory() as temporary:
            self.assertEqual(RETENTION.snapshot_sources(Path(temporary) / "missing",
                                                       Path(temporary) / "results"), {})

    def test_x86_requires_exception_recovery_control(self):
        fixture = self.fixture()
        fixture[2]["detector_arch"] = "x86_64"
        result = self.verdict(fixture)
        self.assertEqual(result["verdict"], "FAIL")
        self.assertIn("exception_recovery_control_missing", result["failure_reasons"])
        fixture[1]["control_exception"] = 1
        self.assertEqual(self.verdict(fixture)["verdict"], "PASS")

    def test_x86_extended_controls_require_boundaries_and_nonzero_vector_coverage(self):
        fixture = self.fixture()
        fixture[2]["detector_arch"] = "x86_64"
        fixture[1].update(control_exception=1, control_coverage="trp_idt_v1",
                          control_boundaries=2, control_vector_expected=33,
                          control_vector_entries=33)
        self.assertEqual(self.verdict(fixture)["verdict"], "PASS")
        for changes, reason in (
                ({"control_boundaries": 1}, "boundary_controls_incomplete"),
                ({"control_vector_entries": 32}, "vector_controls_incomplete"),
                ({"control_vector_expected": 0, "control_vector_entries": 0},
                 "vector_controls_incomplete"),
                ({"control_coverage": "unknown"}, "unknown_control_coverage")):
            with self.subTest(changes=changes):
                controls = dict(fixture[1], **changes)
                result = RETENTION.evaluate(fixture[0], controls, *fixture[2:])
                self.assertEqual(result["verdict"], "FAIL")
                self.assertIn(reason, result["failure_reasons"])

    def test_requested_twelve_hours_is_not_twenty_four_hour_pass(self):
        fixture = self.fixture()
        fixture[0]["profile"]["requested_seconds"] = 43200
        fixture[2].update(seconds=43200, elapsed_ns=43200 * 1000000000,
                          remote_tlbi_control="absent")
        result = self.verdict(fixture)
        self.assertTrue(result["requested_run_complete"])
        self.assertEqual(result["verdict"], "INCONCLUSIVE")
        fixture[2]["elapsed_ns"] -= 1
        self.assertFalse(self.verdict(fixture)["requested_run_complete"])

    def test_wait_controls_rejects_incomplete_x86_vector_coverage(self):
        args = RETENTION.parser().parse_args(
            ["run", "--platform", "fixture", "--output", "/tmp/example"])
        state = dict(self.fixture()[1], **RETENTION.requested_control_profile(args))
        state.update(id=2, state="complete", detector_arch="x86_64",
                     control_exception=1, control_coverage="trp_idt_v1",
                     control_boundaries=2, control_vector_expected=33,
                     control_vector_entries=33)
        recorder = mock.Mock()
        recorder.status.return_value = state
        with mock.patch.object(RETENTION, "read_status", return_value=("", {"id": 1})), \
                mock.patch.object(RETENTION, "write_command"):
            self.assertEqual(RETENTION.wait_controls(args, recorder), state)
            state["control_vector_entries"] = 32
            with self.assertRaisesRegex(RuntimeError, "vector_controls_incomplete"):
                RETENTION.wait_controls(args, recorder)

    def test_summary_csv_keeps_requested_completion_separate_from_strict_verdict(self):
        fixture = self.fixture()
        fixture[0]["profile"]["requested_seconds"] = 43200
        fixture[2].update(seconds=43200, elapsed_ns=43200 * 1000000000,
                          remote_tlbi_control="absent")
        summary = self.verdict(fixture)
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            RETENTION.write_summary(output, summary)
            with (output / "summary.csv").open() as stream:
                row = next(csv.DictReader(stream))
            self.assertEqual(row["verdict"], "INCONCLUSIVE")
            self.assertEqual(row["requested_run_complete"], "True")

    def test_new_coverage_cannot_downgrade_to_legacy_offline(self):
        fixture = self.fixture()
        fixture[2].update(detector_arch="x86_64", control_coverage="trp_idt_v1")
        complete = dict(fixture[1], control_exception=1, control_coverage="trp_idt_v1",
                        control_boundaries=2, control_vector_expected=33,
                        control_vector_entries=33)
        for key in ("control_exception", "control_coverage", "control_boundaries",
                    "control_vector_expected", "control_vector_entries"):
            with self.subTest(missing=key):
                controls = dict(complete)
                del controls[key]
                result = RETENTION.evaluate(fixture[0], controls, *fixture[2:])
                self.assertEqual(result["verdict"], "FAIL")
                self.assertFalse(result["requested_run_complete"])
        fixture[2].pop("detector_arch")
        result = RETENTION.evaluate(fixture[0], {}, *fixture[2:])
        self.assertEqual(result["verdict"], "FAIL")

    def test_requested_completion_requires_clean_completed_nonempty_run(self):
        for changes in ({"state": "stopped"}, {"n_main": 0, "expected_rejects": 0,
                         "attempted": 0}, {"last_error": -5}):
            with self.subTest(changes=changes):
                fixture = self.fixture()
                fixture[2].update(changes)
                self.assertFalse(self.verdict(fixture)["requested_run_complete"])
        fixture = self.fixture()
        fixture[4].append("health_failure")
        self.assertFalse(self.verdict(fixture)["requested_run_complete"])

    def test_snapshot_hashes_copy_even_when_original_changes_during_copy(self):
        with tempfile.TemporaryDirectory() as temporary:
            source, output = Path(temporary) / "checkout", Path(temporary) / "results"
            filenames = ("arch/x86_pts/pts_exec_scan.c", "arch/x86_pts/include/asm/pts_exec_scan.h",
                         "arch/x86_pts/pts_retention_chain.h")
            for filename in filenames:
                original = source / filename
                original.parent.mkdir(parents=True, exist_ok=True)
                original.write_bytes(b"captured bytes")
            real_copy = RETENTION.shutil.copyfile
            def changing_copy(original, saved):
                real_copy(original, saved)
                original.write_bytes(b"concurrent edit")
            with mock.patch.object(RETENTION.shutil, "copyfile", side_effect=changing_copy):
                hashes = RETENTION.snapshot_sources(source, output)
            self.assertEqual(set(hashes), set(filenames))
            for filename in filenames:
                saved = output / "source" / filename
                self.assertEqual(hashes[filename], RETENTION.sha256_file(saved))
                self.assertNotEqual(hashes[filename], RETENTION.sha256_file(source / filename))

    def test_final_extended_coverage_is_validated_independently(self):
        fixture = self.fixture()
        coverage = dict(detector_arch="x86_64", control_exception=1,
                        control_coverage="trp_idt_v1", control_boundaries=2,
                        control_vector_expected=33, control_vector_entries=33)
        fixture[1].update(coverage)
        fixture[2].update(coverage)
        self.assertTrue(self.verdict(fixture)["requested_run_complete"])
        for key in coverage:
            if key == "detector_arch":
                continue
            with self.subTest(missing=key):
                final = dict(fixture[2])
                del final[key]
                result = RETENTION.evaluate(*fixture[:2], final, *fixture[3:])
                self.assertEqual(result["verdict"], "FAIL")
                self.assertFalse(result["requested_run_complete"])

    def test_recovered_exception_run_can_finish_without_retention_pass(self):
        fixture = self.fixture()
        fixture[2].update(exception_policy="continue_recovered", attempted=1002,
                          unexpected_exceptions=3, incomplete_or_unclassified=3)
        result = self.verdict(fixture)
        self.assertEqual(result["failure_reasons"], [])
        self.assertEqual(result["verdict"], "INCONCLUSIVE")
        self.assertTrue(result["requested_run_complete"])
        self.assertIn("recovered_exception_trials_excluded", result["incomplete_prerequisites"])
        self.assertEqual(result["final"]["n_main"], 999)

    def test_recovery_policy_does_not_hide_decoy_or_unknown_outcome(self):
        for changes in (
                dict(decoy_detections=1, expected_rejects=998),
                dict(incomplete_or_unclassified=4, attempted=1003),
                dict(last_error=-5)):
            with self.subTest(changes=changes):
                fixture = self.fixture()
                fixture[2].update(exception_policy="continue_recovered", attempted=1002,
                                  unexpected_exceptions=3, incomplete_or_unclassified=3)
                fixture[2].update(changes)
                result = self.verdict(fixture)
                self.assertEqual(result["verdict"], "FAIL")
                self.assertFalse(result["requested_run_complete"])

    def test_recovered_exception_heartbeat_requires_classified_progress(self):
        status, health = self.heartbeat_fixture()
        status.update(exception_policy="continue_recovered", attempted=1002,
                      unexpected_exceptions=3, incomplete_or_unclassified=3)
        self.assertEqual(RETENTION.format_run_heartbeat(status, health, [], previous_n_main=998),
                         "[00:30] Heartbeat: OK")
        self.assertIsNone(RETENTION.format_run_heartbeat(status, health, [], previous_n_main=999))
        status.update(trial_active=1, attempted=1003, incomplete_or_unclassified=4)
        self.assertIsNotNone(RETENTION.format_run_heartbeat(status, health, [], previous_n_main=998))
        status["incomplete_or_unclassified"] = 5
        self.assertIsNone(RETENTION.format_run_heartbeat(status, health, [], previous_n_main=998))

    def test_recovery_policy_does_not_relax_controls(self):
        fixture = self.fixture()
        fixture[2].update(exception_policy="continue_recovered", attempted=1002,
                          unexpected_exceptions=3, incomplete_or_unclassified=3)
        fixture[1]["controls_ok"] = 0
        self.assertEqual(self.verdict(fixture)["verdict"], "FAIL")

    def fixture(self):
        manifest = {"bare_metal_attested": True, "platform_description": "fixture ARM board",
                    "virtualization_probe": {"returncode": 1},
                    "topology": {"smt": "not_present"}, "kernel_config": {"sha256": "fixture"},
                    "critical_audit": {"critical_sequence_preserved": True},
                    "control_profile": {"cpu": 0, "pages": 128, "shuffle": 0,
                                        "seed": 1, "leaf_bytes": 4096,
                                        "local_pressure": 1},
                    "profile": {"cpu": 0, "pages": 128, "shuffle": 0, "seed": 1,
                                "leaf_bytes": 4096, "local_pressure": 1,
                                "option": "both", "requested_seconds": 86400}}
        final = {"state": "complete", "attempted": 999, "n_main": 999,
                 "expected_rejects": 999, "decoy_detections": 0,
                 "unexpected_exceptions": 0, "incomplete_or_unclassified": 0,
                 "elapsed_ns": 86400 * 1000000000, "trial_active": 0,
                 "remote_tlbi_control": "verified", "last_error": 0,
                 "cpu": 0, "seconds": 86400, "pages": 128, "shuffle": 0, "seed": 1,
                 "leaf_bytes": 4096, "local_pressure": 1}
        controls = {"controls_ok": 1, "control_baseline": 1, "control_positive": 73,
                    "control_expected": 73, "cpu": 0, "pages": 128,
                    "shuffle": 0, "seed": 1, "leaf_bytes": 4096,
                    "local_pressure": 1}
        return manifest, controls, final, [{}, {}], []

    def verdict(self, fixture):
        return RETENTION.evaluate(*fixture)

    def test_parse_kernel_fields_and_reject_duplicates(self):
        self.assertEqual(RETENTION.parse_status("state=running\nid=0002 seed=0xbeef\n"),
                         {"state": "running", "id": 2, "seed": 0xbeef})
        with self.assertRaises(ValueError):
            RETENTION.parse_status("state=running n_main=1 n_main=2")

    def test_no_certification_without_remote_tlbi_control(self):
        fixture = self.fixture()
        fixture[2]["remote_tlbi_control"] = "absent"
        result = self.verdict(fixture)
        self.assertEqual(result["verdict"], "INCONCLUSIVE")
        self.assertNotIn("over 999 PTBR", result["supported_statement"])

    def test_exact_success_invariant(self):
        result = self.verdict(self.fixture())
        self.assertEqual(result["verdict"], "PASS")
        self.assertIn("999 PTBR switches", result["supported_statement"])

    def test_one_decoy_is_failure(self):
        fixture = self.fixture()
        fixture[2].update(expected_rejects=998, decoy_detections=1)
        self.assertEqual(self.verdict(fixture)["verdict"], "FAIL")

    def test_exception_is_unclassified_not_a_completed_write(self):
        fixture = self.fixture()
        fixture[2].update(attempted=1000, unexpected_exceptions=1,
                          incomplete_or_unclassified=1)
        result = self.verdict(fixture)
        self.assertEqual(result["verdict"], "FAIL")
        self.assertNotIn("attempt_accounting_mismatch", result["failure_reasons"])
        self.assertNotIn("write_accounting_mismatch", result["failure_reasons"])

    def test_counts_cannot_be_inferred_from_attempts(self):
        fixture = self.fixture()
        fixture[2]["n_main"] = 1000
        self.assertIn("write_accounting_mismatch", self.verdict(fixture)["failure_reasons"])

    def test_positive_controls_must_cover_every_requested_offset(self):
        fixture = self.fixture()
        fixture[1]["control_positive"] -= 1
        self.assertIn("controls_not_passed", self.verdict(fixture)["failure_reasons"])

    def test_partial_time_and_emulator_never_certify(self):
        fixture = self.fixture()
        fixture[2]["elapsed_ns"] = 60 * 1000000000
        fixture[0]["virtualization_probe"] = {"returncode": 0, "output": "qemu"}
        result = self.verdict(fixture)
        self.assertEqual(result["verdict"], "INCONCLUSIVE")
        self.assertIn("emulated_or_virtual_platform", result["incomplete_prerequisites"])

    def test_profile_change_is_failure(self):
        fixture = self.fixture()
        fixture[2]["pages"] = 512
        self.assertIn("kernel_profile_mismatch_pages", self.verdict(fixture)["failure_reasons"])

    def test_offline_duration_mismatch_is_failure(self):
        fixture = self.fixture()
        fixture[2]["seconds"] = 43200
        self.assertIn("kernel_profile_mismatch_seconds", self.verdict(fixture)["failure_reasons"])

    def test_control_profile_is_verified_online_and_offline(self):
        fixture = self.fixture()
        fixture[1]["pages"] = 512
        self.assertIn("control_profile_mismatch_pages", self.verdict(fixture)["failure_reasons"])
        with self.assertRaisesRegex(RuntimeError, "control_profile_mismatch_pages"):
            RETENTION.require_control_profile(fixture[1], fixture[0]["control_profile"])
        fixture = self.fixture()
        del fixture[0]["control_profile"]
        result = self.verdict(fixture)
        self.assertEqual(result["verdict"], "INCONCLUSIVE")
        self.assertIn("control_profile_missing", result["incomplete_prerequisites"])

    def test_manifest_mode_invariant_prevents_false_both_pressure_pass(self):
        fixture = self.fixture()
        fixture[0]["profile"]["local_pressure"] = 0
        fixture[2]["local_pressure"] = 0
        self.assertIn("mode_profile_inconsistent", self.verdict(fixture)["failure_reasons"])
        fixture = self.fixture()
        fixture[0]["profile"].update(option="multi", pages=128, local_pressure=0)
        fixture[2]["local_pressure"] = 0
        self.assertIn("mode_profile_inconsistent", self.verdict(fixture)["failure_reasons"])

    def test_dependency_startup_failure_does_not_invent_kernel_profile_mismatches(self):
        manifest, _, _, _, _ = self.fixture()
        result = RETENTION.evaluate(manifest, {}, {}, [], ["stress_ng_preflight_failed"])
        self.assertEqual(result["verdict"], "FAIL")
        self.assertEqual(result["failure_reasons"], ["stress_ng_preflight_failed"])
        self.assertIn("controls_not_run", result["incomplete_prerequisites"])
        self.assertFalse(any("kernel_profile_mismatch" in reason for reason in result["failure_reasons"]))

    def test_missing_main_status_remains_inconclusive_without_an_observed_failure(self):
        manifest, controls, _, _, _ = self.fixture()
        result = RETENTION.evaluate(manifest, controls, {}, [], [])
        self.assertEqual(result["verdict"], "INCONCLUSIVE")
        self.assertEqual(result["failure_reasons"], [])

    def test_stress_ng_preflight_rejects_linker_failure_or_missing_binary(self):
        RETENTION.require_stress_preflight({"returncode": 0, "output": "stress-ng 0.17.06"})
        for failure in ({"returncode": 127, "output": "symbol lookup error: undefined symbol: eglCreatePlatformWindowSurface"},
                        {"error": "No such file or directory"}):
            with self.assertRaisesRegex(RuntimeError, "stress_ng_preflight_failed"):
                RETENTION.require_stress_preflight(failure)

    def test_cpu_list_and_smt_affinity(self):
        self.assertEqual(RETENTION.cpu_list("0-2,4,7-8"), [0, 1, 2, 4, 7, 8])
        topo = {"online": [0, 1, 2, 3], "runner_affinity": [0, 1, 2, 3], "smt": "not_present",
                "cpus": [{"cpu": cpu, "package": "0", "core": str(cpu), "siblings": [cpu]}
                         for cpu in range(4)]}
        self.assertEqual(RETENTION.background_cpus(topo, 0), [1, 2, 3])
        topo["smt"] = "enabled"
        with self.assertRaises(ValueError):
            RETENTION.background_cpus(topo, 0)

    def test_stress_parent_survival_does_not_hide_dead_or_stalled_workers(self):
        before = {"members": [{"pid": 1, "name": "stress-ng-cpu", "ticks": 5,
                               "start_ticks": 123, "affinity": [1]}],
                  "groups": {"cpu": {"pids": [1], "ticks": 5, "rss_bytes": 1},
                             "vm": {"pids": [2], "ticks": 5, "rss_bytes": 32 * 1024 * 1024}},
                  "vmstat": {"oom_kill": 0}}
        after = json.loads(json.dumps(before))
        after["groups"]["cpu"]["ticks"] = 10  # another worker could make progress
        after["groups"]["vm"]["ticks"] = 10
        errors = RETENTION.health_errors(before, after, [1], 1, 32 * 1024 * 1024, 0)
        self.assertIn("stress_cpu_worker_no_progress", errors)
        after["groups"]["vm"]["pids"] = []
        errors = RETENTION.health_errors(before, after, [1], 1, 32 * 1024 * 1024, 0)
        self.assertIn("stress_vm_no_progress", errors)
        self.assertIn("stress_vm_worker_disappeared", errors)

    def test_log_oom_and_affinity_failures(self):
        fixture = self.fixture()
        fixture[4].extend(["health_log_gap", "oom_kill_observed", "stress_affinity_escaped"])
        self.assertEqual(self.verdict(fixture)["verdict"], "FAIL")

    def test_summary_csv_preserves_actual_counts(self):
        result = self.verdict(self.fixture())
        with tempfile.TemporaryDirectory() as directory:
            RETENTION.write_summary(Path(directory), result)
            saved = json.loads((Path(directory) / "summary.json").read_text())
            self.assertEqual(saved["final"]["n_main"], 999)
            self.assertIn("999", (Path(directory) / "summary.csv").read_text())

    def test_kernel_build_id_parser_reads_raw_notes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "notes"
            description = bytes.fromhex("1122334455667788")
            path.write_bytes(struct.pack("<III", 4, len(description), 3) + b"GNU\0" + description)
            self.assertEqual(RETENTION.live_build_id(path), description.hex())

    def test_packaged_artifact_cannot_certify_a_different_booted_kernel(self):
        fixture = self.fixture()
        fixture[0].update(uname=["Linux", "board", "6.8.0-pts"], kernel_build_id="aabb",
                          build_manifest={"kernel_release": "6.8.0-pts", "kernel_build_id": "ccdd"})
        result = self.verdict(fixture)
        self.assertEqual(result["verdict"], "FAIL")
        self.assertIn("booted_kernel_build_id_differs_from_artifact", result["failure_reasons"])

    def heartbeat_fixture(self):
        status = self.fixture()[2]
        status.update(state="running", elapsed_ns=1800 * 1000000000)
        health = {"groups": {"cpu": {"pids": [1, 2, 3], "ticks": 500, "rss_bytes": 1024},
                             "vm": {"pids": [4, 5], "ticks": 200, "rss_bytes": 256 * 1048576}}}
        return status, health

    def test_heartbeat_reports_only_fresh_classified_running_progress(self):
        status, health = self.heartbeat_fixture()
        now = 1000 * 1000000000
        with mock.patch.object(RETENTION.time, "monotonic_ns", return_value=now):
            text = RETENTION.format_run_heartbeat(status, health, [], previous_n_main=998,
                sample_monotonic_ns=now - 2 * 1000000000,
                elapsed_seconds=1800, max_sample_age=90)
        self.assertEqual(text, "[00:30] Heartbeat: OK")

    def test_heartbeat_labels_consistent_inflight_and_rejects_inconsistent_pending(self):
        status, health = self.heartbeat_fixture()
        status.update(attempted=1000, trial_active=1, incomplete_or_unclassified=1)
        text = RETENTION.format_run_heartbeat(status, health, [], previous_n_main=998)
        self.assertEqual(text, "[00:30] Heartbeat: OK")
        self.assertNotIn("PASS", text)
        status["trial_active"] = 0
        self.assertIsNone(RETENTION.format_run_heartbeat(status, health, [], previous_n_main=998))
        status.update(n_main=1000, expected_rejects=1000, trial_active=0, incomplete_or_unclassified=0)
        text = RETENTION.format_run_heartbeat(status, health, [], previous_n_main=999)
        self.assertEqual(text, "[00:30] Heartbeat: OK")

    def test_heartbeat_never_reports_terminal_failure_or_bad_health_as_normal(self):
        status, health = self.heartbeat_fixture()
        for state in ("complete", "error", "stopped", "failed"):
            status["state"] = state
            self.assertIsNone(RETENTION.format_run_heartbeat(status, health, []))
        status["state"] = "running"
        self.assertIsNone(RETENTION.format_run_heartbeat(status, health, ["stress_vm_no_progress"]))
        status.update(decoy_detections=1, expected_rejects=998)
        self.assertIsNone(RETENTION.format_run_heartbeat(status, health, []))

    def test_heartbeat_rejects_old_or_future_samples_and_no_completed_progress(self):
        status, health = self.heartbeat_fixture()
        now = 1000 * 1000000000
        with mock.patch.object(RETENTION.time, "monotonic_ns", return_value=now):
            for sample in (now - 91 * 1000000000, now + 1000000000):
                self.assertIsNone(RETENTION.format_run_heartbeat(status, health, [],
                    sample_monotonic_ns=sample, max_sample_age=90))
        self.assertIsNone(RETENTION.format_run_heartbeat(status, health, [], previous_n_main=999))

    def test_default_main_checks_are_60_seconds_and_visible_heartbeat_30_minutes(self):
        args = RETENTION.parser().parse_args(["run", "--platform", "fixture", "--output", "/tmp/example"])
        self.assertEqual(args.poll, 60)
        self.assertEqual(RETENTION.HEARTBEAT_SECONDS, 1800)

    def test_time_hours_normalizes_to_one_duration_and_excludes_seconds(self):
        base = ["run", "--platform", "fixture", "--output", "/tmp/example"]
        args = RETENTION.parser().parse_args(base + ["--time=12", "--option=local"])
        self.assertEqual(RETENTION.requested_seconds(args), 43200)
        self.assertEqual(args.option, "local")
        self.assertEqual(RETENTION.requested_seconds(RETENTION.parser().parse_args(base)), 30)
        with self.assertRaises(ValueError):
            RETENTION.requested_seconds(RETENTION.parser().parse_args(base + ["--time=169"]))
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                RETENTION.parser().parse_args(base + ["--time=12", "--seconds=30"])

    def test_main_command_exposes_local_pressure_only_when_requested(self):
        base = ["run", "--platform", "fixture", "--output", "/tmp/example", "--time=12"]
        for option, command in (
            ("local", "run 0 43200 128 0 1 4096 1"),
            ("multi", "run 0 43200 0 0 1 0 0"),
            ("both", "run 0 43200 128 0 1 4096 1"),
        ):
            args = RETENTION.parser().parse_args(base + ["--option=" + option])
            args.seconds = RETENTION.requested_seconds(args)
            self.assertEqual(RETENTION.main_run_command(args), command)

    def test_kernel_mode_is_verified_before_sustained_run(self):
        manifest, _, final, _, _ = self.fixture()
        final["seconds"] = 86400
        RETENTION.require_kernel_profile(final, manifest["profile"])
        final["local_pressure"] = 0
        with self.assertRaisesRegex(RuntimeError, "kernel_profile_mismatch_local_pressure"):
            RETENTION.require_kernel_profile(final, manifest["profile"])
        final["local_pressure"] = 1
        final["seconds"] = 43200
        with self.assertRaisesRegex(RuntimeError, "kernel_profile_mismatch_seconds"):
            RETENTION.require_kernel_profile(final, manifest["profile"])

    def test_mode_specific_options_fail_before_creating_output(self):
        base = ["run", "--platform", "fixture", "--output", "/tmp/never-created-by-this-test"]
        cases = [
            (base + ["--option=multi", "--shuffle"], "apply only with local pressure"),
            (base + ["--option=multi", "--leaf-bytes=2097152"], "apply only with local pressure"),
            (base + ["--option=local", "--vm-mib=256"], "applies only with multi pressure"),
        ]
        with mock.patch.object(RETENTION.platform, "machine", return_value="x86_64"), \
             mock.patch.object(RETENTION.os, "geteuid", return_value=0):
            for argv, message in cases:
                with self.assertRaisesRegex(ValueError, message):
                    RETENTION.run_experiment(RETENTION.parser().parse_args(argv))

    def test_single_pressure_modes_remain_inconclusive_without_spurious_failures(self):
        local = self.fixture()
        local[0]["profile"]["option"] = "local"
        local_result = self.verdict(local)
        self.assertEqual(local_result["verdict"], "INCONCLUSIVE")
        self.assertIn("multicore_pressure_not_requested", local_result["incomplete_prerequisites"])
        self.assertNotIn("stress_health_missing", local_result["incomplete_prerequisites"])
        self.assertEqual(local_result["failure_reasons"], [])
        multi = self.fixture()
        multi[0]["profile"].update(option="multi", pages=0, shuffle=0,
                                    leaf_bytes=0, local_pressure=0)
        multi[2].update(pages=0, shuffle=0, leaf_bytes=0, local_pressure=0)
        multi_result = self.verdict(multi)
        self.assertEqual(multi_result["verdict"], "INCONCLUSIVE")
        self.assertIn("local_itlb_pressure_not_requested", multi_result["incomplete_prerequisites"])
        self.assertEqual(multi_result["failure_reasons"], [])

    def test_local_heartbeat_does_not_claim_stress_ng_health(self):
        status, _ = self.heartbeat_fixture()
        self.assertEqual(RETENTION.format_run_heartbeat(status, {}, [],
                         previous_n_main=998, require_stress=False), "[00:30] Heartbeat: OK")
        self.assertIsNone(RETENTION.format_run_heartbeat(status, {}, [],
                          previous_n_main=998, require_stress=True))

    def test_local_report_accepts_main_health_without_stress_stopped(self):
        manifest, controls, final, _, _ = self.fixture()
        manifest["profile"]["option"] = "local"
        events = [
            {"event": "status", "phase": "controls", "status": controls},
            {"event": "status", "phase": "main", "status": final},
            {"event": "main_health", "errors": []},
            {"event": "main_health", "errors": []},
            {"event": "finished"},
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "manifest.json").write_text(json.dumps(manifest))
            (path / "events.jsonl").write_text("".join(json.dumps(row) + "\n" for row in events))
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(RETENTION.report(directory), 2)
            summary = json.loads((path / "summary.json").read_text())
            self.assertEqual(summary["verdict"], "INCONCLUSIVE")
            self.assertNotIn("runner_log_not_finished", summary["failure_reasons"])
            self.assertEqual(summary["health_samples"], 2)

    def test_offline_report_rejects_health_events_from_the_wrong_mode(self):
        for option, wrong_event, required_missing in (
            ("local", "stress_health", "insufficient_main_health_intervals"),
            ("multi", "main_health", "stress_health_missing"),
            ("both", "main_health", "stress_health_missing"),
        ):
            manifest, controls, final, _, _ = self.fixture()
            manifest["profile"]["option"] = option
            if option == "multi":
                manifest["profile"].update(pages=0, shuffle=0, leaf_bytes=0, local_pressure=0)
                final.update(pages=0, shuffle=0, leaf_bytes=0, local_pressure=0)
            events = [
                {"event": "status", "phase": "controls", "status": controls},
                {"event": "status", "phase": "main", "status": final},
                {"event": wrong_event, "errors": []},
                {"event": wrong_event, "errors": []},
                {"event": "finished"},
            ]
            if option != "local":
                events.append({"event": "stress_stopped", "returncode": 0})
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory)
                (path / "manifest.json").write_text(json.dumps(manifest))
                (path / "events.jsonl").write_text("".join(json.dumps(row) + "\n" for row in events))
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(RETENTION.report(directory), 2)
                summary = json.loads((path / "summary.json").read_text())
                self.assertEqual(summary["verdict"], "FAIL")
                self.assertEqual(summary["health_samples"], 0)
                self.assertIn("health_event_mode_mismatch", summary["failure_reasons"])
                self.assertIn(required_missing, summary["incomplete_prerequisites"])

    def test_heartbeat_schedule_stays_anchored_and_timestamp_uses_actual_elapsed(self):
        self.assertEqual(RETENTION.heartbeat_deadline(100, 1910), 3700)
        self.assertEqual(RETENTION.heartbeat_deadline(100, 3715), 5500)
        self.assertEqual(RETENTION.heartbeat_deadline(100, 9010), 9100)
        self.assertEqual(RETENTION.heartbeat_deadline(100, 9200), 10900)
        status, health = self.heartbeat_fixture()
        self.assertEqual(RETENTION.format_run_heartbeat(status, health, [], elapsed_seconds=3600),
                         "[01:00] Heartbeat: OK")
        self.assertEqual(RETENTION.format_run_heartbeat(status, health, [], elapsed_seconds=3725),
                         "[01:02] Heartbeat: OK")


if __name__ == "__main__":
    unittest.main()

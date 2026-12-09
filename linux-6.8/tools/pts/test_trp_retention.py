#!/usr/bin/env python3
"""Accounting and health regression tests; these do not emulate an ARM TLB."""

import importlib.util
import contextlib
import io
import json
from pathlib import Path
import struct
import tempfile
import time
import unittest
from unittest import mock


SPEC = importlib.util.spec_from_file_location("trp_retention", Path(__file__).with_name("trp-retention.py"))
RETENTION = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RETENTION)


class RetentionTests(unittest.TestCase):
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

    def mixed_fixture(self):
        fixture = self.fixture()
        manifest, controls, final, _, _ = fixture
        manifest["pressure_profile_schema"] = RETENTION.MIXED_PRESSURE_SCHEMA
        for profile in (manifest["profile"], manifest["control_profile"], controls, final):
            profile.update(pages=132, pages_4k=128, pages_2m=4, leaf_bytes=0)
        for status in (controls, final):
            status.update(verified_pages_4k=128, verified_pages_2m=4,
                          chain_pte_first=0x40000019400f83,
                          chain_pte_last=0x40000019400f83,
                          chain_pmd_first=0x40000019400f81,
                          chain_pmd_last=0x40000019400f81)
        return fixture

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

    def test_far_branch_vm_result_names_both_external_stressors(self):
        fixture = self.fixture()
        fixture[0]["background_cpus"] = [1, 2]
        fixture[0]["far_branch_workers"] = [
            {"pid": 11, "cpu": 1, "start_ticks": 111},
            {"pid": 22, "cpu": 2, "start_ticks": 222}]
        fixture[0]["external_stress"] = {"kind": "far_branch_vm", "pages": 1024,
                                         "placement": "one_per_other_physical_core",
                                         "vm_bytes": 512 * 1048576}
        result = self.verdict(fixture)
        self.assertEqual(result["verdict"], "PASS")
        self.assertIn("one pinned far-branch worker", result["supported_statement"])
        self.assertIn("bounded memory pressure", result["supported_statement"])
        del fixture[0]["far_branch_workers"][1]
        self.assertIn("far_branch_cpu_placement_missing",
                      self.verdict(fixture)["failure_reasons"])

    def test_external_huge_far_profile_requires_verified_placement_and_health(self):
        fixture = self.fixture()
        manifest = fixture[0]
        manifest["external_stress_schema"] = RETENTION.EXTERNAL_HUGE_SCHEMA
        manifest["external_stress"] = {"kind": "far_branch_vm_huge", "pages": 1024,
                                        "huge_pages_2m": 16, "vm_bytes": 512 * 1048576}
        manifest["background_cpus"] = [1, 2]
        manifest["far_branch_workers"] = [
            {"pid": 11, "cpu": 1, "start_ticks": 111},
            {"pid": 22, "cpu": 2, "start_ticks": 222}]
        manifest["huge_far_helper_binary"] = {"path": "/tmp/helper", "sha256": "a" * 64}
        manifest["huge_far_workers"] = [
            {"pid": 31, "cpu": 1, "start_ticks": 311, "pages_2m": 16,
             "verified_pages_2m": 16, "anon_huge_kb": 32768},
            {"pid": 32, "cpu": 2, "start_ticks": 322, "pages_2m": 16,
             "verified_pages_2m": 16, "anon_huge_kb": 32768}]
        rows = [{"pid": 31, "name": "pts-huge-far", "start_ticks": 311,
                 "affinity": [1], "state": "R", "ticks": 100},
                {"pid": 32, "name": "pts-huge-far", "start_ticks": 322,
                 "affinity": [2], "state": "R", "ticks": 100}]
        later = [{**row, "ticks": 101} for row in rows]
        fixture[3][:] = [{"health": {"huge_far": {"workers": rows}}},
                         {"health": {"huge_far": {"workers": later}}}]
        result = self.verdict(fixture)
        self.assertEqual(result["failure_reasons"], [])
        self.assertIn("verified 2 MiB far-branch worker", result["supported_statement"])
        with tempfile.TemporaryDirectory() as directory:
            RETENTION.write_summary(Path(directory), result)
            import csv
            with (Path(directory) / "summary.csv").open(newline="") as stream:
                row = next(csv.DictReader(stream))
            self.assertEqual((row["external_far_pages_4k_per_worker"],
                              row["external_far_pages_2m_per_worker"],
                              row["external_verified_pages_2m_total"]),
                             ("1024", "16", "32"))
        manifest["huge_far_workers"][1]["verified_pages_2m"] = 15
        self.assertIn("huge_far_cpu_placement_or_leaf_evidence_missing",
                      self.verdict(fixture)["failure_reasons"])
        manifest["huge_far_workers"][1]["verified_pages_2m"] = 16
        fixture[3][1]["health"]["huge_far"]["workers"] = rows[:1]
        self.assertIn("huge_far_health_missing", self.verdict(fixture)["failure_reasons"])
        fixture[3][1]["health"]["huge_far"]["workers"] = rows
        self.assertIn("huge_far_health_no_progress", self.verdict(fixture)["failure_reasons"])
        manifest.pop("external_stress_schema")
        self.assertIn("huge_far_schema_missing", self.verdict(fixture)["failure_reasons"])

    def test_huge_far_helper_command_preflight_and_ready_evidence(self):
        self.assertEqual(RETENTION.huge_far_command("/tmp/helper", 3, 16, 21600,
                                                    Path("/tmp/ready.json")),
                         ["taskset", "-c", "3", "/tmp/helper", "3", "16", "25200",
                          "/tmp/ready.json"])
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "helper"
            binary.write_bytes(b"fixture")
            binary.chmod(0o700)
            recorded = {"path": str(binary), "sha256": RETENTION.sha256_file(binary)}
            RETENTION.require_huge_far_preflight(recorded)
            binary.write_bytes(b"changed")
            with self.assertRaisesRegex(RuntimeError, "huge_far_helper_preflight_failed"):
                RETENTION.require_huge_far_preflight(recorded)
        ready = {"schema": 1, "pid": 31, "cpu": 1, "pages_2m": 16,
                 "verified_pages_2m": 16, "anon_huge_kb": 32768,
                 "seconds": 25200}
        row = {"pid": 31, "name": "pts-huge-far", "affinity": [1],
               "state": "R", "start_ticks": 311}
        with mock.patch.object(RETENTION, "proc_record", return_value=row):
            worker = RETENTION.require_huge_far_ready(ready, 31, 1, 16, 21600)
            self.assertEqual((worker["pid"], worker["cpu"], worker["anon_huge_kb"]),
                             (31, 1, 32768))
            ready["verified_pages_2m"] = 15
            with self.assertRaisesRegex(RuntimeError, "huge_far_ready_verification_failed"):
                RETENTION.require_huge_far_ready(ready, 31, 1, 16, 21600)

    def test_huge_far_health_requires_pinned_cpu_and_continuous_cpu_time(self):
        workers = [{"pid": 31, "cpu": 1, "start_ticks": 311}]
        before = {"workers": [{"pid": 31, "name": "pts-huge-far", "affinity": [1], "start_ticks": 311,
                               "state": "R", "ticks": 100}]}
        after = {"workers": [{"pid": 31, "name": "pts-huge-far", "affinity": [1], "start_ticks": 311,
                              "state": "R", "ticks": 101}]}
        processes = {1: mock.Mock(poll=mock.Mock(return_value=None))}
        self.assertEqual(RETENTION.huge_far_health_errors(before, after, workers, processes), [])
        after["workers"][0]["ticks"] = 100
        self.assertIn("huge_far_worker_no_progress",
                      RETENTION.huge_far_health_errors(before, after, workers, processes))
        after["workers"][0]["ticks"] = 101
        after["workers"][0]["affinity"] = [2]
        self.assertIn("huge_far_affinity_changed",
                      RETENTION.huge_far_health_errors(before, after, workers, processes))
        after["workers"] = []
        self.assertIn("huge_far_worker_disappeared_or_replaced",
                      RETENTION.huge_far_health_errors(before, after, workers, processes))
        processes[1].poll.return_value = 1
        self.assertIn("huge_far_worker_exited",
                      RETENTION.huge_far_health_errors(before, after, workers, processes))

    def test_huge_far_startup_fails_before_main_on_bad_leaf_evidence(self):
        args = mock.Mock(huge_far_pages=16, seconds=21600,
                         stress_start_timeout=1, poll=1)
        manifest = {"huge_far_helper_binary": {"path": "/tmp/helper"}}
        record = {"pid": 31, "name": "pts-huge-far", "affinity": [1],
                  "state": "R", "start_ticks": 311}
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            processes = {}
            def launch(command, **kwargs):
                Path(command[-1]).write_text(json.dumps({
                    "schema": 1, "pid": 31, "cpu": 1, "pages_2m": 16,
                    "verified_pages_2m": 15, "anon_huge_kb": 32768,
                    "seconds": 25200}))
                return mock.Mock(pid=31, poll=mock.Mock(return_value=None))
            with mock.patch.object(RETENTION.subprocess, "Popen", side_effect=launch), \
                 mock.patch.object(RETENTION, "proc_record", return_value=record):
                with self.assertRaisesRegex(RuntimeError, "huge_far_ready_verification_failed"):
                    RETENTION.start_huge_far_workers(args, manifest, output, [1],
                                                      mock.Mock(), processes, [])
            self.assertIn(1, processes)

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

    def test_guarded_global_kernel_is_checked_before_main(self):
        status = {"remote_tlbi_control": "host_el1_guarded",
                  "control_direct_a2": 1, "a_desc": 0x40000019400781,
                  "b_desc": 0x40000818800781}
        RETENTION.require_guarded_global_trp(status)
        for change, error in (({"a_desc": status["a_desc"] | 0x800},
                               "trp_global_descriptor_not_verified_a_desc"),
                              ({"remote_tlbi_control": "absent"},
                               "host_el1_tlbi_guard_not_active"),
                              ({"control_direct_a2": 0},
                               "guarded_direct_a2_control_missing")):
            with self.subTest(change=change), self.assertRaisesRegex(RuntimeError, error):
                RETENTION.require_guarded_global_trp(status | change)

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

    def test_far_branch_workers_must_each_progress_on_their_pinned_cpu(self):
        before = {"members": [
            {"pid": 1, "name": "stress-ng", "state": "S", "ticks": 1,
             "start_ticks": 100, "affinity": [1, 2]},
            {"pid": 11, "name": "stress-ng-far-b", "state": "R", "ticks": 5,
             "start_ticks": 111, "affinity": [1]},
            {"pid": 12, "name": "stress-ng-far-b", "state": "R", "ticks": 5,
             "start_ticks": 112, "affinity": [2]},
            {"pid": 13, "name": "stress-ng-vm", "state": "R", "ticks": 5,
             "start_ticks": 113, "affinity": [1, 2]},
            {"pid": 14, "name": "stress-ng-vm", "state": "R", "ticks": 5,
             "start_ticks": 114, "affinity": [1, 2]}],
            "groups": {"far_branch": {"pids": [11, 12], "ticks": 10, "rss_bytes": 1},
                       "vm": {"pids": [13, 14], "ticks": 10, "rss_bytes": 32 * 1048576}},
            "vmstat": {"oom_kill": 0}}
        workers = {11: {"cpu": 1, "start_ticks": 111},
                   12: {"cpu": 2, "start_ticks": 112}}
        after = json.loads(json.dumps(before))
        after["members"][1]["ticks"] = 10
        after["members"][2]["ticks"] = 10
        after["members"][3]["ticks"] = 10
        after["members"][4]["ticks"] = 10
        after["groups"]["vm"]["ticks"] = 20
        vm_bytes = 64 * 1048576
        self.assertEqual(RETENTION.health_errors(before, after, [1, 2], workers, vm_bytes, 0), [])
        after["members"][2]["ticks"] = 5
        self.assertIn("stress_far_branch_worker_no_progress",
                      RETENTION.health_errors(before, after, [1, 2], workers, vm_bytes, 0))
        after["members"][2]["ticks"] = 10
        after["members"][2]["affinity"] = [1, 2]
        self.assertIn("stress_far_branch_affinity_changed",
                      RETENTION.health_errors(before, after, [1, 2], workers, vm_bytes, 0))
        after["members"].pop(2)
        self.assertIn("stress_far_branch_worker_disappeared_or_replaced",
                      RETENTION.health_errors(before, after, [1, 2], workers, vm_bytes, 0))
        after = json.loads(json.dumps(before))
        self.assertIn("stress_vm_no_progress",
                      RETENTION.health_errors(before, after, [1, 2], workers, vm_bytes, 0))
        after["groups"]["vm"]["pids"] = [13]
        after["groups"]["vm"]["rss_bytes"] = 0
        self.assertIn("stress_vm_worker_disappeared",
                      RETENTION.health_errors(before, after, [1, 2], workers, vm_bytes, 0))
        self.assertIn("stress_vm_rss_too_small",
                      RETENTION.health_errors(before, after, [1, 2], workers, vm_bytes, 0))

    def test_pin_far_branch_workers_covers_each_selected_cpu(self):
        snapshot = {"members": [
            {"pid": 22, "name": "stress-ng-far-b", "state": "R", "start_ticks": 222},
            {"pid": 11, "name": "stress-ng-far-b", "state": "R", "start_ticks": 111}]}
        def pinned_record(path):
            pid = int(path.name)
            return {"pid": pid, "name": "stress-ng-far-b",
                    "start_ticks": pid * 10 + (1 if pid == 11 else 2),
                    "affinity": [1 if pid == 11 else 2]}
        with mock.patch.object(RETENTION.os, "sched_setaffinity") as set_affinity, \
             mock.patch.object(RETENTION, "proc_record", side_effect=pinned_record):
            result = RETENTION.pin_far_branch_workers(snapshot, [1, 2])
        self.assertEqual(result, {11: {"cpu": 1, "start_ticks": 111},
                                  22: {"cpu": 2, "start_ticks": 222}})
        self.assertEqual(set_affinity.call_args_list,
                         [mock.call(11, {1}), mock.call(22, {2})])
        with self.assertRaisesRegex(RuntimeError, "worker_count_mismatch"):
            RETENTION.pin_far_branch_workers({"members": snapshot["members"][:1]}, [1, 2])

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
        health = {"groups": {"far_branch": {"pids": [1, 2, 3], "ticks": 500,
                                            "rss_bytes": 12 * 1048576},
                             "vm": {"pids": [4], "ticks": 200,
                                    "rss_bytes": 256 * 1048576}}}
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
        self.assertIsNone(RETENTION.format_run_heartbeat(status, health,
                          ["stress_far_branch_worker_no_progress"]))
        health["groups"]["vm"]["pids"] = []
        self.assertIsNone(RETENTION.format_run_heartbeat(status, health, []))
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
        self.assertEqual(args.far_branch_pages, 1024)
        self.assertEqual(args.vm_mib, 0)
        self.assertEqual(RETENTION.HEARTBEAT_SECONDS, 1800)

    def test_external_command_combines_far_branch_and_bounded_vm(self):
        command = RETENTION.far_branch_command("/tmp/stress-ng", [1, 2, 3],
                                               1024, 43200, 512 * 1048576)
        self.assertEqual(command, ["taskset", "-c", "1,2,3", "/tmp/stress-ng",
                                   "--far-branch", "3", "--far-branch-pages", "1024",
                                   "--vm", "1", "--vm-bytes", str(512 * 1048576),
                                   "--vm-keep", "--vm-madvise", "normal",
                                   "--timeout", "46800s", "--metrics-brief"])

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
        defaults = RETENTION.parser().parse_args(base + ["--option=both"])
        self.assertEqual((defaults.pages, defaults.far_branch_pages,
                          defaults.huge_far_pages), (128, 1024, 16))

    def test_mixed_commands_and_profiles_keep_leaf_counts_separate(self):
        base = ["run", "--platform", "fixture", "--output", "/tmp/example", "--time=6",
                "--pages", "128", "--pages-2m", "4", "--shuffle", "--seed", "42"]
        args = RETENTION.parser().parse_args(base + ["--option=both"])
        args.seconds = RETENTION.requested_seconds(args)
        RETENTION.validate_local_pressure_args(args)
        self.assertEqual(RETENTION.control_command(args), "controls_mixed 0 128 4 1 42")
        self.assertEqual(RETENTION.main_run_command(args), "run_mixed 0 21600 128 4 1 42 1")
        profile = RETENTION.requested_main_profile(args)
        self.assertEqual((profile["pages"], profile["pages_4k"], profile["pages_2m"],
                          profile["leaf_bytes"]), (132, 128, 4, 0))
        self.assertEqual(RETENTION.requested_control_profile(args)["pages_2m"], 4)
        legacy = RETENTION.parser().parse_args(["controls", "--platform", "fixture",
                                                "--output", "/tmp/example"])
        self.assertEqual(RETENTION.control_command(legacy), "controls 0 128 0 1 4096")

    def test_mixed_controls_require_verified_pte_and_block_pmd_counts(self):
        manifest, controls, final, _, _ = self.mixed_fixture()
        RETENTION.require_control_profile(controls, manifest["control_profile"])
        RETENTION.require_kernel_profile(final, manifest["profile"])
        RETENTION.require_mixed_leaf_verification(final, manifest["profile"], "kernel")
        controls["verified_pages_2m"] = 3
        with self.assertRaisesRegex(RuntimeError, "control_verified_pages_2m_mismatch"):
            RETENTION.require_control_profile(controls, manifest["control_profile"])
        controls["verified_pages_2m"] = 4
        controls["chain_pmd_first"] = 0x40000019400f83  # A PTE/table is not a block PMD.
        with self.assertRaisesRegex(RuntimeError, "control_chain_pmd_first_invalid"):
            RETENTION.require_control_profile(controls, manifest["control_profile"])
        controls["chain_pmd_first"] = 0x40000019400f81
        final["pages_2m"] = 3
        with self.assertRaisesRegex(RuntimeError, "kernel_profile_mismatch_pages_2m"):
            RETENTION.require_kernel_profile(final, manifest["profile"])

    def test_mixed_verdict_requires_actual_leaf_evidence_and_keeps_legacy_reports(self):
        fixture = self.mixed_fixture()
        result = self.verdict(fixture)
        self.assertEqual(result["failure_reasons"], [])
        self.assertIn("128 verified 4 KiB PTE and 4 verified 2 MiB PMD", result["supported_statement"])
        fixture[2]["chain_pmd_last"] = 0
        self.assertIn("kernel_chain_pmd_last_invalid", self.verdict(fixture)["failure_reasons"])
        fixture[2]["chain_pmd_last"] = 0x40000019400f81
        fixture[1].pop("verified_pages_2m")
        self.assertIn("control_verified_pages_2m_mismatch", self.verdict(fixture)["failure_reasons"])
        old = self.fixture()
        self.assertEqual(self.verdict(old)["failure_reasons"], [])
        old[0]["profile"]["pages_2m"] = 4
        self.assertIn("mixed_pressure_schema_missing", self.verdict(old)["failure_reasons"])

    def test_mixed_summary_csv_records_requested_and_verified_counts(self):
        result = self.verdict(self.mixed_fixture())
        with tempfile.TemporaryDirectory() as directory:
            RETENTION.write_summary(Path(directory), result)
            with (Path(directory) / "summary.csv").open(newline="") as stream:
                import csv
                row = next(csv.DictReader(stream))
            self.assertEqual((row["requested_pages_4k"], row["requested_pages_2m"],
                              row["pages_4k"], row["pages_2m"],
                              row["verified_pages_4k"], row["verified_pages_2m"]),
                             ("128", "4", "128", "4", "128", "4"))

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
            (base + ["--option=multi", "--pages-2m=4"], "applies only with local pressure"),
            (base + ["--option=both", "--pages-2m=17"], "must be 0..16"),
            (base + ["--option=both", "--pages-2m=4", "--pages=0"], "mixed --pages must be 1..2048"),
            (base + ["--option=both", "--pages-2m=4", "--leaf-bytes=2097152"],
             "cannot be combined"),
            (base + ["--option=local", "--far-branch-pages=512"],
             "applies only with multi pressure"),
            (base + ["--option=local", "--vm-mib=256"],
             "applies only with multi pressure"),
            (base + ["--option=multi", "--far-branch-pages=4096"],
             "must be 64..2048"),
            (base + ["--option=multi", "--huge-far-pages=0"],
             "must be 1..32"),
            (base + ["--option=local", "--huge-far-pages=8"],
             "applies only with multi pressure"),
        ]
        with mock.patch.object(RETENTION.platform, "machine", return_value="aarch64"), \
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

    def test_external_huge_heartbeat_requires_helper_sample(self):
        status, health = self.heartbeat_fixture()
        self.assertIsNone(RETENTION.format_run_heartbeat(status, health, [],
                          previous_n_main=998, require_huge=True))
        health["huge_far"] = {"workers": [{"pid": 31, "ticks": 101}]}
        self.assertEqual(RETENTION.format_run_heartbeat(status, health, [],
                         previous_n_main=998, require_huge=True), "[00:30] Heartbeat: OK")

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

    def test_offline_report_requires_huge_helper_shutdown_only_for_new_schema(self):
        for schema, expected in ((1, False), (RETENTION.EXTERNAL_HUGE_SCHEMA, True)):
            manifest, controls, final, _, _ = self.fixture()
            manifest["external_stress_schema"] = schema
            events = [
                {"event": "status", "phase": "controls", "status": controls},
                {"event": "status", "phase": "main", "status": final},
                {"event": "stress_health", "errors": []},
                {"event": "stress_health", "errors": []},
                {"event": "stress_stopped", "returncode": 0},
                {"event": "finished"},
            ]
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory)
                (path / "manifest.json").write_text(json.dumps(manifest))
                (path / "events.jsonl").write_text("".join(json.dumps(row) + "\n" for row in events))
                with contextlib.redirect_stdout(io.StringIO()):
                    RETENTION.report(directory)
                summary = json.loads((path / "summary.json").read_text())
                self.assertEqual("huge_far_shutdown_not_recorded" in summary["failure_reasons"],
                                 expected)
                if expected:
                    events.insert(-1, {"event": "huge_far_stopped", "returncodes": {"1": 1}})
                    (path / "events.jsonl").write_text("".join(json.dumps(row) + "\n" for row in events))
                    with contextlib.redirect_stdout(io.StringIO()):
                        RETENTION.report(directory)
                    summary = json.loads((path / "summary.json").read_text())
                    self.assertIn("huge_far_nonzero_exit", summary["failure_reasons"])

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

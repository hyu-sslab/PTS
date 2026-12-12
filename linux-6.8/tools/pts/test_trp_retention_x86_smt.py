import copy
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import test_trp_retention_x86_runner as baseline

RETENTION = baseline.RETENTION


class SMTTests(unittest.TestCase):
    def topology(self):
        return {"online": list(range(12)), "runner_affinity": list(range(12)),
                "smt": "enabled", "cpus": [
                    {"cpu": cpu, "package": "0", "core": str(cpu % 6),
                     "siblings": [cpu % 6, cpu % 6 + 6]} for cpu in range(12)]}

    def args(self, *extra):
        args = RETENTION.parser().parse_args([
            "run", "--platform", "AMD fixture", "--output", "/tmp/not-run",
            "--option=multi", "--smt-test", *extra])
        args.seconds = RETENTION.requested_seconds(args)
        return args

    def test_old_mode_still_rejects_smt(self):
        with self.assertRaisesRegex(ValueError, "SMT must be disabled"):
            RETENTION.require_worker_topology(self.topology(), 0)

    def test_topology_uses_actual_sibling_not_adjacent_cpu(self):
        layout = RETENTION.smt_layout(self.topology(), 0)
        self.assertEqual(layout["sibling"], 6)
        self.assertEqual(layout["memory_cpus"], [1, 2, 3, 4, 5, 7, 8, 9, 10, 11])
        with self.assertRaises(ValueError):
            RETENTION.smt_layout(self.topology(), 0, 1)

    def test_sparse_cpu_numbers_and_nonzero_victim(self):
        topo = self.topology()
        mapping = {cpu: cpu * 3 + 2 for cpu in topo["online"]}
        topo["online"] = topo["runner_affinity"] = list(mapping.values())
        for row in topo["cpus"]:
            row["cpu"] = mapping[row["cpu"]]
            row["siblings"] = [mapping[cpu] for cpu in row["siblings"]]
        self.assertEqual(RETENTION.smt_layout(topo, mapping[3])["sibling"], mapping[9])

    def test_rejects_disabled_smt_offline_sibling_and_restricted_affinity(self):
        for mutation in ("disabled", "offline", "affinity"):
            with self.subTest(mutation=mutation):
                topo = self.topology()
                if mutation == "disabled":
                    topo["smt"] = "disabled"
                elif mutation == "offline":
                    topo["online"].remove(6)
                else:
                    topo["runner_affinity"].remove(11)
                with self.assertRaises(ValueError):
                    RETENTION.smt_layout(topo, 0, 6)

    def test_commands_are_explicit_and_main_has_no_local_chain(self):
        args = self.args("--time=12")
        with mock.patch.object(RETENTION.platform, "machine", return_value="x86_64"):
            RETENTION.prepare_topology(args, self.topology())
        self.assertEqual(RETENTION.main_run_command(args), "run_smt 0 43200 0 0 1 0 0 6")
        self.assertEqual(RETENTION.requested_control_profile(args)["smt_sibling"], 6)
        args.option = "local"
        with self.assertRaises(ValueError):
            RETENTION.prepare_topology(args, self.topology())

    def test_old_kernel_is_rejected_before_sysfs_write(self):
        args = self.args()
        args.sibling_cpu = 6
        with mock.patch.object(RETENTION, "read_status", return_value=("", {"id": 0})), \
                mock.patch.object(RETENTION, "write_command") as write:
            with self.assertRaisesRegex(RuntimeError, "does not support"):
                RETENTION.wait_controls(args, mock.Mock())
            write.assert_not_called()

    def test_control_command_and_profile_are_checked(self):
        args = self.args()
        args.sibling_cpu = 6
        state = dict(baseline.RetentionTests().fixture()[1],
                     **RETENTION.requested_control_profile(args))
        state.update(id=1, state="complete", detector_arch="x86_64", control_exception=1)
        recorder = mock.Mock()
        recorder.status.return_value = state
        with mock.patch.object(RETENTION, "read_status", return_value=("", {"id": 0, "smt_test_supported": 1})), \
                mock.patch.object(RETENTION, "write_command") as write:
            RETENTION.wait_controls(args, recorder)
            self.assertEqual(write.call_args.args[1], "controls_smt 0 128 0 1 4096 6")
            state["smt_sibling"] = 7
            with self.assertRaisesRegex(RuntimeError, "smt_sibling"):
                RETENTION.wait_controls(args, recorder)

    def plan(self):
        return RETENTION.smt_stress_plan(self.args(), RETENTION.smt_layout(self.topology(), 0), 32 * 1024**3)

    def test_plan_has_far_on_all_background_cpus_and_one_shared_vm(self):
        plan = self.plan()
        self.assertEqual(len(plan), 12)
        self.assertEqual((plan[0]["cpu"], plan[0]["kind"], plan[0]["far_branch_pages"]), (1, "far", 1024))
        for worker in plan:
            self.assertEqual(worker["argv"][:3], ["taskset", "-c", ",".join(map(str, worker.get("affinity", [worker["cpu"]])))])
            self.assertNotEqual(worker["cpu"], 0)
            if worker["kind"] == "vm":
                self.assertEqual(worker["vm_bytes"], 512 * 1024**2)
        self.assertEqual(sum(worker["vm_bytes"] for worker in plan), 512 * 1024**2)

    def test_total_memory_and_branch_page_bounds(self):
        layout = RETENTION.smt_layout(self.topology(), 0)
        with self.assertRaises(ValueError):
            RETENTION.smt_stress_plan(self.args(), layout, 1024**3)
        for pages in ("0", "65537"):
            with self.assertRaises(ValueError):
                RETENTION.smt_stress_plan(self.args("--far-branch-pages", pages), layout, 32 * 1024**3)

    def health(self, ticks):
        workers = []
        for worker in self.plan():
            cpu, kind = worker["cpu"], worker["kind"]
            workers.append({"cpu": cpu, "kind": kind, "returncode": None, "snapshot": {
                "members": [{"pid": cpu + 100, "start_ticks": 10, "affinity": worker.get("affinity", [cpu])}],
                "groups": {kind: {"pids": [cpu + 100], "ticks": ticks,
                                  "rss_bytes": worker["vm_bytes"]}}}})
        return {"smt_workers": workers, "vmstat": {"oom_kill": 0}}

    def test_health_checks_each_worker_not_aggregate_progress(self):
        before, after = self.health(10), self.health(20)
        self.assertEqual(RETENTION.smt_health_errors(before, after, self.plan(), 0), [])
        for failure in ("affinity", "stalled", "rss", "exit", "oom", "pid"):
            with self.subTest(failure=failure):
                sample = copy.deepcopy(after)
                worker = sample["smt_workers"][-1]
                if failure == "affinity":
                    worker["snapshot"]["members"][0]["affinity"] = [0]
                elif failure == "stalled":
                    worker["snapshot"]["groups"]["vm"]["ticks"] = 10
                elif failure == "rss":
                    worker["snapshot"]["groups"]["vm"]["rss_bytes"] = 0
                elif failure == "exit":
                    worker["returncode"] = 0
                elif failure == "oom":
                    sample["vmstat"]["oom_kill"] = 1
                else:
                    worker["snapshot"]["members"][0]["start_ticks"] = 11
                self.assertTrue(RETENTION.smt_health_errors(before, sample, self.plan(), 0))

    def test_partial_launch_failure_cleans_up_started_groups(self):
        process = mock.Mock()
        with tempfile.TemporaryDirectory() as temporary, \
                mock.patch.object(RETENTION.subprocess, "Popen", side_effect=[process, OSError("failed")]), \
                mock.patch.object(RETENTION.os, "killpg"), \
                mock.patch.object(RETENTION, "terminate_stress") as stop:
            with self.assertRaises(OSError):
                RETENTION.SMTStress(self.plan(), Path(temporary))
            stop.assert_called_once_with(process)

    def test_smt_never_produces_strict_pass_and_detects_mode_mismatch(self):
        fixture = baseline.RetentionTests().fixture()
        fixture[0]["profile"].update(option="multi", local_pressure=0, pages=0,
                                      shuffle=0, leaf_bytes=0, smt_mode=1, smt_sibling=6)
        fixture[0]["topology"]["smt"] = "enabled"
        fixture[1].update(smt_mode=1, smt_sibling=6)
        fixture[2].update(local_pressure=0, pages=0, shuffle=0, leaf_bytes=0,
                          smt_mode=1, smt_sibling=6)
        fixture[3][:] = [{"health": self.health(10)}, {"health": self.health(20)}]
        result = RETENTION.evaluate(*fixture)
        self.assertEqual(result["failure_reasons"], [])
        self.assertEqual(result["verdict"], "INCONCLUSIVE")
        self.assertTrue(result["requested_run_complete"])
        self.assertIn("smt_exploratory_only", result["incomplete_prerequisites"])
        fixture[2]["smt_mode"] = 0
        self.assertEqual(RETENTION.evaluate(*fixture)["verdict"], "FAIL")

    def test_heartbeat_accepts_far_branch_instead_of_cpu_stressor(self):
        status, health = baseline.RetentionTests().heartbeat_fixture()
        health["groups"]["far"] = health["groups"].pop("cpu")
        health["smt_workers"] = [{}]
        self.assertEqual(RETENTION.format_run_heartbeat(status, health, []), "[00:30] Heartbeat: OK")
        health["groups"]["far"]["pids"] = []
        self.assertIsNone(RETENTION.format_run_heartbeat(status, health, []))

    def test_intel_56_threads_plan_and_six_hour_timeout(self):
        topo = {"online": list(range(56)), "runner_affinity": list(range(56)),
                "smt": "enabled", "cpus": [
                    {"cpu": cpu, "package": "0", "core": str(cpu % 28),
                     "siblings": [cpu % 28, cpu % 28 + 28]} for cpu in range(56)]}
        args = self.args("--time", "6")
        layout = RETENTION.prepare_topology(args, topo)
        self.assertEqual(layout["sibling"], 28)
        plan = RETENTION.smt_stress_plan(args, layout, 128 * 1024**3)
        self.assertEqual(len(plan), 56)
        self.assertEqual(sum(w["vm_bytes"] for w in plan), 512 * 1024**2)
        self.assertEqual(plan[0]["cpu"], 1)
        self.assertEqual(plan[0]["kind"], "far")
        self.assertEqual({w["cpu"] for w in plan}, set(range(1, 56)))
        for worker in plan:
            self.assertEqual(worker["argv"][worker["argv"].index("--timeout") + 1], "25200s")
        self.assertEqual(RETENTION.main_run_command(args), "run_smt 0 21600 0 0 1 0 0 28")

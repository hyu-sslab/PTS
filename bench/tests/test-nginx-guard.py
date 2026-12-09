#!/usr/bin/env python3
"""Synthetic contract tests for the PTS nginx execution guard."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from copy import deepcopy
from pathlib import Path


BENCH_ROOT = Path(__file__).resolve().parents[1]
GUARD = BENCH_ROOT / "ebpf-macro" / "nginx-guard.py"
PYTHON = Path(sys.executable).resolve(strict=True)
CONNECTIONS = [20, 100, 200, 500, 1000]
BOOT_ID = "11111111-2222-3333-8444-555555555555"


def make_state(server: Path, pid_file: Path, wrapper: Path) -> dict[str, object]:
    events: list[dict[str, object]] = []
    sequence = 0
    for group, connection in enumerate(CONNECTIONS, start=1):
        master_pid = 3000 + group * 10
        for repeat in range(1, 4):
            sequence += 1
            events.append(
                {
                    "sequence": sequence,
                    "connection": connection,
                    "run": repeat,
                    "master_pid": master_pid,
                    "master_starttime_ticks": 200000 + group * 1000,
                    "master_cmdline": (
                        "nginx: master process ./nginx_/sbin/nginx "
                        "-g worker_processes auto;"
                    ),
                    "listener_owner_pids": [master_pid, master_pid + 1],
                    "listener_endpoints": ["0100007F:1F99"],
                    "checked_at": (
                        f"2026-07-24T04:{group:02d}:{repeat:02d}.000000+00:00"
                    ),
                    "checked_monotonic_ns": 2_000_000_000 + sequence,
                }
            )
    return {
        "schema": "pts-nginx-exec-guard-v1",
        "expected_connections": CONNECTIONS,
        "runs_per_connection": 3,
        "expected_total_events": 15,
        "nginx_executable": str(server),
        "nginx_uid": os.getuid(),
        "nginx_pid_file": str(pid_file),
        "wrapper_executable": str(wrapper),
        "boot_id": BOOT_ID,
        "events": events,
    }


def validation_command(
    state_path: Path, server: Path, pid_file: Path, wrapper: Path
) -> list[str]:
    return [
        str(PYTHON),
        "-B",
        str(GUARD),
        "--validate-state",
        "--state",
        str(state_path),
        "--nginx-executable",
        str(server),
        "--nginx-pid-file",
        str(pid_file),
        "--uid",
        str(os.getuid()),
        "--wrapper",
        str(wrapper),
        "--connections",
        ",".join(str(value) for value in CONNECTIONS),
        "--runs-per-connection",
        "3",
    ]


def run_validation(
    state: dict[str, object],
    state_path: Path,
    server: Path,
    pid_file: Path,
    wrapper: Path,
) -> subprocess.CompletedProcess[str]:
    state_path.write_text(json.dumps(state, sort_keys=True) + "\n")
    return subprocess.run(
        validation_command(state_path, server, pid_file, wrapper),
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def assert_invalid(
    state: dict[str, object],
    state_path: Path,
    server: Path,
    pid_file: Path,
    wrapper: Path,
) -> None:
    process = run_validation(state, state_path, server, pid_file, wrapper)
    assert process.returncode != 0, process.stdout
    assert "nginx-guard: ERROR:" in process.stderr, process.stderr


def main() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        install = root / "nginx-install"
        server = install / "nginx_" / "sbin" / "nginx"
        pid_file = install / "nginx_" / "logs" / "nginx.pid"
        wrapper = install / "nginx"
        server.parent.mkdir(parents=True)
        pid_file.parent.mkdir(parents=True)
        for executable in (server, wrapper):
            executable.write_text("#!/bin/sh\nexit 0\n")
            executable.chmod(0o755)

        state_dir = root / "state"
        state_dir.mkdir(mode=0o700)
        state_path = state_dir / "state.json"
        state_path.write_text("")
        state_path.chmod(0o600)
        failure_status = install / "test-exit-status"

        runtime_env = {
            **os.environ,
            "PTS_NGINX_GUARD_STATE": str(state_path),
            "PTS_NGINX_GUARD_NGINX_EXECUTABLE": str(server),
            "PTS_NGINX_GUARD_PID_FILE": str(pid_file),
            "PTS_NGINX_GUARD_UID": str(os.getuid()),
            "PTS_NGINX_GUARD_WRAPPER": str(wrapper),
            "PTS_NGINX_GUARD_CONNECTIONS": ",".join(
                str(value) for value in CONNECTIONS
            ),
            "PTS_NGINX_GUARD_RUNS": "3",
            "PTS_NGINX_GUARD_FAILURE_STATUS": str(failure_status),
        }
        bad_runtime = subprocess.run(
            [
                str(PYTHON),
                "-B",
                str(GUARD),
                "--",
                "./nginx",
                "-d",
                "90s",
                "-c",
                "20",
                "http://127.0.0.1:8089/test.html",
            ],
            cwd=install,
            env=runtime_env,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert bad_runtime.returncode != 0
        assert failure_status.read_text() == "125\n"
        assert state_path.read_text() == ""

        failure_status.unlink()
        no_listener_runtime = subprocess.run(
            [
                str(PYTHON),
                "-B",
                str(GUARD),
                "--",
                "./nginx",
                "-d",
                "90s",
                "-c",
                "20",
                "https://127.0.0.1:8089/test.html",
            ],
            cwd=install,
            env=runtime_env,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert no_listener_runtime.returncode != 0
        assert failure_status.read_text() == "125\n"
        assert state_path.read_text() == ""
        failure_status.unlink()

        complete = make_state(server, pid_file, wrapper)
        valid = run_validation(
            complete, state_path, server, pid_file, wrapper
        )
        assert valid.returncode == 0, valid.stderr
        assert valid.stdout.splitlines() == [
            "validation=OK",
            "schema=pts-nginx-exec-guard-v1",
            "events=15",
            "connections=20,100,200,500,1000",
            "runs_per_connection=3",
            (
                "master_identities="
                "3010:201000,3020:202000,3030:203000,"
                "3040:204000,3050:205000"
            ),
        ]

        incomplete = deepcopy(complete)
        incomplete["events"] = incomplete["events"][:-1]  # type: ignore[index]
        assert_invalid(incomplete, state_path, server, pid_file, wrapper)

        reused_master = deepcopy(complete)
        reused_events = reused_master["events"]
        assert isinstance(reused_events, list)
        for event in reused_events[3:6]:
            assert isinstance(event, dict)
            event["master_pid"] = 3010
            event["master_starttime_ticks"] = 201000
            event["listener_owner_pids"] = [3010, 3011]
        assert_invalid(reused_master, state_path, server, pid_file, wrapper)

        nonconsecutive_reuse = deepcopy(complete)
        nonconsecutive_events = nonconsecutive_reuse["events"]
        assert isinstance(nonconsecutive_events, list)
        for event in nonconsecutive_events[6:9]:
            assert isinstance(event, dict)
            event["master_pid"] = 3010
            event["master_starttime_ticks"] = 201000
            event["listener_owner_pids"] = [3010, 3011]
        assert_invalid(
            nonconsecutive_reuse, state_path, server, pid_file, wrapper
        )

        changed_owner = deepcopy(complete)
        changed_events = changed_owner["events"]
        assert isinstance(changed_events, list)
        assert isinstance(changed_events[1], dict)
        changed_events[1]["listener_owner_pids"] = [3010, 3999]
        assert_invalid(changed_owner, state_path, server, pid_file, wrapper)

        nonmonotonic = deepcopy(complete)
        nonmonotonic_events = nonmonotonic["events"]
        assert isinstance(nonmonotonic_events, list)
        assert isinstance(nonmonotonic_events[1], dict)
        nonmonotonic_events[1]["checked_monotonic_ns"] = 2_000_000_001
        assert_invalid(nonmonotonic, state_path, server, pid_file, wrapper)

        extra_field = deepcopy(complete)
        extra_field["unexpected"] = True
        assert_invalid(extra_field, state_path, server, pid_file, wrapper)

        # Validation mode must never create PTS runtime failure status.
        assert not failure_status.exists()

    print("nginx_guard_tests=OK runtime_failures=2 state_cases=7")


if __name__ == "__main__":
    main()

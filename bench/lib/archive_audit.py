#!/usr/bin/env python3
"""Build and verify a race-detecting benchmark result archive.

The shell wrapper owns the cross-process flock.  This helper validates every
result contract, records exact source/result snapshots, writes a tar.xz with
safe member names, and verifies the completed archive byte-for-byte.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import tarfile
from pathlib import Path, PurePosixPath
from typing import Any


CHUNK_SIZE = 1024 * 1024
CONTROL_NAMES = {"run.status", "result-files.sha256"}
MANIFEST_LINE_RE = re.compile(r"^([0-9a-f]{64})  (\./.+)$")
SOURCE_PRUNED_DIRS = {
    "__pycache__",
    "archive",
    "results",
    "results-x86",
    "results.quarantine",
}
SOURCE_PRUNED_PREFIXES = {
    ("dependencies", "build"),
    ("dependencies", "src"),
}
SOURCE_EXCLUDED_FILES = {"config.local.env", ".pts-bench-results.lock"}
VALID_MATRIX_STATUSES = {"PASS", "MISSING", "INCOMPLETE", "INVALID", "MIXED"}


class AuditError(ValueError):
    """The live tree or archive violates the preservation contract."""


def fail(message: str) -> None:
    raise AuditError(message)


def safe_relative_name(name: str) -> str:
    if not name or name in {".", ".."}:
        fail(f"unsafe empty/dot path component: {name!r}")
    if any(ord(char) < 32 or ord(char) == 127 for char in name):
        fail(f"control character in path component: {name!r}")
    if "\\" in name:
        fail(f"backslash in path component is not supported: {name!r}")
    return name


def safe_archive_name(name: str) -> str:
    pure = PurePosixPath(name)
    if (
        not name
        or name.startswith("/")
        or any(part in {"", ".", ".."} for part in pure.parts)
    ):
        fail(f"unsafe archive member name: {name!r}")
    for part in pure.parts:
        safe_relative_name(part)
    return pure.as_posix()


def stat_identity(info: os.stat_result) -> dict[str, int]:
    return {
        "dev": info.st_dev,
        "ino": info.st_ino,
        "mode_full": info.st_mode,
        "mode": stat.S_IMODE(info.st_mode),
        "uid": info.st_uid,
        "gid": info.st_gid,
        "size": info.st_size,
        "mtime_ns": info.st_mtime_ns,
    }


def same_identity(entry: dict[str, Any], info: os.stat_result) -> bool:
    identity = stat_identity(info)
    return all(entry[key] == identity[key] for key in identity)


def hash_open_file(path: Path, expected: dict[str, Any] | None = None) -> str:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags)
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            fail(f"not a regular file while hashing: {path}")
        if expected is not None and not same_identity(expected, before):
            fail(f"file identity changed before hashing: {path}")
        digest = hashlib.sha256()
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            while chunk := stream.read(CHUNK_SIZE):
                digest.update(chunk)
        after = os.fstat(descriptor)
        if stat_identity(before) != stat_identity(after):
            fail(f"file changed while hashing: {path}")
        current = os.lstat(path)
        if stat_identity(before) != stat_identity(current):
            fail(f"file path changed while hashing: {path}")
        return digest.hexdigest()
    finally:
        os.close(descriptor)


def make_entry(path: Path, rel: str, info: os.stat_result) -> dict[str, Any]:
    identity = stat_identity(info)
    if stat.S_ISDIR(info.st_mode):
        kind = "dir"
        digest = ""
    elif stat.S_ISREG(info.st_mode):
        kind = "file"
        digest = hash_open_file(path, identity)
    else:
        fail(f"symlink or special node is not archivable: {path}")
    return {
        "rel": rel,
        "kind": kind,
        **identity,
        "sha256": digest,
    }


def source_is_pruned(parts: tuple[str, ...], is_dir: bool) -> bool:
    if not parts:
        return False
    if ".git" in parts:
        return True
    if is_dir and parts[-1] in SOURCE_PRUNED_DIRS:
        return True
    if any(
        parts[index : index + 2] in SOURCE_PRUNED_PREFIXES
        for index in range(len(parts) - 1)
    ):
        return True
    if not is_dir and parts[-1] in SOURCE_EXCLUDED_FILES:
        return True
    return False


def scan_tree(root: Path, *, source_tree: bool = False) -> dict[str, Any]:
    root = root.absolute()
    root_info = os.lstat(root)
    if not stat.S_ISDIR(root_info.st_mode):
        fail(f"tree root is not a real directory: {root}")
    entries: list[dict[str, Any]] = []

    def visit(directory: Path, parent_parts: tuple[str, ...]) -> None:
        try:
            children = sorted(os.scandir(directory), key=lambda item: item.name)
        except OSError as error:
            fail(f"cannot scan directory {directory}: {error}")
        for child in children:
            safe_relative_name(child.name)
            parts = (*parent_parts, child.name)
            info = child.stat(follow_symlinks=False)
            is_dir = stat.S_ISDIR(info.st_mode)
            if source_tree and source_is_pruned(parts, is_dir):
                continue
            rel = PurePosixPath(*parts).as_posix()
            entry = make_entry(Path(child.path), rel, info)
            entries.append(entry)
            if entry["kind"] == "dir":
                visit(Path(child.path), parts)

    visit(root, ())
    return {
        "root": str(root),
        "root_identity": stat_identity(root_info),
        "entries": entries,
    }


def entry_map(snapshot: dict[str, Any]) -> dict[str, dict[str, Any]]:
    entries = snapshot["entries"]
    mapped = {entry["rel"]: entry for entry in entries}
    if len(mapped) != len(entries):
        fail("duplicate relative path in tree snapshot")
    return mapped


def read_text_stable(root: Path, entry: dict[str, Any]) -> str:
    path = root / entry["rel"]
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags)
    try:
        before = os.fstat(descriptor)
        if not same_identity(entry, before):
            fail(f"file identity changed before read: {path}")
        chunks: list[bytes] = []
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            while chunk := stream.read(CHUNK_SIZE):
                chunks.append(chunk)
        after = os.fstat(descriptor)
        if stat_identity(before) != stat_identity(after):
            fail(f"file changed while reading: {path}")
        raw = b"".join(chunks)
        if hashlib.sha256(raw).hexdigest() != entry["sha256"]:
            fail(f"file content changed after snapshot: {path}")
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as error:
            fail(f"control file is not UTF-8: {path}: {error}")
    finally:
        os.close(descriptor)


def parse_status(
    text: str, path: str, *, allow_incomplete: bool = False
) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in text.splitlines():
        if not line or "=" not in line:
            fail(f"malformed status line: {path}: {line!r}")
        key, value = line.split("=", 1)
        if not key or key in values:
            fail(f"duplicate/empty status key: {path}: {key!r}")
        values[key] = value
    status_value = values.get("status")
    if status_value not in {"completed", "incomplete"}:
        fail(f"unknown result status cannot be archived: {path}: {status_value!r}")
    if not values.get("started_at"):
        fail(f"result lacks started_at timestamp: {path}")
    if status_value == "incomplete":
        if not allow_incomplete:
            fail(f"incomplete result cannot be archived in strict mode: {path}")
    elif not values.get("completed_at"):
        fail(f"completed result lacks completed_at timestamp: {path}")
    return values


def validate_result_contracts(
    snapshot: dict[str, Any], *, allow_failures: bool = False
) -> list[dict[str, Any]]:
    root = Path(snapshot["root"])
    mapped = entry_map(snapshot)
    status_paths = sorted(
        rel
        for rel, entry in mapped.items()
        if entry["kind"] == "file" and PurePosixPath(rel).name == "run.status"
    )
    manifest_paths = {
        rel
        for rel, entry in mapped.items()
        if entry["kind"] == "file"
        and PurePosixPath(rel).name == "result-files.sha256"
    }
    if not allow_failures:
        for rel in mapped:
            name = PurePosixPath(rel).name
            if name.startswith("run.status.tmp.") or name.startswith(
                "result-files.sha256.tmp."
            ):
                fail(f"temporary result control file remains: {rel}")

    status_dirs = [PurePosixPath(rel).parent for rel in status_paths]
    for index, directory in enumerate(status_dirs):
        for other in status_dirs[index + 1 :]:
            if directory in other.parents or other in directory.parents:
                fail(f"nested result roots are not supported: {directory}, {other}")

    contracts: list[dict[str, Any]] = []
    seen_manifests: set[str] = set()
    for status_rel in status_paths:
        status_entry = mapped[status_rel]
        result_dir = PurePosixPath(status_rel).parent
        status = parse_status(
            read_text_stable(root, status_entry),
            status_rel,
            allow_incomplete=allow_failures,
        )
        manifest_rel = (result_dir / "result-files.sha256").as_posix()
        manifest_entry = mapped.get(manifest_rel)
        prefix = "" if result_dir == PurePosixPath(".") else f"{result_dir}/"
        actual: dict[str, str] = {}
        for rel, entry in mapped.items():
            if entry["kind"] != "file" or not rel.startswith(prefix):
                continue
            within = rel[len(prefix) :]
            if "/" not in within and within in CONTROL_NAMES:
                continue
            actual[within] = entry["sha256"]

        if status["status"] == "incomplete":
            if manifest_entry is not None:
                if manifest_entry["kind"] != "file":
                    fail(f"incomplete result manifest is not regular: {result_dir}")
                seen_manifests.add(manifest_rel)
            contracts.append(
                {
                    "result": result_dir.as_posix(),
                    "status": status["status"],
                    "started_at": status["started_at"],
                    "completed_at": "",
                    "manifest_sha256": (
                        manifest_entry["sha256"]
                        if manifest_entry is not None
                        else ""
                    ),
                    "payload_files": len(actual),
                }
            )
            continue

        if manifest_entry is None or manifest_entry["kind"] != "file":
            fail(f"completed result lacks checksum manifest: {result_dir}")
        seen_manifests.add(manifest_rel)
        manifest_text = read_text_stable(root, manifest_entry)
        listed: dict[str, str] = {}
        for line in manifest_text.splitlines():
            match = MANIFEST_LINE_RE.fullmatch(line)
            if not match:
                fail(f"malformed result checksum line: {manifest_rel}: {line!r}")
            digest, listed_path = match.groups()
            relative = listed_path[2:]
            pure = PurePosixPath(relative)
            if (
                not relative
                or relative.startswith("/")
                or any(part in {"", ".", ".."} for part in pure.parts)
                or listed_path != f"./{pure.as_posix()}"
            ):
                fail(f"unsafe/non-canonical result checksum path: {listed_path!r}")
            for part in pure.parts:
                safe_relative_name(part)
            canonical = pure.as_posix()
            if canonical in CONTROL_NAMES:
                fail(f"result checksum lists its own control file: {listed_path}")
            if canonical in listed:
                fail(f"duplicate result checksum path: {listed_path}")
            listed[canonical] = digest

        if not actual:
            fail(f"completed result has no checksum payload: {result_dir}")
        if set(listed) != set(actual):
            missing = sorted(set(actual) - set(listed))
            extra = sorted(set(listed) - set(actual))
            fail(
                f"result checksum member set mismatch: {result_dir}: "
                f"missing={missing} extra={extra}"
            )
        for rel, digest in actual.items():
            if listed[rel] != digest:
                fail(f"result checksum mismatch: {result_dir}/{rel}")
        contracts.append(
            {
                "result": result_dir.as_posix(),
                "status": status["status"],
                "started_at": status["started_at"],
                "completed_at": status["completed_at"],
                "manifest_sha256": manifest_entry["sha256"],
                "payload_files": len(actual),
            }
        )

    orphan_manifests = manifest_paths - seen_manifests
    if orphan_manifests:
        fail(
            "result checksum manifest without run.status: "
            + ", ".join(sorted(orphan_manifests))
        )
    return contracts


def write_sha_manifest(
    path: Path, snapshot: dict[str, Any], archive_prefix: str
) -> None:
    lines = [
        f"{entry['sha256']}  {archive_prefix}/{entry['rel']}\n"
        for entry in snapshot["entries"]
        if entry["kind"] == "file"
    ]
    path.write_text("".join(lines), encoding="utf-8")


def snapshot_comparable(snapshot: dict[str, Any]) -> dict[str, Any]:
    return {
        "root_identity": snapshot["root_identity"],
        "entries": snapshot["entries"],
    }


def prepare(args: argparse.Namespace) -> None:
    bench_root = Path(args.bench_root).absolute()
    results_root = Path(args.results_root).absolute()
    audit_dir = Path(args.audit_dir).absolute()
    plan_path = Path(args.plan).absolute()
    if not audit_dir.is_dir():
        fail(f"audit directory does not exist: {audit_dir}")
    results = scan_tree(results_root)
    contracts = validate_result_contracts(
        results, allow_failures=args.allow_failures
    )
    source = scan_tree(bench_root, source_tree=True)
    write_sha_manifest(audit_dir / "result-tree.sha256", results, "results")
    write_sha_manifest(audit_dir / "source-tree.sha256", source, "bench-source")
    (audit_dir / "result-contracts.json").write_text(
        json.dumps(
            {
                "completed_results": len(contracts),
                "contracts": contracts,
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    plan = {
        "format": "pts-bench-archive-plan-v1",
        "bench_root": str(bench_root),
        "results_root": str(results_root),
        "allow_failures": args.allow_failures,
        "results": results,
        "source": source,
        "contracts": contracts,
    }
    plan_path.write_text(
        json.dumps(plan, ensure_ascii=False, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )


def load_plan(path: Path) -> dict[str, Any]:
    try:
        plan = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        fail(f"cannot read archive plan {path}: {error}")
    if plan.get("format") != "pts-bench-archive-plan-v1":
        fail(f"unsupported archive plan: {path}")
    return plan


def assert_unchanged(args: argparse.Namespace) -> None:
    plan = load_plan(Path(args.plan))
    current_results = scan_tree(Path(plan["results_root"]))
    current_contracts = validate_result_contracts(
        current_results, allow_failures=bool(plan.get("allow_failures"))
    )
    current_source = scan_tree(Path(plan["bench_root"]), source_tree=True)
    if snapshot_comparable(current_results) != snapshot_comparable(plan["results"]):
        fail("results tree changed after the archive snapshot")
    if current_contracts != plan["contracts"]:
        fail("result contracts changed after the archive snapshot")
    if snapshot_comparable(current_source) != snapshot_comparable(plan["source"]):
        fail("bench source tree changed after the archive snapshot")


def tar_info(name: str, entry: dict[str, Any]) -> tarfile.TarInfo:
    info = tarfile.TarInfo(safe_archive_name(name))
    info.mode = entry["mode"]
    info.uid = entry["uid"]
    info.gid = entry["gid"]
    info.uname = ""
    info.gname = ""
    info.mtime = entry["mtime_ns"] / 1_000_000_000
    if entry["kind"] == "dir":
        info.type = tarfile.DIRTYPE
        info.size = 0
    elif entry["kind"] == "file":
        info.type = tarfile.REGTYPE
        info.size = entry["size"]
    else:
        fail(f"unsupported snapshot entry type: {entry['kind']}")
    return info


def root_entry(snapshot: dict[str, Any]) -> dict[str, Any]:
    identity = snapshot["root_identity"]
    return {
        "rel": "",
        "kind": "dir",
        **identity,
        "sha256": "",
    }


def add_snapshot(
    archive: tarfile.TarFile,
    snapshot: dict[str, Any],
    prefix: str,
) -> None:
    root = Path(snapshot["root"])
    root_current = os.lstat(root)
    root_expected = root_entry(snapshot)
    if not same_identity(root_expected, root_current):
        fail(f"tree root changed before archive write: {root}")
    archive.addfile(tar_info(prefix, root_expected))
    for entry in snapshot["entries"]:
        path = root / entry["rel"]
        current = os.lstat(path)
        if not same_identity(entry, current):
            fail(f"tree entry changed before archive write: {path}")
        member_name = f"{prefix}/{entry['rel']}"
        info = tar_info(member_name, entry)
        if entry["kind"] == "dir":
            archive.addfile(info)
            continue
        digest = hash_open_file(path, entry)
        if digest != entry["sha256"]:
            fail(f"tree entry content changed before archive write: {path}")
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(path, flags)
        try:
            before = os.fstat(descriptor)
            if not same_identity(entry, before):
                fail(f"tree entry changed while opening for archive: {path}")
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                archive.addfile(info, stream)
            after = os.fstat(descriptor)
            if stat_identity(before) != stat_identity(after):
                fail(f"tree entry changed during archive write: {path}")
        finally:
            os.close(descriptor)


def build(args: argparse.Namespace) -> None:
    plan = load_plan(Path(args.plan))
    audit = scan_tree(Path(args.audit_dir))
    output = Path(args.output).absolute()
    if output.exists() or output.is_symlink():
        fail(f"archive output already exists: {output}")
    with tarfile.open(
        output,
        mode="x:xz",
        format=tarfile.PAX_FORMAT,
        preset=6,
    ) as archive:
        add_snapshot(archive, plan["results"], "results")
        add_snapshot(archive, plan["source"], "bench-source")
        add_snapshot(archive, audit, "archive-audit")


def expected_members(
    plan: dict[str, Any], audit: dict[str, Any]
) -> dict[str, dict[str, Any]]:
    expected: dict[str, dict[str, Any]] = {}
    for prefix, snapshot in (
        ("results", plan["results"]),
        ("bench-source", plan["source"]),
        ("archive-audit", audit),
    ):
        expected[prefix] = root_entry(snapshot)
        for entry in snapshot["entries"]:
            name = safe_archive_name(f"{prefix}/{entry['rel']}")
            if name in expected:
                fail(f"duplicate expected archive member: {name}")
            expected[name] = entry
    return expected


def verify(args: argparse.Namespace) -> None:
    plan = load_plan(Path(args.plan))
    audit = scan_tree(Path(args.audit_dir))
    expected = expected_members(plan, audit)
    archive_path = Path(args.archive).absolute()
    seen: set[str] = set()
    with tarfile.open(archive_path, mode="r:xz") as archive:
        for member in archive:
            name = safe_archive_name(member.name)
            if name in seen:
                fail(f"duplicate archive member: {name}")
            seen.add(name)
            entry = expected.get(name)
            if entry is None:
                fail(f"unexpected archive member: {name}")
            if entry["kind"] == "dir":
                if not member.isdir():
                    fail(f"archive member is not a directory: {name}")
            elif entry["kind"] == "file":
                if not member.isfile() or member.islnk() or member.issym():
                    fail(f"archive member is not a plain regular file: {name}")
                if member.size != entry["size"]:
                    fail(f"archive member size mismatch: {name}")
                stream = archive.extractfile(member)
                if stream is None:
                    fail(f"cannot read archive member: {name}")
                digest = hashlib.sha256()
                while chunk := stream.read(CHUNK_SIZE):
                    digest.update(chunk)
                if digest.hexdigest() != entry["sha256"]:
                    fail(f"archive member checksum mismatch: {name}")
            else:
                fail(f"unsupported expected member type: {name}")
            if member.mode != entry["mode"]:
                fail(f"archive member mode mismatch: {name}")
    missing = sorted(set(expected) - seen)
    if missing:
        fail(f"archive is missing members: {missing}")


def audit_manifest(args: argparse.Namespace) -> None:
    audit_dir = Path(args.audit_dir).absolute()
    output = audit_dir / "audit-evidence.sha256"
    if output.exists() or output.is_symlink():
        fail(f"audit checksum manifest already exists: {output}")
    snapshot = scan_tree(audit_dir)
    lines = []
    for entry in snapshot["entries"]:
        if entry["kind"] != "file":
            continue
        lines.append(
            f"{entry['sha256']}  archive-audit/{entry['rel']}\n"
        )
    output.write_text("".join(lines), encoding="utf-8")


def check_matrix(args: argparse.Namespace) -> None:
    path = Path(args.matrix_json)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        fail(f"cannot parse matrix JSON {path}: {error}")
    required = payload.get("required")
    passed = payload.get("passed")
    complete = payload.get("complete")
    counts = payload.get("counts")
    cells = payload.get("cells")
    if required != 25 or not isinstance(counts, dict) or not isinstance(cells, list):
        fail("matrix JSON schema/required cell count is invalid")
    if len(cells) != required or not isinstance(passed, int):
        fail("matrix JSON cell/pass count is invalid")
    if set(counts) != VALID_MATRIX_STATUSES:
        fail("matrix JSON status keys are invalid")
    if any(not isinstance(counts[name], int) or counts[name] < 0 for name in counts):
        fail("matrix JSON contains an invalid status count")
    if sum(counts.values()) != required or counts["PASS"] != passed:
        fail("matrix JSON counts are inconsistent")
    actual_counts = {name: 0 for name in VALID_MATRIX_STATUSES}
    for cell in cells:
        status = cell.get("status")
        if status not in VALID_MATRIX_STATUSES:
            fail(f"matrix cell has invalid status: {status!r}")
        actual_counts[status] += 1
        if (
            args.mode != "forensic"
            and (
                cell.get("ignored_incomplete", 0)
                or cell.get("ignored_invalid", 0)
            )
        ):
            fail(
                "older incomplete/invalid matrix candidate remains: "
                f"{cell.get('selected', '-')}"
            )
    if actual_counts != counts:
        fail("matrix JSON cell statuses do not match summary counts")
    bad = counts["INCOMPLETE"] + counts["INVALID"] + counts["MIXED"]
    if bad and args.mode != "forensic":
        fail(
            "matrix contains non-archivable cells: "
            f"INCOMPLETE={counts['INCOMPLETE']} "
            f"INVALID={counts['INVALID']} MIXED={counts['MIXED']}"
        )
    if args.mode == "require-complete":
        if complete is not True or passed != required or counts["MISSING"] != 0:
            fail(
                f"complete matrix required: pass={passed}/{required} "
                f"missing={counts['MISSING']}"
            )
    elif args.mode == "incremental":
        expected_complete = passed == required
        if complete is not expected_complete:
            fail("matrix complete flag is inconsistent")
    elif args.mode == "forensic":
        expected_complete = passed == required
        if complete is not expected_complete:
            fail("matrix complete flag is inconsistent")
    else:
        fail(f"unknown matrix validation mode: {args.mode}")


def make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    prepare_parser = subparsers.add_parser("prepare")
    prepare_parser.add_argument("--bench-root", required=True)
    prepare_parser.add_argument("--results-root", required=True)
    prepare_parser.add_argument("--audit-dir", required=True)
    prepare_parser.add_argument("--plan", required=True)
    prepare_parser.add_argument("--allow-failures", action="store_true")
    prepare_parser.set_defaults(function=prepare)

    unchanged_parser = subparsers.add_parser("assert-unchanged")
    unchanged_parser.add_argument("--plan", required=True)
    unchanged_parser.set_defaults(function=assert_unchanged)

    build_parser = subparsers.add_parser("build")
    build_parser.add_argument("--plan", required=True)
    build_parser.add_argument("--audit-dir", required=True)
    build_parser.add_argument("--output", required=True)
    build_parser.set_defaults(function=build)

    verify_parser = subparsers.add_parser("verify")
    verify_parser.add_argument("--plan", required=True)
    verify_parser.add_argument("--audit-dir", required=True)
    verify_parser.add_argument("--archive", required=True)
    verify_parser.set_defaults(function=verify)

    audit_parser = subparsers.add_parser("audit-manifest")
    audit_parser.add_argument("--audit-dir", required=True)
    audit_parser.set_defaults(function=audit_manifest)

    matrix_parser = subparsers.add_parser("check-matrix")
    matrix_parser.add_argument("--matrix-json", required=True)
    matrix_parser.add_argument(
        "--mode",
        choices=("incremental", "require-complete", "forensic"),
        required=True,
    )
    matrix_parser.set_defaults(function=check_matrix)
    return parser


def main() -> int:
    parser = make_parser()
    args = parser.parse_args()
    try:
        args.function(args)
    except (AuditError, OSError, tarfile.TarError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

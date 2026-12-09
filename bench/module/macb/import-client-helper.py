#!/usr/bin/env python3
"""Safe preparation, publication, and rollback for a MACB client transfer."""

from __future__ import annotations

import argparse
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import sys
import tarfile


SAFE_RUN_ID = re.compile(r"^[A-Za-z0-9_.-]+$")
SAFE_COMPONENT = re.compile(r"^[-A-Za-z0-9._]+$")
CHECKSUM_LINE = re.compile(
    r"^([0-9a-f]{64})  (client-[A-Za-z0-9_.-]+\.tar\.xz)$"
)
RESULT_CHECKSUM_LINE = re.compile(
    r"^([0-9a-f]{64})  \./([-A-Za-z0-9._/]+)$"
)
MAX_MEMBERS = 10_000
MAX_TOTAL_BYTES = 16 * 1024 * 1024 * 1024


class ImportFailure(RuntimeError):
    pass


def fail(message: str) -> None:
    raise ImportFailure(message)


def validate_run_id(run_id: str) -> None:
    if (
        not SAFE_RUN_ID.fullmatch(run_id)
        or run_id in {".", ".."}
        or ".." in run_id
    ):
        fail(f"unsafe MACB run ID: {run_id!r}")


def lstat_path(path: Path) -> os.stat_result:
    try:
        return path.lstat()
    except OSError as error:
        fail(f"cannot lstat {path}: {error}")


def assert_no_symlink_chain(path: Path) -> None:
    if not path.is_absolute():
        fail(f"path must be absolute: {path}")
    current = Path(path.anchor)
    for component in path.parts[1:]:
        current /= component
        info = lstat_path(current)
        if stat.S_ISLNK(info.st_mode):
            fail(f"symlink path component is not allowed: {current}")


def assert_real_directory(path: Path) -> None:
    assert_no_symlink_chain(path)
    info = lstat_path(path)
    if not stat.S_ISDIR(info.st_mode):
        fail(f"not a real directory: {path}")


def sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def atomic_json(path: Path, payload: object) -> None:
    temporary = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(temporary, flags, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            descriptor = -1
            json.dump(payload, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def safe_snapshot(source: Path, destination: Path) -> None:
    source_flags = os.O_RDONLY
    destination_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        source_flags |= os.O_NOFOLLOW
        destination_flags |= os.O_NOFOLLOW
    source_fd = os.open(source, source_flags)
    destination_fd = -1
    try:
        before = os.fstat(source_fd)
        if not stat.S_ISREG(before.st_mode):
            fail(f"stage input is not a regular file: {source}")
        destination_fd = os.open(destination, destination_flags, 0o600)
        while True:
            chunk = os.read(source_fd, 1024 * 1024)
            if not chunk:
                break
            view = memoryview(chunk)
            while view:
                written = os.write(destination_fd, view)
                view = view[written:]
        os.fsync(destination_fd)
        after = os.fstat(source_fd)
        identity_before = (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
        )
        identity_after = (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
        )
        if identity_before != identity_after:
            fail(f"stage input changed while it was copied: {source}")
    finally:
        os.close(source_fd)
        if destination_fd >= 0:
            os.close(destination_fd)
    destination.chmod(0o644)


def parse_unique_kv(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as error:
        fail(f"cannot read KEY=VALUE file {path}: {error}")
    for line in lines:
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        if not key or key in values:
            fail(f"empty or duplicate KEY in {path}: {key!r}")
        values[key] = value
    return values


def validate_transfer_evidence(
    archive: Path, checksum: Path, transfer_status: Path, archive_name: str
) -> str:
    try:
        checksum_lines = checksum.read_text(encoding="ascii").splitlines()
    except (OSError, UnicodeDecodeError) as error:
        fail(f"cannot read archive checksum: {error}")
    if len(checksum_lines) != 1:
        fail("archive checksum file must contain exactly one line")
    match = CHECKSUM_LINE.fullmatch(checksum_lines[0])
    if match is None or match.group(2) != archive_name:
        fail("archive checksum line is not canonical or names another archive")
    actual_digest = sha256_path(archive)
    if actual_digest != match.group(1):
        fail("archive SHA-256 does not match its checksum file")

    values = parse_unique_kv(transfer_status)
    expected = {
        "status": "completed",
        "archive": archive_name,
        "sha256": actual_digest,
    }
    for key, value in expected.items():
        if values.get(key) != value:
            fail(
                f"client-transfer.status mismatch: key={key} "
                f"actual={values.get(key)!r} expected={value!r}"
            )
    return actual_digest


def canonical_member_name(member: tarfile.TarInfo) -> str:
    raw = member.name
    name = raw[:-1] if raw.endswith("/") else raw
    if not name or (raw != name and raw != f"{name}/"):
        fail(f"non-canonical archive member name: {raw!r}")
    pure = PurePosixPath(name)
    if (
        pure.is_absolute()
        or pure.as_posix() != name
        or any(part in {"", ".", ".."} for part in pure.parts)
        or pure.parts[0] != "client"
        or any(SAFE_COMPONENT.fullmatch(part) is None for part in pure.parts)
    ):
        fail(f"unsafe archive member name: {raw!r}")
    return name


def scan_members(
    archive: Path,
) -> tuple[tarfile.TarFile, dict[str, tarfile.TarInfo], dict[str, str]]:
    try:
        archive_handle = tarfile.open(archive, mode="r:xz")
        members = archive_handle.getmembers()
    except (OSError, tarfile.TarError) as error:
        fail(f"cannot read xz tar archive: {error}")
    if not members or len(members) > MAX_MEMBERS:
        archive_handle.close()
        fail(f"archive member count is invalid: {len(members)}")

    by_name: dict[str, tarfile.TarInfo] = {}
    kinds: dict[str, str] = {}
    total_bytes = 0
    try:
        for member in members:
            name = canonical_member_name(member)
            if name in by_name:
                fail(f"duplicate archive member: {name}")
            if member.isdir():
                kind = "directory"
            elif member.isreg() and not member.issparse():
                kind = "regular"
                if member.size < 0:
                    fail(f"negative archive member size: {name}")
                total_bytes += member.size
                if total_bytes > MAX_TOTAL_BYTES:
                    fail("archive expands beyond the safety limit")
            else:
                fail(f"non-regular archive member is forbidden: {name}")
            by_name[name] = member
            kinds[name] = kind

        if kinds.get("client") != "directory":
            fail("archive must contain an explicit client/ root directory")
        for name, kind in kinds.items():
            parts = PurePosixPath(name).parts
            for index in range(1, len(parts)):
                ancestor = "/".join(parts[:index])
                if kinds.get(ancestor) == "regular":
                    fail(f"archive file is used as a parent directory: {ancestor}")
            if kind == "regular":
                prefix = f"{name}/"
                if any(other.startswith(prefix) for other in kinds):
                    fail(f"archive file has child members: {name}")
    except Exception:
        archive_handle.close()
        raise
    return archive_handle, by_name, kinds


def extract_archive(archive: Path, destination: Path) -> None:
    archive_handle, members, kinds = scan_members(archive)
    destination.mkdir(mode=0o700)
    try:
        directories = {"client"}
        for name in kinds:
            parts = PurePosixPath(name).parts[1:]
            for index in range(1, len(parts)):
                directories.add("client/" + "/".join(parts[:index]))
            if kinds[name] == "directory":
                directories.add(name)
        for name in sorted(directories, key=lambda value: (value.count("/"), value)):
            if name == "client":
                continue
            relative = PurePosixPath(name).relative_to("client")
            path = destination.joinpath(*relative.parts)
            path.mkdir(mode=0o755)

        for name in sorted(members):
            if kinds[name] != "regular":
                continue
            relative = PurePosixPath(name).relative_to("client")
            target = destination.joinpath(*relative.parts)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            descriptor = os.open(target, flags, 0o600)
            extracted = archive_handle.extractfile(members[name])
            if extracted is None:
                os.close(descriptor)
                fail(f"cannot read archive member: {name}")
            written_total = 0
            try:
                while chunk := extracted.read(1024 * 1024):
                    view = memoryview(chunk)
                    while view:
                        written = os.write(descriptor, view)
                        written_total += written
                        view = view[written:]
                os.fsync(descriptor)
            finally:
                extracted.close()
                os.close(descriptor)
            if written_total != members[name].size:
                fail(
                    f"archive member size changed while extracting: "
                    f"{name} expected={members[name].size} actual={written_total}"
                )
            target.chmod(0o644)
        for root, directories_on_disk, _files in os.walk(
            destination, topdown=False, followlinks=False
        ):
            for entry in directories_on_disk:
                (Path(root) / entry).chmod(0o755)
        destination.chmod(0o755)
    finally:
        archive_handle.close()


def validate_completed_result(client: Path) -> dict[str, str]:
    status_path = client / "run.status"
    manifest_path = client / "result-files.sha256"
    for required in (status_path, manifest_path):
        info = lstat_path(required)
        if not stat.S_ISREG(info.st_mode):
            fail(f"required client result file is not regular: {required.name}")

    status_values = parse_unique_kv(status_path)
    if status_values.get("status") != "completed":
        fail("client/run.status is not completed")

    actual: dict[str, str] = {}
    for root, directories, files in os.walk(client, followlinks=False):
        root_path = Path(root)
        for entry in directories:
            info = lstat_path(root_path / entry)
            if not stat.S_ISDIR(info.st_mode):
                fail(f"non-directory in extracted client tree: {root_path / entry}")
        for entry in files:
            path = root_path / entry
            info = lstat_path(path)
            if not stat.S_ISREG(info.st_mode):
                fail(f"non-regular file in extracted client tree: {path}")
            relative = path.relative_to(client).as_posix()
            if relative not in {"run.status", "result-files.sha256"}:
                actual[relative] = sha256_path(path)

    listed: dict[str, str] = {}
    try:
        lines = manifest_path.read_text(encoding="ascii").splitlines()
    except (OSError, UnicodeDecodeError) as error:
        fail(f"cannot read client result checksum manifest: {error}")
    if not lines:
        fail("client result checksum manifest is empty")
    for line in lines:
        match = RESULT_CHECKSUM_LINE.fullmatch(line)
        if match is None:
            fail(f"non-canonical client result checksum line: {line!r}")
        relative = match.group(2)
        pure = PurePosixPath(relative)
        if (
            pure.is_absolute()
            or pure.as_posix() != relative
            or any(part in {"", ".", ".."} for part in pure.parts)
            or relative in {"run.status", "result-files.sha256"}
            or relative in listed
        ):
            fail(f"unsafe or duplicate client result checksum path: {relative!r}")
        listed[relative] = match.group(1)
    if set(listed) != set(actual):
        fail(
            "client result checksum file set mismatch: "
            f"missing={sorted(set(actual) - set(listed))} "
            f"extra={sorted(set(listed) - set(actual))}"
        )
    changed = sorted(name for name in actual if actual[name] != listed[name])
    if changed:
        fail(f"client result checksum mismatch: {changed}")
    return actual


def command_check_dirs(args: argparse.Namespace) -> None:
    for value in args.path:
        assert_real_directory(Path(value))


def command_prepare(args: argparse.Namespace) -> None:
    run_id = args.run_id
    validate_run_id(run_id)
    stage = Path(args.stage)
    work = Path(args.work)
    assert_real_directory(stage)
    assert_real_directory(work)
    if any(work.iterdir()):
        fail(f"import work directory is not empty: {work}")

    for entry in os.scandir(stage):
        info = entry.stat(follow_symlinks=False)
        if entry.is_symlink() or not stat.S_ISREG(info.st_mode):
            fail(f"stage contains a symlink or non-regular entry: {entry.path}")

    archive_name = f"client-{run_id}.tar.xz"
    names = (
        archive_name,
        f"{archive_name}.sha256",
        "client-transfer.status",
    )
    for name in names:
        source = stage / name
        try:
            info = source.lstat()
        except OSError as error:
            fail(f"required stage file is missing: {source}: {error}")
        if not stat.S_ISREG(info.st_mode):
            fail(f"required stage input is not a regular file: {source}")
        safe_snapshot(source, work / name)

    archive = work / archive_name
    checksum = work / f"{archive_name}.sha256"
    transfer_status = work / "client-transfer.status"
    archive_digest = validate_transfer_evidence(
        archive, checksum, transfer_status, archive_name
    )
    client = work / "client"
    extract_archive(archive, client)
    client_files = validate_completed_result(client)
    prepared = {
        "format": "macb-client-import-v1",
        "run_id": run_id,
        "archive_name": archive_name,
        "payload_sha256": {
            archive_name: archive_digest,
            f"{archive_name}.sha256": sha256_path(checksum),
            "client-transfer.status": sha256_path(transfer_status),
        },
        "client_files": client_files,
    }
    atomic_json(work / "prepared.json", prepared)


def load_prepared(work: Path, run_id: str) -> dict[str, object]:
    try:
        prepared = json.loads((work / "prepared.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        fail(f"cannot read prepared import metadata: {error}")
    if (
        prepared.get("format") != "macb-client-import-v1"
        or prepared.get("run_id") != run_id
    ):
        fail("prepared import metadata does not match this run")
    return prepared


def rename_noreplace(source: Path, destination: Path) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    renameat2 = getattr(libc, "renameat2", None)
    if renameat2 is None:
        fail("renameat2(RENAME_NOREPLACE) is unavailable on this system")
    renameat2.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    renameat2.restype = ctypes.c_int
    result = renameat2(
        -100,
        os.fsencode(source),
        -100,
        os.fsencode(destination),
        1,
    )
    if result != 0:
        error_number = ctypes.get_errno()
        if error_number == errno.EEXIST:
            fail(f"import target appeared concurrently; refusing overwrite: {destination}")
        raise OSError(error_number, os.strerror(error_number), destination)


def command_publish(args: argparse.Namespace) -> None:
    run_id = args.run_id
    validate_run_id(run_id)
    work = Path(args.work)
    session = Path(args.session)
    assert_real_directory(work)
    assert_real_directory(session)
    prepared = load_prepared(work, run_id)
    archive_name = str(prepared["archive_name"])
    items = (
        archive_name,
        f"{archive_name}.sha256",
        "client-transfer.status",
        "client",
    )
    for name in items:
        target = session / name
        try:
            target.lstat()
        except FileNotFoundError:
            pass
        else:
            fail(f"import target already exists: {target}")

    journal: dict[str, object] = {
        "format": "macb-client-import-journal-v1",
        "run_id": run_id,
        "items": [],
        "published": False,
    }
    journal_path = work / "publish-journal.json"
    atomic_json(journal_path, journal)
    for name in items:
        source = work / name
        info = lstat_path(source)
        expected_directory = name == "client"
        if expected_directory != stat.S_ISDIR(info.st_mode):
            fail(f"prepared import item has the wrong type: {source}")
        if not expected_directory and not stat.S_ISREG(info.st_mode):
            fail(f"prepared import item is not regular: {source}")
        journal["items"].append(
            {
                "name": name,
                "dev": info.st_dev,
                "ino": info.st_ino,
                "kind": "directory" if expected_directory else "regular",
            }
        )
        atomic_json(journal_path, journal)
        rename_noreplace(source, session / name)
    journal["published"] = True
    atomic_json(journal_path, journal)


def remove_safe_tree(path: Path) -> None:
    info = lstat_path(path)
    if not stat.S_ISDIR(info.st_mode):
        fail(f"rollback target is not a real directory: {path}")
    for entry in os.scandir(path):
        child = Path(entry.path)
        child_info = entry.stat(follow_symlinks=False)
        if stat.S_ISDIR(child_info.st_mode):
            remove_safe_tree(child)
        elif stat.S_ISREG(child_info.st_mode):
            child.unlink()
        else:
            fail(f"rollback refuses a special or symlink entry: {child}")
    path.rmdir()


def command_rollback(args: argparse.Namespace) -> None:
    run_id = args.run_id
    validate_run_id(run_id)
    work = Path(args.work)
    session = Path(args.session)
    assert_real_directory(work)
    assert_real_directory(session)
    journal_path = work / "publish-journal.json"
    if not journal_path.exists():
        return
    try:
        journal = json.loads(journal_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        fail(f"cannot read import publication journal: {error}")
    if (
        journal.get("format") != "macb-client-import-journal-v1"
        or journal.get("run_id") != run_id
        or not isinstance(journal.get("items"), list)
    ):
        fail("invalid import publication journal")
    errors = []
    for item in reversed(journal["items"]):
        if not isinstance(item, dict):
            errors.append("invalid journal item")
            continue
        name = item.get("name")
        if name not in {
            f"client-{run_id}.tar.xz",
            f"client-{run_id}.tar.xz.sha256",
            "client-transfer.status",
            "client",
        }:
            errors.append(f"unsafe journal target: {name!r}")
            continue
        target = session / str(name)
        try:
            info = target.lstat()
        except FileNotFoundError:
            continue
        if (info.st_dev, info.st_ino) != (item.get("dev"), item.get("ino")):
            errors.append(f"rollback identity mismatch; left untouched: {target}")
            continue
        try:
            if item.get("kind") == "regular" and stat.S_ISREG(info.st_mode):
                target.unlink()
            elif item.get("kind") == "directory" and stat.S_ISDIR(info.st_mode):
                remove_safe_tree(target)
            else:
                errors.append(f"rollback type mismatch; left untouched: {target}")
        except (OSError, ImportFailure) as error:
            errors.append(f"rollback failed for {target}: {error}")
    if errors:
        fail("; ".join(errors))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    check = subparsers.add_parser("check-dirs")
    check.add_argument("--path", action="append", required=True)
    check.set_defaults(function=command_check_dirs)

    prepare = subparsers.add_parser("prepare")
    prepare.add_argument("--stage", required=True)
    prepare.add_argument("--work", required=True)
    prepare.add_argument("--run-id", required=True)
    prepare.set_defaults(function=command_prepare)

    publish = subparsers.add_parser("publish")
    publish.add_argument("--work", required=True)
    publish.add_argument("--session", required=True)
    publish.add_argument("--run-id", required=True)
    publish.set_defaults(function=command_publish)

    rollback = subparsers.add_parser("rollback")
    rollback.add_argument("--work", required=True)
    rollback.add_argument("--session", required=True)
    rollback.add_argument("--run-id", required=True)
    rollback.set_defaults(function=command_rollback)
    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        args.function(args)
    except (ImportFailure, OSError, tarfile.TarError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

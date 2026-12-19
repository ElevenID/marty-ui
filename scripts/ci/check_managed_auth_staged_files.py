"""Verify the private staged files named by verified Managed Auth qualification receipts."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat
import subprocess

from verify_completed_auth_preview import BOUND_FILES, require


OPERATOR = "marty-deploy-linux-amd64"
MAX_PACKAGE_BYTES = 256 * 1024 * 1024
MAX_PACKAGE_RECORD = 64 * 1024
MAX_OPERATOR_BYTES = 128 * 1024 * 1024


def identity(info: os.stat_result) -> tuple:
    return (
        info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
        info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns,
    )


def verify_elf(file) -> None:
    # A read-only parser works on the already opened file, never the executable
    # name, and uses no candidate-controlled program or dependency search.
    file.seek(0)
    ident = file.read(20)
    require(
        len(ident) == 20 and ident[:7] == b"\x7fELF\x02\x01\x01"
        and int.from_bytes(ident[18:20], "little") == 62,
        "Staged operator is not a Linux/amd64 ELF file",
    )
    descriptor = file.fileno()
    result = subprocess.run(
        ["/usr/bin/readelf", "--program-headers", f"/proc/self/fd/{descriptor}"],
        capture_output=True, pass_fds=(descriptor,), check=True, timeout=15,
        env={"PATH": "/usr/bin:/bin", "LANG": "C"},
    )
    require(
        b"Program Headers:" in result.stdout
        and all(not line.split() or line.split()[0] != b"INTERP" for line in result.stdout.splitlines()),
        "Staged operator has a dynamic interpreter or invalid program headers",
    )


def check_file(directory: int, name: str, expected: str, exact_size: int | None = None) -> dict:
    executable = name == OPERATOR
    maximum = MAX_OPERATOR_BYTES if executable else (
        MAX_PACKAGE_BYTES if name == "prepared-selfhost-bundle.zip" else MAX_PACKAGE_RECORD
    )
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(fd)
        before = identity(info)
        require(
            stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == (0o700 if executable else 0o600)
            and info.st_uid == os.geteuid() and info.st_nlink == 1
            and 0 < info.st_size <= maximum
            and (exact_size is None or exact_size == info.st_size),
            f"Staged input has invalid private custody or size: {name}",
        )
        value = hashlib.file_digest(file, "sha256").hexdigest()
        require(value == expected, f"Staged file differs from the verified receipt: {name}")
        if executable:
            verify_elf(file)
        require(
            identity(os.fstat(fd)) == before
            and identity(os.stat(name, dir_fd=directory, follow_symlinks=False)) == before,
            f"Staged input changed during verification: {name}",
        )
        return {"size": info.st_size, "sha256": value}


def verify_staged_files(directory: Path, inputs: dict) -> dict:
    """Check the same bytes locally, immediately before a separate custody handoff."""
    require(directory.is_absolute() and directory.resolve(strict=True) == directory,
            "Staged directory path must be canonical and must not use symlinks")
    expected = inputs["completed_packaged_preview"]["prepared_files"]
    require(set(expected) == BOUND_FILES, "Expected preparation receipt file set differs")
    op = inputs["candidate_operator_receipt"]["build"]
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        before = identity(info)
        require(
            stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700 and info.st_uid == os.geteuid(),
            "Staged files need a private directory owned by the verifier",
        )
        require(set(os.listdir(descriptor)) == BOUND_FILES | {OPERATOR},
                "Staged asset directory contains an unexpected file set")
        result = {name: check_file(descriptor, name, value) for name, value in sorted(expected.items())}
        result[OPERATOR] = check_file(descriptor, OPERATOR, op["sha256"], op["size"])
        require(
            identity(os.fstat(descriptor)) == before
            and identity(os.stat(directory, follow_symlinks=False)) == before,
            "Staged asset directory changed during verification",
        )
        return result
    finally:
        os.close(descriptor)

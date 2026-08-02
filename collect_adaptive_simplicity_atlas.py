#!/usr/bin/env python3
"""Collect a hash-pinned v4 adaptive lambda_4-simplicity atlas."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from fractions import Fraction
from pathlib import Path
from typing import Iterable


IDENTITY = re.compile(
    r"^r4x4_(?P<root_ix>[1-4])_(?P<root_iy>[1-4])_"
    r"f(?P<refinement>4|8|16)_(?P<local_ix>[0-9]+)_"
    r"(?P<local_iy>[0-9]+)$"
)
NUMBER = re.compile(r"^[-+]?[0-9]+(?:[.][0-9]+)?(?:[eE][-+]?[0-9]+)?$")
INTERVAL = re.compile(
    r"^\["
    r"(?P<lower>[-+]?[0-9]+(?:[.][0-9]+)?(?:[eE][-+]?[0-9]+)?),"
    r"(?P<upper>[-+]?[0-9]+(?:[.][0-9]+)?(?:[eE][-+]?[0-9]+)?)"
    r"\]$"
)

RX = Fraction(3, 25)
RY = Fraction(9, 100)
SCREEN_A = Fraction(371, 125)
SCREEN_B = Fraction(3, 1)
FINEST_GLOBAL_GRID = 64
RAW_HEADER = "RELATIVE_BOUNDARY_SIMPLICITY_LEAF_V1"
RECORD_SCHEMA = "relative-boundary-interval-record-v2"
SUMMARY_SCHEMA = "adaptive-lambda4-simplicity-atlas-summary-v5"
EXECUTION_LOG_SCHEMA = "adaptive-simplicity-execution-log-audit-v1"
RAW_LEAF_INVENTORY_SCHEMA = "adaptive-simplicity-raw-leaf-inventory-v1"
ATTEMPT_HISTORY_SCHEMA = "adaptive-simplicity-attempt-history-v1"
ATTEMPT_RECEIPT_HEADER = "ATLAS_LEAF_ATTEMPT_V1"
ATTEMPT_LEAF_ID = "r4x4_4_3_f8_1_1"
MASTER_ATTEMPT_DIRECTORY = "master_retry_after_license5001"
MASTER_ATTEMPT_RECEIPT_HEADER = "ATLAS_ORCHESTRATOR_ATTEMPT_V1"
MASTER_ORCHESTRATOR = (
    "adaptive_simplicity_atlas_v3_master_retry_after_license5001"
)
MASTER_PERMISSION_CLASSIFICATION = "LAUNCHER_PERMISSION_MODE_ERROR"
MASTER_RETRY_CLASSIFICATION = (
    "BASH_EXPLICIT_RETRY_AFTER_PERMISSION_MODE_ERROR"
)
MASTER_PERMISSION_SIGNATURE = b"Permission denied"
MASTER_PERMISSION_EXIT_CODE = 126
# The exact mode is replaced only if the immutable HPC receipt reports a
# different non-executable mode.
MASTER_PERMISSION_LAUNCHER_MODE_OCTAL = "444"
MASTER_PERMISSION_LOG = (
    b"/home/rendo/jobs/triangle-relative-reeb-interval-20260730/hpc/"
    b"retry_atlas_v3_license5001_leaf.sh: line 177: "
    b"/home/rendo/jobs/triangle-relative-reeb-interval-20260730/hpc/"
    b"launch_adaptive_simplicity_atlas_v3.sh: Permission denied\n"
)
MASTER_PERMISSION_LOG_SHA256 = (
    "721303d9df8942388364da1f3817d987"
    "a5910625ed84e22ec781b694df5cb135"
)
RETRY_DRIVER_SHA256 = (
    "974e322995b134e6162c53aa5ae512a0"
    "763e737dc6f7eec25ae01196b4beb953"
)
MAT_REPORT_SCHEMA = "relative-boundary-simplicity-leaf-v1"
MAT_REPORT_SCOPE = "ADAPTIVE_SIMPLICITY_ATLAS_LEAF"
PREFIX_DETAILS_SCHEMA = "hardened-cr-cg-prefix5-details-v3"
WARNING_TOKEN = b"Warning:"
LICENSE_ERROR_SIGNATURE = (
    b"Unable to communicate with required MathWorks services (error 5001)."
)
ADAPTIVE_LAUNCHER_SHA256 = (
    "0cf1a6fff3bcf5c3916f33ca93536259"
    "a43c93673fde95c965f718489cd6150e"
)

EXPECTED_SHA256 = {
    "runner": "6b4d3c811a9cdf0a66e0495733a21f0f285e29e33bddabab99e85c4584409bb9",
    "scientific_manifest": (
        "21d16c3513f4cc4032d3611211de2123f"
        "1271aba732bc72f8833f7d3792e1183"
    ),
    "runtime_manifest": (
        "3ca83d02deb8af5c5c9b315691804414"
        "94f5660916b1a21e7067da8965396b31"
    ),
    "prefix5": (
        "d345d928bf6bbbfdcbedec61b1421e57"
        "cca8054b07627084099d465ad3e456f9"
    ),
    "rank_validator": (
        "2e924e8aacc797d76003e15f45f26fe"
        "8a451ca452720715a15871eb3310a3c17"
    ),
    "conforming": (
        "ec86e8be9f8515f9016153fed264fc23"
        "f6e9ed5e860e926bac9635392dc0ad0d"
    ),
    "veigs": (
        "ba2d5431e840c8e7ca21b6c3105bf3b"
        "52365cf08d63e97d65365ff47aa90ab7e"
    ),
    "fixed": (
        "bc495c1caa756ec525d2bde456ee647f"
        "0b85bae9ad9ff9c2746cc9b875de6fe9"
    ),
}
SCIENTIFIC_MANIFEST_ENTRY_COUNT = 334
RUNTIME_MANIFEST_ENTRY_COUNT = 3826


class Reject(RuntimeError):
    """Raised when an authority or adaptive-cover condition fails."""


def sha256(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def verify_sha256_manifest(
    path: Path, expected_count: int, label: str
) -> dict[Path, str]:
    previous = ""
    entries: dict[Path, str] = {}
    for line_number, line in enumerate(
        path.read_text(encoding="utf-8").splitlines(), 1
    ):
        if not line:
            continue
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        if match is None:
            raise Reject(f"{label}:{line_number}: malformed line")
        digest, raw_path = match.groups()
        if raw_path <= previous:
            raise Reject(f"{label}: paths are not strictly sorted")
        previous = raw_path
        target = Path(raw_path)
        if not target.is_absolute():
            target = (path.parent / target).resolve()
        else:
            target = target.resolve()
        if target in entries:
            raise Reject(f"{label}: duplicate resolved path {target}")
        if not target.is_file() or sha256(target) != digest:
            raise Reject(f"{label}: listed file/hash differs: {target}")
        entries[target] = digest
    if len(entries) != expected_count:
        raise Reject(
            f"{label}: expected {expected_count} entries, "
            f"found {len(entries)}"
        )
    return entries


def rational(value: Fraction) -> str:
    return (
        str(value.numerator)
        if value.denominator == 1
        else f"{value.numerator}/{value.denominator}"
    )


def exact_decimal(value: Fraction) -> str:
    """Return the exact terminating decimal of a dyadic rational."""

    denominator = value.denominator
    if denominator & (denominator - 1):
        raise Reject("a binary64-derived value is not dyadic")
    exponent = denominator.bit_length() - 1
    numerator = abs(value.numerator) * 5**exponent
    sign = "-" if value < 0 else ""
    if exponent == 0:
        return f"{sign}{numerator}"
    digits = str(numerator).rjust(exponent + 1, "0")
    integer = digits[:-exponent]
    fraction = digits[-exponent:].rstrip("0")
    return f"{sign}{integer}" if not fraction else f"{sign}{integer}.{fraction}"


def decimal_fraction(value: Fraction) -> Decimal:
    return Decimal(value.numerator) / Decimal(value.denominator)


def write_json(path: Path, value: object) -> None:
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def parse_decimal(raw: str, label: str) -> Decimal:
    if NUMBER.fullmatch(raw) is None:
        raise Reject(f"{label}: malformed number")
    try:
        value = Decimal(raw)
    except InvalidOperation as exc:
        raise Reject(f"{label}: malformed number") from exc
    if not value.is_finite():
        raise Reject(f"{label}: non-finite number")
    return value


def parse_interval(raw: str, label: str) -> tuple[Decimal, Decimal]:
    match = INTERVAL.fullmatch(raw)
    if match is None:
        raise Reject(f"{label}: malformed interval")
    lower = parse_decimal(match.group("lower"), f"{label}.lower")
    upper = parse_decimal(match.group("upper"), f"{label}.upper")
    if not Decimal(0) < lower < upper:
        raise Reject(f"{label}: interval endpoints are not ordered and positive")
    return lower, upper


def parse_raw_record(path: Path) -> dict[str, str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    if not lines or lines[0] != RAW_HEADER or lines.count(RAW_HEADER) != 1:
        raise Reject(f"{path}: wrong or duplicated raw header")
    fields: dict[str, str] = {}
    completion: list[str] = []
    for line_number, line in enumerate(lines[1:], start=2):
        if "=" not in line:
            raise Reject(f"{path}:{line_number}: malformed raw field")
        key, value = line.split("=", 1)
        if not key or key.strip() != key or value.strip() != value:
            raise Reject(f"{path}:{line_number}: malformed raw field")
        if key == "INTERVAL_COMPUTATION_COMPLETED":
            completion.append(value)
            continue
        if key in fields:
            raise Reject(f"{path}:{line_number}: duplicate field {key}")
        fields[key] = value
    # The producer writes 0 before computation and 1 only after both interval
    # bounds and all provenance fields have been written.
    if completion != ["0", "1"]:
        raise Reject(f"{path}: incomplete or malformed completion receipt")
    return fields


def require_field(fields: dict[str, str], key: str, expected: str) -> None:
    if fields.get(key) != expected:
        raise Reject(
            f"{key}: expected {expected!r}, found {fields.get(key)!r}"
        )


def file_record(path: Path) -> dict[str, str]:
    return {"path": str(path), "sha256": sha256(path)}


def parse_attempt_receipt(
    path: Path,
    expected_keys: tuple[str, ...],
    label: str,
    expected_header: str = ATTEMPT_RECEIPT_HEADER,
) -> dict[str, str]:
    if not path.is_file() or path.is_symlink():
        raise Reject(f"{label}: receipt is absent or a symlink")
    lines = path.read_text(encoding="utf-8").splitlines()
    if not lines or lines[0] != expected_header:
        raise Reject(f"{label}: wrong receipt header")
    fields: dict[str, str] = {}
    ordered_keys: list[str] = []
    for line_number, line in enumerate(lines[1:], 2):
        if "=" not in line:
            raise Reject(f"{label}:{line_number}: malformed field")
        key, value = line.split("=", 1)
        if (
            not key
            or key in fields
            or key.strip() != key
            or value.strip() != value
        ):
            raise Reject(f"{label}:{line_number}: malformed or duplicate field")
        ordered_keys.append(key)
        fields[key] = value
    if tuple(ordered_keys) != expected_keys:
        raise Reject(f"{label}: fields or field order differ")
    return fields


def parse_attempt_manifest(
    leaf_root: Path,
    manifest: Path,
) -> dict[str, str]:
    expected_paths = (
        "./attempt_01_license5001/attempt_receipt.txt",
        "./attempt_01_license5001/matlab.log",
        "./attempt_01_license5001/status.txt",
        "./attempt_02_retry/attempt_receipt.txt",
        "./attempt_02_retry/status.txt",
    )
    if not manifest.is_file() or manifest.is_symlink():
        raise Reject("attempts.sha256 is absent or a symlink")
    lines = manifest.read_text(encoding="ascii").splitlines()
    if len(lines) != len(expected_paths):
        raise Reject("attempts.sha256 must contain exactly five entries")
    entries: dict[str, str] = {}
    for index, (line, expected_relative) in enumerate(
        zip(lines, expected_paths), 1
    ):
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        if match is None or match.group(2) != expected_relative:
            raise Reject(
                f"attempts.sha256:{index}: path, order, or syntax differs"
            )
        digest = match.group(1)
        path = leaf_root / expected_relative.removeprefix("./")
        if not path.is_file() or path.is_symlink() or sha256(path) != digest:
            raise Reject(
                f"attempts.sha256:{index}: file or hash differs"
            )
        entries[expected_relative] = digest
    return entries


def active_raw_binding(
    parsed: dict[tuple[int, int, int, int, int], "Leaf"],
    active: Iterable["Leaf"] | None = None,
) -> tuple[str, int, int, int, str, str]:
    if not parsed:
        raise Reject("active raw atlas is empty")
    active_leaves = (
        list(parsed.values()) if active is None else list(active)
    )
    if not active_leaves:
        raise Reject("active adaptive frontier is empty")
    active_lineages = [leaf.lineage for leaf in active_leaves]
    if len(set(active_lineages)) != len(active_lineages):
        raise Reject("active adaptive frontier contains a duplicate leaf")
    if any(
        parsed.get(leaf.lineage) is not leaf for leaf in active_leaves
    ):
        raise Reject("active adaptive frontier is not contained in raw atlas")
    lines: list[str] = []
    atlas_roots: set[Path] = set()
    log_roots: set[Path] = set()
    for leaf in sorted(active_leaves, key=lambda item: item.identity):
        if (
            leaf.record_text.parent.name != leaf.identity
            or leaf.record_mat.parent != leaf.record_text.parent
            or leaf.execution_log.name != f"{leaf.identity}.log"
        ):
            raise Reject(
                f"{leaf.identity}: active raw artifact layout differs"
            )
        atlas_roots.add(leaf.record_text.parent.parent.resolve())
        log_roots.add(leaf.execution_log.parent.resolve())
        lines.append(
            (
                f"{leaf.identity}"
                f"\trecord_txt={sha256(leaf.record_text)}"
                f"\trecord_mat={sha256(leaf.record_mat)}"
                f"\tscience_log={sha256(leaf.execution_log)}\n"
            )
        )
    if len(atlas_roots) != 1 or len(log_roots) != 1:
        raise Reject("active raw artifacts do not have unique roots")
    digest = hashlib.sha256("".join(lines).encode("ascii")).hexdigest()
    f16_required_parents = sum(
        leaf.refinement == 8 and not leaf.accepted
        for leaf in parsed.values()
    )
    active_f16 = sum(
        leaf.refinement == 16 for leaf in parsed.values()
    )
    if active_f16 != 4 * f16_required_parents:
        raise Reject("active f16 count differs from rejected f8 parents")
    return (
        digest,
        len(active_leaves),
        active_f16,
        f16_required_parents,
        str(next(iter(atlas_roots))),
        str(next(iter(log_roots))),
    )


def parse_master_attempt_manifest(
    master_root: Path,
) -> dict[str, str]:
    expected = (
        "./attempt_01_permission_mode/attempt_receipt.txt",
        "./attempt_01_permission_mode/orchestrator.log",
        "./attempt_01_permission_mode/status.txt",
        "./attempt_02_bash_retry/attempt_receipt.txt",
        "./attempt_02_bash_retry/master.log",
        "./attempt_02_bash_retry/status.txt",
    )
    manifest = master_root / "attempts.sha256"
    if not manifest.is_file() or manifest.is_symlink():
        raise Reject("master attempts.sha256 is absent or a symlink")
    lines = manifest.read_text(encoding="ascii").splitlines()
    if len(lines) != len(expected):
        raise Reject("master attempts.sha256 must contain exactly six entries")
    entries: dict[str, str] = {}
    for index, (line, relative) in enumerate(zip(lines, expected), 1):
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        if match is None or match.group(2) != relative:
            raise Reject(
                f"master attempts.sha256:{index}: "
                "path, order, or syntax differs"
            )
        source = master_root / relative.removeprefix("./")
        if (
            not source.is_file()
            or source.is_symlink()
            or sha256(source) != match.group(1)
        ):
            raise Reject(
                f"master attempts.sha256:{index}: file or hash differs"
            )
        entries[relative] = match.group(1)
    return entries


def validate_master_attempt_history(
    attempt_root: Path,
    parsed: dict[tuple[int, int, int, int, int], "Leaf"],
    active: Iterable["Leaf"] | None = None,
) -> dict[str, object]:
    master_root = attempt_root / MASTER_ATTEMPT_DIRECTORY
    attempt1 = master_root / "attempt_01_permission_mode"
    attempt2 = master_root / "attempt_02_bash_retry"
    manifest = master_root / "attempts.sha256"
    if (
        not master_root.is_dir()
        or master_root.is_symlink()
        or {path.name for path in master_root.iterdir()}
        != {attempt1.name, attempt2.name, manifest.name}
    ):
        raise Reject("master attempt root layout differs")
    if any(
        not path.is_dir() or path.is_symlink()
        for path in (attempt1, attempt2)
    ):
        raise Reject("master attempt directory is absent or a symlink")
    if {path.name for path in attempt1.iterdir()} != {
        "orchestrator.log",
        "status.txt",
        "attempt_receipt.txt",
    }:
        raise Reject("master attempt 1 layout differs")
    if {path.name for path in attempt2.iterdir()} != {
        "master.log",
        "status.txt",
        "attempt_receipt.txt",
    }:
        raise Reject("master attempt 2 layout differs")
    if any(path.is_symlink() for path in master_root.rglob("*")):
        raise Reject("master attempt history contains a symlink")
    actual_files = {
        str(path.relative_to(master_root))
        for path in master_root.rglob("*")
        if path.is_file()
    }
    if actual_files != {
        "attempts.sha256",
        "attempt_01_permission_mode/attempt_receipt.txt",
        "attempt_01_permission_mode/orchestrator.log",
        "attempt_01_permission_mode/status.txt",
        "attempt_02_bash_retry/attempt_receipt.txt",
        "attempt_02_bash_retry/master.log",
        "attempt_02_bash_retry/status.txt",
    }:
        raise Reject("master attempt history has a missing or extra file")
    manifest_entries = parse_master_attempt_manifest(master_root)

    base_fields = (
        "orchestrator_id",
        "attempt",
        "classification",
        "scientific_computation_started",
        "exit_code",
        "command",
        "failure_signature",
        "launcher_path",
        "launcher_sha256",
        "launcher_mode_octal",
        "retry_driver_path",
        "retry_driver_sha256",
        "master_log_path",
        "master_log_sha256",
        "master_log_bytes",
        "warning_token_count",
        "active_atlas_root",
        "active_log_root",
        "f16_required_parents",
        "f16_expected_children",
    )
    attempt1_receipt = attempt1 / "attempt_receipt.txt"
    attempt1_log = attempt1 / "orchestrator.log"
    attempt1_status = attempt1 / "status.txt"
    fields1 = parse_attempt_receipt(
        attempt1_receipt,
        base_fields,
        "master attempt 1 receipt",
        MASTER_ATTEMPT_RECEIPT_HEADER,
    )
    launcher1 = Path(fields1["launcher_path"])
    retry_driver1 = Path(fields1["retry_driver_path"])
    if (
        not launcher1.is_absolute()
        or not retry_driver1.is_absolute()
        or not launcher1.is_file()
        or launcher1.is_symlink()
        or not retry_driver1.is_file()
        or retry_driver1.is_symlink()
        or sha256(launcher1) != ADAPTIVE_LAUNCHER_SHA256
        or sha256(retry_driver1) != RETRY_DRIVER_SHA256
    ):
        raise Reject("master attempt 1 source path or hash differs")
    master_log1_raw = Path(fields1["master_log_path"])
    master_log1 = (
        master_log1_raw.resolve()
        if master_log1_raw.is_absolute()
        else (attempt1_receipt.parent / master_log1_raw).resolve()
    )
    if master_log1 != attempt1_log.resolve():
        raise Reject("master attempt 1 log path differs")
    if (
        attempt1_log.read_bytes() != MASTER_PERMISSION_LOG
        or sha256(attempt1_log) != MASTER_PERMISSION_LOG_SHA256
        or attempt1_status.read_bytes() != b"FAILED exit=126\n"
    ):
        raise Reject("master permission failure artifacts differ")
    (
        binding_sha,
        active_raw_count,
        active_f16_count,
        f16_required_parents,
        atlas_root,
        log_root,
    ) = active_raw_binding(parsed, active)
    expected_common1 = {
        "orchestrator_id": MASTER_ORCHESTRATOR,
        "attempt": "1",
        "classification": MASTER_PERMISSION_CLASSIFICATION,
        "scientific_computation_started": "0",
        "exit_code": str(MASTER_PERMISSION_EXIT_CODE),
        "command": str(launcher1),
        "failure_signature": MASTER_PERMISSION_LOG.decode(
            "ascii"
        ).rstrip("\n"),
        "launcher_path": str(launcher1),
        "launcher_sha256": ADAPTIVE_LAUNCHER_SHA256,
        "launcher_mode_octal": MASTER_PERMISSION_LAUNCHER_MODE_OCTAL,
        "retry_driver_path": str(retry_driver1),
        "retry_driver_sha256": RETRY_DRIVER_SHA256,
        "master_log_path": "orchestrator.log",
        "master_log_sha256": MASTER_PERMISSION_LOG_SHA256,
        "master_log_bytes": str(len(MASTER_PERMISSION_LOG)),
        "warning_token_count": "0",
        "active_atlas_root": atlas_root,
        "active_log_root": log_root,
        "f16_required_parents": str(f16_required_parents),
        "f16_expected_children": str(4 * f16_required_parents),
    }
    if fields1 != expected_common1:
        raise Reject("master attempt 1 receipt fields differ")

    attempt2_receipt = attempt2 / "attempt_receipt.txt"
    attempt2_copy_log = attempt2 / "master.log"
    attempt2_status = attempt2 / "status.txt"
    fields2 = parse_attempt_receipt(
        attempt2_receipt,
        base_fields
        + (
            "active_raw_leaf_count",
            "active_f16_leaf_count",
            "active_raw_binding_sha256",
            "final_status_sha256",
            "final_status",
        ),
        "master attempt 2 receipt",
        MASTER_ATTEMPT_RECEIPT_HEADER,
    )
    launcher2 = Path(fields2["launcher_path"])
    retry_driver2 = Path(fields2["retry_driver_path"])
    master_log2_raw = Path(fields2["master_log_path"])
    master_log2 = (
        master_log2_raw.resolve()
        if master_log2_raw.is_absolute()
        else (attempt2_receipt.parent / master_log2_raw).resolve()
    )
    if (
        not launcher2.is_absolute()
        or not retry_driver2.is_absolute()
        or launcher2.resolve() != launcher1
        or retry_driver2.resolve() != retry_driver1
        or not master_log2.is_file()
        or master_log2.is_symlink()
    ):
        raise Reject("master attempt 2 source or log path differs")
    master_log2_bytes = master_log2.read_bytes()
    if (
        not master_log2_bytes
        or master_log2_bytes.count(WARNING_TOKEN) != 0
        or master_log2 != attempt2_copy_log.resolve()
        or attempt2_status.read_bytes() != b"COMPLETED\n"
    ):
        raise Reject("master attempt 2 artifacts differ")
    expected_common2 = {
        "orchestrator_id": MASTER_ORCHESTRATOR,
        "attempt": "2",
        "classification": MASTER_RETRY_CLASSIFICATION,
        "scientific_computation_started": "1",
        "exit_code": "0",
        "command": f"bash {launcher2}",
        "failure_signature": "NONE",
        "launcher_path": str(launcher2),
        "launcher_sha256": ADAPTIVE_LAUNCHER_SHA256,
        "launcher_mode_octal": MASTER_PERMISSION_LAUNCHER_MODE_OCTAL,
        "retry_driver_path": str(retry_driver2),
        "retry_driver_sha256": RETRY_DRIVER_SHA256,
        "master_log_path": "master.log",
        "master_log_sha256": sha256(master_log2),
        "master_log_bytes": str(len(master_log2_bytes)),
        "warning_token_count": "0",
        "active_atlas_root": atlas_root,
        "active_log_root": log_root,
        "f16_required_parents": str(f16_required_parents),
        "f16_expected_children": str(4 * f16_required_parents),
        "active_raw_leaf_count": str(active_raw_count),
        "active_f16_leaf_count": str(active_f16_count),
        "active_raw_binding_sha256": binding_sha,
        "final_status_sha256": sha256(attempt2_status),
        "final_status": "COMPLETED",
    }
    if fields2 != expected_common2:
        raise Reject("master attempt 2 receipt fields differ")

    return {
        "orchestrator_id": MASTER_ORCHESTRATOR,
        "failed_attempt_count": 1,
        "retry_attempt_count": 1,
        "failed_before_scientific_computation": True,
        "retry_completed": True,
        "attempts_manifest": {
            **file_record(manifest),
            "entry_count": len(manifest_entries),
        },
        "attempt_01_permission_mode": {
            "classification": MASTER_PERMISSION_CLASSIFICATION,
            "scientific_computation_started": False,
            "exit_code": MASTER_PERMISSION_EXIT_CODE,
            "launcher_mode_octal": MASTER_PERMISSION_LAUNCHER_MODE_OCTAL,
            "receipt": file_record(attempt1_receipt),
            "orchestrator_log": {
                **file_record(attempt1_log),
                "byte_count": len(MASTER_PERMISSION_LOG),
                "permission_signature": MASTER_PERMISSION_LOG.decode(
                    "ascii"
                ),
                "permission_signature_count": 1,
                "warning_token_count": 0,
            },
            "status": {
                **file_record(attempt1_status),
                "exact_text": "FAILED exit=126\n",
            },
        },
        "attempt_02_bash_retry": {
            "classification": MASTER_RETRY_CLASSIFICATION,
            "scientific_computation_started": True,
            "exit_code": 0,
            "receipt": file_record(attempt2_receipt),
            "master_log": {
                **file_record(master_log2),
                "byte_count": len(master_log2_bytes),
                "warning_token_count": 0,
                "warning_free": True,
            },
            "status": {
                **file_record(attempt2_status),
                "exact_text": "COMPLETED\n",
            },
            "active_raw_leaf_count": active_raw_count,
            "active_f16_leaf_count": active_f16_count,
            "f16_required_parents": f16_required_parents,
            "f16_expected_children": 4 * f16_required_parents,
            "active_raw_binding_sha256": binding_sha,
        },
        "source_sha256": {
            "adaptive_launcher_sha256": ADAPTIVE_LAUNCHER_SHA256,
            "retry_driver_sha256": RETRY_DRIVER_SHA256,
        },
    }


def validate_attempt_history(
    attempt_root: Path,
    parsed: dict[tuple[int, int, int, int, int], "Leaf"],
    active: Iterable["Leaf"] | None = None,
) -> dict[str, object]:
    """Audit the failed license attempt and its active successful retry."""

    if attempt_root.is_symlink():
        raise Reject("attempt root is a symlink")
    attempt_root = attempt_root.resolve()
    if not attempt_root.is_dir():
        raise Reject("attempt root is absent")
    direct = list(attempt_root.iterdir())
    if {path.name for path in direct} != {
        ATTEMPT_LEAF_ID,
        MASTER_ATTEMPT_DIRECTORY,
    } or any(not path.is_dir() or path.is_symlink() for path in direct):
        raise Reject(
            "attempt root must contain exactly the leaf and master histories"
        )
    leaf_root = attempt_root / ATTEMPT_LEAF_ID
    attempt1 = leaf_root / "attempt_01_license5001"
    attempt2 = leaf_root / "attempt_02_retry"
    manifest = leaf_root / "attempts.sha256"
    if {path.name for path in leaf_root.iterdir()} != {
        attempt1.name,
        attempt2.name,
        manifest.name,
    }:
        raise Reject("attempt leaf layout differs")
    if any(
        not path.is_dir() or path.is_symlink()
        for path in (attempt1, attempt2)
    ):
        raise Reject("attempt directory is absent or a symlink")
    if {path.name for path in attempt1.iterdir()} != {
        "matlab.log",
        "status.txt",
        "attempt_receipt.txt",
    }:
        raise Reject("attempt 1 layout differs")
    if {path.name for path in attempt2.iterdir()} != {
        "attempt_receipt.txt",
        "status.txt",
    }:
        raise Reject("attempt 2 layout differs")
    if any(path.is_symlink() for path in leaf_root.rglob("*")):
        raise Reject("attempt history contains a symlink")
    actual_files = {
        str(path.relative_to(leaf_root))
        for path in leaf_root.rglob("*")
        if path.is_file()
    }
    if actual_files != {
        "attempts.sha256",
        "attempt_01_license5001/attempt_receipt.txt",
        "attempt_01_license5001/matlab.log",
        "attempt_01_license5001/status.txt",
        "attempt_02_retry/attempt_receipt.txt",
        "attempt_02_retry/status.txt",
    }:
        raise Reject("attempt history contains a missing or extra file")
    manifest_entries = parse_attempt_manifest(leaf_root, manifest)

    attempt1_receipt = attempt1 / "attempt_receipt.txt"
    attempt1_log = attempt1 / "matlab.log"
    attempt1_status = attempt1 / "status.txt"
    fields1 = parse_attempt_receipt(
        attempt1_receipt,
        (
            "leaf_id",
            "attempt",
            "classification",
            "scientific_computation_started",
            "exit_code",
            "runner_sha256",
            "adaptive_launcher_sha256",
            "scientific_manifest_sha256",
            "runtime_manifest_sha256",
            "matlab_log_sha256",
            "status_sha256",
            "warning_token_count",
        ),
        "attempt 1 receipt",
    )
    expected_source_fields = {
        "runner_sha256": EXPECTED_SHA256["runner"],
        "adaptive_launcher_sha256": ADAPTIVE_LAUNCHER_SHA256,
        "scientific_manifest_sha256": EXPECTED_SHA256[
            "scientific_manifest"
        ],
        "runtime_manifest_sha256": EXPECTED_SHA256["runtime_manifest"],
    }
    expected1 = {
        "leaf_id": ATTEMPT_LEAF_ID,
        "attempt": "1",
        "classification": "MATLAB_LICENSE_SERVICE_ERROR_5001",
        "scientific_computation_started": "0",
        "exit_code": "1",
        **expected_source_fields,
        "matlab_log_sha256": sha256(attempt1_log),
        "status_sha256": sha256(attempt1_status),
        "warning_token_count": str(
            attempt1_log.read_bytes().count(WARNING_TOKEN)
        ),
    }
    if fields1 != expected1:
        raise Reject("attempt 1 receipt fields differ")
    if attempt1_status.read_bytes() != b"FAILED exit=1\n":
        raise Reject("attempt 1 status is not exactly FAILED exit=1")
    failed_log_bytes = attempt1_log.read_bytes()
    if (
        not failed_log_bytes
        or failed_log_bytes.count(LICENSE_ERROR_SIGNATURE) != 1
    ):
        raise Reject("attempt 1 license-error signature differs")

    active_leaf = next(
        (leaf for leaf in parsed.values() if leaf.identity == ATTEMPT_LEAF_ID),
        None,
    )
    if active_leaf is None:
        raise Reject("the retry raw leaf is absent")
    attempt2_receipt = attempt2 / "attempt_receipt.txt"
    attempt2_status = attempt2 / "status.txt"
    fields2 = parse_attempt_receipt(
        attempt2_receipt,
        (
            "leaf_id",
            "attempt",
            "classification",
            "exit_code",
            "runner_sha256",
            "adaptive_launcher_sha256",
            "scientific_manifest_sha256",
            "runtime_manifest_sha256",
            "matlab_log_sha256",
            "matlab_log_bytes",
            "warning_token_count",
            "record_text_sha256",
            "record_mat_sha256",
            "final_status_sha256",
            "final_status",
        ),
        "attempt 2 receipt",
    )
    active_log_bytes = active_leaf.execution_log.read_bytes()
    expected2 = {
        "leaf_id": ATTEMPT_LEAF_ID,
        "attempt": "2",
        "classification": (
            "RETRY_AFTER_MATLAB_LICENSE_SERVICE_ERROR_5001"
        ),
        "exit_code": "0",
        **expected_source_fields,
        "matlab_log_sha256": sha256(active_leaf.execution_log),
        "matlab_log_bytes": str(len(active_log_bytes)),
        "warning_token_count": "0",
        "record_text_sha256": sha256(active_leaf.record_text),
        "record_mat_sha256": sha256(active_leaf.record_mat),
        "final_status_sha256": sha256(attempt2_status),
        "final_status": "COMPLETED",
    }
    if fields2 != expected2:
        raise Reject("attempt 2 receipt fields differ")
    if attempt2_status.read_bytes() != b"COMPLETED\n":
        raise Reject("attempt 2 status is not exactly COMPLETED")
    if (
        not active_log_bytes
        or active_log_bytes.count(WARNING_TOKEN) != 0
    ):
        raise Reject("active retry execution log is empty or has Warning:")
    master_history = validate_master_attempt_history(
        attempt_root, parsed, active
    )

    return {
        "schema": ATTEMPT_HISTORY_SCHEMA,
        "completed": True,
        "attempt_root": str(attempt_root),
        "leaf_id": ATTEMPT_LEAF_ID,
        "failed_attempt_count": 1,
        "retry_attempt_count": 1,
        "retry_is_active": True,
        "retry_raw_leaf_present": True,
        "retry_record_accepted": active_leaf.accepted,
        "failed_attempts_produced_no_accepted_record": True,
        "attempts_manifest": {
            **file_record(manifest),
            "entry_count": len(manifest_entries),
        },
        "source_sha256": expected_source_fields,
        "attempt_01_license5001": {
            "attempt": 1,
            "classification": fields1["classification"],
            "scientific_computation_started": False,
            "exit_code": 1,
            "receipt": file_record(attempt1_receipt),
            "matlab_log": {
                **file_record(attempt1_log),
                "byte_count": len(failed_log_bytes),
                "license_error_signature": LICENSE_ERROR_SIGNATURE.decode(
                    "ascii"
                ),
                "license_error_signature_count": 1,
                "warning_token_count": failed_log_bytes.count(WARNING_TOKEN),
            },
            "status": {
                **file_record(attempt1_status),
                "exact_text": "FAILED exit=1\n",
            },
        },
        "attempt_02_retry": {
            "attempt": 2,
            "classification": fields2["classification"],
            "exit_code": 0,
            "receipt": file_record(attempt2_receipt),
            "status": {
                **file_record(attempt2_status),
                "exact_text": "COMPLETED\n",
            },
            "active_execution_log": {
                **file_record(active_leaf.execution_log),
                "byte_count": len(active_log_bytes),
                "warning_token_count": 0,
                "warning_free": True,
            },
            "active_record_text": file_record(active_leaf.record_text),
            "active_record_mat": file_record(active_leaf.record_mat),
        },
        "master_orchestrator": master_history,
    }


@dataclass(frozen=True)
class MatReceipt:
    schema: str
    scope: str
    completed: bool
    accepted: bool
    root_grid: tuple[float, float]
    root_cell: tuple[float, float]
    refinement: float
    local_cell: tuple[float, float]
    grid: tuple[float, float]
    cell: tuple[float, float]
    xi: tuple[float, float]
    eta: tuple[float, float]
    lambda_lower: tuple[float, ...]
    lambda_upper: tuple[float, ...]
    gaps: tuple[float, float, float]
    required_gap_indices: tuple[tuple[float, float], tuple[float, float]]
    lambda1_simplicity_premise: str
    elapsed_seconds: float
    runner_sha256: str
    scientific_manifest_entries_verified: bool
    runtime_manifest_entries_verified: bool
    sha256: dict[str, str]
    prefix_details_schema: str
    prefix_flags: dict[str, bool]
    requested_prefix_count: float
    veigs_index_range: tuple[float, ...]
    veigs_returned_count: float
    prefix5_source_sha256: str
    veigs_source_sha256: str


def decode_mat_receipt(path: Path) -> MatReceipt:
    """Decode the authoritative MATLAB v7.3/HDF5 receipt fail-closed."""

    try:
        import h5py  # type: ignore[import-not-found]
    except ImportError as exc:
        raise Reject(
            "h5py is required to audit MATLAB v7.3 record.mat contents"
        ) from exc

    def matlab_class(item: object, label: str) -> str:
        attrs = getattr(item, "attrs", None)
        if attrs is None or "MATLAB_class" not in attrs:
            raise Reject(f"{label}: MATLAB_class attribute is absent")
        raw = attrs["MATLAB_class"]
        if isinstance(raw, bytes):
            return raw.decode("ascii", errors="strict")
        if hasattr(raw, "tobytes"):
            return raw.tobytes().rstrip(b"\x00").decode("ascii", errors="strict")
        return str(raw)

    def group(parent: object, name: str, label: str) -> object:
        if name not in parent:
            raise Reject(f"{label}: group is absent")
        value = parent[name]
        if not isinstance(value, h5py.Group):
            raise Reject(f"{label}: expected an HDF5 group")
        if matlab_class(value, label) != "struct":
            raise Reject(f"{label}: expected a MATLAB struct")
        return value

    def dataset(parent: object, name: str, label: str) -> object:
        if name not in parent:
            raise Reject(f"{label}: dataset is absent")
        value = parent[name]
        if not isinstance(value, h5py.Dataset):
            raise Reject(f"{label}: expected an HDF5 dataset")
        return value

    def char(parent: object, name: str, label: str) -> str:
        value = dataset(parent, name, label)
        if matlab_class(value, label) != "char":
            raise Reject(f"{label}: expected a MATLAB char array")
        data = value[()]
        if len(data.shape) != 2 or data.shape[1] != 1:
            raise Reject(f"{label}: unexpected MATLAB char shape {data.shape}")
        integers = [int(item) for item in data.reshape(-1)]
        if any(
            item < 0
            or item > 0x10FFFF
            or 0xD800 <= item <= 0xDFFF
            for item in integers
        ):
            raise Reject(f"{label}: invalid character code")
        return "".join(chr(item) for item in integers)

    def doubles(
        parent: object,
        name: str,
        shape: tuple[int, ...],
        label: str,
    ) -> object:
        value = dataset(parent, name, label)
        if matlab_class(value, label) != "double":
            raise Reject(f"{label}: expected a MATLAB double array")
        data = value[()]
        if tuple(data.shape) != shape:
            raise Reject(
                f"{label}: expected shape {shape}, found {tuple(data.shape)}"
            )
        flattened = tuple(float(item) for item in data.reshape(-1))
        if any(not math.isfinite(item) for item in flattened):
            raise Reject(f"{label}: non-finite entry")
        if len(shape) == 2 and shape[1] == 1:
            return flattened
        if len(shape) == 2:
            return tuple(
                tuple(float(item) for item in row)
                for row in data.tolist()
            )
        raise Reject(f"{label}: unsupported numeric rank")

    def scalar_double(parent: object, name: str, label: str) -> float:
        return doubles(parent, name, (1, 1), label)[0]

    def logical(parent: object, name: str, label: str) -> bool:
        value = dataset(parent, name, label)
        if matlab_class(value, label) != "logical":
            raise Reject(f"{label}: expected a MATLAB logical scalar")
        data = value[()]
        if tuple(data.shape) != (1, 1):
            raise Reject(f"{label}: expected scalar logical")
        integer = int(data[0, 0])
        if integer not in {0, 1}:
            raise Reject(f"{label}: invalid logical value")
        return bool(integer)

    try:
        with h5py.File(path, "r") as handle:
            report = group(handle, "report", "report")
            hashes = group(report, "sha256", "report.sha256")
            details = group(
                report,
                "prefix_details",
                "report.prefix_details",
            )
            receipt_hashes = {
                role: char(hashes, role, f"report.sha256.{role}")
                for role in (
                    "prefix5",
                    "rank_validator",
                    "conforming",
                    "veigs",
                    "fixed",
                    "scientific_manifest",
                    "runtime_manifest",
                )
            }
            prefix_flag_names = (
                "symmetric_interval_hull_certified",
                "mapped_area_reference_determinant_certified",
                "prefix_index_map_certified",
                "warning_free_certified",
            )
            prefix_flags = {
                name: logical(details, name, f"report.prefix_details.{name}")
                for name in prefix_flag_names
            }
            return MatReceipt(
                schema=char(report, "schema", "report.schema"),
                scope=char(report, "scope", "report.scope"),
                completed=logical(report, "completed", "report.completed"),
                accepted=logical(report, "accepted", "report.accepted"),
                root_grid=doubles(
                    report, "root_grid", (2, 1), "report.root_grid"
                ),
                root_cell=doubles(
                    report, "root_cell", (2, 1), "report.root_cell"
                ),
                refinement=scalar_double(
                    report, "refinement", "report.refinement"
                ),
                local_cell=doubles(
                    report, "local_cell", (2, 1), "report.local_cell"
                ),
                grid=doubles(report, "grid", (2, 1), "report.grid"),
                cell=doubles(report, "cell", (2, 1), "report.cell"),
                xi=doubles(report, "xi", (2, 1), "report.xi"),
                eta=doubles(report, "eta", (2, 1), "report.eta"),
                lambda_lower=doubles(
                    report,
                    "lambda_lower",
                    (5, 1),
                    "report.lambda_lower",
                ),
                lambda_upper=doubles(
                    report,
                    "lambda_upper",
                    (5, 1),
                    "report.lambda_upper",
                ),
                gaps=doubles(report, "gaps", (3, 1), "report.gaps"),
                required_gap_indices=doubles(
                    report,
                    "required_gap_indices",
                    (2, 2),
                    "report.required_gap_indices",
                ),
                lambda1_simplicity_premise=char(
                    report,
                    "lambda1_simplicity_premise",
                    "report.lambda1_simplicity_premise",
                ),
                elapsed_seconds=scalar_double(
                    report,
                    "elapsed_seconds",
                    "report.elapsed_seconds",
                ),
                runner_sha256=char(
                    report, "runner_sha256", "report.runner_sha256"
                ),
                scientific_manifest_entries_verified=logical(
                    report,
                    "scientific_manifest_entries_verified",
                    "report.scientific_manifest_entries_verified",
                ),
                runtime_manifest_entries_verified=logical(
                    report,
                    "runtime_manifest_entries_verified",
                    "report.runtime_manifest_entries_verified",
                ),
                sha256=receipt_hashes,
                prefix_details_schema=char(
                    details, "schema", "report.prefix_details.schema"
                ),
                prefix_flags=prefix_flags,
                requested_prefix_count=scalar_double(
                    details,
                    "requested_prefix_count",
                    "report.prefix_details.requested_prefix_count",
                ),
                veigs_index_range=doubles(
                    details,
                    "veigs_index_range",
                    (5, 1),
                    "report.prefix_details.veigs_index_range",
                ),
                veigs_returned_count=scalar_double(
                    details,
                    "veigs_returned_count",
                    "report.prefix_details.veigs_returned_count",
                ),
                prefix5_source_sha256=char(
                    details,
                    "prefix5_source_sha256",
                    "report.prefix_details.prefix5_source_sha256",
                ),
                veigs_source_sha256=char(
                    details,
                    "veigs_source_sha256",
                    "report.prefix_details.veigs_source_sha256",
                ),
            )
    except OSError as exc:
        raise Reject(f"{path}: invalid or unreadable MATLAB v7.3 file") from exc


@dataclass(frozen=True)
class Leaf:
    identity: str
    root_ix: int
    root_iy: int
    refinement: int
    local_ix: int
    local_iy: int
    accepted: bool
    lambdas: tuple[tuple[Fraction, Fraction], ...]
    record_text: Path
    record_mat: Path
    runner: Path
    execution_log: Path

    @property
    def lineage(self) -> tuple[int, int, int, int, int]:
        return (
            self.root_ix,
            self.root_iy,
            self.refinement,
            self.local_ix,
            self.local_iy,
        )

    @property
    def rectangle(self) -> tuple[Fraction, Fraction, Fraction, Fraction]:
        root_x0 = -RX + 2 * RX * Fraction(self.root_ix - 1, 4)
        root_x1 = -RX + 2 * RX * Fraction(self.root_ix, 4)
        root_y0 = -RY + 2 * RY * Fraction(self.root_iy - 1, 4)
        root_y1 = -RY + 2 * RY * Fraction(self.root_iy, 4)
        x0 = root_x0 + (root_x1 - root_x0) * Fraction(
            self.local_ix - 1, self.refinement
        )
        x1 = root_x0 + (root_x1 - root_x0) * Fraction(
            self.local_ix, self.refinement
        )
        y0 = root_y0 + (root_y1 - root_y0) * Fraction(
            self.local_iy - 1, self.refinement
        )
        y1 = root_y0 + (root_y1 - root_y0) * Fraction(
            self.local_iy, self.refinement
        )
        return x0, x1, y0, y1


def require_float_sequence(
    actual: tuple[float, ...],
    expected: tuple[float, ...],
    label: str,
) -> None:
    if len(actual) != len(expected) or any(
        left != right for left, right in zip(actual, expected)
    ):
        raise Reject(f"{label}: text/MAT mismatch")


def crosscheck_mat_receipt(
    receipt: MatReceipt,
    fields: dict[str, str],
    identity: str,
    values: dict[str, int],
    lambdas: tuple[tuple[Decimal, Decimal], ...],
    accepted: bool,
    xi: tuple[Decimal, Decimal],
    eta: tuple[Decimal, Decimal],
) -> None:
    if receipt.schema != MAT_REPORT_SCHEMA:
        raise Reject(f"{identity}: wrong MAT report schema")
    if receipt.scope != MAT_REPORT_SCOPE:
        raise Reject(f"{identity}: wrong MAT report scope")
    if not receipt.completed:
        raise Reject(f"{identity}: MAT report is incomplete")
    if receipt.accepted != accepted:
        raise Reject(f"{identity}: accepted text/MAT mismatch")
    if receipt.runner_sha256 != fields["runner_sha256"]:
        raise Reject(f"{identity}: runner hash text/MAT mismatch")
    if not (
        receipt.scientific_manifest_entries_verified
        and receipt.runtime_manifest_entries_verified
    ):
        raise Reject(f"{identity}: MAT manifest-entry verification failed")

    refinement = values["refinement"]
    expected_root = (
        float(values["root_ix"]),
        float(values["root_iy"]),
    )
    expected_local = (
        float(values["local_ix"]),
        float(values["local_iy"]),
    )
    expected_grid = (float(4 * refinement), float(4 * refinement))
    expected_cell = (
        float((values["root_ix"] - 1) * refinement + values["local_ix"]),
        float((values["root_iy"] - 1) * refinement + values["local_iy"]),
    )
    require_float_sequence(receipt.root_grid, (4.0, 4.0), "root_grid")
    require_float_sequence(receipt.root_cell, expected_root, "root_cell")
    if receipt.refinement != float(refinement):
        raise Reject(f"{identity}: refinement text/MAT mismatch")
    require_float_sequence(receipt.local_cell, expected_local, "local_cell")
    require_float_sequence(receipt.grid, expected_grid, "global_grid")
    require_float_sequence(receipt.cell, expected_cell, "global_cell")
    require_float_sequence(
        receipt.xi,
        tuple(float(value) for value in xi),
        "xi",
    )
    require_float_sequence(
        receipt.eta,
        tuple(float(value) for value in eta),
        "eta",
    )
    require_float_sequence(
        receipt.lambda_lower,
        tuple(float(box[0]) for box in lambdas),
        "lambda_lower",
    )
    require_float_sequence(
        receipt.lambda_upper,
        tuple(float(box[1]) for box in lambdas),
        "lambda_upper",
    )
    text_gaps = tuple(
        float(
            parse_decimal(
                fields.get(name, ""),
                f"{identity}.{name}",
            )
        )
        for name in ("gap12", "gap34", "gap45")
    )
    require_float_sequence(receipt.gaps, text_gaps, "gaps")
    if receipt.required_gap_indices != ((3.0, 4.0), (4.0, 5.0)):
        raise Reject(f"{identity}: wrong MAT required_gap_indices")
    if receipt.lambda1_simplicity_premise != fields[
        "lambda1_simplicity_premise"
    ]:
        raise Reject(f"{identity}: lambda1 premise text/MAT mismatch")
    elapsed = float(
        parse_decimal(
            fields.get("elapsed_seconds", ""),
            f"{identity}.elapsed_seconds",
        )
    )
    if receipt.elapsed_seconds != elapsed:
        raise Reject(f"{identity}: elapsed time text/MAT mismatch")

    text_hash_fields = {
        "prefix5": "prefix5_sha256",
        "rank_validator": "rank_validator_sha256",
        "conforming": "conforming_sha256",
        "veigs": "veigs_sha256",
        "fixed": "fixed_mesh_sha256",
        "scientific_manifest": "scientific_manifest_sha256",
        "runtime_manifest": "runtime_manifest_sha256",
    }
    for role, text_key in text_hash_fields.items():
        expected = EXPECTED_SHA256[role]
        if (
            fields.get(text_key) != expected
            or receipt.sha256.get(role) != expected
        ):
            raise Reject(f"{identity}: {role} hash text/MAT mismatch")

    if receipt.prefix_details_schema != PREFIX_DETAILS_SCHEMA:
        raise Reject(f"{identity}: wrong prefix-details v3 schema")
    if not all(receipt.prefix_flags.values()):
        raise Reject(f"{identity}: prefix-details v3 flag failed")
    if (
        receipt.requested_prefix_count != 5.0
        or receipt.veigs_returned_count != 5.0
        or receipt.veigs_index_range != (1.0, 2.0, 3.0, 4.0, 5.0)
    ):
        raise Reject(f"{identity}: invalid prefix rank receipt")
    if receipt.prefix5_source_sha256 != EXPECTED_SHA256["prefix5"]:
        raise Reject(f"{identity}: prefix source hash mismatch in MAT")
    if receipt.veigs_source_sha256 != EXPECTED_SHA256["veigs"]:
        raise Reject(f"{identity}: veigs source hash mismatch in MAT")


def parse_leaf(
    directory: Path,
    runner: Path,
    execution_log: Path,
) -> Leaf:
    match = IDENTITY.fullmatch(directory.name)
    if match is None:
        raise Reject(f"bad leaf identity: {directory.name}")
    values = {key: int(value) for key, value in match.groupdict().items()}
    if not (
        1 <= values["local_ix"] <= values["refinement"]
        and 1 <= values["local_iy"] <= values["refinement"]
    ):
        raise Reject(f"bad lineage: {directory.name}")

    record_text = directory / "record.txt"
    record_mat = directory / "record.mat"
    if not record_text.is_file() or not record_text.stat().st_size:
        raise Reject(f"incomplete record.txt: {directory.name}")
    if not record_mat.is_file() or not record_mat.stat().st_size:
        raise Reject(f"incomplete record.mat: {directory.name}")
    if (
        not execution_log.is_file()
        or execution_log.is_symlink()
        or not execution_log.stat().st_size
    ):
        raise Reject(f"missing or empty execution log: {directory.name}")
    warning_count = execution_log.read_bytes().count(WARNING_TOKEN)
    if warning_count != 0:
        raise Reject(
            f"{directory.name}: execution log contains "
            f"{warning_count} Warning: token(s)"
        )
    fields = parse_raw_record(record_text)

    require_field(fields, "root_grid", "4,4")
    require_field(
        fields,
        "root_cell",
        f"{values['root_ix']},{values['root_iy']}",
    )
    require_field(fields, "refinement", str(values["refinement"]))
    require_field(
        fields,
        "local_cell",
        f"{values['local_ix']},{values['local_iy']}",
    )
    require_field(
        fields,
        "global_grid",
        f"{4 * values['refinement']},{4 * values['refinement']}",
    )
    require_field(
        fields,
        "global_cell",
        (
            f"{(values['root_ix'] - 1) * values['refinement'] + values['local_ix']},"
            f"{(values['root_iy'] - 1) * values['refinement'] + values['local_iy']}"
        ),
    )
    require_field(fields, "runner_sha256", EXPECTED_SHA256["runner"])
    require_field(
        fields,
        "scientific_manifest_sha256",
        EXPECTED_SHA256["scientific_manifest"],
    )
    require_field(
        fields,
        "runtime_manifest_sha256",
        EXPECTED_SHA256["runtime_manifest"],
    )
    require_field(fields, "prefix5_sha256", EXPECTED_SHA256["prefix5"])
    require_field(
        fields,
        "rank_validator_sha256",
        EXPECTED_SHA256["rank_validator"],
    )
    require_field(
        fields,
        "conforming_sha256",
        EXPECTED_SHA256["conforming"],
    )
    require_field(fields, "veigs_sha256", EXPECTED_SHA256["veigs"])
    require_field(fields, "fixed_mesh_sha256", EXPECTED_SHA256["fixed"])
    require_field(fields, "scientific_manifest_entries_verified", "1")
    require_field(fields, "runtime_manifest_entries_verified", "1")
    require_field(fields, "required_gaps", "gap34,gap45")
    require_field(
        fields,
        "lambda1_simplicity_premise",
        "connected_domain",
    )

    text_lambdas = tuple(
        parse_interval(
            fields.get(f"lambda{rank}", ""),
            f"{directory.name}.lambda{rank}",
        )
        for rank in range(1, 6)
    )
    gap34 = parse_decimal(fields.get("gap34", ""), f"{directory.name}.gap34")
    gap45 = parse_decimal(fields.get("gap45", ""), f"{directory.name}.gap45")
    accepted_raw = fields.get("accepted")
    if accepted_raw not in {"0", "1"}:
        raise Reject(f"{directory.name}: invalid accepted flag")
    raw_accepted = accepted_raw == "1"
    xi_raw = INTERVAL.fullmatch(fields.get("xi", ""))
    eta_raw = INTERVAL.fullmatch(fields.get("eta", ""))
    if xi_raw is None or eta_raw is None:
        raise Reject(f"{directory.name}: malformed geometric interval")
    xi = (
        parse_decimal(xi_raw.group("lower"), f"{directory.name}.xi.lower"),
        parse_decimal(xi_raw.group("upper"), f"{directory.name}.xi.upper"),
    )
    eta = (
        parse_decimal(eta_raw.group("lower"), f"{directory.name}.eta.lower"),
        parse_decimal(eta_raw.group("upper"), f"{directory.name}.eta.upper"),
    )
    receipt = decode_mat_receipt(record_mat)
    lambdas = tuple(
        (
            Fraction.from_float(receipt.lambda_lower[index]),
            Fraction.from_float(receipt.lambda_upper[index]),
        )
        for index in range(5)
    )
    if any(
        not (Fraction(0) < lower < upper)
        for lower, upper in lambdas
    ):
        raise Reject(
            f"{directory.name}: MAT binary64 eigenvalue box is not "
            "ordered and positive"
        )
    computed_gap34 = lambdas[3][0] - lambdas[2][1]
    computed_gap45 = lambdas[4][0] - lambdas[3][1]
    accepted = computed_gap34 > 0 and computed_gap45 > 0
    if (
        (gap34 > 0) != (computed_gap34 > 0)
        or (gap45 > 0) != (computed_gap45 > 0)
    ):
        raise Reject(
            f"{directory.name}: displayed gap sign disagrees with the "
            "exact MAT binary64 boxes"
        )
    if raw_accepted != accepted:
        raise Reject(
            f"{directory.name}: accepted flag disagrees with the exact "
            "MAT binary64 gaps"
        )
    leaf = Leaf(
        identity=directory.name,
        accepted=accepted,
        lambdas=lambdas,
        record_text=record_text,
        record_mat=record_mat,
        runner=runner,
        execution_log=execution_log,
        **values,
    )
    x0, x1, y0, y1 = leaf.rectangle
    if not (
        xi[0] <= decimal_fraction(x0) <= decimal_fraction(x1) <= xi[1]
        and eta[0] <= decimal_fraction(y0) <= decimal_fraction(y1) <= eta[1]
    ):
        raise Reject(f"{directory.name}: raw geometry does not enclose its lineage")
    crosscheck_mat_receipt(
        receipt,
        fields,
        directory.name,
        values,
        text_lambdas,
        accepted,
        xi,
        eta,
    )
    return leaf


def children(
    leaves: dict[tuple[int, int, int, int, int], Leaf],
    parent: Leaf,
) -> list[Leaf]:
    refinement = 2 * parent.refinement
    result = []
    for local_iy in (2 * parent.local_iy - 1, 2 * parent.local_iy):
        for local_ix in (2 * parent.local_ix - 1, 2 * parent.local_ix):
            key = (
                parent.root_ix,
                parent.root_iy,
                refinement,
                local_ix,
                local_iy,
            )
            if key not in leaves:
                raise Reject(f"missing child of {parent.identity}: {key}")
            result.append(leaves[key])
    return result


def final_descendants(
    leaves: dict[tuple[int, int, int, int, int], Leaf],
    leaf: Leaf,
    visited: set[tuple[int, int, int, int, int]],
) -> list[Leaf]:
    if leaf.lineage in visited:
        raise Reject(f"adaptive tree visits {leaf.identity} twice")
    visited.add(leaf.lineage)
    if leaf.accepted:
        return [leaf]
    if leaf.refinement == 16:
        raise Reject(f"rejected terminal leaf: {leaf.identity}")
    result: list[Leaf] = []
    for child in children(leaves, leaf):
        result.extend(final_descendants(leaves, child, visited))
    return result


def atomic_index(value: Fraction, radius: Fraction, label: str) -> int:
    index = (value + radius) * FINEST_GLOBAL_GRID / (2 * radius)
    if index.denominator != 1:
        raise Reject(f"{label}: boundary is off the exact finest grid")
    integer = index.numerator
    if not 0 <= integer <= FINEST_GLOBAL_GRID:
        raise Reject(f"{label}: boundary is outside the target rectangle")
    return integer


def exact_cover(leaves: Iterable[Leaf]) -> None:
    occupancy: dict[tuple[int, int], str] = {}
    for leaf in leaves:
        x0, x1, y0, y1 = leaf.rectangle
        ix0 = atomic_index(x0, RX, f"{leaf.identity}.x0")
        ix1 = atomic_index(x1, RX, f"{leaf.identity}.x1")
        iy0 = atomic_index(y0, RY, f"{leaf.identity}.y0")
        iy1 = atomic_index(y1, RY, f"{leaf.identity}.y1")
        if not (ix0 < ix1 and iy0 < iy1):
            raise Reject(f"{leaf.identity}: degenerate rectangle")
        for iy in range(iy0, iy1):
            for ix in range(ix0, ix1):
                cell = (ix, iy)
                if cell in occupancy:
                    raise Reject(
                        f"exact-cover overlap at atomic cell {cell}: "
                        f"{occupancy[cell]} and {leaf.identity}"
                    )
                occupancy[cell] = leaf.identity
    expected = {
        (ix, iy)
        for iy in range(FINEST_GLOBAL_GRID)
        for ix in range(FINEST_GLOBAL_GRID)
    }
    missing = expected - set(occupancy)
    extra = set(occupancy) - expected
    if missing or extra:
        example = min(missing or extra)
        raise Reject(
            f"exact-cover gap/outside cell {example}; "
            f"missing={len(missing)}, extra={len(extra)}"
        )


def point_locations(xi: Fraction, eta: Fraction) -> tuple[str, ...]:
    locations: list[str] = []
    if eta == -RY:
        locations.append("boundary:bottom")
    if xi == RX:
        locations.append("boundary:right")
    if eta == RY:
        locations.append("boundary:top")
    if xi == -RX:
        locations.append("boundary:left")
    if eta == 0:
        locations.append("line:separator")
    if xi == 0:
        locations.append("line:joining_path")
    return tuple(locations)


def ratio_box(leaf: Leaf) -> tuple[Fraction, Fraction]:
    # Each decimal text endpoint has already been checked to round-trip to
    # the corresponding binary64 value in record.mat.  Fraction.from_float
    # therefore preserves the certified binary endpoint exactly.
    lambda1_lower = Fraction.from_float(float(leaf.lambdas[0][0]))
    lambda1_upper = Fraction.from_float(float(leaf.lambdas[0][1]))
    lambda4_lower = Fraction.from_float(float(leaf.lambdas[3][0]))
    lambda4_upper = Fraction.from_float(float(leaf.lambdas[3][1]))
    return (
        lambda4_lower / lambda1_upper,
        lambda4_upper / lambda1_lower,
    )


def screen_point(
    leaves: list[Leaf],
    point_id: str,
    xi: Fraction,
    eta: Fraction,
) -> dict[str, object]:
    locations = point_locations(xi, eta)
    if not locations:
        raise Reject(
            f"{point_id}: point is neither on the relative boundary "
            "nor on eta=0 or xi=0"
        )
    if not (-RX <= xi <= RX and -RY <= eta <= RY):
        raise Reject(f"{point_id}: point lies outside the atlas rectangle")
    adjacent = []
    for leaf in leaves:
        x0, x1, y0, y1 = leaf.rectangle
        if x0 <= xi <= x1 and y0 <= eta <= y1:
            adjacent.append((leaf, ratio_box(leaf)))
    if not adjacent:
        raise Reject(f"{point_id}: no closed atlas leaf contains the point")
    adjacent.sort(key=lambda item: item[0].lineage)
    lower = min(box[0] for _, box in adjacent)
    upper = max(box[1] for _, box in adjacent)
    if upper < SCREEN_A:
        band_relation = "below_a"
    elif SCREEN_B < lower:
        band_relation = "above_b"
    else:
        band_relation = "meets_band"
    return {
        "point_id": point_id,
        "point": [rational(xi), rational(eta)],
        "locations": list(locations),
        "adjacency_rule": "closed_leaf_contains_point",
        "adjacent_leaf_count": len(adjacent),
        "adjacent_leaf_ratio_enclosures": [
            {
                "leaf_id": leaf.identity,
                "enclosure": [rational(box[0]), rational(box[1])],
            }
            for leaf, box in adjacent
        ],
        "ratio_hull": [rational(lower), rational(upper)],
        "band": [rational(SCREEN_A), rational(SCREEN_B)],
        "strict_band_relation": band_relation,
    }


def canonical_screen_coordinates(
    leaves: list[Leaf],
) -> list[tuple[Fraction, Fraction]]:
    points: set[tuple[Fraction, Fraction]] = set()
    for leaf in leaves:
        x0, x1, y0, y1 = leaf.rectangle
        if y0 == -RY:
            points.update({(x0, -RY), (x1, -RY)})
        if x1 == RX:
            points.update({(RX, y0), (RX, y1)})
        if y1 == RY:
            points.update({(x0, RY), (x1, RY)})
        if x0 == -RX:
            points.update({(-RX, y0), (-RX, y1)})
        if y0 <= 0 <= y1:
            points.update({(x0, Fraction(0)), (x1, Fraction(0))})
        if x0 <= 0 <= x1:
            points.update({(Fraction(0), y0), (Fraction(0), y1)})
    return sorted(points, key=lambda point: (point[1], point[0]))


def parse_rational_coordinate(raw: object, label: str) -> Fraction:
    if (
        not isinstance(raw, str)
        or re.fullmatch(r"-?[0-9]+(?:/[1-9][0-9]*)?", raw) is None
    ):
        raise Reject(f"{label}: expected an exact integer or fraction string")
    return Fraction(raw)


def load_requested_screen_points(
    path: Path | None,
) -> tuple[list[tuple[str, Fraction, Fraction]], dict[str, str] | None]:
    if path is None:
        return [], None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise Reject(f"{path}: invalid screening-point inventory") from exc
    if (
        not isinstance(payload, dict)
        or set(payload) != {"schema", "points"}
        or payload["schema"] != "adaptive-atlas-ratio-screen-points-v1"
        or not isinstance(payload["points"], list)
    ):
        raise Reject(f"{path}: wrong screening-point schema")
    result: list[tuple[str, Fraction, Fraction]] = []
    identities: set[str] = set()
    for index, item in enumerate(payload["points"]):
        if not isinstance(item, dict) or set(item) != {"point_id", "xi", "eta"}:
            raise Reject(f"{path}: malformed point {index}")
        point_id = item["point_id"]
        if (
            not isinstance(point_id, str)
            or not point_id
            or point_id in identities
        ):
            raise Reject(f"{path}: invalid or duplicate point_id at {index}")
        identities.add(point_id)
        result.append(
            (
                point_id,
                parse_rational_coordinate(item["xi"], f"{point_id}.xi"),
                parse_rational_coordinate(item["eta"], f"{point_id}.eta"),
            )
        )
    return result, {"path": str(path), "sha256": sha256(path)}


def build_ratio_screening(
    leaves: list[Leaf],
    requested_path: Path | None,
) -> dict[str, object]:
    requested, source = load_requested_screen_points(requested_path)
    canonical = [
        screen_point(
            leaves,
            (
                "canonical:"
                f"xi={rational(xi)}:"
                f"eta={rational(eta)}"
            ),
            xi,
            eta,
        )
        for xi, eta in canonical_screen_coordinates(leaves)
    ]
    requested_records = [
        screen_point(leaves, point_id, xi, eta)
        for point_id, xi, eta in requested
    ]
    return {
        "schema": "adaptive-atlas-ratio-screening-v1",
        "completed": True,
        "ratio": "lambda4/lambda1",
        "levels": {
            "a": rational(SCREEN_A),
            "b": rational(SCREEN_B),
        },
        "hull_rule": (
            "For each point, take the interval hull over every final "
            "atlas leaf whose closure contains that point."
        ),
        "requested_point_source": source,
        "canonical_points": canonical,
        "requested_points": requested_records,
    }


def check_authority_sources(paths: dict[str, Path]) -> None:
    for role, expected in EXPECTED_SHA256.items():
        path = paths[role]
        if not path.is_file():
            raise Reject(f"{role}: authority file is absent: {path}")
        actual = sha256(path)
        if actual != expected:
            raise Reject(
                f"{role}: authority hash mismatch; "
                f"expected={expected}, actual={actual}"
            )
    scientific_entries = verify_sha256_manifest(
        paths["scientific_manifest"],
        SCIENTIFIC_MANIFEST_ENTRY_COUNT,
        "scientific manifest",
    )
    verify_sha256_manifest(
        paths["runtime_manifest"],
        RUNTIME_MANIFEST_ENTRY_COUNT,
        "runtime manifest",
    )
    for role in ("prefix5", "rank_validator", "conforming", "veigs"):
        source = paths[role].resolve()
        if scientific_entries.get(source) != EXPECTED_SHA256[role]:
            raise Reject(
                f"{role}: source is absent from the pinned scientific "
                "manifest"
            )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("atlas_root", type=Path)
    parser.add_argument("output_directory", type=Path)
    parser.add_argument("--runner", required=True, type=Path)
    parser.add_argument("--scientific-manifest", required=True, type=Path)
    parser.add_argument("--runtime-manifest", required=True, type=Path)
    parser.add_argument("--prefix-source", required=True, type=Path)
    parser.add_argument("--rank-validator-source", required=True, type=Path)
    parser.add_argument("--conforming-source", required=True, type=Path)
    parser.add_argument("--veigs-source", required=True, type=Path)
    parser.add_argument("--fixed-mesh", required=True, type=Path)
    parser.add_argument(
        "--execution-log-root",
        required=True,
        type=Path,
    )
    parser.add_argument(
        "--attempt-root",
        required=True,
        type=Path,
    )
    parser.add_argument("--screen-points", type=Path)
    args = parser.parse_args()

    atlas_root = args.atlas_root.resolve()
    output = args.output_directory.resolve()
    authority = {
        "runner": args.runner.resolve(),
        "scientific_manifest": args.scientific_manifest.resolve(),
        "runtime_manifest": args.runtime_manifest.resolve(),
        "prefix5": args.prefix_source.resolve(),
        "rank_validator": args.rank_validator_source.resolve(),
        "conforming": args.conforming_source.resolve(),
        "veigs": args.veigs_source.resolve(),
        "fixed": args.fixed_mesh.resolve(),
    }
    requested_screen_points = (
        args.screen_points.resolve() if args.screen_points is not None else None
    )
    execution_log_root = args.execution_log_root.resolve()
    if args.attempt_root.is_symlink():
        raise Reject("attempt root is a symlink")
    attempt_root = args.attempt_root.resolve()
    if output.exists():
        raise Reject("output directory already exists")
    if not atlas_root.is_dir():
        raise Reject("atlas root is absent")
    if not execution_log_root.is_dir():
        raise Reject("execution-log root is absent")
    if not attempt_root.is_dir():
        raise Reject("attempt root is absent")
    check_authority_sources(authority)

    parsed: dict[tuple[int, int, int, int, int], Leaf] = {}
    directories = sorted(atlas_root.glob("r4x4_*"))
    if not directories:
        raise Reject("atlas root contains no leaf directories")
    log_files = {
        path.stem: path
        for path in execution_log_root.glob("r4x4_*.log")
        if path.is_file()
    }
    if set(log_files) != {directory.name for directory in directories}:
        raise Reject(
            "execution-log inventory differs from the raw leaf inventory"
        )
    for directory in directories:
        if not directory.is_dir() or directory.is_symlink():
            raise Reject(f"unexpected non-directory leaf artifact: {directory}")
        leaf = parse_leaf(
            directory,
            authority["runner"],
            log_files[directory.name],
        )
        if leaf.lineage in parsed:
            raise Reject(f"duplicate lineage: {leaf.lineage}")
        parsed[leaf.lineage] = leaf
    roots: list[Leaf] = []
    for root_iy in range(1, 5):
        for root_ix in range(1, 5):
            for local_iy in range(1, 5):
                for local_ix in range(1, 5):
                    key = (root_ix, root_iy, 4, local_ix, local_iy)
                    if key not in parsed:
                        raise Reject(f"missing mandatory f4 parent: {key}")
                    roots.append(parsed[key])
    if len(roots) != 256:
        raise Reject("the mandatory f4 generation does not contain 256 leaves")

    visited: set[tuple[int, int, int, int, int]] = set()
    final: list[Leaf] = []
    for leaf in roots:
        final.extend(final_descendants(parsed, leaf, visited))
    unvisited = set(parsed) - visited
    attempt_history = validate_attempt_history(
        attempt_root, parsed, final
    )
    if unvisited:
        example = min(unvisited)
        raise Reject(f"orphan or unnecessary refinement leaf: {example}")
    if len({leaf.lineage for leaf in final}) != len(final):
        raise Reject("duplicate final leaf")
    for leaf in final:
        if not (
            leaf.lambdas[2][1] < leaf.lambdas[3][0]
            and leaf.lambdas[3][1] < leaf.lambdas[4][0]
        ):
            raise Reject(f"lambda4 is not simple on {leaf.identity}")
    exact_cover(final)
    ratio_screening = build_ratio_screening(final, requested_screen_points)

    output.mkdir(parents=True)
    records_directory = output / "records"
    records_directory.mkdir()
    min_gap34 = min(
        leaf.lambdas[3][0] - leaf.lambdas[2][1] for leaf in final
    )
    min_gap45 = min(
        leaf.lambdas[4][0] - leaf.lambdas[3][1] for leaf in final
    )
    inventory: list[dict[str, str]] = []
    for leaf in sorted(final, key=lambda item: item.lineage):
        x0, x1, y0, y1 = leaf.rectangle
        record = {
            "schema": RECORD_SCHEMA,
            "record_id": f"simplicity-{leaf.identity}",
            "kind": "simplicity_cell",
            "completed": True,
            "accepted": True,
            "interval_arithmetic": "outward-rounded",
            "run_host": "liulab-hpc2023",
            "root_nx": 4,
            "root_ny": 4,
            "root_ix": leaf.root_ix,
            "root_iy": leaf.root_iy,
            "refinement": leaf.refinement,
            "local_ix": leaf.local_ix,
            "local_iy": leaf.local_iy,
            "xi": [rational(x0), rational(x1)],
            "eta": [rational(y0), rational(y1)],
            "lambda": [
                [exact_decimal(lower), exact_decimal(upper)]
                for lower, upper in leaf.lambdas
            ],
            "lambda_exact_dyadic": [
                [rational(lower), rational(upper)]
                for lower, upper in leaf.lambdas
            ],
            "lambda_authority": "MAT_HDF5_binary64_bits",
            "required_gaps": [[3, 4], [4, 5]],
            "lambda1_simplicity_premise": "connected_domain",
            "raw_text_mat_crosscheck": "passed",
            "source_roles": [
                "scientific_producer",
                "eigenvalue_bound_core",
                "intlab_runtime_manifest",
                "simplicity_producer",
                "first_eigenvalue_simplicity_premise",
            ],
            "authority_sha256": EXPECTED_SHA256,
            "raw_artifacts": {
                "record_text": {
                    "path": str(leaf.record_text),
                    "sha256": sha256(leaf.record_text),
                },
                "record_mat": {
                    "path": str(leaf.record_mat),
                    "sha256": sha256(leaf.record_mat),
                },
                "execution_driver": {
                    "path": str(leaf.runner),
                    "sha256": sha256(leaf.runner),
                },
                "execution_log": {
                    "path": str(leaf.execution_log),
                    "sha256": sha256(leaf.execution_log),
                    "byte_count": leaf.execution_log.stat().st_size,
                    "warning_scan_token": WARNING_TOKEN.decode("ascii"),
                    "warning_token_count": 0,
                    "warning_free": True,
                },
            },
        }
        path = records_directory / f"{record['record_id']}.json"
        write_json(path, record)
        inventory.append(
            {
                "path": f"records/{path.name}",
                "sha256": sha256(path),
            }
        )

    authority_files = {
        role: {"path": str(path), "sha256": sha256(path)}
        for role, path in authority.items()
    }
    screening_path = output / "ratio_screening.json"
    write_json(screening_path, ratio_screening)
    execution_logs_path = output / "execution_logs.json"
    execution_logs = {
        "schema": EXECUTION_LOG_SCHEMA,
        "completed": True,
        "warning_scan_token": WARNING_TOKEN.decode("ascii"),
        "log_count": len(parsed),
        "logs": [
            {
                "leaf_id": leaf.identity,
                "path": str(leaf.execution_log),
                "sha256": sha256(leaf.execution_log),
                "byte_count": leaf.execution_log.stat().st_size,
                "warning_token_count": 0,
                "warning_free": True,
            }
            for leaf in sorted(parsed.values(), key=lambda item: item.identity)
        ],
    }
    write_json(execution_logs_path, execution_logs)
    raw_leaf_inventory_path = output / "raw_leaf_inventory.json"
    raw_leaf_inventory = {
        "schema": RAW_LEAF_INVENTORY_SCHEMA,
        "completed": True,
        "active_leaf_count": len(parsed),
        "leaves": [
            {
                "leaf_id": leaf.identity,
                "lineage": list(leaf.lineage),
                "accepted": leaf.accepted,
                "record_text": {
                    "path": str(leaf.record_text),
                    "sha256": sha256(leaf.record_text),
                },
                "record_mat": {
                    "path": str(leaf.record_mat),
                    "sha256": sha256(leaf.record_mat),
                },
                "execution_log": {
                    "path": str(leaf.execution_log),
                    "sha256": sha256(leaf.execution_log),
                    "byte_count": leaf.execution_log.stat().st_size,
                    "warning_token_count": 0,
                    "warning_free": True,
                },
            }
            for leaf in sorted(parsed.values(), key=lambda item: item.identity)
        ],
    }
    write_json(raw_leaf_inventory_path, raw_leaf_inventory)
    attempt_history_path = output / "attempt_history.json"
    write_json(attempt_history_path, attempt_history)
    summary = {
        "schema": SUMMARY_SCHEMA,
        "completed": True,
        "accepted": True,
        "raw_text_mat_crosscheck": "passed",
        "collector": {
            "path": str(Path(__file__).resolve()),
            "sha256": sha256(Path(__file__).resolve()),
        },
        "authority": authority_files,
        "root_grid": [4, 4],
        "mandatory_f4_leaf_count": len(roots),
        "rectangle": {
            "xi": [rational(-RX), rational(RX)],
            "eta": [rational(-RY), rational(RY)],
        },
        "leaf_count": len(final),
        "leaf_count_by_refinement": {
            str(refinement): sum(
                leaf.refinement == refinement for leaf in final
            )
            for refinement in (4, 8, 16)
        },
        "minimum_gap34": exact_decimal(min_gap34),
        "minimum_gap45": exact_decimal(min_gap45),
        "minimum_gap34_exact_dyadic": rational(min_gap34),
        "minimum_gap45_exact_dyadic": rational(min_gap45),
        "gap_authority": "exact_differences_of_MAT_HDF5_binary64_endpoints",
        "execution_log_audit": {
            "path": "execution_logs.json",
            "sha256": sha256(execution_logs_path),
            "root": str(execution_log_root),
            "warning_scan_token": WARNING_TOKEN.decode("ascii"),
            "active_leaf_count": len(parsed),
            "all_logs_nonempty": True,
            "all_logs_hash_verified": True,
            "all_logs_warning_free": True,
        },
        "raw_leaf_inventory": {
            "path": "raw_leaf_inventory.json",
            "sha256": sha256(raw_leaf_inventory_path),
            "root": str(atlas_root),
            "active_leaf_count": len(parsed),
        },
        "attempt_history": {
            "path": "attempt_history.json",
            "sha256": sha256(attempt_history_path),
            "root": str(attempt_root),
            "leaf_id": ATTEMPT_LEAF_ID,
            "failed_attempt_count": 1,
            "retry_is_active": True,
            "retry_raw_leaf_present": True,
            "retry_record_accepted": attempt_history[
                "retry_record_accepted"
            ],
            "failed_attempts_produced_no_accepted_record": True,
            "orchestrator_failed_attempt_count": 1,
            "orchestrator_retry_completed": True,
            "orchestrator_failed_before_scientific_computation": True,
        },
        "ratio_screening": {
            "path": "ratio_screening.json",
            "sha256": sha256(screening_path),
        },
        "record_files": inventory,
    }
    summary_path = output / "summary.json"
    write_json(summary_path, summary)
    artifacts = [
        *(f"{item['sha256']}  {item['path']}" for item in inventory),
        f"{sha256(execution_logs_path)}  execution_logs.json",
        f"{sha256(raw_leaf_inventory_path)}  raw_leaf_inventory.json",
        f"{sha256(attempt_history_path)}  attempt_history.json",
        f"{sha256(screening_path)}  ratio_screening.json",
        f"{sha256(summary_path)}  summary.json",
    ]
    artifacts.sort(key=lambda line: line.split("  ", 1)[1])
    (output / "SHA256SUMS").write_text(
        "\n".join(artifacts) + "\n",
        encoding="ascii",
    )
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()

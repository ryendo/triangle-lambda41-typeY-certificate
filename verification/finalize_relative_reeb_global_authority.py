#!/usr/bin/env python3
"""Bind the two-dimensional and one-dimensional Reeb certificates.

The final authority is emitted only after this program reproduces both
upstream output trees with the currently pinned verifiers.  It then
reconstructs the six one-dimensional covers and the six distinguished
point inequalities once more before recording the theorem hypotheses.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from decimal import Decimal, InvalidOperation
from fractions import Fraction
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))

import batch_verify_relative_v11_authority_receipts as batch
import replay_v11_segment as kernel
import verify_relative_v11_authority_receipt as leaf_verifier


SCHEMA = "relative-reeb-global-authority-v5"
ATLAS_SCHEMA = "adaptive-lambda4-simplicity-atlas-summary-v5"
ATLAS_EXECUTION_LOG_SCHEMA = "adaptive-simplicity-execution-log-audit-v1"
ATLAS_RAW_LEAF_SCHEMA = "adaptive-simplicity-raw-leaf-inventory-v1"
ATLAS_ATTEMPT_HISTORY_SCHEMA = "adaptive-simplicity-attempt-history-v1"
ATLAS_ATTEMPT_RECEIPT_HEADER = "ATLAS_LEAF_ATTEMPT_V1"
ATLAS_ATTEMPT_LEAF_ID = "r4x4_4_3_f8_1_1"
ATLAS_MASTER_ATTEMPT_DIRECTORY = "master_retry_after_license5001"
ATLAS_MASTER_RECEIPT_HEADER = "ATLAS_ORCHESTRATOR_ATTEMPT_V1"
ATLAS_MASTER_ORCHESTRATOR = (
    "adaptive_simplicity_atlas_v3_master_retry_after_license5001"
)
ATLAS_MASTER_PERMISSION_CLASSIFICATION = "LAUNCHER_PERMISSION_MODE_ERROR"
ATLAS_MASTER_RETRY_CLASSIFICATION = (
    "BASH_EXPLICIT_RETRY_AFTER_PERMISSION_MODE_ERROR"
)
ATLAS_MASTER_PERMISSION_MODE = "444"
ATLAS_MASTER_PERMISSION_EXIT = 126
ATLAS_MASTER_PERMISSION_LOG = (
    b"/home/rendo/jobs/triangle-relative-reeb-interval-20260730/hpc/"
    b"retry_atlas_v3_license5001_leaf.sh: line 177: "
    b"/home/rendo/jobs/triangle-relative-reeb-interval-20260730/hpc/"
    b"launch_adaptive_simplicity_atlas_v3.sh: Permission denied\n"
)
ATLAS_MASTER_PERMISSION_LOG_SHA256 = (
    "721303d9df8942388364da1f3817d987"
    "a5910625ed84e22ec781b694df5cb135"
)
ATLAS_RETRY_DRIVER_SHA256 = (
    "974e322995b134e6162c53aa5ae512a0"
    "763e737dc6f7eec25ae01196b4beb953"
)
_SHA = re.compile(r"^[0-9a-f]{64}$")
_SAFE_RELATIVE = re.compile(r"^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*$")
_ATLAS_LEAF_ID = re.compile(
    r"^r4x4_(?P<root_ix>[1-4])_(?P<root_iy>[1-4])_"
    r"f(?P<refinement>4|8|16)_(?P<local_ix>[0-9]+)_"
    r"(?P<local_iy>[0-9]+)$"
)
WARNING_TOKEN = b"Warning:"
LICENSE_ERROR_SIGNATURE = (
    b"Unable to communicate with required MathWorks services (error 5001)."
)
ADAPTIVE_LAUNCHER_SHA256 = (
    "0cf1a6fff3bcf5c3916f33ca93536259"
    "a43c93673fde95c965f718489cd6150e"
)
ATLAS_ATTEMPT_SOURCE_SHA256 = {
    "runner_sha256": (
        "6b4d3c811a9cdf0a66e0495733a21f0f"
        "285e29e33bddabab99e85c4584409bb9"
    ),
    "adaptive_launcher_sha256": ADAPTIVE_LAUNCHER_SHA256,
    "scientific_manifest_sha256": (
        "21d16c3513f4cc4032d3611211de2123f"
        "1271aba732bc72f8833f7d3792e1183"
    ),
    "runtime_manifest_sha256": (
        "3ca83d02deb8af5c5c9b315691804414"
        "94f5660916b1a21e7067da8965396b31"
    ),
}


class Reject(RuntimeError):
    """An input, replay, or global theorem condition failed closed."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise Reject(message)


def exact_keys(
    value: Any,
    required: Iterable[str],
    *,
    optional: Iterable[str] = (),
    label: str,
) -> dict[str, Any]:
    require(isinstance(value, dict), f"{label}: expected an object")
    required_set = set(required)
    allowed = required_set | set(optional)
    keys = set(value)
    require(
        required_set <= keys and keys <= allowed,
        f"{label}: keys differ; missing={sorted(required_set - keys)}, "
        f"extra={sorted(keys - allowed)}",
    )
    return value


def no_duplicate_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def load_json(path: Path, label: str) -> dict[str, Any]:
    try:
        with path.open("r", encoding="utf-8") as stream:
            value = json.load(
                stream,
                object_pairs_hook=no_duplicate_object,
            )
    except (OSError, json.JSONDecodeError) as error:
        raise Reject(f"{label}: unreadable JSON: {error}") from error
    require(isinstance(value, dict), f"{label}: root is not an object")
    return value


def canonical_json(value: Any) -> bytes:
    return (
        json.dumps(
            value,
            ensure_ascii=True,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n"
    ).encode("ascii")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def resolve_recorded_path(
    text: Any, base: Path, label: str
) -> Path:
    require(isinstance(text, str) and text, f"{label}: missing path")
    path = Path(text)
    return path.resolve() if path.is_absolute() else (base / path).resolve()


def parse_sha_manifest(root: Path, label: str) -> dict[str, str]:
    manifest = root / "SHA256SUMS"
    require(manifest.is_file(), f"{label}: SHA256SUMS is absent")
    entries: dict[str, str] = {}
    previous = ""
    for line_number, line in enumerate(
        manifest.read_text(encoding="ascii").splitlines(), 1
    ):
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        require(
            match is not None,
            f"{label}.SHA256SUMS:{line_number}: malformed line",
        )
        digest, relative = match.groups()
        require(
            _SAFE_RELATIVE.fullmatch(relative) is not None
            and relative > previous,
            f"{label}.SHA256SUMS: unsafe, duplicate, or unsorted path",
        )
        previous = relative
        path = root / relative
        require(
            path.is_file() and not path.is_symlink(),
            f"{label}: listed artifact is absent or a symlink: {relative}",
        )
        require(
            sha256(path) == digest,
            f"{label}: artifact hash differs: {relative}",
        )
        entries[relative] = digest
    actual = {
        str(path.relative_to(root))
        for path in root.rglob("*")
        if path.is_file() and path.name != "SHA256SUMS"
    }
    require(
        actual == set(entries),
        f"{label}: output tree differs from SHA256SUMS; "
        f"missing={sorted(set(entries) - actual)}, "
        f"extra={sorted(actual - set(entries))}",
    )
    return entries


def compare_trees(left: Path, right: Path, label: str) -> None:
    left_files = {
        str(path.relative_to(left)): path
        for path in left.rglob("*")
        if path.is_file()
    }
    right_files = {
        str(path.relative_to(right)): path
        for path in right.rglob("*")
        if path.is_file()
    }
    require(
        set(left_files) == set(right_files),
        f"{label}: replayed file inventory differs",
    )
    for relative in sorted(left_files):
        require(
            sha256(left_files[relative]) == sha256(right_files[relative]),
            f"{label}: replay differs at {relative}",
        )


def default_one_d_replayer(
    inventory_path: Path, output_directory: Path
) -> None:
    batch.run_batch(inventory_path, output_directory)


def verified_file_record(
    value: Any, base: Path, label: str
) -> Path:
    item = exact_keys(value, {"path", "sha256"}, label=label)
    digest = item["sha256"]
    require(
        isinstance(digest, str) and _SHA.fullmatch(digest) is not None,
        f"{label}: malformed SHA-256",
    )
    path = resolve_recorded_path(item["path"], base, label)
    require(
        path.is_file() and sha256(path) == digest,
        f"{label}: file/hash mismatch",
    )
    return path


def require_campaign_member(
    path: Path, campaign_root: Path, label: str
) -> None:
    try:
        path.resolve().relative_to(campaign_root.resolve())
    except ValueError as error:
        raise Reject(f"{label}: path escapes the campaign root") from error


def verify_one_d_execution_receipts(
    value: Any,
    base: Path,
    *,
    leaf_id: str,
    numerical_kind: str,
) -> list[dict[str, Any]]:
    require(
        isinstance(value, list) and len(value) == 4,
        f"one-dimensional leaf {leaf_id}: four execution receipts required",
    )
    expected_kinds = [
        "endpoint",
        "endpoint",
        f"{numerical_kind}_gap",
        f"{numerical_kind}_segment",
    ]
    verified: list[dict[str, Any]] = []
    for index, (raw, expected_kind) in enumerate(
        zip(value, expected_kinds, strict=True)
    ):
        label = (
            f"one-dimensional leaf {leaf_id}.execution_receipts[{index}]"
        )
        audit_optional = (
            {"raw_value_mat_audit"}
            if expected_kind == "value_segment"
            else set()
        )
        audit = exact_keys(
            raw,
            {
                "kind",
                "identity",
                "receipt_path",
                "receipt_sha256",
                "launcher_file",
                "execution_streams",
                "execution_artifacts",
                "warning_scan_token",
                "warning_token_count",
                "warning_free",
            },
            optional=audit_optional,
            label=label,
        )
        require(audit["kind"] == expected_kind, f"{label}: kind differs")
        receipt_path = verified_file_record(
            {
                "path": audit["receipt_path"],
                "sha256": audit["receipt_sha256"],
            },
            base,
            f"{label}.receipt",
        )
        source = exact_keys(
            load_json(receipt_path, f"{label}.receipt"),
            {
                "schema",
                "kind",
                "identity",
                "completed",
                "exit_code",
                "execution_streams",
                "execution_artifacts",
                "warning_scan_token",
                "warning_token_count",
                "warning_free",
                "launcher_file",
            },
            label=f"{label}.receipt",
        )
        require(
            source["schema"] == leaf_verifier.EXECUTION_RECEIPT_SCHEMA
            and source["kind"] == expected_kind
            and source["identity"] == audit["identity"]
            and source["completed"] is True
            and source["exit_code"] == 0
            and source["warning_scan_token"]
            == audit["warning_scan_token"]
            == WARNING_TOKEN.decode("ascii")
            and source["warning_token_count"]
            == audit["warning_token_count"]
            == 0
            and source["warning_free"] is audit["warning_free"] is True,
            f"{label}: source receipt claims differ",
        )
        source_launcher = exact_keys(
            source["launcher_file"],
            {"path", "sha256"},
            label=f"{label}.source_launcher",
        )
        require(
            isinstance(source_launcher["path"], str)
            and source_launcher["path"]
            and not Path(source_launcher["path"]).is_absolute(),
            f"{label}: launcher path must be relative",
        )
        launcher = verified_file_record(
            source_launcher,
            receipt_path.parent,
            f"{label}.launcher",
        )
        require(
            launcher.name == "launcher.py"
            and launcher.parent.name == "authority",
            f"{label}: launcher is not authority/launcher.py",
        )
        campaign_root = launcher.parent.parent.resolve()
        require_campaign_member(
            receipt_path, campaign_root, f"{label}.receipt"
        )
        require(
            audit["launcher_file"]
            == {
                "path": str(launcher),
                "sha256": sha256(launcher),
            },
            f"{label}: launcher audit differs",
        )
        source_streams = source["execution_streams"]
        audit_streams = audit["execution_streams"]
        require(
            isinstance(source_streams, list)
            and isinstance(audit_streams, list)
            and len(source_streams) == len(audit_streams) == 2,
            f"{label}: stream inventory differs",
        )
        reconstructed: list[dict[str, Any]] = []
        for stream_index, role in enumerate(("stdout", "stderr")):
            stream = exact_keys(
                source_streams[stream_index],
                {"role", "path", "sha256", "byte_count"},
                label=f"{label}.source_stream[{stream_index}]",
            )
            require(stream["role"] == role, f"{label}: stream role differs")
            require(
                isinstance(stream["path"], str)
                and stream["path"]
                and not Path(stream["path"]).is_absolute(),
                f"{label}.{role}: stream path must be relative",
            )
            path = verified_file_record(
                {"path": stream["path"], "sha256": stream["sha256"]},
                receipt_path.parent,
                f"{label}.{role}",
            )
            require_campaign_member(
                path, campaign_root, f"{label}.{role}"
            )
            payload = path.read_bytes()
            require(
                isinstance(stream["byte_count"], int)
                and not isinstance(stream["byte_count"], bool)
                and stream["byte_count"] == len(payload)
                and (role == "stderr" or bool(payload)),
                f"{label}.{role}: size or nonempty condition differs",
            )
            warning_count = payload.count(WARNING_TOKEN)
            require(
                warning_count == 0,
                f"{label}.{role}: Warning: token is present",
            )
            reconstructed.append(
                {
                    "role": role,
                    "path": str(path),
                    "sha256": sha256(path),
                    "byte_count": len(payload),
                    "warning_token_count": warning_count,
                }
            )
        require(
            audit_streams == reconstructed,
            f"{label}: stream audit differs from actual files",
        )
        expected_artifact_roles = (
            leaf_verifier.EXECUTION_ARTIFACT_ROLES[expected_kind]
        )
        source_artifacts = source["execution_artifacts"]
        audit_artifacts = audit["execution_artifacts"]
        require(
            isinstance(source_artifacts, list)
            and isinstance(audit_artifacts, list)
            and len(source_artifacts)
            == len(audit_artifacts)
            == len(expected_artifact_roles),
            f"{label}: execution-artifact inventory differs",
        )
        reconstructed_artifacts: list[dict[str, Any]] = []
        artifact_paths: set[Path] = set()
        for artifact_index, role in enumerate(
            expected_artifact_roles
        ):
            artifact = exact_keys(
                source_artifacts[artifact_index],
                {"role", "path", "sha256", "byte_count"},
                label=(
                    f"{label}.source_artifact[{artifact_index}]"
                ),
            )
            require(
                artifact["role"] == role,
                f"{label}: execution-artifact role/order differs",
            )
            require(
                isinstance(artifact["path"], str)
                and artifact["path"]
                and not Path(artifact["path"]).is_absolute(),
                f"{label}.{role}: artifact path must be relative",
            )
            artifact_path = verified_file_record(
                {
                    "path": artifact["path"],
                    "sha256": artifact["sha256"],
                },
                receipt_path.parent,
                f"{label}.{role}",
            ).resolve()
            require_campaign_member(
                artifact_path, campaign_root, f"{label}.{role}"
            )
            allow_empty = role == "raw_mat_auditor_stderr"
            require(
                isinstance(artifact["byte_count"], int)
                and not isinstance(artifact["byte_count"], bool)
                and artifact["byte_count"] >= 0
                and (allow_empty or artifact["byte_count"] > 0)
                and (
                    not allow_empty or artifact["byte_count"] == 0
                )
                and artifact_path.stat().st_size
                == artifact["byte_count"],
                f"{label}.{role}: empty artifact or size mismatch",
            )
            require(
                artifact_path not in artifact_paths,
                f"{label}: duplicate execution-artifact path",
            )
            if role in {
                "raw_mat_auditor_stdout",
                "raw_mat_auditor_stderr",
            }:
                require(
                    WARNING_TOKEN not in artifact_path.read_bytes(),
                    f"{label}.{role}: Warning: token is present",
                )
            artifact_paths.add(artifact_path)
            reconstructed_artifacts.append(
                {
                    "role": role,
                    "path": str(artifact_path),
                    "sha256": sha256(artifact_path),
                    "byte_count": artifact_path.stat().st_size,
                }
            )
        require(
            audit_artifacts == reconstructed_artifacts,
            f"{label}: execution-artifact audit differs from actual files",
        )
        if expected_kind == "value_segment":
            require(
                "raw_value_mat_audit" in audit,
                f"{label}: raw value MAT audit is absent",
            )
            raw_audit = exact_keys(
                audit["raw_value_mat_audit"],
                {
                    "schema",
                    "completed",
                    "passed",
                    "input_sha256",
                    "auditor_source_sha256",
                    "audit_file_sha256",
                    "stdout_sha256",
                    "stderr_sha256",
                },
                label=f"{label}.raw_value_mat_audit",
            )
            by_role = {
                item["role"]: item for item in reconstructed_artifacts
            }
            input_hashes = exact_keys(
                raw_audit["input_sha256"],
                {"segment", "endpoint0", "endpoint1"},
                label=f"{label}.raw_value_mat_audit.input_sha256",
            )
            endpoint0_artifacts = {
                item["role"]: item
                for item in verified[0]["execution_artifacts"]
            }
            endpoint1_artifacts = {
                item["role"]: item
                for item in verified[1]["execution_artifacts"]
            }
            require(
                raw_audit["schema"]
                == leaf_verifier.RAW_VALUE_AUDIT_SCHEMA
                and raw_audit["completed"] is True
                and raw_audit["passed"] is True
                and raw_audit["auditor_source_sha256"]
                == by_role["raw_mat_auditor_source"]["sha256"]
                and raw_audit["audit_file_sha256"]
                == by_role["raw_mat_audit"]["sha256"]
                and raw_audit["stdout_sha256"]
                == by_role["raw_mat_auditor_stdout"]["sha256"]
                and raw_audit["stderr_sha256"]
                == by_role["raw_mat_auditor_stderr"]["sha256"],
                f"{label}: raw value MAT audit binding differs",
            )
            require(
                input_hashes
                == {
                    "segment": by_role["segment_mat"]["sha256"],
                    "endpoint0": endpoint0_artifacts[
                        "endpoint_mat"
                    ]["sha256"],
                    "endpoint1": endpoint1_artifacts[
                        "endpoint_mat"
                    ]["sha256"],
                },
                f"{label}: raw value MAT audit input binding differs",
            )
        verified.append(dict(audit))
    require(
        len(
            {
                item["launcher_file"]["sha256"]
                for item in verified
            }
        )
        == 1,
        f"one-dimensional leaf {leaf_id}: launchers differ",
    )
    require(
        len(
            {
                item["launcher_file"]["path"]
                for item in verified
            }
        )
        == 1,
        f"one-dimensional leaf {leaf_id}: launcher paths differ",
    )
    return verified


def verify_polynomial_identity_audit(
    value: Any,
    base: Path,
    label: str,
) -> dict[str, Any]:
    audit = exact_keys(
        value,
        {
            "schema",
            "identity_source_path",
            "identity_source_sha256",
            "sample_nodes_exact",
            "polynomial_degrees",
            "vandermonde_inverse_exact",
            "polynomial_worker_source_sha256",
            "bernstein_source_sha256",
            "bernstein_outward_rounding_certified",
            "exact_inverse_vandermonde_verified",
            "affine_piola_degree_derivation_verified",
        },
        label=label,
    )
    source_path = verified_file_record(
        {
            "path": audit["identity_source_path"],
            "sha256": audit["identity_source_sha256"],
        },
        base,
        f"{label}.identity_source",
    )
    source = load_json(source_path, f"{label}.identity_source")
    expected_nodes = [str(value) for value in kernel.SAMPLE_NODES]
    expected_degrees = list(kernel.POLYNOMIAL_DEGREES)
    expected_inverse = [
        list(row) for row in kernel._VANDERMONDE_INVERSE_TEXT
    ]
    require(
        audit["schema"] == leaf_verifier.POLYNOMIAL_IDENTITY_SCHEMA
        and audit["identity_source_sha256"]
        == leaf_verifier.POLYNOMIAL_IDENTITY_SHA256
        and audit["sample_nodes_exact"] == expected_nodes
        and audit["polynomial_degrees"] == expected_degrees
        and audit["vandermonde_inverse_exact"] == expected_inverse
        and audit["polynomial_worker_source_sha256"]
        == leaf_verifier.POLYNOMIAL_WORKER_SHA256
        and audit["bernstein_source_sha256"]
        == leaf_verifier.BERNSTEIN_SHA256
        and audit["bernstein_outward_rounding_certified"] is True
        and audit["exact_inverse_vandermonde_verified"] is True
        and audit["affine_piola_degree_derivation_verified"] is True,
        f"{label}: polynomial audit differs",
    )
    require(
        source.get("schema") == audit["schema"]
        and source.get("sample_nodes_exact") == expected_nodes
        and source.get("polynomial_degrees") == expected_degrees
        and source.get("vandermonde_inverse_exact") == expected_inverse
        and source.get("polynomial_worker_source_sha256")
        == leaf_verifier.POLYNOMIAL_WORKER_SHA256
        and source.get("bernstein_source_sha256")
        == leaf_verifier.BERNSTEIN_SHA256
        and source.get("bernstein_outward_rounding_required") is True,
        f"{label}: identity source contents differ",
    )
    inverse = [
        [Fraction(entry) for entry in row]
        for row in expected_inverse
    ]
    vandermonde = [
        [node**power for power in range(7)]
        for node in kernel.SAMPLE_NODES
    ]
    require(
        all(
            sum(
                inverse[row][middle] * vandermonde[middle][column]
                for middle in range(7)
            )
            == Fraction(row == column)
            for row in range(7)
            for column in range(7)
        ),
        f"{label}: inverse Vandermonde identity fails",
    )
    return dict(audit)


def default_atlas_replayer(
    atlas_root: Path,
    certified_output: Path,
    replay_output: Path,
) -> None:
    summary = load_json(
        certified_output / "summary.json", "atlas summary"
    )
    collector = verified_file_record(
        summary.get("collector"),
        certified_output,
        "atlas summary.collector",
    )
    require(
        collector.resolve()
        == (
            Path(__file__).resolve().parent.parent
            / "collect_adaptive_simplicity_atlas.py"
        ).resolve(),
        "atlas collector path differs from the global verifier's sibling",
    )
    authority = exact_keys(
        summary.get("authority"),
        {
            "runner",
            "scientific_manifest",
            "runtime_manifest",
            "prefix5",
            "rank_validator",
            "conforming",
            "veigs",
            "fixed",
        },
        label="atlas summary.authority",
    )
    paths = {
        role: verified_file_record(
            record,
            certified_output,
            f"atlas authority.{role}",
        )
        for role, record in authority.items()
    }
    screening_record = exact_keys(
        summary.get("ratio_screening"),
        {"path", "sha256"},
        label="atlas summary.ratio_screening",
    )
    screening_path = verified_file_record(
        screening_record,
        certified_output,
        "atlas ratio screening",
    )
    screening = load_json(screening_path, "atlas ratio screening")
    requested_source = screening.get("requested_point_source")
    log_audit = exact_keys(
        summary.get("execution_log_audit"),
        {
            "path",
            "sha256",
            "root",
            "warning_scan_token",
            "active_leaf_count",
            "all_logs_nonempty",
            "all_logs_hash_verified",
            "all_logs_warning_free",
        },
        label="atlas summary.execution_log_audit",
    )
    verified_file_record(
        {"path": log_audit["path"], "sha256": log_audit["sha256"]},
        certified_output,
        "atlas execution-log audit",
    )
    log_root = resolve_recorded_path(
        log_audit["root"],
        certified_output,
        "atlas execution-log root",
    )
    require(log_root.is_dir(), "atlas execution-log root is absent")
    attempt_audit = exact_keys(
        summary.get("attempt_history"),
        {
            "path",
            "sha256",
            "root",
            "leaf_id",
            "failed_attempt_count",
            "retry_is_active",
            "retry_raw_leaf_present",
            "retry_record_accepted",
            "failed_attempts_produced_no_accepted_record",
            "orchestrator_failed_attempt_count",
            "orchestrator_retry_completed",
            "orchestrator_failed_before_scientific_computation",
        },
        label="atlas summary.attempt_history",
    )
    verified_file_record(
        {
            "path": attempt_audit["path"],
            "sha256": attempt_audit["sha256"],
        },
        certified_output,
        "atlas attempt-history audit",
    )
    attempt_root = resolve_recorded_path(
        attempt_audit["root"],
        certified_output,
        "atlas attempt-history root",
    )
    require(
        attempt_root.is_dir() and not attempt_root.is_symlink(),
        "atlas attempt-history root is absent or a symlink",
    )
    command = [
        sys.executable,
        str(collector),
        str(atlas_root),
        str(replay_output),
        "--runner",
        str(paths["runner"]),
        "--scientific-manifest",
        str(paths["scientific_manifest"]),
        "--runtime-manifest",
        str(paths["runtime_manifest"]),
        "--prefix-source",
        str(paths["prefix5"]),
        "--rank-validator-source",
        str(paths["rank_validator"]),
        "--conforming-source",
        str(paths["conforming"]),
        "--veigs-source",
        str(paths["veigs"]),
        "--fixed-mesh",
        str(paths["fixed"]),
        "--execution-log-root",
        str(log_root),
        "--attempt-root",
        str(attempt_root),
    ]
    if requested_source is not None:
        requested_path = verified_file_record(
            requested_source,
            screening_path.parent,
            "atlas requested screening points",
        )
        command.extend(("--screen-points", str(requested_path)))
    completed = subprocess.run(
        command,
        check=False,
        capture_output=True,
        text=True,
    )
    require(
        completed.returncode == 0,
        "atlas independent replay failed: "
        + completed.stderr[-2000:],
    )


def expected_points() -> list[dict[str, Any]]:
    return [
        {
            "point_id": point_id,
            "coordinate": coordinate,
            "coordinate_rational": [
                str(value) for value in coordinate
            ],
            "required_class": required_class,
        }
        for point_id, (coordinate, required_class) in sorted(
            batch.EXPECTED_POINT_CONTRACT.items()
        )
    ]


def validate_one_d_output(
    output: Path,
) -> tuple[
    dict[str, Any],
    list[dict[str, Any]],
    list[dict[str, Any]],
    dict[str, Any],
]:
    entries = parse_sha_manifest(output, "one-dimensional batch")
    require("summary.json" in entries, "one-dimensional summary is absent")
    summary_path = output / "summary.json"
    summary = load_json(summary_path, "one-dimensional summary")
    require(
        summary_path.read_bytes() == canonical_json(summary),
        "one-dimensional summary is not canonical JSON",
    )
    require(
        summary.get("schema") == batch.SUMMARY_SCHEMA
        and summary.get("all_accepted") is True,
        "one-dimensional batch was not accepted by the current schema",
    )
    require(
        summary.get("batch_verifier_sha256")
        == sha256(Path(batch.__file__).resolve())
        and summary.get("leaf_verifier_sha256")
        == sha256(Path(leaf_verifier.__file__).resolve())
        and summary.get("proof_kernel_sha256")
        == sha256(Path(kernel.__file__).resolve()),
        "one-dimensional verifier source pins differ",
    )
    output_records = summary.get("output_results")
    require(
        isinstance(output_records, list) and output_records,
        "one-dimensional output inventory is empty",
    )
    geometries: list[dict[str, Any]] = []
    occurrences: list[dict[str, Any]] = []
    value_metrics: list[tuple[Fraction, str]] = []
    derivative_metrics: list[tuple[Fraction, str]] = []
    derivative_parameter_metrics: list[tuple[Fraction, str]] = []
    execution_receipts: list[dict[str, Any]] = []
    polynomial_audits: list[dict[str, Any]] = []
    leaf_ids: set[str] = set()
    for index, raw in enumerate(output_records):
        item = exact_keys(
            raw,
            {"leaf_id", "kind", "path", "sha256"},
            label=f"one-dimensional output[{index}]",
        )
        leaf_id = item["leaf_id"]
        require(
            isinstance(leaf_id, str) and leaf_id not in leaf_ids,
            "one-dimensional leaf ID is absent or duplicated",
        )
        leaf_ids.add(leaf_id)
        relative = item["path"]
        require(
            isinstance(relative, str)
            and entries.get(relative) == item["sha256"],
            f"one-dimensional leaf {leaf_id}: output hash differs",
        )
        wrapper_path = output / relative
        wrapper = load_json(
            wrapper_path, f"one-dimensional leaf {leaf_id}"
        )
        require(
            wrapper_path.read_bytes() == canonical_json(wrapper),
            f"one-dimensional leaf {leaf_id}: noncanonical wrapper",
        )
        wrapper = exact_keys(
            wrapper,
            {
                "schema",
                "leaf_id",
                "kind",
                "receipt_sha256",
                "verifier_result",
            },
            label=f"one-dimensional leaf {leaf_id}",
        )
        require(
            wrapper["schema"] == batch.LEAF_RESULT_SCHEMA
            and wrapper["leaf_id"] == leaf_id
            and wrapper["kind"] == item["kind"],
            f"one-dimensional leaf {leaf_id}: wrapper identity differs",
        )
        result = wrapper["verifier_result"]
        require(
            isinstance(result, dict)
            and result.get("schema") == leaf_verifier.RESULT_SCHEMA
            and result.get("accepted") is True
            and result.get("independent_replay") is True
            and result.get("scientific_authority") is True
            and result.get("kind") == item["kind"],
            f"one-dimensional leaf {leaf_id}: replay result is invalid",
        )
        execution_receipts.extend(
            {
                "leaf_id": leaf_id,
                **item,
            }
            for item in verify_one_d_execution_receipts(
                result.get("execution_receipts"),
                wrapper_path.parent,
                leaf_id=leaf_id,
                numerical_kind=item["kind"],
            )
        )
        polynomial_audits.append(
            verify_polynomial_identity_audit(
                result.get("polynomial_identity"),
                wrapper_path.parent,
                f"one-dimensional leaf {leaf_id}.polynomial_identity",
            )
        )
        geometry = batch.segment_geometry(
            result, leaf_id, item["kind"]
        )
        geometries.append(geometry)
        occurrences.extend(
            batch.endpoint_occurrences(result, leaf_id, geometry)
        )
        if item["kind"] == "value":
            value_metrics.append((batch.value_clearance(result), leaf_id))
        elif item["kind"] == "boundary_derivative":
            coordinate_margin, parameter_margin = (
                batch.derivative_margins(result)
            )
            derivative_metrics.append(
                (coordinate_margin, leaf_id)
            )
            derivative_parameter_metrics.append(
                (parameter_margin, leaf_id)
            )
        else:
            raise Reject(
                f"one-dimensional leaf {leaf_id}: unknown kind"
            )
    require(
        value_metrics and derivative_metrics,
        "one-dimensional batch lacks a value or derivative leaf",
    )
    covers = batch.verify_exact_segment_covers(geometries)
    require(
        covers == summary.get("exact_segment_covers")
        and summary.get("exact_segment_cover_count")
        == len(batch.COVER_OBJECTS),
        "one-dimensional exact-cover summary differs from reconstruction",
    )
    aggregates, minimum_point, minimum_point_id = (
        batch.aggregate_endpoint_points(
            occurrences,
            expected_points(),
        )
    )
    require(
        aggregates == summary.get("point_aggregates"),
        "point aggregate summary differs from reconstruction",
    )
    require(
        str(minimum_point)
        == summary.get("minimum_point_clearance_exact")
        and minimum_point_id
        == summary.get("minimum_point_clearance_point_id"),
        "minimum point clearance differs from reconstruction",
    )
    minimum_value, minimum_value_id = min(value_metrics)
    minimum_derivative, minimum_derivative_id = min(
        derivative_metrics
    )
    minimum_parameter_derivative, minimum_parameter_derivative_id = min(
        derivative_parameter_metrics
    )
    require(
        str(minimum_value)
        == summary.get("minimum_value_clearance_exact")
        and minimum_value_id
        == summary.get("minimum_value_clearance_leaf_id")
        and str(minimum_derivative)
        == summary.get(
            "minimum_counterclockwise_coordinate_log_derivative_margin_exact"
        )
        and minimum_derivative_id
        == summary.get(
            "minimum_counterclockwise_coordinate_log_derivative_margin_leaf_id"
        )
        and str(minimum_parameter_derivative)
        == summary.get(
            "minimum_boundary_parameter_log_derivative_margin_exact"
        )
        and minimum_parameter_derivative_id
        == summary.get(
            "minimum_boundary_parameter_log_derivative_margin_leaf_id"
        ),
        "one-dimensional minimum margin differs from reconstruction",
    )
    point_inventory = sorted(
        (
            item
            for item in aggregates
            if item.get("point_id") is not None
        ),
        key=lambda item: item["point_id"],
    )
    require(
        [item["point_id"] for item in point_inventory]
        == sorted(batch.EXPECTED_POINT_CONTRACT),
        "frozen six-point inventory is incomplete",
    )
    execution_receipts.sort(
        key=lambda item: (
            item["leaf_id"],
            item["kind"],
            item["identity"],
        )
    )
    require(
        len(execution_receipts) == 4 * len(output_records),
        "one-dimensional execution-receipt inventory is incomplete",
    )
    require(
        polynomial_audits
        and all(
            audit == polynomial_audits[0]
            for audit in polynomial_audits
        ),
        "one-dimensional polynomial identities differ between leaves",
    )
    return (
        summary,
        point_inventory,
        execution_receipts,
        polynomial_audits[0],
    )


def parse_exact_fraction(text: Any, label: str) -> Fraction:
    require(isinstance(text, str) and text, f"{label}: missing exact value")
    try:
        value = Fraction(text)
    except (ValueError, ZeroDivisionError) as error:
        raise Reject(f"{label}: malformed exact value") from error
    require(str(value) == text, f"{label}: noncanonical rational")
    return value


def validate_atlas_execution_logs(
    output: Path,
    summary: dict[str, Any],
    entries: dict[str, str],
) -> list[dict[str, Any]]:
    audit = exact_keys(
        summary.get("execution_log_audit"),
        {
            "path",
            "sha256",
            "root",
            "warning_scan_token",
            "active_leaf_count",
            "all_logs_nonempty",
            "all_logs_hash_verified",
            "all_logs_warning_free",
        },
        label="two-dimensional execution-log audit",
    )
    require(
        audit["warning_scan_token"] == WARNING_TOKEN.decode("ascii")
        and audit["all_logs_nonempty"] is True
        and audit["all_logs_hash_verified"] is True
        and audit["all_logs_warning_free"] is True,
        "two-dimensional execution-log audit claims differ",
    )
    audit_path = verified_file_record(
        {"path": audit["path"], "sha256": audit["sha256"]},
        output,
        "two-dimensional execution-log inventory",
    )
    require(
        entries.get(str(audit_path.relative_to(output))) == audit["sha256"],
        "two-dimensional execution-log inventory is not manifest-bound",
    )
    payload = exact_keys(
        load_json(audit_path, "two-dimensional execution-log inventory"),
        {
            "schema",
            "completed",
            "warning_scan_token",
            "log_count",
            "logs",
        },
        label="two-dimensional execution-log inventory",
    )
    require(
        payload["schema"] == ATLAS_EXECUTION_LOG_SCHEMA
        and payload["completed"] is True
        and payload["warning_scan_token"]
        == WARNING_TOKEN.decode("ascii"),
        "two-dimensional execution-log inventory header differs",
    )
    log_root = resolve_recorded_path(
        audit["root"],
        output,
        "two-dimensional execution-log root",
    )
    require(
        log_root.is_dir() and not log_root.is_symlink(),
        "two-dimensional execution-log root is absent or a symlink",
    )
    raw_logs = payload["logs"]
    require(
        isinstance(raw_logs, list)
        and raw_logs
        and payload["log_count"] == len(raw_logs)
        and audit["active_leaf_count"] == len(raw_logs),
        "two-dimensional execution-log count differs",
    )
    verified: list[dict[str, Any]] = []
    previous = ""
    for index, raw in enumerate(raw_logs):
        item = exact_keys(
            raw,
            {
                "leaf_id",
                "path",
                "sha256",
                "byte_count",
                "warning_token_count",
                "warning_free",
            },
            label=f"two-dimensional execution log[{index}]",
        )
        leaf_id = item["leaf_id"]
        require(
            isinstance(leaf_id, str)
            and _ATLAS_LEAF_ID.fullmatch(leaf_id) is not None
            and leaf_id > previous,
            f"two-dimensional execution log[{index}]: bad or unsorted leaf ID",
        )
        previous = leaf_id
        path = verified_file_record(
            {"path": item["path"], "sha256": item["sha256"]},
            audit_path.parent,
            f"two-dimensional execution log {leaf_id}",
        )
        require(
            not path.is_symlink()
            and path.parent.resolve() == log_root
            and path.name == f"{leaf_id}.log",
            f"two-dimensional execution log {leaf_id}: path differs",
        )
        raw_bytes = path.read_bytes()
        warning_count = raw_bytes.count(WARNING_TOKEN)
        require(
            raw_bytes
            and item["byte_count"] == len(raw_bytes)
            and item["warning_token_count"] == warning_count == 0
            and item["warning_free"] is True,
            f"two-dimensional execution log {leaf_id}: "
            "empty log, Warning: token, or claim mismatch",
        )
        verified.append(dict(item))
    actual_log_names = {
        path.name
        for path in log_root.glob("r4x4_*.log")
        if path.is_file()
    }
    require(
        actual_log_names == {f"{item['leaf_id']}.log" for item in verified},
        "two-dimensional execution-log root has an unbound active leaf log",
    )
    return verified


def validate_atlas_raw_inventory(
    atlas_root: Path,
    output: Path,
    summary: dict[str, Any],
    entries: dict[str, str],
    execution_logs: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    audit = exact_keys(
        summary.get("raw_leaf_inventory"),
        {"path", "sha256", "root", "active_leaf_count"},
        label="two-dimensional raw-leaf inventory",
    )
    recorded_root = resolve_recorded_path(
        audit["root"],
        output,
        "two-dimensional raw atlas root",
    )
    require(
        recorded_root == atlas_root.resolve(),
        "two-dimensional raw atlas root differs",
    )
    inventory_path = verified_file_record(
        {"path": audit["path"], "sha256": audit["sha256"]},
        output,
        "two-dimensional raw-leaf inventory",
    )
    require(
        entries.get(str(inventory_path.relative_to(output)))
        == audit["sha256"],
        "two-dimensional raw-leaf inventory is not manifest-bound",
    )
    payload = exact_keys(
        load_json(inventory_path, "two-dimensional raw-leaf inventory"),
        {"schema", "completed", "active_leaf_count", "leaves"},
        label="two-dimensional raw-leaf inventory",
    )
    raw_leaves = payload["leaves"]
    require(
        payload["schema"] == ATLAS_RAW_LEAF_SCHEMA
        and payload["completed"] is True
        and isinstance(raw_leaves, list)
        and raw_leaves
        and payload["active_leaf_count"] == len(raw_leaves)
        and audit["active_leaf_count"] == len(raw_leaves)
        and len(execution_logs) == len(raw_leaves),
        "two-dimensional raw-leaf inventory header differs",
    )
    log_by_leaf = {item["leaf_id"]: item for item in execution_logs}
    verified: list[dict[str, Any]] = []
    previous = ""
    for index, raw in enumerate(raw_leaves):
        item = exact_keys(
            raw,
            {
                "leaf_id",
                "lineage",
                "accepted",
                "record_text",
                "record_mat",
                "execution_log",
            },
            label=f"two-dimensional raw leaf[{index}]",
        )
        leaf_id = item["leaf_id"]
        match = (
            _ATLAS_LEAF_ID.fullmatch(leaf_id)
            if isinstance(leaf_id, str)
            else None
        )
        require(
            match is not None and leaf_id > previous,
            f"two-dimensional raw leaf[{index}]: bad or unsorted ID",
        )
        previous = leaf_id
        values = {key: int(value) for key, value in match.groupdict().items()}
        require(
            item["lineage"]
            == [
                values["root_ix"],
                values["root_iy"],
                values["refinement"],
                values["local_ix"],
                values["local_iy"],
            ]
            and 1 <= values["local_ix"] <= values["refinement"]
            and 1 <= values["local_iy"] <= values["refinement"]
            and isinstance(item["accepted"], bool),
            f"two-dimensional raw leaf {leaf_id}: lineage differs",
        )
        leaf_directory = atlas_root / leaf_id
        require(
            leaf_directory.is_dir() and not leaf_directory.is_symlink(),
            f"two-dimensional raw leaf {leaf_id}: directory differs",
        )
        file_records: dict[str, dict[str, Any]] = {}
        for role, expected_name in (
            ("record_text", "record.txt"),
            ("record_mat", "record.mat"),
        ):
            record = exact_keys(
                item[role],
                {"path", "sha256"},
                label=f"two-dimensional raw leaf {leaf_id}.{role}",
            )
            path = verified_file_record(
                record,
                inventory_path.parent,
                f"two-dimensional raw leaf {leaf_id}.{role}",
            )
            require(
                path.parent == leaf_directory.resolve()
                and path.name == expected_name,
                f"two-dimensional raw leaf {leaf_id}.{role}: path differs",
            )
            file_records[role] = dict(record)
        execution_log = exact_keys(
            item["execution_log"],
            {
                "path",
                "sha256",
                "byte_count",
                "warning_token_count",
                "warning_free",
            },
            label=f"two-dimensional raw leaf {leaf_id}.execution_log",
        )
        require(
            log_by_leaf.get(leaf_id)
            == {"leaf_id": leaf_id, **execution_log},
            f"two-dimensional raw leaf {leaf_id}: log inventories differ",
        )
        verified.append(
            {
                "leaf_id": leaf_id,
                "accepted": item["accepted"],
                **file_records,
                "execution_log": dict(execution_log),
            }
        )
    actual_directories = {
        path.name
        for path in atlas_root.glob("r4x4_*")
        if path.is_dir()
    }
    require(
        actual_directories == {item["leaf_id"] for item in verified},
        "two-dimensional raw atlas has an unbound active leaf directory",
    )
    return verified


def parse_atlas_attempt_receipt(
    path: Path,
    expected_keys: tuple[str, ...],
    label: str,
    expected_header: str = ATLAS_ATTEMPT_RECEIPT_HEADER,
) -> dict[str, str]:
    require(
        path.is_file() and not path.is_symlink(),
        f"{label}: receipt is absent or a symlink",
    )
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as error:
        raise Reject(f"{label}: unreadable receipt") from error
    require(
        bool(lines) and lines[0] == expected_header,
        f"{label}: wrong receipt header",
    )
    fields: dict[str, str] = {}
    order: list[str] = []
    for line_number, line in enumerate(lines[1:], 2):
        require(
            "=" in line,
            f"{label}:{line_number}: malformed field",
        )
        key, value = line.split("=", 1)
        require(
            bool(key)
            and key not in fields
            and key.strip() == key
            and value.strip() == value,
            f"{label}:{line_number}: malformed or duplicate field",
        )
        order.append(key)
        fields[key] = value
    require(
        tuple(order) == expected_keys,
        f"{label}: fields or field order differ",
    )
    return fields


def validate_atlas_attempt_manifest(
    leaf_root: Path,
    manifest: Path,
) -> dict[str, str]:
    expected = (
        "./attempt_01_license5001/attempt_receipt.txt",
        "./attempt_01_license5001/matlab.log",
        "./attempt_01_license5001/status.txt",
        "./attempt_02_retry/attempt_receipt.txt",
        "./attempt_02_retry/status.txt",
    )
    require(
        manifest.is_file() and not manifest.is_symlink(),
        "two-dimensional attempts.sha256 is absent or a symlink",
    )
    try:
        lines = manifest.read_text(encoding="ascii").splitlines()
    except (OSError, UnicodeError) as error:
        raise Reject("two-dimensional attempts.sha256 is unreadable") from error
    require(
        len(lines) == len(expected),
        "two-dimensional attempts.sha256 does not have five entries",
    )
    entries: dict[str, str] = {}
    for index, (line, relative) in enumerate(zip(lines, expected), 1):
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        require(
            match is not None and match.group(2) == relative,
            "two-dimensional attempts.sha256:"
            f"{index}: path, order, or syntax differs",
        )
        source = leaf_root / relative.removeprefix("./")
        require(
            source.is_file()
            and not source.is_symlink()
            and sha256(source) == match.group(1),
            "two-dimensional attempts.sha256:"
            f"{index}: source file or hash differs",
        )
        entries[relative] = match.group(1)
    return entries


def atlas_active_raw_binding(
    raw_leaves: list[dict[str, Any]],
    active_leaves: list[dict[str, Any]],
    execution_logs: list[dict[str, Any]],
    base: Path,
) -> tuple[str, int, int, int, str, str]:
    require(bool(raw_leaves), "two-dimensional active raw atlas is empty")
    logs = {item["leaf_id"]: item for item in execution_logs}
    lines: list[str] = []
    atlas_roots: set[Path] = set()
    log_roots: set[Path] = set()
    active_f16 = 0
    required_parents = sum(
        int(_ATLAS_LEAF_ID.fullmatch(item["leaf_id"]).group("refinement"))
        == 8
        and not item["accepted"]
        for item in raw_leaves
    )
    for item in sorted(active_leaves, key=lambda value: value["leaf_id"]):
        leaf_id = item["leaf_id"]
        match = _ATLAS_LEAF_ID.fullmatch(leaf_id)
        require(match is not None, f"active raw leaf ID differs: {leaf_id}")
        refinement = int(match.group("refinement"))
        active_f16 += refinement == 16
        log = logs.get(leaf_id)
        require(log is not None, f"active raw log is absent: {leaf_id}")
        text = resolve_recorded_path(
            item["record_text"]["path"],
            base,
            f"active raw {leaf_id}.record_text",
        )
        mat = resolve_recorded_path(
            item["record_mat"]["path"],
            base,
            f"active raw {leaf_id}.record_mat",
        )
        log_path = resolve_recorded_path(
            log["path"],
            base,
            f"active raw {leaf_id}.execution_log",
        )
        require(
            text.parent.name == leaf_id
            and mat.parent == text.parent
            and log_path.name == f"{leaf_id}.log"
            and sha256(text) == item["record_text"]["sha256"]
            and sha256(mat) == item["record_mat"]["sha256"]
            and sha256(log_path) == log["sha256"],
            f"active raw artifact binding differs: {leaf_id}",
        )
        atlas_roots.add(text.parent.parent.resolve())
        log_roots.add(log_path.parent.resolve())
        lines.append(
            (
                f"{leaf_id}"
                f"\trecord_txt={sha256(text)}"
                f"\trecord_mat={sha256(mat)}"
                f"\tscience_log={sha256(log_path)}\n"
            )
        )
    require(
        len(atlas_roots) == 1 and len(log_roots) == 1,
        "active raw atlas/log roots are not unique",
    )
    require(
        active_f16 == 4 * required_parents,
        "active f16 count differs from rejected f8 parents",
    )
    return (
        hashlib.sha256("".join(lines).encode("ascii")).hexdigest(),
        len(active_leaves),
        active_f16,
        required_parents,
        str(next(iter(atlas_roots))),
        str(next(iter(log_roots))),
    )


def atlas_final_raw_leaves(
    raw_leaves: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Reconstruct the accepted adaptive frontier from all raw leaves."""

    by_lineage: dict[tuple[int, int, int, int, int], dict[str, Any]] = {}
    for item in raw_leaves:
        match = _ATLAS_LEAF_ID.fullmatch(item["leaf_id"])
        require(match is not None, "two-dimensional raw leaf ID differs")
        values = tuple(int(match.group(name)) for name in (
            "root_ix", "root_iy", "refinement", "local_ix", "local_iy"
        ))
        require(
            values not in by_lineage,
            f"duplicate two-dimensional raw lineage: {values}",
        )
        by_lineage[values] = item

    visited: set[tuple[int, int, int, int, int]] = set()
    final: list[dict[str, Any]] = []

    def descend(lineage: tuple[int, int, int, int, int]) -> None:
        require(lineage not in visited, f"adaptive atlas revisits {lineage}")
        item = by_lineage.get(lineage)
        require(item is not None, f"adaptive atlas leaf is absent: {lineage}")
        visited.add(lineage)
        if item["accepted"]:
            final.append(item)
            return
        root_ix, root_iy, refinement, local_ix, local_iy = lineage
        require(refinement < 16, f"rejected terminal atlas leaf: {lineage}")
        child_refinement = 2 * refinement
        for child_iy in (2 * local_iy - 1, 2 * local_iy):
            for child_ix in (2 * local_ix - 1, 2 * local_ix):
                descend((
                    root_ix,
                    root_iy,
                    child_refinement,
                    child_ix,
                    child_iy,
                ))

    for root_iy in range(1, 5):
        for root_ix in range(1, 5):
            for local_iy in range(1, 5):
                for local_ix in range(1, 5):
                    descend((root_ix, root_iy, 4, local_ix, local_iy))
    require(
        visited == set(by_lineage),
        "two-dimensional raw atlas contains an orphan refinement leaf",
    )
    return sorted(final, key=lambda item: item["leaf_id"])


def validate_atlas_master_manifest(master_root: Path) -> dict[str, str]:
    expected = (
        "./attempt_01_permission_mode/attempt_receipt.txt",
        "./attempt_01_permission_mode/orchestrator.log",
        "./attempt_01_permission_mode/status.txt",
        "./attempt_02_bash_retry/attempt_receipt.txt",
        "./attempt_02_bash_retry/master.log",
        "./attempt_02_bash_retry/status.txt",
    )
    manifest = master_root / "attempts.sha256"
    require(
        manifest.is_file() and not manifest.is_symlink(),
        "master attempts.sha256 is absent or a symlink",
    )
    try:
        lines = manifest.read_text(encoding="ascii").splitlines()
    except (OSError, UnicodeError) as error:
        raise Reject("master attempts.sha256 is unreadable") from error
    require(
        len(lines) == len(expected),
        "master attempts.sha256 does not have six entries",
    )
    entries: dict[str, str] = {}
    for index, (line, relative) in enumerate(zip(lines, expected), 1):
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        require(
            match is not None and match.group(2) == relative,
            f"master attempts.sha256:{index}: syntax or path differs",
        )
        source = master_root / relative.removeprefix("./")
        require(
            source.is_file()
            and not source.is_symlink()
            and sha256(source) == match.group(1),
            f"master attempts.sha256:{index}: file or hash differs",
        )
        entries[relative] = match.group(1)
    return entries


def validate_atlas_master_attempt_history(
    attempt_root: Path,
    recorded: Any,
    raw_leaves: list[dict[str, Any]],
    active_leaves: list[dict[str, Any]],
    execution_logs: list[dict[str, Any]],
    base: Path,
) -> dict[str, Any]:
    master_root = attempt_root / ATLAS_MASTER_ATTEMPT_DIRECTORY
    attempt1 = master_root / "attempt_01_permission_mode"
    attempt2 = master_root / "attempt_02_bash_retry"
    manifest = master_root / "attempts.sha256"
    require(
        master_root.is_dir()
        and not master_root.is_symlink()
        and {path.name for path in master_root.iterdir()}
        == {attempt1.name, attempt2.name, manifest.name}
        and attempt1.is_dir()
        and not attempt1.is_symlink()
        and attempt2.is_dir()
        and not attempt2.is_symlink(),
        "master attempt root layout differs",
    )
    require(
        {path.name for path in attempt1.iterdir()}
        == {"orchestrator.log", "status.txt", "attempt_receipt.txt"}
        and {path.name for path in attempt2.iterdir()}
        == {"master.log", "status.txt", "attempt_receipt.txt"}
        and not any(path.is_symlink() for path in master_root.rglob("*")),
        "master attempt directory layout or symlink differs",
    )
    actual_files = {
        str(path.relative_to(master_root))
        for path in master_root.rglob("*")
        if path.is_file()
    }
    require(
        actual_files
        == {
            "attempts.sha256",
            "attempt_01_permission_mode/attempt_receipt.txt",
            "attempt_01_permission_mode/orchestrator.log",
            "attempt_01_permission_mode/status.txt",
            "attempt_02_bash_retry/attempt_receipt.txt",
            "attempt_02_bash_retry/master.log",
            "attempt_02_bash_retry/status.txt",
        },
        "master attempt history has a missing or extra file",
    )
    manifest_entries = validate_atlas_master_manifest(master_root)
    (
        binding,
        active_count,
        active_f16,
        required_parents,
        atlas_root,
        log_root,
    ) = atlas_active_raw_binding(
        raw_leaves, active_leaves, execution_logs, base
    )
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
    receipt1 = attempt1 / "attempt_receipt.txt"
    log1 = attempt1 / "orchestrator.log"
    status1 = attempt1 / "status.txt"
    fields1 = parse_atlas_attempt_receipt(
        receipt1,
        base_fields,
        "master permission-mode attempt",
        ATLAS_MASTER_RECEIPT_HEADER,
    )
    launcher = Path(fields1["launcher_path"])
    retry_driver = Path(fields1["retry_driver_path"])
    recorded_log1_raw = Path(fields1["master_log_path"])
    recorded_log1 = (
        recorded_log1_raw.resolve()
        if recorded_log1_raw.is_absolute()
        else (receipt1.parent / recorded_log1_raw).resolve()
    )
    require(
        launcher.is_absolute()
        and retry_driver.is_absolute()
        and launcher.is_file()
        and not launcher.is_symlink()
        and retry_driver.is_file()
        and not retry_driver.is_symlink()
        and sha256(launcher) == ADAPTIVE_LAUNCHER_SHA256
        and sha256(retry_driver) == ATLAS_RETRY_DRIVER_SHA256
        and recorded_log1.resolve() == log1.resolve(),
        "master permission-mode source paths differ",
    )
    require(
        log1.read_bytes() == ATLAS_MASTER_PERMISSION_LOG
        and sha256(log1) == ATLAS_MASTER_PERMISSION_LOG_SHA256
        and status1.read_bytes() == b"FAILED exit=126\n",
        "master permission-mode artifacts differ",
    )
    expected1 = {
        "orchestrator_id": ATLAS_MASTER_ORCHESTRATOR,
        "attempt": "1",
        "classification": ATLAS_MASTER_PERMISSION_CLASSIFICATION,
        "scientific_computation_started": "0",
        "exit_code": str(ATLAS_MASTER_PERMISSION_EXIT),
        "command": str(launcher),
        "failure_signature": ATLAS_MASTER_PERMISSION_LOG.decode(
            "ascii"
        ).rstrip("\n"),
        "launcher_path": str(launcher),
        "launcher_sha256": ADAPTIVE_LAUNCHER_SHA256,
        "launcher_mode_octal": ATLAS_MASTER_PERMISSION_MODE,
        "retry_driver_path": str(retry_driver),
        "retry_driver_sha256": ATLAS_RETRY_DRIVER_SHA256,
        "master_log_path": "orchestrator.log",
        "master_log_sha256": ATLAS_MASTER_PERMISSION_LOG_SHA256,
        "master_log_bytes": str(len(ATLAS_MASTER_PERMISSION_LOG)),
        "warning_token_count": "0",
        "active_atlas_root": atlas_root,
        "active_log_root": log_root,
        "f16_required_parents": str(required_parents),
        "f16_expected_children": str(4 * required_parents),
    }
    require(
        fields1 == expected1,
        "master permission-mode receipt fields differ",
    )
    receipt2 = attempt2 / "attempt_receipt.txt"
    copied_log2 = attempt2 / "master.log"
    status2 = attempt2 / "status.txt"
    fields2 = parse_atlas_attempt_receipt(
        receipt2,
        base_fields
        + (
            "active_raw_leaf_count",
            "active_f16_leaf_count",
            "active_raw_binding_sha256",
            "final_status_sha256",
            "final_status",
        ),
        "master bash retry",
        ATLAS_MASTER_RECEIPT_HEADER,
    )
    launcher2 = Path(fields2["launcher_path"])
    retry_driver2 = Path(fields2["retry_driver_path"])
    source_log2_raw = Path(fields2["master_log_path"])
    source_log2 = (
        source_log2_raw.resolve()
        if source_log2_raw.is_absolute()
        else (receipt2.parent / source_log2_raw).resolve()
    )
    require(
        launcher2.is_absolute()
        and retry_driver2.is_absolute()
        and launcher2.resolve() == launcher.resolve()
        and retry_driver2.resolve() == retry_driver.resolve()
        and source_log2.is_file()
        and not source_log2.is_symlink(),
        "master bash-retry source paths differ",
    )
    log2_bytes = source_log2.read_bytes()
    require(
        bool(log2_bytes)
        and log2_bytes.count(WARNING_TOKEN) == 0
        and source_log2 == copied_log2.resolve()
        and copied_log2.read_bytes() == log2_bytes
        and status2.read_bytes() == b"COMPLETED\n",
        "master bash-retry artifacts differ",
    )
    expected2 = {
        "orchestrator_id": ATLAS_MASTER_ORCHESTRATOR,
        "attempt": "2",
        "classification": ATLAS_MASTER_RETRY_CLASSIFICATION,
        "scientific_computation_started": "1",
        "exit_code": "0",
        "command": f"bash {launcher2}",
        "failure_signature": "NONE",
        "launcher_path": str(launcher2),
        "launcher_sha256": ADAPTIVE_LAUNCHER_SHA256,
        "launcher_mode_octal": ATLAS_MASTER_PERMISSION_MODE,
        "retry_driver_path": str(retry_driver2),
        "retry_driver_sha256": ATLAS_RETRY_DRIVER_SHA256,
        "master_log_path": "master.log",
        "master_log_sha256": sha256(source_log2),
        "master_log_bytes": str(len(log2_bytes)),
        "warning_token_count": "0",
        "active_atlas_root": atlas_root,
        "active_log_root": log_root,
        "f16_required_parents": str(required_parents),
        "f16_expected_children": str(4 * required_parents),
        "active_raw_leaf_count": str(active_count),
        "active_f16_leaf_count": str(active_f16),
        "active_raw_binding_sha256": binding,
        "final_status_sha256": sha256(status2),
        "final_status": "COMPLETED",
    }
    require(fields2 == expected2, "master bash-retry receipt fields differ")

    source = exact_keys(
        recorded,
        {
            "orchestrator_id",
            "failed_attempt_count",
            "retry_attempt_count",
            "failed_before_scientific_computation",
            "retry_completed",
            "attempts_manifest",
            "attempt_01_permission_mode",
            "attempt_02_bash_retry",
            "source_sha256",
        },
        label="master attempt-history JSON",
    )
    expected_json = {
        "orchestrator_id": ATLAS_MASTER_ORCHESTRATOR,
        "failed_attempt_count": 1,
        "retry_attempt_count": 1,
        "failed_before_scientific_computation": True,
        "retry_completed": True,
        "attempts_manifest": {
            "path": str(manifest),
            "sha256": sha256(manifest),
            "entry_count": len(manifest_entries),
        },
        "attempt_01_permission_mode": {
            "classification": ATLAS_MASTER_PERMISSION_CLASSIFICATION,
            "scientific_computation_started": False,
            "exit_code": ATLAS_MASTER_PERMISSION_EXIT,
            "launcher_mode_octal": ATLAS_MASTER_PERMISSION_MODE,
            "receipt": {
                "path": str(receipt1),
                "sha256": sha256(receipt1),
            },
            "orchestrator_log": {
                "path": str(log1),
                "sha256": sha256(log1),
                "byte_count": len(ATLAS_MASTER_PERMISSION_LOG),
                "permission_signature": ATLAS_MASTER_PERMISSION_LOG.decode(
                    "ascii"
                ),
                "permission_signature_count": 1,
                "warning_token_count": 0,
            },
            "status": {
                "path": str(status1),
                "sha256": sha256(status1),
                "exact_text": "FAILED exit=126\n",
            },
        },
        "attempt_02_bash_retry": {
            "classification": ATLAS_MASTER_RETRY_CLASSIFICATION,
            "scientific_computation_started": True,
            "exit_code": 0,
            "receipt": {
                "path": str(receipt2),
                "sha256": sha256(receipt2),
            },
            "master_log": {
                "path": str(source_log2.resolve()),
                "sha256": sha256(source_log2),
                "byte_count": len(log2_bytes),
                "warning_token_count": 0,
                "warning_free": True,
            },
            "status": {
                "path": str(status2),
                "sha256": sha256(status2),
                "exact_text": "COMPLETED\n",
            },
            "active_raw_leaf_count": active_count,
            "active_f16_leaf_count": active_f16,
            "f16_required_parents": required_parents,
            "f16_expected_children": 4 * required_parents,
            "active_raw_binding_sha256": binding,
        },
        "source_sha256": {
            "adaptive_launcher_sha256": ADAPTIVE_LAUNCHER_SHA256,
            "retry_driver_sha256": ATLAS_RETRY_DRIVER_SHA256,
        },
    }
    require(source == expected_json, "master attempt-history JSON differs")
    return {
        "orchestrator_id": ATLAS_MASTER_ORCHESTRATOR,
        "failed_attempt_count": 1,
        "retry_attempt_count": 1,
        "failed_before_scientific_computation": True,
        "retry_completed": True,
        "attempts_manifest_sha256": sha256(manifest),
        "attempt_01_receipt_sha256": sha256(receipt1),
        "attempt_02_receipt_sha256": sha256(receipt2),
        "active_raw_binding_sha256": binding,
        "active_raw_leaf_count": active_count,
        "active_f16_leaf_count": active_f16,
        "all_source_files_rehashed": True,
    }


def validate_atlas_attempt_history(
    output: Path,
    summary: dict[str, Any],
    entries: dict[str, str],
    execution_logs: list[dict[str, Any]],
    raw_leaves: list[dict[str, Any]],
) -> dict[str, Any]:
    audit = exact_keys(
        summary.get("attempt_history"),
        {
            "path",
            "sha256",
            "root",
            "leaf_id",
            "failed_attempt_count",
            "retry_is_active",
            "retry_raw_leaf_present",
            "retry_record_accepted",
            "failed_attempts_produced_no_accepted_record",
            "orchestrator_failed_attempt_count",
            "orchestrator_retry_completed",
            "orchestrator_failed_before_scientific_computation",
        },
        label="two-dimensional attempt-history audit",
    )
    require(
        audit["leaf_id"] == ATLAS_ATTEMPT_LEAF_ID
        and audit["failed_attempt_count"] == 1
        and audit["retry_is_active"] is True
        and audit["retry_raw_leaf_present"] is True
        and isinstance(audit["retry_record_accepted"], bool)
        and audit["failed_attempts_produced_no_accepted_record"] is True
        and audit["orchestrator_failed_attempt_count"] == 1
        and audit["orchestrator_retry_completed"] is True
        and audit[
            "orchestrator_failed_before_scientific_computation"
        ]
        is True,
        "two-dimensional attempt-history summary claims differ",
    )
    history_path = verified_file_record(
        {"path": audit["path"], "sha256": audit["sha256"]},
        output,
        "two-dimensional attempt history",
    )
    require(
        entries.get(str(history_path.relative_to(output))) == audit["sha256"],
        "two-dimensional attempt history is not manifest-bound",
    )
    history = load_json(history_path, "two-dimensional attempt history")
    require(
        history_path.read_bytes()
        == (
            json.dumps(history, indent=2, sort_keys=True) + "\n"
        ).encode("utf-8"),
        "two-dimensional attempt history is not canonical JSON",
    )
    history = exact_keys(
        history,
        {
            "schema",
            "completed",
            "attempt_root",
            "leaf_id",
            "failed_attempt_count",
            "retry_attempt_count",
            "retry_is_active",
            "retry_raw_leaf_present",
            "retry_record_accepted",
            "failed_attempts_produced_no_accepted_record",
            "attempts_manifest",
            "source_sha256",
            "attempt_01_license5001",
            "attempt_02_retry",
            "master_orchestrator",
        },
        label="two-dimensional attempt history",
    )
    require(
        history["schema"] == ATLAS_ATTEMPT_HISTORY_SCHEMA
        and history["completed"] is True
        and history["leaf_id"] == ATLAS_ATTEMPT_LEAF_ID
        and history["failed_attempt_count"] == 1
        and history["retry_attempt_count"] == 1
        and history["retry_is_active"] is True
        and history["retry_raw_leaf_present"] is True
        and isinstance(history["retry_record_accepted"], bool)
        and history["retry_record_accepted"]
        == audit["retry_record_accepted"]
        and history["failed_attempts_produced_no_accepted_record"] is True,
        "two-dimensional attempt-history header differs",
    )
    attempt_root = resolve_recorded_path(
        history["attempt_root"],
        history_path.parent,
        "two-dimensional attempt root",
    )
    summary_root = resolve_recorded_path(
        audit["root"],
        output,
        "two-dimensional attempt root in summary",
    )
    require(
        attempt_root == summary_root
        and attempt_root.is_dir()
        and not attempt_root.is_symlink(),
        "two-dimensional attempt roots differ or are invalid",
    )
    direct = list(attempt_root.iterdir())
    require(
        {path.name for path in direct}
        == {
            ATLAS_ATTEMPT_LEAF_ID,
            ATLAS_MASTER_ATTEMPT_DIRECTORY,
        }
        and all(path.is_dir() and not path.is_symlink() for path in direct),
        "two-dimensional attempt root layout differs",
    )
    leaf_root = attempt_root / ATLAS_ATTEMPT_LEAF_ID
    attempt1 = leaf_root / "attempt_01_license5001"
    attempt2 = leaf_root / "attempt_02_retry"
    manifest = leaf_root / "attempts.sha256"
    require(
        {path.name for path in leaf_root.iterdir()}
        == {attempt1.name, attempt2.name, manifest.name}
        and attempt1.is_dir()
        and attempt2.is_dir()
        and not attempt1.is_symlink()
        and not attempt2.is_symlink(),
        "two-dimensional attempt leaf layout differs",
    )
    require(
        {path.name for path in attempt1.iterdir()}
        == {"matlab.log", "status.txt", "attempt_receipt.txt"}
        and {path.name for path in attempt2.iterdir()}
        == {"status.txt", "attempt_receipt.txt"},
        "two-dimensional attempt directory layout differs",
    )
    require(
        not any(path.is_symlink() for path in leaf_root.rglob("*")),
        "two-dimensional attempt history contains a symlink",
    )
    actual_files = {
        str(path.relative_to(leaf_root))
        for path in leaf_root.rglob("*")
        if path.is_file()
    }
    require(
        actual_files
        == {
            "attempts.sha256",
            "attempt_01_license5001/attempt_receipt.txt",
            "attempt_01_license5001/matlab.log",
            "attempt_01_license5001/status.txt",
            "attempt_02_retry/attempt_receipt.txt",
            "attempt_02_retry/status.txt",
        },
        "two-dimensional attempt history has a missing or extra file",
    )
    manifest_entries = validate_atlas_attempt_manifest(leaf_root, manifest)
    manifest_record = exact_keys(
        history["attempts_manifest"],
        {"path", "sha256", "entry_count"},
        label="two-dimensional attempts manifest record",
    )
    require(
        manifest_record
        == {
            "path": str(manifest),
            "sha256": sha256(manifest),
            "entry_count": len(manifest_entries),
        },
        "two-dimensional attempts manifest record differs",
    )
    require(
        history["source_sha256"] == ATLAS_ATTEMPT_SOURCE_SHA256,
        "two-dimensional attempt source hashes differ",
    )

    failed_receipt = attempt1 / "attempt_receipt.txt"
    failed_log = attempt1 / "matlab.log"
    failed_status = attempt1 / "status.txt"
    failed_fields = parse_atlas_attempt_receipt(
        failed_receipt,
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
        "two-dimensional failed leaf attempt",
    )
    failed_bytes = failed_log.read_bytes()
    expected_failed_fields = {
        "leaf_id": ATLAS_ATTEMPT_LEAF_ID,
        "attempt": "1",
        "classification": "MATLAB_LICENSE_SERVICE_ERROR_5001",
        "scientific_computation_started": "0",
        "exit_code": "1",
        **ATLAS_ATTEMPT_SOURCE_SHA256,
        "matlab_log_sha256": sha256(failed_log),
        "status_sha256": sha256(failed_status),
        "warning_token_count": str(failed_bytes.count(WARNING_TOKEN)),
    }
    require(
        failed_fields == expected_failed_fields
        and failed_status.read_bytes() == b"FAILED exit=1\n"
        and bool(failed_bytes)
        and failed_bytes.count(LICENSE_ERROR_SIGNATURE) == 1,
        "two-dimensional failed leaf attempt differs",
    )
    failed_json = exact_keys(
        history["attempt_01_license5001"],
        {
            "attempt",
            "classification",
            "scientific_computation_started",
            "exit_code",
            "receipt",
            "matlab_log",
            "status",
        },
        label="two-dimensional failed leaf attempt JSON",
    )
    require(
        failed_json["attempt"] == 1
        and failed_json["classification"]
        == failed_fields["classification"]
        and failed_json["scientific_computation_started"] is False
        and failed_json["exit_code"] == 1
        and failed_json["receipt"]
        == {"path": str(failed_receipt), "sha256": sha256(failed_receipt)}
        and failed_json["matlab_log"]
        == {
            "path": str(failed_log),
            "sha256": sha256(failed_log),
            "byte_count": len(failed_bytes),
            "license_error_signature": LICENSE_ERROR_SIGNATURE.decode(
                "ascii"
            ),
            "license_error_signature_count": 1,
            "warning_token_count": failed_bytes.count(WARNING_TOKEN),
        }
        and failed_json["status"]
        == {
            "path": str(failed_status),
            "sha256": sha256(failed_status),
            "exact_text": "FAILED exit=1\n",
        },
        "two-dimensional failed leaf attempt JSON differs",
    )

    raw_by_leaf = {item["leaf_id"]: item for item in raw_leaves}
    log_by_leaf = {item["leaf_id"]: item for item in execution_logs}
    active_raw = raw_by_leaf.get(ATLAS_ATTEMPT_LEAF_ID)
    active_log = log_by_leaf.get(ATLAS_ATTEMPT_LEAF_ID)
    require(
        active_raw is not None
        and active_log is not None
        and active_raw["accepted"] == history["retry_record_accepted"],
        "two-dimensional active retry raw leaf is absent or inconsistent",
    )
    retry_receipt = attempt2 / "attempt_receipt.txt"
    retry_status = attempt2 / "status.txt"
    retry_log = resolve_recorded_path(
        active_log["path"],
        history_path.parent,
        "two-dimensional active retry log",
    )
    retry_text = resolve_recorded_path(
        active_raw["record_text"]["path"],
        history_path.parent,
        "two-dimensional active retry record.txt",
    )
    retry_mat = resolve_recorded_path(
        active_raw["record_mat"]["path"],
        history_path.parent,
        "two-dimensional active retry record.mat",
    )
    retry_bytes = retry_log.read_bytes()
    retry_fields = parse_atlas_attempt_receipt(
        retry_receipt,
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
        "two-dimensional retry leaf attempt",
    )
    expected_retry_fields = {
        "leaf_id": ATLAS_ATTEMPT_LEAF_ID,
        "attempt": "2",
        "classification": (
            "RETRY_AFTER_MATLAB_LICENSE_SERVICE_ERROR_5001"
        ),
        "exit_code": "0",
        **ATLAS_ATTEMPT_SOURCE_SHA256,
        "matlab_log_sha256": sha256(retry_log),
        "matlab_log_bytes": str(len(retry_bytes)),
        "warning_token_count": "0",
        "record_text_sha256": sha256(retry_text),
        "record_mat_sha256": sha256(retry_mat),
        "final_status_sha256": sha256(retry_status),
        "final_status": "COMPLETED",
    }
    require(
        retry_fields == expected_retry_fields
        and retry_status.read_bytes() == b"COMPLETED\n"
        and bool(retry_bytes)
        and retry_bytes.count(WARNING_TOKEN) == 0,
        "two-dimensional retry leaf attempt differs",
    )
    retry_json = exact_keys(
        history["attempt_02_retry"],
        {
            "attempt",
            "classification",
            "exit_code",
            "receipt",
            "status",
            "active_execution_log",
            "active_record_text",
            "active_record_mat",
        },
        label="two-dimensional retry leaf attempt JSON",
    )
    expected_active_log = {
        "path": str(retry_log),
        "sha256": sha256(retry_log),
        "byte_count": len(retry_bytes),
        "warning_token_count": 0,
        "warning_free": True,
    }
    require(
        retry_json["attempt"] == 2
        and retry_json["classification"] == retry_fields["classification"]
        and retry_json["exit_code"] == 0
        and retry_json["receipt"]
        == {"path": str(retry_receipt), "sha256": sha256(retry_receipt)}
        and retry_json["status"]
        == {
            "path": str(retry_status),
            "sha256": sha256(retry_status),
            "exact_text": "COMPLETED\n",
        }
        and retry_json["active_execution_log"] == expected_active_log
        and retry_json["active_record_text"]
        == {"path": str(retry_text), "sha256": sha256(retry_text)}
        and retry_json["active_record_mat"]
        == {"path": str(retry_mat), "sha256": sha256(retry_mat)},
        "two-dimensional retry leaf attempt JSON differs",
    )
    require(
        active_log
        == {
            "leaf_id": ATLAS_ATTEMPT_LEAF_ID,
            **expected_active_log,
        }
        and active_raw["record_text"]
        == retry_json["active_record_text"]
        and active_raw["record_mat"] == retry_json["active_record_mat"],
        "two-dimensional retry replacement is not bound to the active leaf",
    )
    master_audit = validate_atlas_master_attempt_history(
        attempt_root,
        history["master_orchestrator"],
        raw_leaves,
        atlas_final_raw_leaves(raw_leaves),
        execution_logs,
        history_path.parent,
    )
    return {
        "schema": ATLAS_ATTEMPT_HISTORY_SCHEMA,
        "leaf_id": ATLAS_ATTEMPT_LEAF_ID,
        "failed_attempt_count": 1,
        "retry_attempt_count": 1,
        "retry_is_active": True,
        "retry_raw_leaf_present": True,
        "retry_record_accepted": active_raw["accepted"],
        "failed_attempts_produced_no_accepted_record": True,
        "attempts_manifest_sha256": sha256(manifest),
        "attempt_01_receipt_sha256": sha256(failed_receipt),
        "attempt_02_receipt_sha256": sha256(retry_receipt),
        "all_source_files_rehashed": True,
        "replacement_bound_to_active_leaf_and_log": True,
        "orchestrator_attempt_history": master_audit,
    }


def validate_atlas_output(
    atlas_root: Path,
    output: Path,
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any]]:
    entries = parse_sha_manifest(output, "two-dimensional atlas")
    summary_path = output / "summary.json"
    require(
        entries.get("summary.json") == sha256(summary_path),
        "two-dimensional atlas summary is not manifest-bound",
    )
    summary = load_json(summary_path, "two-dimensional atlas summary")
    require(
        summary.get("schema") == ATLAS_SCHEMA
        and summary.get("completed") is True
        and summary.get("accepted") is True
        and summary.get("raw_text_mat_crosscheck") == "passed",
        "two-dimensional atlas is not accepted",
    )
    execution_logs = validate_atlas_execution_logs(
        output, summary, entries
    )
    raw_leaves = validate_atlas_raw_inventory(
        atlas_root,
        output,
        summary,
        entries,
        execution_logs,
    )
    attempt_history = validate_atlas_attempt_history(
        output,
        summary,
        entries,
        execution_logs,
        raw_leaves,
    )
    raw_by_leaf = {item["leaf_id"]: item for item in raw_leaves}
    collector = verified_file_record(
        summary.get("collector"),
        output,
        "two-dimensional atlas collector",
    )
    expected_collector = (
        Path(__file__).resolve().parent.parent
        / "collect_adaptive_simplicity_atlas.py"
    ).resolve()
    require(
        collector.resolve() == expected_collector,
        "two-dimensional atlas used a different collector",
    )
    rectangle = exact_keys(
        summary.get("rectangle"),
        {"xi", "eta"},
        label="two-dimensional rectangle",
    )
    require(
        rectangle == {
            "xi": ["-3/25", "3/25"],
            "eta": ["-9/100", "9/100"],
        },
        "two-dimensional atlas rectangle differs",
    )
    gap34 = parse_exact_fraction(
        summary.get("minimum_gap34_exact_dyadic"),
        "minimum gap34",
    )
    gap45 = parse_exact_fraction(
        summary.get("minimum_gap45_exact_dyadic"),
        "minimum gap45",
    )
    require(gap34 > 0 and gap45 > 0, "two-dimensional gap is not strict")
    try:
        decimal34 = Fraction(Decimal(summary.get("minimum_gap34")))
        decimal45 = Fraction(Decimal(summary.get("minimum_gap45")))
    except (InvalidOperation, ValueError, TypeError) as error:
        raise Reject("two-dimensional decimal gap is malformed") from error
    require(
        (decimal34, decimal45) == (gap34, gap45)
        and summary.get("gap_authority")
        == "exact_differences_of_MAT_HDF5_binary64_endpoints",
        "two-dimensional decimal and exact gaps differ",
    )
    records = summary.get("record_files")
    require(
        isinstance(records, list)
        and records
        and summary.get("leaf_count") == len(records),
        "two-dimensional final leaf inventory differs",
    )
    final_leaf_ids: set[str] = set()
    for index, raw in enumerate(records):
        item = exact_keys(
            raw,
            {"path", "sha256"},
            label=f"two-dimensional record[{index}]",
        )
        require(
            entries.get(item["path"]) == item["sha256"],
            f"two-dimensional record[{index}]: manifest binding differs",
        )
        record_path = output / item["path"]
        record = load_json(
            record_path, f"two-dimensional record[{index}]"
        )
        record_id = record.get("record_id")
        require(
            isinstance(record_id, str)
            and record_id.startswith("simplicity-r4x4_"),
            f"two-dimensional record[{index}]: record ID differs",
        )
        leaf_id = record_id.removeprefix("simplicity-")
        require(
            leaf_id not in final_leaf_ids,
            f"two-dimensional record[{index}]: duplicate leaf ID",
        )
        final_leaf_ids.add(leaf_id)
        raw_artifacts = record.get("raw_artifacts")
        require(
            isinstance(raw_artifacts, dict),
            f"two-dimensional record[{index}]: raw artifacts are absent",
        )
        record_log = exact_keys(
            raw_artifacts.get("execution_log"),
            {
                "path",
                "sha256",
                "byte_count",
                "warning_scan_token",
                "warning_token_count",
                "warning_free",
            },
            label=f"two-dimensional record[{index}].execution_log",
        )
        matching = next(
            (
                log
                for log in execution_logs
                if log["leaf_id"] == leaf_id
            ),
            None,
        )
        require(
            matching is not None
            and record_log
            == {
                key: matching[key]
                for key in (
                    "path",
                    "sha256",
                    "byte_count",
                    "warning_token_count",
                    "warning_free",
                )
            }
            | {"warning_scan_token": WARNING_TOKEN.decode("ascii")},
            f"two-dimensional record[{index}]: execution log differs",
        )
        raw_leaf = raw_by_leaf.get(leaf_id)
        require(
            raw_leaf is not None
            and raw_leaf["accepted"] is True,
            f"two-dimensional record[{index}]: raw leaf is not accepted",
        )
        for role in ("record_text", "record_mat"):
            require(
                exact_keys(
                    raw_artifacts.get(role),
                    {"path", "sha256"},
                    label=(
                        f"two-dimensional record[{index}].{role}"
                    ),
                )
                == raw_leaf[role],
                f"two-dimensional record[{index}].{role}: "
                "raw inventory differs",
            )
    require(
        final_leaf_ids
        == {
            item["leaf_id"]
            for item in raw_leaves
            if item["accepted"]
        },
        "two-dimensional final records differ from accepted raw leaves",
    )
    require(
        summary.get("ratio_screening", {}).get("path")
        in entries,
        "two-dimensional ratio screening is absent",
    )
    return summary, execution_logs, attempt_history


def tree_binding(root: Path, entries: dict[str, str]) -> dict[str, Any]:
    manifest = root / "SHA256SUMS"
    return {
        "path": str(root),
        "summary_sha256": entries["summary.json"],
        "artifact_manifest_sha256": sha256(manifest),
        "artifact_count": len(entries),
    }


OneDReplayer = Callable[[Path, Path], None]
AtlasReplayer = Callable[[Path, Path, Path], None]


def finalize(
    atlas_root: Path,
    atlas_output: Path,
    one_d_output: Path,
    output_directory: Path,
    *,
    one_d_replayer: OneDReplayer = default_one_d_replayer,
    atlas_replayer: AtlasReplayer = default_atlas_replayer,
) -> dict[str, Any]:
    atlas_root = atlas_root.resolve()
    atlas_output = atlas_output.resolve()
    one_d_output = one_d_output.resolve()
    output_directory = output_directory.resolve()
    require(atlas_root.is_dir(), "raw atlas root is absent")
    require(atlas_output.is_dir(), "certified atlas output is absent")
    require(one_d_output.is_dir(), "one-dimensional output is absent")
    require(
        not output_directory.exists()
        and output_directory.parent.is_dir(),
        "global output exists or its parent is absent",
    )
    atlas_entries = parse_sha_manifest(
        atlas_output, "two-dimensional atlas"
    )
    one_d_entries = parse_sha_manifest(
        one_d_output, "one-dimensional batch"
    )
    one_d_summary = load_json(
        one_d_output / "summary.json", "one-dimensional summary"
    )
    inventory_path = resolve_recorded_path(
        one_d_summary.get("inventory_path"),
        one_d_output,
        "one-dimensional inventory",
    )
    require(
        inventory_path.is_file()
        and sha256(inventory_path)
        == one_d_summary.get("inventory_sha256"),
        "one-dimensional inventory file/hash differs",
    )

    with tempfile.TemporaryDirectory(
        prefix=".relative-reeb-global-replay.",
        dir=output_directory.parent,
    ) as temporary_text:
        temporary = Path(temporary_text)
        replayed_one_d = temporary / "one_d"
        replayed_atlas = temporary / "atlas"
        one_d_replayer(inventory_path, replayed_one_d)
        atlas_replayer(atlas_root, atlas_output, replayed_atlas)
        parse_sha_manifest(replayed_one_d, "replayed one-dimensional batch")
        parse_sha_manifest(replayed_atlas, "replayed two-dimensional atlas")
        compare_trees(
            one_d_output,
            replayed_one_d,
            "one-dimensional independent replay",
        )
        compare_trees(
            atlas_output,
            replayed_atlas,
            "two-dimensional independent replay",
        )

    (
        one_d_summary,
        point_inventory,
        one_d_execution_receipts,
        polynomial_identity,
    ) = validate_one_d_output(one_d_output)
    (
        atlas_summary,
        atlas_execution_logs,
        atlas_attempt_history,
    ) = validate_atlas_output(atlas_root, atlas_output)
    minimum_point = parse_exact_fraction(
        one_d_summary["minimum_point_clearance_exact"],
        "global minimum point clearance",
    )
    minimum_value = parse_exact_fraction(
        one_d_summary["minimum_value_clearance_exact"],
        "global minimum value clearance",
    )
    minimum_derivative = parse_exact_fraction(
        one_d_summary[
            "minimum_counterclockwise_coordinate_log_derivative_margin_exact"
        ],
        "global minimum counterclockwise-coordinate log-derivative margin",
    )
    minimum_parameter_derivative = parse_exact_fraction(
        one_d_summary[
            "minimum_boundary_parameter_log_derivative_margin_exact"
        ],
        "global minimum boundary-parameter log-derivative margin",
    )
    require(
        minimum_point > 0
        and minimum_value > 0
        and minimum_derivative > 0
        and minimum_parameter_derivative > 0,
        "a global one-dimensional margin is not strict",
    )
    summary = {
        "schema": SCHEMA,
        "completed": True,
        "accepted": True,
        "scientific_authority": True,
        "authority_scope": (
            "lambda4/lambda1 non-boundary sublevel merger on the "
            "frozen rectangle"
        ),
        "two_dimensional_atlas": tree_binding(
            atlas_output, atlas_entries
        ),
        "one_dimensional_batch": tree_binding(
            one_d_output, one_d_entries
        ),
        "warning_log_audit": {
            "warning_scan_token": WARNING_TOKEN.decode("ascii"),
            "two_dimensional_log_count": len(atlas_execution_logs),
            "one_dimensional_execution_receipt_count": len(
                one_d_execution_receipts
            ),
            "one_dimensional_stream_count": sum(
                len(item["execution_streams"])
                for item in one_d_execution_receipts
            ),
            "one_dimensional_execution_artifact_count": sum(
                len(item["execution_artifacts"])
                for item in one_d_execution_receipts
            ),
            "one_dimensional_raw_auditor_log_count": sum(
                item["role"]
                in {
                    "raw_mat_auditor_stdout",
                    "raw_mat_auditor_stderr",
                }
                for receipt in one_d_execution_receipts
                for item in receipt["execution_artifacts"]
            ),
            "total_log_count": (
                len(atlas_execution_logs)
                + sum(
                    len(item["execution_streams"])
                    for item in one_d_execution_receipts
                )
                + sum(
                    item["role"]
                    in {
                        "raw_mat_auditor_stdout",
                        "raw_mat_auditor_stderr",
                    }
                    for receipt in one_d_execution_receipts
                    for item in receipt["execution_artifacts"]
                )
            ),
            "all_required_stdout_and_2d_logs_nonempty": True,
            "all_stderr_captures_exist": True,
            "all_nonstderr_execution_artifacts_nonempty": True,
            "all_raw_auditor_stderr_captures_empty": True,
            "all_logs_hash_verified": True,
            "all_logs_warning_free": True,
        },
        "two_dimensional_attempt_history": atlas_attempt_history,
        "polynomial_identity": polynomial_identity,
        "point_inventory": {
            "source_inventory_path": str(inventory_path),
            "source_inventory_sha256": sha256(inventory_path),
            "point_count": len(point_inventory),
            "points": point_inventory,
            "minimum_clearance_exact": str(minimum_point),
        },
        "strict_margins": {
            "minimum_gap34_exact_dyadic": atlas_summary[
                "minimum_gap34_exact_dyadic"
            ],
            "minimum_gap45_exact_dyadic": atlas_summary[
                "minimum_gap45_exact_dyadic"
            ],
            "minimum_value_clearance_exact": str(minimum_value),
            "minimum_counterclockwise_coordinate_log_derivative_margin_exact": str(
                minimum_derivative
            ),
            "minimum_boundary_parameter_log_derivative_margin_exact": str(
                minimum_parameter_derivative
            ),
            "minimum_point_clearance_exact": str(minimum_point),
        },
        "boundary_derivative_normalization": {
            "coordinate_derivative_quantity": (
                "|D_tau log(lambda_4/lambda_1)|"
            ),
            "boundary_parameter_derivative_quantity": (
                "|d/dq log(lambda_4/lambda_1)|"
            ),
            "counterclockwise_coordinate_directions_global_exact": {
                side: [
                    str(value)
                    for value in batch.boundary_counterclockwise_direction(
                        side
                    )
                ]
                for side in batch.BOUNDARY_OBJECTS
            },
            "boundary_parameter_scales_exact": {
                side: str(batch.boundary_parameter_scale(side))
                for side in batch.BOUNDARY_OBJECTS
            },
            "boundary_parameter_velocities_global_exact": {
                side: [
                    str(
                        batch.boundary_parameter_scale(side) * value
                    )
                    for value in (
                        batch.boundary_counterclockwise_direction(side)
                    )
                ]
                for side in batch.BOUNDARY_OBJECTS
            },
        },
        "verified_numerical_conditions": {
            "lambda3_lt_lambda4_lt_lambda5_on_closed_rectangle": True,
            "separator_above_a": True,
            "joining_path_below_b": True,
            "boundary_band_has_no_tangential_critical_point": True,
            "boundary_derivative_directions_and_parameter_scalings_are_exact": (
                True
            ),
            "four_corners_avoid_closed_level_band": True,
            "two_seed_points_are_below_a": True,
            "six_one_dimensional_exact_covers": True,
            "path_separator_value_conditions_verified": True,
            "boundary_regular_on_closed_level_band": True,
            "path_separator_geometry_exact": True,
        },
        "theorem_consequences": {
            "boundary_alternative_excluded_at_minimax_level": True,
            "merger_occurs_in_the_interior": True,
        },
        "conclusion": {
            "type_O_or_type_Y_configuration_exists_in_rectangle": True,
            "type_Y_alone_certified": False,
        },
        "source_files": {
            "global_finalizer_sha256": sha256(Path(__file__).resolve()),
            "atlas_collector_sha256": sha256(
                (
                    Path(__file__).resolve().parent.parent
                    / "collect_adaptive_simplicity_atlas.py"
                ).resolve()
            ),
            "batch_verifier_sha256": sha256(
                Path(batch.__file__).resolve()
            ),
            "leaf_verifier_sha256": sha256(
                Path(leaf_verifier.__file__).resolve()
            ),
            "proof_kernel_sha256": sha256(
                Path(kernel.__file__).resolve()
            ),
        },
    }
    temporary_output = Path(
        tempfile.mkdtemp(
            prefix=f".{output_directory.name}.tmp.",
            dir=output_directory.parent,
        )
    )
    try:
        summary_payload = canonical_json(summary)
        summary_path = temporary_output / "summary.json"
        summary_path.write_bytes(summary_payload)
        summary_sha = hashlib.sha256(summary_payload).hexdigest()
        manifest_payload = f"{summary_sha}  summary.json\n".encode("ascii")
        (temporary_output / "SHA256SUMS").write_bytes(manifest_payload)
        require(
            not output_directory.exists(),
            "global output appeared during finalization",
        )
        os.replace(temporary_output, output_directory)
    except BaseException:
        shutil.rmtree(temporary_output, ignore_errors=True)
        raise
    return {
        **summary,
        "summary_sha256": summary_sha,
        "artifact_manifest_sha256": hashlib.sha256(
            manifest_payload
        ).hexdigest(),
        "output_directory": str(output_directory),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("atlas_root", type=Path)
    parser.add_argument("atlas_output", type=Path)
    parser.add_argument("one_d_output", type=Path)
    parser.add_argument("output_directory", type=Path)
    args = parser.parse_args(argv)
    try:
        result = finalize(
            args.atlas_root,
            args.atlas_output,
            args.one_d_output,
            args.output_directory,
        )
    except (
        OSError,
        Reject,
        batch.BatchReject,
        leaf_verifier.Reject,
        kernel.ReceiptError,
    ) as error:
        print(f"REJECTED: {error}", file=sys.stderr)
        return 2
    print(canonical_json(result).decode("ascii"), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

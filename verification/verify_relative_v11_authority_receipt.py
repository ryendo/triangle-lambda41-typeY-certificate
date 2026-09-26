#!/usr/bin/env python3
"""Verify an exporter receipt and independently replay its v11 inequalities.

The MATLAB exporter preserves binary64 endpoints as 16 hexadecimal bits.
This checker first binds the raw artifacts, validates exact geometry,
ordered-rank receipts, and endpoint transport.  It then converts the receipt
to the small proof kernel in :mod:`replay_v11_segment`, which reconstructs
the degree-six polynomials from the seven interval samples and replays all
Bernstein, residual, value, and derivative estimates with exact rationals.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import struct
import sys
from dataclasses import dataclass
from decimal import Decimal
from fractions import Fraction
from pathlib import Path
from typing import Any, Iterable, Sequence

import replay_v11_segment as kernel


SCHEMA = "relative-v11-replay-complete-receipt-v4"
RESULT_SCHEMA = "relative-v11-authority-replay-result-v5"
POLYNOMIAL_IDENTITY_SHA256 = (
    "b15b6373fbecfcf8b001da42e143c5f1d93132ae04fe72404461bde69671c4f8"
)
POLYNOMIAL_IDENTITY_SCHEMA = (
    "affine-piola-seven-node-polynomial-identity-v1"
)
EXECUTION_RECEIPT_SCHEMA = "relative-boundary-execution-receipt-v2"
EXPORTER_SHA256 = (
    "d08bb008ae9783947680f6684d3d80308398da1cc3d5f7292477ff1db7ddcbf5"
)
EXECUTION_ARTIFACT_ROLES = {
    "endpoint": (
        "endpoint_mat",
        "endpoint_text",
        "dependency_manifest",
        "runtime_manifest",
        "audit_dependency_manifest",
    ),
    "value_gap": (
        "transported_gaps_mat",
        "transported_gaps_text",
    ),
    "boundary_derivative_gap": (
        "transported_gaps_mat",
        "transported_gaps_text",
    ),
    "value_segment": (
        "segment_mat",
        "segment_text",
        "replay_input",
        "runtime_manifest",
        "audit_dependency_manifest",
        "raw_mat_audit",
        "raw_mat_auditor_stdout",
        "raw_mat_auditor_stderr",
        "raw_mat_auditor_source",
    ),
    "boundary_derivative_segment": (
        "segment_mat",
        "segment_text",
        "producer_residual_audit",
    ),
}
# Each launcher trust anchor is installed only after its final frozen source
# and moved-tree smoke test agree byte for byte.  A missing anchor makes the
# corresponding production receipt fail closed.
VALUE_LAUNCHER_SHA256: str | None = (
    "6456fbbea069b25915106fba57e8605a2e05c86e9d066e4b2f8b8288a0cc93a5"
)
BOUNDARY_DERIVATIVE_LAUNCHER_SHA256: str | None = (
    "340d44e7ec14876b1d8031a83eb7a69ee582c0bbd419ca6171e7c3b2b36c0789"
)
# The raw auditor pin is part of the same final value-launcher authority.
RAW_VALUE_AUDITOR_SHA256: str | None = (
    "0051a18fa52272c88f4a458622795d9271c6f85797772b3576ac893934fea648"
)
RAW_VALUE_AUDIT_SCHEMA = "relative-boundary-value-raw-mat-audit-v2"
VEIGS_SHA256 = (
    "ba2d5431e840c8e7ca21b6c3105bf3b52365cf08d63e97d65365ff47aa90ab7e"
)
PREFIX5_SHA256 = (
    "663e1b7fabc6bce97eb4ef3f7b2f56f7e46dace7018e149aee9ca37c19ef631a"
)
ENDPOINT_WORKER_SHA256 = (
    "03c70e2f951464266943fb50d313f72610ab35219fa7b96e70813dd56802cc58"
)
PREFIX5_DETAILS_SCHEMA = "hardened-cr-cg-prefix5-details-v4"
PREFIX5_WARNING_AUDIT_SCHEMA = "hardened-prefix5-warning-audit-v1"
ENDPOINT_WARNING_AUDIT_SCHEMA = "triangle-type-y-endpoint-warning-audit-v1"
FIXED_MESH_SHA256 = (
    "bc495c1caa756ec525d2bde456ee647f0b85bae9ad9ff9c2746cc9b875de6fe9"
)
INTLAB_ROOT = (
    "/home/rendo/jobs/triangle-relative-reeb-interval-20260730/"
    "hpc/intlab_v12_frozen_v3"
)
RUNTIME_MANIFEST_SHA256 = (
    "3ca83d02deb8af5c5c9b31569180441494f5660916b1a21e7067da8965396b31"
)
SCIENTIFIC_SOURCE_MANIFEST_SHA256 = (
    "21d16c3513f4cc4032d3611211de2123f1271aba732bc72f8833f7d3792e1183"
)
V11_SOURCE_MANIFEST_SHA256 = (
    "554c65aae298bef0c3e0a4939cb9932ab246151f6ee614d8f01dffee1ec2cf03"
)
PRODUCER_SOURCE_MANIFEST_SHA256 = (
    "999c8545c851b49f40d816bfb0cfe342b7700034246e67db2a21866d85c625ee"
)
AUDIT_WRAPPER_MANIFEST_SHA256 = (
    "e19c88a406d1a339e3c33f9d205341537c2f23df3644b4e33e63dbbc1fc648b8"
)
AUDIT_WRAPPER_POSTFLIGHT_SHA256 = (
    "714fd77b6ed257b622c17412bb7a6dd1745e4a2ec349b83a2bbfc9a1a4e13721"
)
AUDIT_WRAPPER_TRANSPORT_SHA256 = (
    "2b6e695ede637558b73acb659d457f1ab148c9a8513da4378560e12935221592"
)
DERIVATIVE_OVERLAY_MANIFEST_SHA256 = (
    "e2eaf6e75bcd3530deadcf0ffd5702e9b94756f527ecf20877ff208d24e8acb3"
)
DERIVATIVE_OVERLAY_WORKER_SHA256 = (
    "cc1574c3b5869942a14dcf2a7de920ae814d40c2df2621b0faec5200156b8184"
)
DERIVATIVE_OVERLAY_PATCH_SHA256 = (
    "5d3530ddd5f1697af430380ab4e2f9386005a0d5e5af72cc4c94491ee1045227"
)
DERIVATIVE_OVERLAY_GEOMETRY_SHA256 = (
    "07a4bdc89b5db98508b011dabf31ff0edfe6a802b7c745014f577b43faa3d499"
)
RUNTIME_MANIFEST_ENTRY_COUNT = 3826
SCIENTIFIC_SOURCE_MANIFEST_ENTRY_COUNT = 334
V11_SOURCE_MANIFEST_ENTRY_COUNT = 26
PRODUCER_SOURCE_MANIFEST_ENTRY_COUNT = 4
AUDIT_WRAPPER_MANIFEST_ENTRY_COUNT = 2
DERIVATIVE_OVERLAY_MANIFEST_ENTRY_COUNT = 3
MANIFEST_ROOT_NAMES = {
    "INTLAB": "intlab_v12_frozen_v3",
    "scientific": "simplicity_scientific_frozen_v2",
    "v11": "v11_frozen_value_v4",
    "producer": "relative_value_producer_frozen_v5",
    "audit": "relative_value_audit_wrapper_frozen_v7",
    "derivative-overlay": "relative_boundary_derivative_overlay_frozen_v9",
}
POLYNOMIAL_WORKER_SHA256 = (
    "bd79baad9168252cfca64f042b4591e4cdfecbc35f8dfc2ff01ecfd7e51e6847"
)
GENERALIZED_RESIDUAL_SHA256 = (
    "537286658dd1ce446f8d0b78c838bdc71d5e2923078a2fad061f954f635bbdcc"
)
BERNSTEIN_SHA256 = (
    "e701efd2896dfdbdfa75ac50b31f77ff973a54a3a42099cade774201fc4c9170"
)
POSITIVE_RATIONAL_SHA256 = (
    "b7154d2018e07f722e19cd21df31aae0e153572496992947aff90c6d18a3a799"
)
INTERSECTION_SHA256 = (
    "219e1e9025b2ab6959ca0c28abc1f375bfda9c54830a4be7900e4569081a9f99"
)
_WORD = re.compile(r"^[0-9a-f]{16}$")
_SHA = re.compile(r"^[0-9a-f]{64}$")
_MANIFEST_LINE = re.compile(
    r"([0-9a-f]{64})[ ][ ]([!-~](?:[ -~]*[!-~])?)"
)
WARNING_TOKEN = b"Warning:"
ENDPOINT_DEPENDENCY_NAMES = (
    "setup_hpc_dependencies",
    "setup_intlab",
    "I_intval",
    "I_infsup",
    "I_inf",
    "I_sup",
    "I_mid",
    "I_hull",
    "I_zeros",
    "I_sparse",
    "intval",
    "infsup",
    "affine_map_triangle_mesh",
    "laplace_eig_lagrange_detailed",
    "affine_metric_factors",
    "create_matrix_crouzeix_raviart",
    "find_tri2edge",
    "find_mesh_hmax",
    "calc_eigen_bounds_fixed_mesh_cr_prefix5_hardened",
    "typeY_validate_cr_rank_receipt",
    "veigs",
    "RT_Hdiv_sparse_candidate_dirichlet",
)


class Reject(RuntimeError):
    pass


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
        f"{label}: keys differ; missing={sorted(required_set-keys)}, "
        f"extra={sorted(keys-allowed)}",
    )
    return value


def json_no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    output: dict[str, Any] = {}
    for key, value in pairs:
        require(key not in output, f"duplicate JSON key {key!r}")
        output[key] = value
    return output


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def resolve_recorded_path(path_text: Any, base: Path, label: str) -> Path:
    require(isinstance(path_text, str) and path_text, f"{label}: missing path")
    path = Path(path_text)
    return path.resolve() if path.is_absolute() else (base / path).resolve()


def verify_file(value: Any, base: Path, label: str) -> tuple[Path, str]:
    item = exact_keys(value, {"path", "sha256"}, label=label)
    digest = item["sha256"]
    require(
        isinstance(digest, str) and _SHA.fullmatch(digest) is not None,
        f"{label}: malformed SHA-256",
    )
    path = resolve_recorded_path(item["path"], base, label)
    require(path.is_file(), f"{label}: file is missing: {path}")
    require(sha256(path) == digest, f"{label}: SHA-256 mismatch")
    return path, digest


def require_campaign_member(path: Path, campaign_root: Path, label: str) -> None:
    try:
        path.resolve().relative_to(campaign_root.resolve())
    except ValueError as error:
        raise Reject(f"{label}: path escapes the campaign root") from error


def validate_execution_receipt(
    path: Path,
    digest: str,
    *,
    expected_kind: str,
    label: str,
    expected_artifact_bindings: dict[str, tuple[Path, str]] | None = None,
) -> dict[str, Any]:
    try:
        with path.open("r", encoding="utf-8") as stream:
            root = json.load(stream, object_pairs_hook=json_no_duplicates)
    except (OSError, json.JSONDecodeError) as error:
        raise Reject(f"{label}: unreadable execution receipt: {error}") from error
    root = exact_keys(
        root,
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
        label=label,
    )
    require(
        root["schema"] == EXECUTION_RECEIPT_SCHEMA,
        f"{label}: execution-receipt schema differs",
    )
    require(root["kind"] == expected_kind, f"{label}: execution kind differs")
    require(
        isinstance(root["identity"], str) and root["identity"],
        f"{label}: execution identity is absent",
    )
    require(
        root["completed"] is True and root["exit_code"] == 0,
        f"{label}: execution did not complete successfully",
    )
    require(
        root["warning_scan_token"] == WARNING_TOKEN.decode("ascii")
        and root["warning_token_count"] == 0
        and root["warning_free"] is True,
        f"{label}: warning-scan claim differs",
    )
    launcher_record = exact_keys(
        root["launcher_file"],
        {"path", "sha256"},
        label=f"{label}.launcher_file",
    )
    require(
        isinstance(launcher_record["path"], str)
        and launcher_record["path"]
        and not Path(launcher_record["path"]).is_absolute(),
        f"{label}.launcher_file: path must be relative",
    )
    launcher_path, launcher_digest = verify_file(
        launcher_record, path.parent, f"{label}.launcher_file"
    )
    require(
        launcher_path.name == "launcher.py"
        and launcher_path.parent.name == "authority",
        f"{label}.launcher_file: expected authority/launcher.py",
    )
    campaign_root = launcher_path.parent.parent.resolve()
    require_campaign_member(path, campaign_root, f"{label}.receipt")
    streams = root["execution_streams"]
    require(
        isinstance(streams, list) and len(streams) == 2,
        f"{label}: stdout and stderr streams are required",
    )
    audits: list[dict[str, Any]] = []
    total_warning_count = 0
    for index, expected_role in enumerate(("stdout", "stderr")):
        item = exact_keys(
            streams[index],
            {"role", "path", "sha256", "byte_count"},
            label=f"{label}.execution_streams[{index}]",
        )
        require(
            item["role"] == expected_role,
            f"{label}: execution stream order/role differs",
        )
        require(
            isinstance(item["path"], str)
            and item["path"]
            and not Path(item["path"]).is_absolute(),
            f"{label}.{expected_role}: path must be relative",
        )
        stream_path, stream_digest = verify_file(
            {"path": item["path"], "sha256": item["sha256"]},
            path.parent,
            f"{label}.{expected_role}",
        )
        require_campaign_member(
            stream_path, campaign_root, f"{label}.{expected_role}"
        )
        byte_count = item["byte_count"]
        require(
            isinstance(byte_count, int)
            and not isinstance(byte_count, bool)
            and byte_count >= 0,
            f"{label}.{expected_role}: invalid byte count",
        )
        payload = stream_path.read_bytes()
        require(
            len(payload) == byte_count,
            f"{label}.{expected_role}: byte count differs",
        )
        if expected_role == "stdout":
            require(payload, f"{label}.stdout: empty stream")
        warning_count = payload.count(WARNING_TOKEN)
        total_warning_count += warning_count
        audits.append(
            {
                "role": expected_role,
                "path": str(stream_path.resolve()),
                "sha256": stream_digest,
                "byte_count": len(payload),
                "warning_token_count": warning_count,
            }
        )
    require(
        total_warning_count == 0,
        f"{label}: stdout/stderr contain a Warning: token",
    )
    expected_roles = EXECUTION_ARTIFACT_ROLES[expected_kind]
    artifacts = root["execution_artifacts"]
    require(
        isinstance(artifacts, list) and len(artifacts) == len(expected_roles),
        f"{label}: execution-artifact inventory differs",
    )
    artifact_audits: list[dict[str, Any]] = []
    artifact_paths: set[Path] = set()
    bindings = expected_artifact_bindings or {}
    require(
        set(bindings) <= set(expected_roles),
        f"{label}: internal artifact-binding role differs",
    )
    for index, expected_role in enumerate(expected_roles):
        item = exact_keys(
            artifacts[index],
            {"role", "path", "sha256", "byte_count"},
            label=f"{label}.execution_artifacts[{index}]",
        )
        require(
            item["role"] == expected_role,
            f"{label}: execution-artifact order/role differs",
        )
        require(
            isinstance(item["path"], str)
            and item["path"]
            and not Path(item["path"]).is_absolute(),
            f"{label}.{expected_role}: path must be relative",
        )
        artifact_path, artifact_digest = verify_file(
            {"path": item["path"], "sha256": item["sha256"]},
            path.parent,
            f"{label}.{expected_role}",
        )
        artifact_path = artifact_path.resolve()
        require_campaign_member(
            artifact_path, campaign_root, f"{label}.{expected_role}"
        )
        byte_count = item["byte_count"]
        allow_empty = expected_role == "raw_mat_auditor_stderr"
        require(
            isinstance(byte_count, int)
            and not isinstance(byte_count, bool)
            and byte_count >= 0
            and (allow_empty or byte_count > 0)
            and artifact_path.stat().st_size == byte_count,
            f"{label}.{expected_role}: artifact is empty or byte count differs",
        )
        require(
            artifact_path not in artifact_paths,
            f"{label}: duplicate execution-artifact path",
        )
        artifact_paths.add(artifact_path)
        if expected_role in bindings:
            bound_path, bound_digest = bindings[expected_role]
            require(
                artifact_path == bound_path.resolve()
                and artifact_digest == bound_digest,
                f"{label}.{expected_role}: exporter artifact binding differs",
            )
        artifact_audits.append(
            {
                "role": expected_role,
                "path": str(artifact_path),
                "sha256": artifact_digest,
                "byte_count": byte_count,
            }
        )
    return {
        "kind": expected_kind,
        "identity": root["identity"],
        "receipt_path": str(path.resolve()),
        "receipt_sha256": digest,
        "launcher_file": {
            "path": str(launcher_path.resolve()),
            "sha256": launcher_digest,
        },
        "execution_streams": audits,
        "execution_artifacts": artifact_audits,
        "warning_scan_token": WARNING_TOKEN.decode("ascii"),
        "warning_token_count": total_warning_count,
        "warning_free": True,
    }


def validate_raw_value_mat_audit(
    execution_audit: dict[str, Any],
    root: dict[str, Any],
    verified: dict[str, str],
) -> dict[str, Any]:
    """Bind the independent raw-MAT replay to the value segment receipt."""

    artifacts = {
        item["role"]: item for item in execution_audit["execution_artifacts"]
    }
    required_roles = {
        "raw_mat_audit",
        "raw_mat_auditor_stdout",
        "raw_mat_auditor_stderr",
        "raw_mat_auditor_source",
    }
    require(
        required_roles <= set(artifacts),
        "value raw-MAT audit artifacts are incomplete",
    )
    source = artifacts["raw_mat_auditor_source"]
    require(
        Path(source["path"]).name == "verify_relative_value_raw_mat.py"
        and isinstance(RAW_VALUE_AUDITOR_SHA256, str)
        and _SHA.fullmatch(RAW_VALUE_AUDITOR_SHA256) is not None
        and source["sha256"] == RAW_VALUE_AUDITOR_SHA256,
        "raw value auditor source pin is absent or differs",
    )
    audit_path = Path(artifacts["raw_mat_audit"]["path"])
    stdout_path = Path(artifacts["raw_mat_auditor_stdout"]["path"])
    stderr_path = Path(artifacts["raw_mat_auditor_stderr"]["path"])
    audit_bytes = audit_path.read_bytes()
    require(
        stdout_path.read_bytes() == audit_bytes,
        "raw value auditor stdout differs from its JSON result",
    )
    require(
        stderr_path.read_bytes() == b"",
        "raw value auditor stderr is nonempty",
    )
    require(
        WARNING_TOKEN not in audit_bytes and b"REJECT:" not in audit_bytes,
        "raw value audit contains a warning or rejection token",
    )
    try:
        payload = json.loads(
            audit_bytes.decode("utf-8"),
            object_pairs_hook=json_no_duplicates,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise Reject(f"raw value audit is not strict JSON: {error}") from error
    payload = exact_keys(
        payload,
        {
            "schema",
            "completed",
            "passed",
            "accepted",
            "segment_value_inequality_accepted",
            "value_class",
            "object",
            "piece",
            "number_of_pieces",
            "mat_formats",
            "sha256",
            "auditor_source_role",
            "auditor_source_sha256",
            "cr_lambda_1_through_5",
            "q_sigma_range",
            "residual_ratio_range",
            "transport_ratio_range",
            "final_value_interval",
            "s_upper",
            "d_upper",
            "residual_reconstruction_authority",
            "scope",
            "limitation",
        },
        label="raw_value_mat_audit",
    )
    require(
        payload["schema"] == RAW_VALUE_AUDIT_SCHEMA
        and payload["completed"] is True
        and payload["passed"] is True
        and payload["accepted"] is True
        and payload["segment_value_inequality_accepted"] is True,
        "raw value audit did not pass",
    )
    require(
        payload["auditor_source_role"] == "raw_mat_auditor_source"
        and payload["auditor_source_sha256"] == source["sha256"],
        "raw value audit auditor-source binding differs",
    )
    geometry = root["geometry"]
    require(
        payload["object"] == geometry["object"]
        and payload["piece"] == geometry["piece"]
        and payload["number_of_pieces"] == geometry["number_of_pieces"],
        "raw value audit geometry differs",
    )
    require(
        payload["value_class"] == root["producer_value"]["value_class"],
        "raw value audit classification differs",
    )
    hashes = exact_keys(
        payload["sha256"],
        {"segment", "endpoint0", "endpoint1"},
        label="raw_value_mat_audit.sha256",
    )
    require(
        hashes
        == {
            "segment": verified["segment_mat"],
            "endpoint0": verified["endpoint0_mat_file"],
            "endpoint1": verified["endpoint1_mat_file"],
        },
        "raw value audit input hashes differ",
    )
    formats = exact_keys(
        payload["mat_formats"],
        {"segment", "endpoint0", "endpoint1"},
        label="raw_value_mat_audit.mat_formats",
    )
    require(
        all(isinstance(value, str) and value for value in formats.values()),
        "raw value audit MAT formats are absent",
    )
    for field in ("scope", "limitation"):
        require(
            isinstance(payload[field], str) and payload[field],
            f"raw_value_mat_audit.{field} is absent",
        )
    return {
        "schema": payload["schema"],
        "completed": True,
        "passed": True,
        "input_sha256": hashes,
        "auditor_source_sha256": source["sha256"],
        "audit_file_sha256": artifacts["raw_mat_audit"]["sha256"],
        "stdout_sha256": artifacts["raw_mat_auditor_stdout"]["sha256"],
        "stderr_sha256": artifacts["raw_mat_auditor_stderr"]["sha256"],
    }


def validate_polynomial_identity(
    root: dict[str, Any],
    path: Path,
    digest: str,
) -> dict[str, Any]:
    require(
        digest == POLYNOMIAL_IDENTITY_SHA256,
        "affine/Piola polynomial-identity pin differs",
    )
    try:
        with path.open("r", encoding="utf-8") as stream:
            source = json.load(stream, object_pairs_hook=json_no_duplicates)
    except (OSError, json.JSONDecodeError) as error:
        raise Reject(f"polynomial identity is unreadable: {error}") from error
    source = exact_keys(
        source,
        {
            "schema",
            "sample_nodes_exact",
            "sample_labels",
            "polynomial_degrees",
            "vandermonde_inverse_exact",
            "affine_piola_identity",
            "affine_piola_degree_derivation",
            "polynomial_worker_source_sha256",
            "bernstein_source_sha256",
            "bernstein_outward_rounding_required",
        },
        label="polynomial identity source",
    )
    receipt = exact_keys(
        root,
        {
            "schema",
            "sample_nodes_exact",
            "sample_labels",
            "polynomial_degrees",
            "vandermonde_inverse_exact",
            "affine_piola_degree_identity_sha256",
            "polynomial_worker_source_sha256",
            "bernstein_source_sha256",
            "bernstein_outward_rounding_certified",
        },
        label="polynomial_identity",
    )
    expected_nodes = [str(value) for value in kernel.SAMPLE_NODES]
    expected_degrees = list(kernel.POLYNOMIAL_DEGREES)
    expected_inverse = [
        list(row) for row in kernel._VANDERMONDE_INVERSE_TEXT
    ]
    require(
        source["schema"] == receipt["schema"] == POLYNOMIAL_IDENTITY_SCHEMA,
        "polynomial-identity schema differs",
    )
    require(
        source["sample_nodes_exact"]
        == receipt["sample_nodes_exact"]
        == expected_nodes
        and source["sample_labels"]
        == receipt["sample_labels"]
        == list(kernel.SAMPLE_LABELS)
        and source["polynomial_degrees"]
        == receipt["polynomial_degrees"]
        == expected_degrees
        and source["vandermonde_inverse_exact"]
        == receipt["vandermonde_inverse_exact"]
        == expected_inverse,
        "seven-node polynomial identity differs",
    )
    inverse = [
        [Fraction(entry) for entry in row]
        for row in expected_inverse
    ]
    vandermonde = [
        [node**power for power in range(7)]
        for node in kernel.SAMPLE_NODES
    ]
    for left, right, label in (
        (inverse, vandermonde, "V^{-1}V"),
        (vandermonde, inverse, "VV^{-1}"),
    ):
        product_matrix = [
            [
                sum(
                    left[row][middle] * right[middle][column]
                    for middle in range(7)
                )
                for column in range(7)
            ]
            for row in range(7)
        ]
        require(
            product_matrix
            == [
                [Fraction(row == column) for column in range(7)]
                for row in range(7)
            ],
            f"exact inverse Vandermonde identity {label} fails",
        )
    expected_quantities = list(kernel.SAMPLE_LABELS)
    derivation = source["affine_piola_degree_derivation"]
    require(
        isinstance(derivation, list)
        and [item.get("quantity") for item in derivation]
        == expected_quantities
        and [item.get("degree") for item in derivation]
        == expected_degrees
        and all(
            isinstance(item, dict)
            and set(item) == {"quantity", "degree", "scaled_form"}
            and isinstance(item["scaled_form"], str)
            and item["scaled_form"]
            for item in derivation
        ),
        "affine/Piola degree derivation differs",
    )
    require(
        source["affine_piola_identity"]
        == {
            "affine_fields": ["point", "u", "q", "sigma", "r"],
            "determinant": "g(theta)",
            "map": "B(theta)=[[1,c(theta)],[0,g(theta)]]",
            "parameter": "theta",
            "piola_transform": "contravariant",
        },
        "affine/Piola map identity differs",
    )
    require(
        receipt["affine_piola_degree_identity_sha256"]
        == POLYNOMIAL_IDENTITY_SHA256
        and source["polynomial_worker_source_sha256"]
        == receipt["polynomial_worker_source_sha256"]
        == POLYNOMIAL_WORKER_SHA256
        and source["bernstein_source_sha256"]
        == receipt["bernstein_source_sha256"]
        == BERNSTEIN_SHA256
        and source["bernstein_outward_rounding_required"] is True
        and receipt["bernstein_outward_rounding_certified"] is True,
        "polynomial source pins or Bernstein rounding flag differ",
    )
    return {
        "schema": POLYNOMIAL_IDENTITY_SCHEMA,
        "identity_source_path": str(path.resolve()),
        "identity_source_sha256": digest,
        "sample_nodes_exact": expected_nodes,
        "polynomial_degrees": expected_degrees,
        "vandermonde_inverse_exact": expected_inverse,
        "polynomial_worker_source_sha256": POLYNOMIAL_WORKER_SHA256,
        "bernstein_source_sha256": BERNSTEIN_SHA256,
        "bernstein_outward_rounding_certified": True,
        "exact_inverse_vandermonde_verified": True,
        "affine_piola_degree_derivation_verified": True,
    }


@dataclass(frozen=True)
class ManifestEntry:
    role: str
    root_name: str
    suffix: str
    recorded_path: str
    current_path: Path
    digest: str


def manifest_suffix(recorded: str, root_name: str, label: str) -> str:
    require(isinstance(recorded, str) and recorded, f"{label}: empty path")
    normalized = recorded.replace("\\", "/")
    parts = normalized.split("/")
    positions = [
        index for index, part in enumerate(parts) if part == root_name
    ]
    require(
        len(positions) == 1,
        f"{label}: expected exactly one {root_name!r} path component",
    )
    suffix_parts = parts[positions[0] + 1 :]
    require(
        suffix_parts
        and all(part not in ("", ".", "..") for part in suffix_parts),
        f"{label}: unsafe or empty manifest suffix",
    )
    return "/".join(suffix_parts)


def portable_manifest_root(path: Path, root_name: str) -> Path:
    base = path.parent.parent if path.parent.name == "manifests" else path.parent
    return (base / root_name).resolve()


def verify_sha_manifest(
    path: Path, *, expected_count: int, label: str, role: str
) -> dict[tuple[str, str], ManifestEntry]:
    """Return a verified semantic ``(role, suffix)`` manifest."""

    previous = ""
    root_name = MANIFEST_ROOT_NAMES[role]
    current_root = portable_manifest_root(path, root_name)
    entries: dict[tuple[str, str], ManifestEntry] = {}
    for line_number, line in enumerate(
        path.read_text(encoding="utf-8").splitlines(), 1
    ):
        require(line != "", f"{label}:{line_number}: blank line")
        match = _MANIFEST_LINE.fullmatch(line)
        require(match is not None, f"{label}:{line_number}: malformed line")
        digest, text = match.groups()
        require(text > previous, f"{label}: paths are not strictly sorted")
        previous = text
        suffix = manifest_suffix(
            text, root_name, f"{label}:{line_number}"
        )
        portable_target = (current_root / Path(suffix)).resolve()
        recorded_target = Path(text)
        if not recorded_target.is_absolute():
            recorded_target = (path.parent / recorded_target).resolve()
        else:
            recorded_target = recorded_target.resolve()
        if role in {"v11", "producer", "audit", "derivative-overlay"}:
            require(
                portable_target.is_file(),
                f"{label}: moved authority file is missing: "
                f"{portable_target}",
            )
            target = portable_target
        else:
            target = (
                portable_target
                if portable_target.is_file()
                else recorded_target
            )
        key = (role, suffix)
        require(
            key not in entries,
            f"{label}: duplicate semantic path: {role}/{suffix}",
        )
        require(target.is_file(), f"{label}: listed file is missing: {target}")
        require(sha256(target) == digest, f"{label}: listed digest differs")
        entries[key] = ManifestEntry(
            role=role,
            root_name=root_name,
            suffix=suffix,
            recorded_path=text,
            current_path=target,
            digest=digest,
        )
    require(
        len(entries) == expected_count,
        f"{label}: expected exactly {expected_count} files, "
        f"found {len(entries)}",
    )
    return entries


def merge_manifest_entries(
    manifests: Sequence[
        tuple[str, dict[tuple[str, str], ManifestEntry]]
    ],
) -> dict[tuple[str, str], ManifestEntry]:
    union: dict[tuple[str, str], ManifestEntry] = {}
    for label, entries in manifests:
        for key, entry in entries.items():
            require(
                key not in union,
                f"duplicate semantic manifest entry {key}: {label}",
            )
            union[key] = entry
    return union


def require_named_manifest_entries(
    entries: dict[tuple[str, str], ManifestEntry],
    expected: dict[str, str],
    label: str,
) -> None:
    by_name = {
        Path(entry.suffix).name: entry.digest for entry in entries.values()
    }
    require(
        len(by_name) == len(entries),
        f"{label}: duplicate basenames",
    )
    require(
        by_name == expected,
        f"{label}: filenames or digests differ from the frozen contract",
    )


def semantic_manifest_binding(
    *,
    recorded_path: str,
    name: str,
    digest: str,
    manifests: dict[tuple[str, str], ManifestEntry],
    label: str,
) -> ManifestEntry:
    require(
        isinstance(name, str) and name,
        f"{label}: source name is absent",
    )
    require(
        isinstance(digest, str) and _SHA.fullmatch(digest) is not None,
        f"{label}: source digest is malformed",
    )
    matches: list[ManifestEntry] = []
    for role, root_name in MANIFEST_ROOT_NAMES.items():
        try:
            suffix = manifest_suffix(recorded_path, root_name, label)
        except Reject:
            continue
        entry = manifests.get((role, suffix))
        if (
            entry is not None
            and entry.digest == digest
            and Path(suffix).name == f"{name}.m"
        ):
            matches.append(entry)
    require(
        len(matches) == 1,
        f"{label}: recorded path/name/digest has "
        f"{len(matches)} semantic manifest bindings",
    )
    return matches[0]


def verify_endpoint_dependency_manifest(
    path: Path,
    *,
    matlab_version: str,
    computer: str,
    label: str,
) -> list[tuple[str, str, str]]:
    """Verify the fixed key-value format emitted by the endpoint worker."""

    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as error:
        raise Reject(f"{label}: cannot read dependency manifest: {error}") from error
    expected_line_count = 3 + 3 * len(ENDPOINT_DEPENDENCY_NAMES)
    require(
        len(lines) == expected_line_count,
        f"{label}: expected {expected_line_count} nonempty lines, "
        f"found {len(lines)}",
    )
    require(
        lines[0]
        == "schema=triangle-type-y-endpoint-dependency-manifest-v2",
        f"{label}: wrong schema",
    )
    require(
        lines[1] == f"matlab_version={matlab_version}",
        f"{label}: MATLAB version differs",
    )
    require(
        lines[2] == f"computer={computer}",
        f"{label}: computer identifier differs",
    )
    entries: list[tuple[str, str, str]] = []
    seen_paths: set[str] = set()
    for index, expected_name in enumerate(ENDPOINT_DEPENDENCY_NAMES):
        offset = 3 + 3 * index
        require(
            lines[offset] == f"function={expected_name}",
            f"{label}: dependency {index+1} name or order differs",
        )
        require(
            lines[offset + 1].startswith("path=")
            and len(lines[offset + 1]) > 5,
            f"{label}: dependency {expected_name} has no path",
        )
        recorded_path = lines[offset + 1][5:]
        require(
            Path(recorded_path).is_absolute(),
            f"{label}: dependency {expected_name} path is not absolute",
        )
        require(
            recorded_path not in seen_paths,
            f"{label}: duplicate recorded dependency path",
        )
        digest_line = lines[offset + 2]
        require(
            digest_line.startswith("sha256="),
            f"{label}: dependency {expected_name} has no digest",
        )
        digest = digest_line[7:]
        require(
            _SHA.fullmatch(digest) is not None,
            f"{label}: dependency {expected_name} digest is malformed",
        )
        seen_paths.add(recorded_path)
        entries.append((recorded_path, digest, expected_name))
    return entries


def fraction(text: Any, label: str) -> Fraction:
    require(isinstance(text, str), f"{label}: rational is not text")
    try:
        value = Fraction(text)
    except (ValueError, ZeroDivisionError) as error:
        raise Reject(f"{label}: malformed rational") from error
    require(
        text == (str(value) if value.denominator != 1 else f"{value.numerator}/1"),
        f"{label}: rational is not reduced n/d text",
    )
    return value


def decimal_fraction(text: Any, label: str) -> Fraction:
    require(isinstance(text, str) and text, f"{label}: decimal is not text")
    try:
        binary = float(text)
        exact = Fraction(text)
    except (ValueError, OverflowError, ZeroDivisionError) as error:
        raise Reject(f"{label}: malformed decimal") from error
    require(math.isfinite(binary), f"{label}: nonfinite decimal")
    require(format(binary, ".17g") == text, f"{label}: not canonical %.17g")
    return exact


def word_fraction(word: Any, label: str) -> Fraction:
    require(
        isinstance(word, str) and _WORD.fullmatch(word) is not None,
        f"{label}: expected one 16-digit MATLAB num2hex word",
    )
    value = struct.unpack(">d", bytes.fromhex(word))[0]
    require(math.isfinite(value), f"{label}: nonfinite binary64")
    require(value != 0.0 or word == "0000000000000000", f"{label}: negative zero")
    return Fraction.from_float(value)


def fraction_hex(value: Fraction, *, upper: bool) -> str:
    return kernel._fraction_outward_hex(value, upper=upper)


@dataclass(frozen=True)
class FlatArray:
    shape: tuple[int, ...]
    values: tuple[Fraction, ...]


@dataclass(frozen=True)
class FlatBounds:
    shape: tuple[int, ...]
    lower: tuple[Fraction, ...]
    upper: tuple[Fraction, ...]


@dataclass(frozen=True)
class FlatIntegers:
    shape: tuple[int, ...]
    values: tuple[int, ...]


@dataclass(frozen=True)
class FlatBooleans:
    shape: tuple[int, ...]
    values: tuple[bool, ...]


def parse_shape(value: Any, label: str) -> tuple[int, ...]:
    if isinstance(value, int) and not isinstance(value, bool):
        value = [value]
    require(isinstance(value, list) and value, f"{label}: invalid shape")
    shape: list[int] = []
    for item in value:
        require(
            isinstance(item, int) and not isinstance(item, bool) and item >= 1,
            f"{label}: invalid dimension",
        )
        shape.append(item)
    return tuple(shape)


def product(values: Sequence[int]) -> int:
    output = 1
    for value in values:
        output *= value
    return output


def parse_hex_array(value: Any, label: str) -> FlatArray:
    item = exact_keys(value, {"shape", "order", "hex"}, label=label)
    shape = parse_shape(item["shape"], f"{label}.shape")
    require(item["order"] == "F", f"{label}: only Fortran order is accepted")
    words = item["hex"]
    require(
        isinstance(words, list) and len(words) == product(shape),
        f"{label}: wrong number of words",
    )
    return FlatArray(
        shape,
        tuple(word_fraction(word, f"{label}[{index}]") for index, word in enumerate(words)),
    )


def parse_hex_bounds(value: Any, label: str) -> FlatBounds:
    item = exact_keys(
        value, {"shape", "order", "lower_hex", "upper_hex"}, label=label
    )
    shape = parse_shape(item["shape"], f"{label}.shape")
    require(item["order"] == "F", f"{label}: only Fortran order is accepted")
    lower_words, upper_words = item["lower_hex"], item["upper_hex"]
    size = product(shape)
    require(
        isinstance(lower_words, list)
        and isinstance(upper_words, list)
        and len(lower_words) == size
        and len(upper_words) == size,
        f"{label}: wrong number of bound words",
    )
    lower = tuple(
        word_fraction(word, f"{label}.lower[{index}]")
        for index, word in enumerate(lower_words)
    )
    upper = tuple(
        word_fraction(word, f"{label}.upper[{index}]")
        for index, word in enumerate(upper_words)
    )
    require(all(lo <= hi for lo, hi in zip(lower, upper)), f"{label}: empty box")
    return FlatBounds(shape, lower, upper)


def parse_integer_array(value: Any, label: str) -> FlatIntegers:
    item = exact_keys(value, {"shape", "order", "values"}, label=label)
    shape = parse_shape(item["shape"], f"{label}.shape")
    require(item["order"] == "F", f"{label}: only Fortran order is accepted")
    values = item["values"]
    require(
        isinstance(values, list) and len(values) == product(shape),
        f"{label}: wrong integer count",
    )
    require(
        all(isinstance(entry, int) and not isinstance(entry, bool) for entry in values),
        f"{label}: a value is not a JSON integer",
    )
    return FlatIntegers(shape, tuple(values))


def parse_boolean_array(value: Any, label: str) -> FlatBooleans:
    item = exact_keys(value, {"shape", "order", "values"}, label=label)
    shape = parse_shape(item["shape"], f"{label}.shape")
    require(item["order"] == "F", f"{label}: only Fortran order is accepted")
    values = item["values"]
    require(
        isinstance(values, list)
        and len(values) == product(shape)
        and all(isinstance(entry, bool) for entry in values),
        f"{label}: a value is not a JSON boolean",
    )
    return FlatBooleans(shape, tuple(values))


def strict_integer(value: Any, label: str, *, minimum: int = 0) -> int:
    require(
        isinstance(value, int) and not isinstance(value, bool) and value >= minimum,
        f"{label}: expected an integer >= {minimum}",
    )
    return value


def matrix_entry(flat: Sequence[Fraction], shape: tuple[int, ...], row: int, col: int) -> Fraction:
    require(len(shape) == 2, "matrix_entry requires a matrix")
    rows, columns = shape
    require(0 <= row < rows and 0 <= col < columns, "matrix index out of range")
    return flat[row + rows * col]


def require_endpoint_transport_and_point_enclosures(
    *,
    producer_lower: Fraction,
    replayed_lower: Fraction,
    replayed_upper: Fraction,
    producer_upper: Fraction,
    endpoint_lower: Fraction,
    point_lower: Fraction,
    point_upper: Fraction,
    endpoint_upper: Fraction,
) -> None:
    require(
        producer_lower <= replayed_lower <= replayed_upper <= producer_upper,
        "producer endpoint transport does not contain independent replay",
    )
    require(
        endpoint_lower <= point_lower <= point_upper <= endpoint_upper,
        "transported endpoint record does not contain the independent "
        "point enclosure",
    )


def bounds_vector_json(bounds: FlatBounds) -> dict[str, list[str]]:
    require(product(bounds.shape) == len(bounds.lower), "vector size mismatch")
    return {
        "lo": [fraction_hex(value, upper=False) for value in bounds.lower],
        "hi": [fraction_hex(value, upper=True) for value in bounds.upper],
    }


def bounds_matrix_json(bounds: FlatBounds, rows: int, columns: int) -> dict[str, list[list[str]]]:
    require(bounds.shape == (rows, columns), "matrix shape mismatch")
    return {
        "lo": [
            [
                fraction_hex(matrix_entry(bounds.lower, bounds.shape, row, col), upper=False)
                for col in range(columns)
            ]
            for row in range(rows)
        ],
        "hi": [
            [
                fraction_hex(matrix_entry(bounds.upper, bounds.shape, row, col), upper=True)
                for col in range(columns)
            ]
            for row in range(rows)
        ],
    }


def interval_json(lower: Fraction, upper: Fraction) -> dict[str, str]:
    require(lower <= upper, "cannot encode an empty interval")
    return {
        "lo": fraction_hex(lower, upper=False),
        "hi": fraction_hex(upper, upper=True),
    }


def fraction_vector_json(values: Sequence[Fraction]) -> dict[str, list[str]]:
    return {
        "lo": [fraction_hex(value, upper=False) for value in values],
        "hi": [fraction_hex(value, upper=True) for value in values],
    }


@dataclass(frozen=True)
class PrefixReplay:
    continuum_lower: tuple[Fraction, ...]
    continuum_upper: tuple[Fraction, ...]


def validate_prefix_warning_audit(value: Any, label: str) -> None:
    audit = exact_keys(
        value,
        {
            "schema",
            "all_warnings_enabled",
            "cr_assembly_message",
            "cr_assembly_id",
            "eigs_preflight_message",
            "eigs_preflight_id",
            "verified_eigensolver_message",
            "verified_eigensolver_id",
            "post_eigensolve_message",
            "post_eigensolve_id",
        },
        label=label,
    )
    require(
        audit["schema"] == PREFIX5_WARNING_AUDIT_SCHEMA,
        f"{label}: wrong schema",
    )
    require(
        audit["all_warnings_enabled"] is True,
        f"{label}: not all warnings were enabled",
    )
    for field in (
        "cr_assembly_message",
        "cr_assembly_id",
        "eigs_preflight_message",
        "eigs_preflight_id",
        "verified_eigensolver_message",
        "verified_eigensolver_id",
        "post_eigensolve_message",
        "post_eigensolve_id",
    ):
        require(
            isinstance(audit[field], str) and audit[field] == "",
            f"{label}.{field}: a warning was recorded",
        )


def validate_endpoint_warning_audit(
    value: Any,
    prefix_warning_audit: Any,
    label: str,
) -> None:
    audit = exact_keys(
        value,
        {
            "schema",
            "all_warnings_enabled",
            "pre_prefix_message",
            "pre_prefix_id",
            "prefix_message",
            "prefix_id",
            "prefix_audit",
            "post_prefix_message",
            "post_prefix_id",
        },
        label=label,
    )
    require(
        audit["schema"] == ENDPOINT_WARNING_AUDIT_SCHEMA,
        f"{label}: wrong schema",
    )
    require(
        audit["all_warnings_enabled"] is True,
        f"{label}: not all warnings were enabled",
    )
    for field in (
        "pre_prefix_message",
        "pre_prefix_id",
        "prefix_message",
        "prefix_id",
        "post_prefix_message",
        "post_prefix_id",
    ):
        require(
            isinstance(audit[field], str) and audit[field] == "",
            f"{label}.{field}: a warning was recorded",
        )
    validate_prefix_warning_audit(
        audit["prefix_audit"], f"{label}.prefix_audit"
    )
    require(
        audit["prefix_audit"] == prefix_warning_audit,
        f"{label}: nested prefix warning audit differs",
    )


def validate_mapped_mesh_audit(value: Any, label: str) -> None:
    audit = exact_keys(
        value,
        {
            "all_element_edges_present",
            "all_boundary_edges_present",
            "reference_connectivity_certified",
            "positive_map_determinant_lower",
            "orientation",
            "minimum_abs_twice_area_lower",
            "element_count",
            "edge_count",
            "boundary_edge_count",
        },
        label=label,
    )
    require(audit["all_element_edges_present"] is True, f"{label}: edge audit failed")
    require(
        audit["all_boundary_edges_present"] is True,
        f"{label}: boundary-edge audit failed",
    )
    require(
        audit["reference_connectivity_certified"] is True,
        f"{label}: reference connectivity was not certified",
    )
    require(
        word_fraction(
            audit["positive_map_determinant_lower"],
            f"{label}.map_determinant",
        )
        > 0,
        f"{label}: affine map determinant is not positive",
    )
    require(audit["orientation"] in ("positive", "negative"), f"{label}: orientation")
    require(
        word_fraction(audit["minimum_abs_twice_area_lower"], f"{label}.area") > 0,
        f"{label}: nonpositive element area",
    )
    for field in ("element_count", "edge_count", "boundary_edge_count"):
        strict_integer(audit[field], f"{label}.{field}", minimum=1)
    require(
        audit["boundary_edge_count"] <= audit["edge_count"],
        f"{label}: too many boundary edges",
    )


def validate_rank_receipt(value: Any, prefix: Any, label: str) -> PrefixReplay:
    rank_fields = {
        "schema",
        "veigs_index_range",
        "veigs_returned_count",
        "requested_prefix_count",
        "prefix_index_map_certified",
        "warning_free_certified",
        "cr_constant_rational",
        "veigs_source_sha256",
        "prefix5_source_sha256",
    }
    receipt = exact_keys(value, rank_fields, label=label)
    prefix_fields = {
        "schema",
        "canonical_triangle_coordinates_certified",
        "interval_mode_entry_certified",
        "interval_mode_return_certified",
        "warning_to_error_policy_certified",
        "dense_full_eig_fallback_forbidden",
        "symmetric_interval_hull_certified",
        "mapped_area_reference_determinant_certified",
        "cr_interior_dof_count",
        "cg_interior_dof_count",
        "cr_mapped_mesh_audit",
        "cg_mapped_mesh_audit",
        "hmax_interval",
        "raw_all_edge_max_interval",
        "cr_constant_rational",
        "liu_theorem_constant_rational",
        "veigs_index_range",
        "veigs_returned_count",
        "requested_prefix_count",
        "prefix_index_map_certified",
        "warning_free_certified",
        "whole_computation_warning_free",
        "whole_computation_warning_message",
        "whole_computation_warning_id",
        "warning_audit",
        "veigs_source_path",
        "veigs_source_sha256",
        "prefix5_source_path",
        "prefix5_source_sha256",
        "cr_selected_ordered_rank_labels",
        "cr_raw_returned_discrete_interval",
        "cr_discrete_interval",
        "cr_corrected_interval",
        "projected_dimension",
        "fixed_conforming_basis_used",
        "fixed_conforming_basis_numeric_rank",
        "nested_projected_dimensions",
        "nested_projected_mass_verified_spd",
        "shifted_pencil_verified_spd",
        "shifted_pencil_upper_search_iterations",
        "conforming_minmax_upper_rank_labels",
        "conforming_minmax_upper_interval",
        "continuum_interval",
    }
    details = exact_keys(prefix, prefix_fields, label=f"{label}.prefix5")
    require(
        receipt["schema"] == "triangle-type-y-lambda41-cr-rank-receipt-v1",
        f"{label}: wrong rank-receipt schema",
    )
    require(
        details["schema"] == PREFIX5_DETAILS_SCHEMA,
        f"{label}: wrong prefix schema",
    )
    require(
        details["whole_computation_warning_free"] is True,
        f"{label}: whole-computation warning-free flag is absent",
    )
    for field in (
        "whole_computation_warning_message",
        "whole_computation_warning_id",
    ):
        require(
            isinstance(details[field], str) and details[field] == "",
            f"{label}.prefix5.{field}: a warning was recorded",
        )
    validate_prefix_warning_audit(
        details["warning_audit"], f"{label}.prefix5.warning_audit"
    )
    rank_index_range = parse_integer_array(
        receipt["veigs_index_range"], f"{label}.veigs_index_range"
    )
    detail_index_range = parse_integer_array(
        details["veigs_index_range"], f"{label}.prefix5.veigs_index_range"
    )
    count = strict_integer(
        receipt["veigs_returned_count"], f"{label}.veigs_returned_count", minimum=5
    )
    require(
        rank_index_range.shape == detail_index_range.shape
        and rank_index_range.values == detail_index_range.values
        and rank_index_range.values == tuple(range(1, count + 1)),
        f"{label}: verified eigensolver did not return prefix 1:M",
    )
    require(
        strict_integer(
            receipt["requested_prefix_count"],
            f"{label}.requested_prefix_count",
            minimum=1,
        )
        == 5,
        f"{label}: prefix count differs",
    )
    require(receipt["prefix_index_map_certified"] is True, f"{label}: rank map absent")
    require(receipt["warning_free_certified"] is True, f"{label}: warning-free flag absent")
    require(receipt["cr_constant_rational"] == "19/100", f"{label}: CR constant differs")
    require(receipt["veigs_source_sha256"] == VEIGS_SHA256, f"{label}: veigs pin differs")
    require(
        receipt["prefix5_source_sha256"] == PREFIX5_SHA256,
        f"{label}: prefix5 pin differs",
    )
    require(
        strict_integer(
            details["veigs_returned_count"],
            f"{label}.prefix5.veigs_returned_count",
            minimum=5,
        )
        == count,
        f"{label}: returned count differs",
    )
    require(
        details["requested_prefix_count"] == receipt["requested_prefix_count"]
        and details["prefix_index_map_certified"]
        is receipt["prefix_index_map_certified"]
        and details["warning_free_certified"] is receipt["warning_free_certified"]
        and details["cr_constant_rational"] == receipt["cr_constant_rational"]
        and details["veigs_source_sha256"] == receipt["veigs_source_sha256"]
        and details["prefix5_source_sha256"] == receipt["prefix5_source_sha256"],
        f"{label}: prefix details disagree with the rank receipt",
    )
    for flag in (
        "canonical_triangle_coordinates_certified",
        "interval_mode_entry_certified",
        "interval_mode_return_certified",
        "warning_to_error_policy_certified",
        "dense_full_eig_fallback_forbidden",
        "symmetric_interval_hull_certified",
        "mapped_area_reference_determinant_certified",
        "fixed_conforming_basis_used",
    ):
        require(details[flag] is True, f"{label}.prefix5: {flag} is false")
    require(
        details["liu_theorem_constant_rational"] == "1893/10000",
        f"{label}: Liu constant differs",
    )
    require(
        Fraction(details["cr_constant_rational"])
        > Fraction(details["liu_theorem_constant_rational"]),
        f"{label}: correction constant does not dominate the cited constant",
    )
    for path_field, expected_name in (
        ("veigs_source_path", "veigs.m"),
        ("prefix5_source_path", "calc_eigen_bounds_fixed_mesh_cr_prefix5_hardened.m"),
    ):
        text = details[path_field]
        require(
            isinstance(text, str) and Path(text).name == expected_name,
            f"{label}: malformed {path_field}",
        )

    for field in ("cr_interior_dof_count", "cg_interior_dof_count"):
        strict_integer(details[field], f"{label}.prefix5.{field}", minimum=5)
    validate_mapped_mesh_audit(
        details["cr_mapped_mesh_audit"], f"{label}.prefix5.cr_mesh"
    )
    validate_mapped_mesh_audit(
        details["cg_mapped_mesh_audit"], f"{label}.prefix5.cg_mesh"
    )

    hmax = parse_hex_bounds(details["hmax_interval"], f"{label}.prefix5.hmax")
    raw_edge = parse_hex_bounds(
        details["raw_all_edge_max_interval"], f"{label}.prefix5.raw_edge"
    )
    require(product(hmax.shape) == 1 and product(raw_edge.shape) == 1, "hmax shape")
    require(hmax.lower[0] > 0 and raw_edge.lower[0] > 0, f"{label}: edge scale")
    require(
        raw_edge.upper[0] <= hmax.upper[0],
        f"{label}: hmax does not enclose the raw edge maximum",
    )

    labels = parse_integer_array(
        details["cr_selected_ordered_rank_labels"], f"{label}.prefix5.cr_labels"
    )
    nested = parse_integer_array(
        details["nested_projected_dimensions"], f"{label}.prefix5.nested_dimensions"
    )
    upper_labels = parse_integer_array(
        details["conforming_minmax_upper_rank_labels"],
        f"{label}.prefix5.upper_labels",
    )
    require(
        labels.values == nested.values == upper_labels.values == (1, 2, 3, 4, 5),
        f"{label}: ordered rank labels differ from 1:5",
    )
    require(
        strict_integer(
            details["projected_dimension"],
            f"{label}.prefix5.projected_dimension",
            minimum=1,
        )
        == 5
        and strict_integer(
            details["fixed_conforming_basis_numeric_rank"],
            f"{label}.prefix5.fixed_basis_rank",
            minimum=1,
        )
        == 5,
        f"{label}: conforming basis does not have dimension five",
    )
    mass_spd = parse_boolean_array(
        details["nested_projected_mass_verified_spd"],
        f"{label}.prefix5.mass_spd",
    )
    shift_spd = parse_boolean_array(
        details["shifted_pencil_verified_spd"], f"{label}.prefix5.shift_spd"
    )
    search_iterations = parse_integer_array(
        details["shifted_pencil_upper_search_iterations"],
        f"{label}.prefix5.search_iterations",
    )
    require(
        product(mass_spd.shape)
        == product(shift_spd.shape)
        == product(search_iterations.shape)
        == 5
        and all(mass_spd.values)
        and all(shift_spd.values)
        and all(1 <= entry <= 80 for entry in search_iterations.values),
        f"{label}: a nested shifted-SPD gate failed",
    )

    raw_cr = parse_hex_bounds(
        details["cr_raw_returned_discrete_interval"],
        f"{label}.prefix5.raw_cr",
    )
    selected_cr = parse_hex_bounds(
        details["cr_discrete_interval"], f"{label}.prefix5.selected_cr"
    )
    corrected_cr = parse_hex_bounds(
        details["cr_corrected_interval"], f"{label}.prefix5.corrected_cr"
    )
    conforming_upper = parse_hex_bounds(
        details["conforming_minmax_upper_interval"],
        f"{label}.prefix5.conforming_upper",
    )
    continuum = parse_hex_bounds(
        details["continuum_interval"], f"{label}.prefix5.continuum"
    )
    require(product(raw_cr.shape) == count, f"{label}: raw CR count differs")
    for bounds, name in (
        (selected_cr, "selected CR"),
        (corrected_cr, "corrected CR"),
        (conforming_upper, "conforming upper"),
        (continuum, "continuum"),
    ):
        require(product(bounds.shape) == 5, f"{label}: {name} count differs")
        require(all(entry > 0 for entry in bounds.lower), f"{label}: {name} nonpositive")
    require(
        selected_cr.lower == raw_cr.lower[:5]
        and selected_cr.upper == raw_cr.upper[:5],
        f"{label}: selected CR prefix is not the first five verified values",
    )

    cr_constant = Fraction(19, 100)
    h_lower, h_upper = hmax.lower[0], hmax.upper[0]
    for rank in range(5):
        lambda_lower = selected_cr.lower[rank]
        lambda_upper = selected_cr.upper[rank]
        correction_lower = 1 + lambda_lower * (cr_constant * h_lower) ** 2
        correction_upper = 1 + lambda_upper * (cr_constant * h_upper) ** 2
        formula_lower = lambda_lower / correction_upper
        formula_upper = lambda_upper / correction_lower
        require(
            corrected_cr.lower[rank] <= formula_lower
            and formula_upper <= corrected_cr.upper[rank],
            f"{label}: CR correction formula fails at rank {rank+1}",
        )
        require(
            continuum.lower[rank] == corrected_cr.lower[rank]
            and continuum.upper[rank] == conforming_upper.lower[rank]
            and continuum.lower[rank] < continuum.upper[rank],
            f"{label}: continuum interval assembly fails at rank {rank+1}",
        )
    return PrefixReplay(continuum.lower, continuum.upper)


def validate_files(
    root: dict[str, Any], base: Path
) -> tuple[
    dict[str, str],
    tuple[PrefixReplay, PrefixReplay],
    list[dict[str, Any]],
    dict[str, Any],
]:
    verified: dict[str, str] = {}
    single_files = {
        "segment_mat": "segment_mat_file",
        "segment_text": "segment_text_file",
        "fixed_mesh": "fixed_mesh_file",
        "interval_runtime_manifest": "interval_runtime_manifest_file",
        "scientific_source_manifest": "scientific_source_manifest_file",
        "v11_source_manifest": "v11_source_manifest_file",
        "producer_source_manifest": "producer_source_manifest_file",
        "audit_wrapper_manifest": "audit_wrapper_manifest_file",
        "derivative_overlay_manifest": "derivative_overlay_manifest_file",
        "polynomial_identity": "polynomial_identity_file",
        "gap_execution_receipt": "gap_execution_receipt_file",
        "segment_execution_receipt": "segment_execution_receipt_file",
        "exporter": "exporter_file",
    }
    paths: dict[str, Path] = {}
    for role, field in single_files.items():
        path, digest = verify_file(root[field], base, field)
        paths[role] = path
        verified[role] = digest
    polynomial_audit = validate_polynomial_identity(
        root["polynomial_identity"],
        paths["polynomial_identity"],
        verified["polynomial_identity"],
    )
    execution_audits: list[dict[str, Any]] = []
    require(verified["fixed_mesh"] == FIXED_MESH_SHA256, "fixed mesh pin differs")
    require(
        verified["interval_runtime_manifest"] == RUNTIME_MANIFEST_SHA256,
        "INTLAB runtime manifest pin differs",
    )
    require(
        verified["scientific_source_manifest"]
        == SCIENTIFIC_SOURCE_MANIFEST_SHA256,
        "scientific source manifest pin differs",
    )
    require(
        verified["v11_source_manifest"] == V11_SOURCE_MANIFEST_SHA256,
        "v11 source manifest pin differs",
    )
    require(
        verified["producer_source_manifest"]
        == PRODUCER_SOURCE_MANIFEST_SHA256,
        "producer source manifest pin differs",
    )
    require(
        verified["audit_wrapper_manifest"]
        == AUDIT_WRAPPER_MANIFEST_SHA256,
        "audit-wrapper manifest pin differs",
    )
    require(
        verified["derivative_overlay_manifest"]
        == DERIVATIVE_OVERLAY_MANIFEST_SHA256,
        "derivative-overlay manifest pin differs",
    )
    require(
        verified["exporter"] == EXPORTER_SHA256,
        "authority exporter pin differs",
    )

    endpoints = root["endpoint_receipts"]
    require(isinstance(endpoints, list) and len(endpoints) == 2, "two endpoints required")
    prefix_replays: list[PrefixReplay] = []
    endpoint_dependency_entries: list[tuple[Path, str, str]] = []
    for endpoint_index, endpoint in enumerate(endpoints):
        item = exact_keys(
            endpoint,
            {
                "mat_file",
                "text_file",
                "dependency_manifest_file",
                "execution_receipt_file",
                "schema",
                "endpoint_rational",
                "endpoint_interval",
                "center",
                "metric_factors",
                "center_lower",
                "center_upper",
                "endpoint_lower",
                "endpoint_upper",
                "cr_rank_receipt",
                "prefix5_details",
                "whole_computation_warning_free",
                "whole_computation_warning_message",
                "whole_computation_warning_id",
                "whole_computation_warning_audit",
                "fixed_mesh_sha256",
                "worker_sha256",
                "dependency_manifest_sha256",
            },
            label=f"endpoint[{endpoint_index}]",
        )
        endpoint_artifacts: dict[str, tuple[Path, str]] = {}
        for suffix in (
            "mat_file",
            "text_file",
            "dependency_manifest_file",
            "execution_receipt_file",
        ):
            path, digest = verify_file(
                item[suffix], base, f"endpoint[{endpoint_index}].{suffix}"
            )
            verified[f"endpoint{endpoint_index}_{suffix}"] = digest
            endpoint_artifacts[suffix] = (path, digest)
            if suffix == "dependency_manifest_file":
                require(
                    digest == item["dependency_manifest_sha256"],
                    f"endpoint[{endpoint_index}]: dependency-manifest hash differs",
                )
                endpoint_dependency_entries.extend(
                    verify_endpoint_dependency_manifest(
                        path,
                        matlab_version=root["matlab_version"],
                        computer=root["computer"],
                        label=(
                            f"endpoint[{endpoint_index}].dependency_manifest"
                        ),
                    )
                )
        execution_path, execution_digest = endpoint_artifacts[
            "execution_receipt_file"
        ]
        execution_audits.append(
            validate_execution_receipt(
                execution_path,
                execution_digest,
                expected_kind="endpoint",
                label=f"endpoint[{endpoint_index}].execution_receipt",
                expected_artifact_bindings={
                    "endpoint_mat": endpoint_artifacts["mat_file"],
                    "endpoint_text": endpoint_artifacts["text_file"],
                    "dependency_manifest": endpoint_artifacts[
                        "dependency_manifest_file"
                    ],
                },
            )
        )
        require(
            item["schema"] == "triangle-type-y-lambda41-endpoint-cache-v2",
            f"endpoint[{endpoint_index}]: wrong schema",
        )
        require(item["fixed_mesh_sha256"] == FIXED_MESH_SHA256, "endpoint fixed pin differs")
        require(
            item["worker_sha256"] == ENDPOINT_WORKER_SHA256,
            f"endpoint[{endpoint_index}]: worker pin differs",
        )
        prefix_replay = validate_rank_receipt(
            item["cr_rank_receipt"],
            item["prefix5_details"],
            f"endpoint[{endpoint_index}].rank",
        )
        require(
            item["whole_computation_warning_free"] is True,
            f"endpoint[{endpoint_index}]: warning-free flag is absent",
        )
        for field in (
            "whole_computation_warning_message",
            "whole_computation_warning_id",
        ):
            require(
                isinstance(item[field], str) and item[field] == "",
                f"endpoint[{endpoint_index}].{field}: a warning was recorded",
            )
        validate_endpoint_warning_audit(
            item["whole_computation_warning_audit"],
            item["prefix5_details"]["warning_audit"],
            f"endpoint[{endpoint_index}].whole_computation_warning_audit",
        )
        prefix_replays.append(prefix_replay)
        endpoint_lower = parse_hex_array(
            item["endpoint_lower"], f"endpoint[{endpoint_index}].endpoint_lower"
        )
        endpoint_upper = parse_hex_array(
            item["endpoint_upper"], f"endpoint[{endpoint_index}].endpoint_upper"
        )
        require(
            product(endpoint_lower.shape) >= 5
            and endpoint_lower.shape == endpoint_upper.shape
            and all(
                0 < lo <= hi
                for lo, hi in zip(
                    endpoint_lower.values, endpoint_upper.values, strict=True
                )
            ),
            f"endpoint[{endpoint_index}]: malformed endpoint eigenvalue boxes",
        )

    source_digests: dict[str, str] = {}
    executable_names: set[str] = set()
    executable_digests: dict[str, str] = {}
    manifest_artifacts: list[
        tuple[str, str, str, str, Path, str, str]
    ] = []
    for group_name in ("source_files", "segment_executable_files"):
        group = root[group_name]
        require(isinstance(group, list) and group, f"{group_name}: empty")
        names: set[str] = set()
        for index, raw in enumerate(group):
            item = exact_keys(
                raw,
                {
                    "name",
                    "manifest_role",
                    "manifest_suffix",
                    "recorded_original_path",
                    "resolved_file",
                    "sha256",
                },
                label=f"{group_name}[{index}]",
            )
            name = item["name"]
            require(isinstance(name, str) and name and name not in names, "duplicate source")
            names.add(name)
            path, digest = verify_file(
                item["resolved_file"],
                base,
                f"{group_name}[{index}].resolved_file",
            )
            require(
                digest == item["sha256"],
                f"{group_name}[{index}]: duplicate digest fields differ",
            )
            role = item["manifest_role"]
            suffix = item["manifest_suffix"]
            recorded_original = item["recorded_original_path"]
            require(
                isinstance(role, str)
                and role in MANIFEST_ROOT_NAMES
                and isinstance(suffix, str)
                and suffix
                and isinstance(recorded_original, str)
                and recorded_original,
                f"{group_name}[{index}]: portable source binding is malformed",
            )
            verified[f"{group_name}:{name}"] = digest
            manifest_artifacts.append(
                (
                    role,
                    suffix,
                    name,
                    recorded_original,
                    path.resolve(),
                    digest,
                    f"{group_name}[{index}]",
                )
            )
            if group_name == "source_files":
                source_digests[name] = digest
            else:
                executable_names.add(name)
                executable_digests[name] = digest

    required_source_pins = {
        "veigs": VEIGS_SHA256,
        "calc_eigen_bounds_fixed_mesh_cr_prefix5_hardened": PREFIX5_SHA256,
        "typeY_endpoint_candidate_polynomial_enclosure": POLYNOMIAL_WORKER_SHA256,
        "typeY_generalized_residual_angle_bound": GENERALIZED_RESIDUAL_SHA256,
        "typeY_interval_polynomial_bernstein_range": BERNSTEIN_SHA256,
        "typeY_positive_polynomial_over_affine_upper": POSITIVE_RATIONAL_SHA256,
        "typeY_intersect_endpoint_eigenvalue_bounds": INTERSECTION_SHA256,
    }
    for name, digest in required_source_pins.items():
        require(
            source_digests.get(name) == digest,
            f"source_files: missing or changed pinned source {name}",
        )
    expected_executables = (
        {
            "run_relative_value_segment",
            "relative_value_from_v11_residual",
            "relative_value_exact_geometry",
        }
        if root["kind"] == "value"
        else {
            "hpc_pilot_typeY_lambda41_endpoint_segment_patch",
            "hpc_relative_boundary_v11_segment_patch",
            "typeY_lambda41_rational_rectangle_endpoint",
        }
    )
    require(
        executable_names == expected_executables,
        "segment executable inventory differs",
    )
    if root["kind"] == "boundary_derivative":
        require(
            executable_digests.get(
                "hpc_pilot_typeY_lambda41_endpoint_segment_patch"
            )
            == DERIVATIVE_OVERLAY_WORKER_SHA256,
            "derivative overlay worker pin differs",
        )
        require(
            executable_digests.get(
                "hpc_relative_boundary_v11_segment_patch"
            )
            == DERIVATIVE_OVERLAY_PATCH_SHA256,
            "derivative overlay patch pin differs",
        )
        require(
            executable_digests.get(
                "typeY_lambda41_rational_rectangle_endpoint"
            )
            == DERIVATIVE_OVERLAY_GEOMETRY_SHA256,
            "derivative overlay geometry pin differs",
        )

    runtime_entries = verify_sha_manifest(
        paths["interval_runtime_manifest"],
        expected_count=RUNTIME_MANIFEST_ENTRY_COUNT,
        label="INTLAB manifest",
        role="INTLAB",
    )
    scientific_entries = verify_sha_manifest(
        paths["scientific_source_manifest"],
        expected_count=SCIENTIFIC_SOURCE_MANIFEST_ENTRY_COUNT,
        label="source manifest",
        role="scientific",
    )
    v11_entries = verify_sha_manifest(
        paths["v11_source_manifest"],
        expected_count=V11_SOURCE_MANIFEST_ENTRY_COUNT,
        label="v11 source manifest",
        role="v11",
    )
    producer_entries = verify_sha_manifest(
        paths["producer_source_manifest"],
        expected_count=PRODUCER_SOURCE_MANIFEST_ENTRY_COUNT,
        label="producer source manifest",
        role="producer",
    )
    audit_entries = verify_sha_manifest(
        paths["audit_wrapper_manifest"],
        expected_count=AUDIT_WRAPPER_MANIFEST_ENTRY_COUNT,
        label="audit-wrapper manifest",
        role="audit",
    )
    derivative_overlay_entries = verify_sha_manifest(
        paths["derivative_overlay_manifest"],
        expected_count=DERIVATIVE_OVERLAY_MANIFEST_ENTRY_COUNT,
        label="derivative-overlay manifest",
        role="derivative-overlay",
    )
    require_named_manifest_entries(
        audit_entries,
        {
            "relative_value_postflight_manifest.m": (
                AUDIT_WRAPPER_POSTFLIGHT_SHA256
            ),
            "relative_value_transport_gap_receipt.m": (
                AUDIT_WRAPPER_TRANSPORT_SHA256
            ),
        },
        "audit-wrapper manifest",
    )
    require_named_manifest_entries(
        derivative_overlay_entries,
        {
            "hpc_pilot_typeY_lambda41_endpoint_segment_patch.m": (
                DERIVATIVE_OVERLAY_WORKER_SHA256
            ),
            "hpc_relative_boundary_v11_segment_patch.m": (
                DERIVATIVE_OVERLAY_PATCH_SHA256
            ),
            "typeY_lambda41_rational_rectangle_endpoint.m": (
                DERIVATIVE_OVERLAY_GEOMETRY_SHA256
            ),
        },
        "derivative-overlay manifest",
    )
    manifest_entries = merge_manifest_entries(
        (
            ("INTLAB", runtime_entries),
            ("scientific", scientific_entries),
            ("v11", v11_entries),
            ("producer", producer_entries),
            ("audit", audit_entries),
            ("derivative-overlay", derivative_overlay_entries),
        )
    )
    for (
        artifact_role,
        artifact_suffix,
        artifact_name,
        recorded_original,
        artifact_path,
        artifact_digest,
        label,
    ) in manifest_artifacts:
        entry = semantic_manifest_binding(
            recorded_path=recorded_original,
            name=artifact_name,
            digest=artifact_digest,
            manifests=manifest_entries,
            label=label,
        )
        require(
            entry.role == artifact_role
            and entry.suffix == artifact_suffix
            and entry.current_path == artifact_path
            and entry.digest == artifact_digest,
            f"{label}: portable manifest binding differs",
        )
    for dependency_path, dependency_digest, dependency_name in (
        endpoint_dependency_entries
    ):
        semantic_manifest_binding(
            recorded_path=dependency_path,
            name=dependency_name,
            digest=dependency_digest,
            manifests=manifest_entries,
            label=f"endpoint dependency {dependency_name}",
        )
    require(len(prefix_replays) == 2, "two prefix receipts required")
    gap_execution_audit = validate_execution_receipt(
        paths["gap_execution_receipt"],
        verified["gap_execution_receipt"],
        expected_kind=f"{root['kind']}_gap",
        label="gap_execution_receipt",
    )
    segment_execution_audit = validate_execution_receipt(
        paths["segment_execution_receipt"],
        verified["segment_execution_receipt"],
        expected_kind=f"{root['kind']}_segment",
        label="segment_execution_receipt",
        expected_artifact_bindings={
            "segment_mat": (
                paths["segment_mat"],
                verified["segment_mat"],
            ),
            "segment_text": (
                paths["segment_text"],
                verified["segment_text"],
            ),
        },
    )
    if root["kind"] == "value":
        segment_execution_audit["raw_value_mat_audit"] = (
            validate_raw_value_mat_audit(
                segment_execution_audit,
                root,
                verified,
            )
        )
    execution_audits.extend(
        (gap_execution_audit, segment_execution_audit)
    )
    require(
        [item["kind"] for item in execution_audits]
        == [
            "endpoint",
            "endpoint",
            f"{root['kind']}_gap",
            f"{root['kind']}_segment",
        ],
        "execution-receipt role inventory differs",
    )
    require(
        len(
            {
                item["launcher_file"]["sha256"]
                for item in execution_audits
            }
        )
        == 1,
        "execution receipts were produced by different launchers",
    )
    require(
        len(
            {
                item["launcher_file"]["path"]
                for item in execution_audits
            }
        )
        == 1,
        "execution receipts resolve to different launcher paths",
    )
    launcher_digest = execution_audits[0]["launcher_file"]["sha256"]
    expected_launcher_digest = (
        VALUE_LAUNCHER_SHA256
        if root["kind"] == "value"
        else BOUNDARY_DERIVATIVE_LAUNCHER_SHA256
    )
    require(
        isinstance(expected_launcher_digest, str)
        and _SHA.fullmatch(expected_launcher_digest) is not None
        and launcher_digest == expected_launcher_digest,
        f"{root['kind']}: frozen launcher pin is absent or differs",
    )
    return (
        verified,
        (prefix_replays[0], prefix_replays[1]),
        execution_audits,
        polynomial_audit,
    )


P0 = (Fraction(78536, 100000), Fraction(31506, 100000))
EP = (Fraction(98258, 100000), Fraction(-18584, 100000))
EM = (Fraction(18584, 100000), Fraction(98258, 100000))
RX = Fraction(12, 100)
RY = Fraction(9, 100)
RS = Fraction(85, 1000)


def exact_local(object_name: str, q: Fraction) -> tuple[Fraction, Fraction]:
    if object_name == "bottom":
        return RX * q, -RY
    if object_name == "right":
        return RX, RY * q
    if object_name == "top":
        return -RX * q, RY
    if object_name == "left":
        return -RX, -RY * q
    if object_name == "separator":
        return RX * q, Fraction(0)
    if object_name == "path":
        return Fraction(0), RS * q
    raise Reject(f"unknown object {object_name!r}")


def ccw_local(object_name: str) -> tuple[Fraction, Fraction]:
    return {
        "bottom": (Fraction(1), Fraction(0)),
        "right": (Fraction(0), Fraction(1)),
        "top": (Fraction(-1), Fraction(0)),
        "left": (Fraction(0), Fraction(-1)),
    }[object_name]


def value_local_direction(object_name: str) -> tuple[Fraction, Fraction]:
    return {
        "bottom": (RX, Fraction(0)),
        "right": (Fraction(0), RY),
        "top": (-RX, Fraction(0)),
        "left": (Fraction(0), -RY),
        "separator": (RX, Fraction(0)),
        "path": (Fraction(0), RS),
    }[object_name]


def boundary_parameter_scale(object_name: str) -> Fraction:
    return {
        "bottom": RX,
        "right": RY,
        "top": RX,
        "left": RY,
    }[object_name]


def global_direction(
    local: tuple[Fraction, Fraction],
) -> tuple[Fraction, Fraction]:
    return tuple(
        local[0] * EP[index] + local[1] * EM[index]
        for index in range(2)
    )  # type: ignore[return-value]


def affine_point(local: tuple[Fraction, Fraction]) -> tuple[Fraction, Fraction]:
    return tuple(
        P0[index] + local[0] * EP[index] + local[1] * EM[index]
        for index in range(2)
    )  # type: ignore[return-value]


def build_geometry(
    root: dict[str, Any],
    endpoint_items: list[dict[str, Any]],
    branches: list[dict[str, Any]],
) -> tuple[dict[str, Any], int]:
    raw = root["geometry"]
    kind = root["kind"]
    if kind == "value":
        geometry = exact_keys(
            raw,
            {
                "object",
                "piece",
                "number_of_pieces",
                "q0_rational",
                "q1_rational",
                "endpoint0_rational",
                "endpoint1_rational",
                "direction_rational",
            },
            label="geometry",
        )
        chosen_sign = 1
    else:
        geometry = exact_keys(
            raw,
            {
                "object",
                "piece",
                "number_of_pieces",
                "endpoint0_rational",
                "endpoint1_rational",
                "ccw_direction_rational",
                "chosen_direction_sign",
            },
            label="geometry",
        )
        chosen_sign = geometry["chosen_direction_sign"]
        require(chosen_sign in (-1, 1), "chosen_direction_sign must be +/-1")

    object_name = geometry["object"]
    allowed_objects = (
        {"bottom", "right", "top", "left", "separator", "path"}
        if kind == "value"
        else {"bottom", "right", "top", "left"}
    )
    require(object_name in allowed_objects, "geometry object is not allowed")
    piece, nsub = geometry["piece"], geometry["number_of_pieces"]
    require(
        isinstance(piece, int)
        and not isinstance(piece, bool)
        and isinstance(nsub, int)
        and not isinstance(nsub, bool)
        and 1 <= piece <= nsub,
        "invalid piece index",
    )
    q0 = Fraction(-1) + 2 * Fraction(piece - 1, nsub)
    q1 = Fraction(-1) + 2 * Fraction(piece, nsub)
    if kind == "value":
        require(fraction(geometry["q0_rational"], "q0") == q0, "q0 mismatch")
        require(fraction(geometry["q1_rational"], "q1") == q1, "q1 mismatch")
    local0, local1 = exact_local(object_name, q0), exact_local(object_name, q1)
    global0, global1 = affine_point(local0), affine_point(local1)
    recorded0 = tuple(
        fraction(text, "endpoint0 rational") for text in geometry["endpoint0_rational"]
    )
    recorded1 = tuple(
        fraction(text, "endpoint1 rational") for text in geometry["endpoint1_rational"]
    )
    require(recorded0 == global0 and recorded1 == global1, "global exact endpoint mismatch")
    for endpoint_index, point in enumerate((global0, global1)):
        endpoint_rational = tuple(
            fraction(text, "endpoint receipt rational")
            for text in endpoint_items[endpoint_index]["endpoint_rational"]
        )
        require(endpoint_rational == point, "endpoint receipt exact coordinate mismatch")

    if kind == "value":
        local_direction = value_local_direction(object_name)
        expected_global_direction = tuple(
            local_direction[0] * EP[index] + local_direction[1] * EM[index]
            for index in range(2)
        )
        recorded_direction = tuple(
            fraction(text, "value direction") for text in geometry["direction_rational"]
        )
        require(recorded_direction == expected_global_direction, "value direction mismatch")
    else:
        ccw = ccw_local(object_name)
        expected_ccw = tuple(
            ccw[0] * EP[index] + ccw[1] * EM[index] for index in range(2)
        )
        recorded_ccw = tuple(
            fraction(text, "ccw direction")
            for text in geometry["ccw_direction_rational"]
        )
        require(recorded_ccw == expected_ccw, "counterclockwise direction mismatch")
        # Endpoint order is always counterclockwise.  The numerical worker may
        # use the opposite direction to prove a positive chosen-direction
        # derivative.  The proof kernel needs only its norm, so pass the CCW
        # direction here and apply chosen_sign to the final interval below.
        local_direction = ccw
        expected_global_direction = expected_ccw

    endpoint_bounds = [
        parse_hex_bounds(item["endpoint_interval"], f"endpoint[{index}].interval")
        for index, item in enumerate(endpoint_items)
    ]
    require(all(bounds.shape == (1, 2) for bounds in endpoint_bounds), "endpoint box shape")
    endpoint_vector_json = []
    for index, bounds in enumerate(endpoint_bounds):
        require(
            all(bounds.lower[j] <= (global0, global1)[index][j] <= bounds.upper[j] for j in range(2)),
            "exact endpoint escapes its binary box",
        )
        endpoint_vector_json.append(bounds_vector_json(bounds))

    first_g = parse_hex_bounds(branches[0]["g_sample_bounds"], "branch[0].g")
    require(product(first_g.shape) == 7, "g sample count differs")
    g0 = kernel.Interval(first_g.lower[0], first_g.upper[0])
    require(g0.lo > 0, "first g sample is nonpositive")
    t_reference = kernel.Interval.point(global0[1]) / g0
    direction_bounds = fraction_vector_json(expected_global_direction)
    return (
        {
            "origin_exact": [str(value) for value in P0],
            "basis_xi_exact": [str(value) for value in EP],
            "basis_eta_exact": [str(value) for value in EM],
            "endpoint0_local_exact": [
                str(value) for value in local0
            ],
            "endpoint1_local_exact": [
                str(value) for value in local1
            ],
            "direction_local_exact": [
                str(value) for value in local_direction
            ],
            "endpoint0_bounds": endpoint_vector_json[0],
            "endpoint1_bounds": endpoint_vector_json[1],
            "direction_bounds": direction_bounds,
            "t_reference_bounds": interval_json(t_reference.lo, t_reference.hi),
        },
        chosen_sign,
    )


def outward_binary_fraction(value: Fraction, *, upper: bool) -> Fraction:
    return Fraction.from_float(float.fromhex(fraction_hex(value, upper=upper)))


def decimal_interval_from_binary64(value: Fraction) -> kernel.Interval:
    decimal_value = Fraction(Decimal(format(float(value), ".17g")))
    return kernel.Interval(
        outward_binary_fraction(decimal_value, upper=False),
        outward_binary_fraction(decimal_value, upper=True),
    )


def replay_affine_metric(
    center: FlatArray, endpoint_box: FlatBounds, label: str
) -> tuple[Fraction, Fraction]:
    """Enclose the squared singular values for the full segment box.

    With ``x=a^2``, ``y=b^2`` and ``tau=1+x+y``, the two values are
    ``(tau +/- sqrt(tau^2-4y))/2``.  The upper value increases with
    ``x`` and ``y``; the lower value decreases with ``x`` and increases
    with ``y``.  The latter y-monotonicity follows from
    ``D-(tau-2)^2=4x >= 0``.  Thus the endpoint selections below are
    rigorous and avoid dependency loss from a generic interval formula.
    """
    require(product(center.shape) == 2, f"{label}: center shape")
    require(endpoint_box.shape == (1, 2), f"{label}: endpoint-box shape")
    s0 = decimal_interval_from_binary64(center.values[0])
    t0 = decimal_interval_from_binary64(center.values[1])
    s_interval = kernel.Interval(endpoint_box.lower[0], endpoint_box.upper[0])
    t_interval = kernel.Interval(endpoint_box.lower[1], endpoint_box.upper[1])
    require(t_interval.lo > 0, f"{label}: nonpositive endpoint height")
    a_interval = (s0 - s_interval) / t_interval
    b_interval = t0 / t_interval
    require(b_interval.lo > 0, f"{label}: nonpositive affine scale")
    a_max = max(abs(a_interval.lo), abs(a_interval.hi))

    def singular_square_bounds(
        absolute_a: Fraction, b_value: Fraction
    ) -> tuple[Fraction, Fraction]:
        tau = 1 + absolute_a * absolute_a + b_value * b_value
        discriminant = tau * tau - 4 * b_value * b_value
        require(discriminant >= 0, f"{label}: negative metric discriminant")
        _, square_root_upper = kernel.sqrt_fraction_bounds(discriminant, 512)
        return (
            (tau - square_root_upper) / 2,
            (tau + square_root_upper) / 2,
        )

    metric_lower = singular_square_bounds(a_max, b_interval.lo)[0]
    metric_upper = singular_square_bounds(a_max, b_interval.hi)[1]
    require(
        0 < metric_lower <= metric_upper,
        f"{label}: invalid independently replayed metric factors",
    )
    return metric_lower, metric_upper


def replay_transport(
    root: dict[str, Any],
    endpoint_items: list[dict[str, Any]],
    prefix_replays: tuple[PrefixReplay, PrefixReplay],
) -> tuple[
    list[kernel.Interval],
    dict[str, str],
    list[dict[str, Any]],
]:
    center_lower = parse_hex_array(root["transport_center_lower"], "transport center lower")
    center_upper = parse_hex_array(root["transport_center_upper"], "transport center upper")
    require(center_lower.shape == (2, 5) == center_upper.shape, "transport center shape")
    producer_metric_lower = parse_hex_array(
        root["transport_metric_lower"], "transport metric lower"
    )
    producer_metric_upper = parse_hex_array(
        root["transport_metric_upper"], "transport metric upper"
    )
    require(
        product(producer_metric_lower.shape)
        == 2
        == product(producer_metric_upper.shape),
        "metric shape",
    )
    require(
        all(
            0 < lower <= upper
            for lower, upper in zip(
                producer_metric_lower.values,
                producer_metric_upper.values,
                strict=True,
            )
        ),
        "producer metric factors are not positive ordered bounds",
    )
    require(
        all(
            0 < lo <= hi
            for lo, hi in zip(
                center_lower.values, center_upper.values, strict=True
            )
        ),
        "transport center bounds are not positive ordered boxes",
    )
    endpoint_boxes = [
        parse_hex_bounds(
            endpoint["endpoint_interval"], f"endpoint[{index}].interval"
        )
        for index, endpoint in enumerate(endpoint_items)
    ]
    require(
        all(box.shape == (1, 2) for box in endpoint_boxes),
        "endpoint interval shape",
    )
    segment_box = FlatBounds(
        (1, 2),
        tuple(
            min(endpoint_boxes[0].lower[index], endpoint_boxes[1].lower[index])
            for index in range(2)
        ),
        tuple(
            max(endpoint_boxes[0].upper[index], endpoint_boxes[1].upper[index])
            for index in range(2)
        ),
    )
    independent_metric_lower: list[Fraction] = []
    independent_metric_upper: list[Fraction] = []
    point_metric_lower: list[Fraction] = []
    point_metric_upper: list[Fraction] = []
    for endpoint_index, endpoint in enumerate(endpoint_items):
        endpoint_lower = parse_hex_array(endpoint["center_lower"], "endpoint center lower")
        endpoint_upper = parse_hex_array(endpoint["center_upper"], "endpoint center upper")
        require(
            product(endpoint_lower.shape) == 5 == product(endpoint_upper.shape),
            "endpoint center count",
        )
        require(
            endpoint_lower.values == prefix_replays[endpoint_index].continuum_lower
            and endpoint_upper.values == prefix_replays[endpoint_index].continuum_upper,
            f"endpoint[{endpoint_index}]: center bounds differ from prefix-five replay",
        )
        for rank_index in range(5):
            require(
                endpoint_lower.values[rank_index]
                == matrix_entry(
                    center_lower.values,
                    center_lower.shape,
                    endpoint_index,
                    rank_index,
                ),
                "transport lower center is not copied from endpoint",
            )
            require(
                endpoint_upper.values[rank_index]
                == matrix_entry(
                    center_upper.values,
                    center_upper.shape,
                    endpoint_index,
                    rank_index,
                ),
                "transport upper center is not copied from endpoint",
            )
        center = parse_hex_array(endpoint["center"], f"endpoint[{endpoint_index}].center")
        endpoint_metric_lower, endpoint_metric_upper = replay_affine_metric(
            center,
            endpoint_boxes[endpoint_index],
            f"endpoint[{endpoint_index}].own_box",
        )
        metric_lower_exact, metric_upper_exact = replay_affine_metric(
            center, segment_box, f"endpoint[{endpoint_index}].segment_box"
        )
        endpoint_metric = parse_hex_array(
            endpoint["metric_factors"], f"endpoint[{endpoint_index}].metric"
        )
        require(product(endpoint_metric.shape) == 2, "endpoint metric count")
        require(
            endpoint_metric.values[0] <= endpoint_metric_lower
            and endpoint_metric_upper <= endpoint_metric.values[1],
            f"endpoint[{endpoint_index}]: recorded metric is not outward",
        )
        point_metric_lower.append(endpoint_metric_lower)
        point_metric_upper.append(endpoint_metric_upper)
        require(
            producer_metric_lower.values[endpoint_index] <= metric_lower_exact
            and metric_upper_exact <= producer_metric_upper.values[endpoint_index],
            f"endpoint[{endpoint_index}]: transport metric is not outward",
        )
        independent_metric_lower.append(metric_lower_exact)
        independent_metric_upper.append(metric_upper_exact)

    lower_by_endpoint = [
        [
            independent_metric_lower[endpoint_index]
            * matrix_entry(
                center_lower.values, center_lower.shape, endpoint_index, rank_index
            )
            for rank_index in range(5)
        ]
        for endpoint_index in range(2)
    ]
    upper_by_endpoint = [
        [
            independent_metric_upper[endpoint_index]
            * matrix_entry(
                center_upper.values, center_upper.shape, endpoint_index, rank_index
            )
            for rank_index in range(5)
        ]
        for endpoint_index in range(2)
    ]
    producer_lower_by_endpoint = parse_hex_array(
        root["producer_lower_by_endpoint"], "producer lower by endpoint"
    )
    producer_upper_by_endpoint = parse_hex_array(
        root["producer_upper_by_endpoint"], "producer upper by endpoint"
    )
    require(
        producer_lower_by_endpoint.shape == (2, 5)
        == producer_upper_by_endpoint.shape,
        "producer endpoint transport shape",
    )
    endpoint_points: list[dict[str, Any]] = []
    for endpoint_index in range(2):
        endpoint_lower_record = parse_hex_array(
            endpoint_items[endpoint_index]["endpoint_lower"],
            f"endpoint[{endpoint_index}].transported lower",
        )
        endpoint_upper_record = parse_hex_array(
            endpoint_items[endpoint_index]["endpoint_upper"],
            f"endpoint[{endpoint_index}].transported upper",
        )
        require(
            product(endpoint_lower_record.shape)
            == 5
            == product(endpoint_upper_record.shape),
            "endpoint transported-bound count",
        )
        point_lower = tuple(
            point_metric_lower[endpoint_index]
            * prefix_replays[endpoint_index].continuum_lower[rank_index]
            for rank_index in range(5)
        )
        point_upper = tuple(
            point_metric_upper[endpoint_index]
            * prefix_replays[endpoint_index].continuum_upper[rank_index]
            for rank_index in range(5)
        )
        for rank_index in range(5):
            producer_lower = matrix_entry(
                producer_lower_by_endpoint.values,
                producer_lower_by_endpoint.shape,
                endpoint_index,
                rank_index,
            )
            producer_upper = matrix_entry(
                producer_upper_by_endpoint.values,
                producer_upper_by_endpoint.shape,
                endpoint_index,
                rank_index,
            )
            replayed_lower = lower_by_endpoint[endpoint_index][rank_index]
            replayed_upper = upper_by_endpoint[endpoint_index][rank_index]
            require_endpoint_transport_and_point_enclosures(
                producer_lower=producer_lower,
                replayed_lower=replayed_lower,
                replayed_upper=replayed_upper,
                producer_upper=producer_upper,
                endpoint_lower=endpoint_lower_record.values[rank_index],
                point_lower=point_lower[rank_index],
                point_upper=point_upper[rank_index],
                endpoint_upper=endpoint_upper_record.values[rank_index],
            )
        coordinate = tuple(
            fraction(
                text,
                f"endpoint[{endpoint_index}].endpoint_rational",
            )
            for text in endpoint_items[endpoint_index]["endpoint_rational"]
        )
        require(
            len(coordinate) == 2,
            f"endpoint[{endpoint_index}]: endpoint coordinate dimension",
        )
        ratio_lower = point_lower[3] / point_upper[0]
        ratio_upper = point_upper[3] / point_lower[0]
        require(
            0 < ratio_lower <= ratio_upper,
            f"endpoint[{endpoint_index}]: invalid point ratio enclosure",
        )
        endpoint_points.append(
            {
                "endpoint_index": endpoint_index,
                "coordinate_rational": [str(value) for value in coordinate],
                "ratio_enclosure_exact": [
                    str(ratio_lower),
                    str(ratio_upper),
                ],
                "endpoint_cache_sha256": endpoint_items[endpoint_index][
                    "mat_file"
                ]["sha256"],
            }
        )
    cell = [
        kernel.Interval(
            max(lower_by_endpoint[0][rank], lower_by_endpoint[1][rank]),
            min(upper_by_endpoint[0][rank], upper_by_endpoint[1][rank]),
        )
        for rank in range(5)
    ]
    for lower_index, upper_index in ((0, 1), (2, 3), (3, 4)):
        require(
            cell[lower_index].hi < cell[upper_index].lo,
            f"transported gap {lower_index+1}/{upper_index+1} failed",
        )
    producer_lower = parse_hex_array(root["producer_cell_lower"], "producer cell lower")
    producer_upper = parse_hex_array(root["producer_cell_upper"], "producer cell upper")
    require(product(producer_lower.shape) == 5 == product(producer_upper.shape), "producer cell count")
    for rank in range(5):
        require(
            producer_lower.values[rank] <= cell[rank].lo
            and cell[rank].hi <= producer_upper.values[rank],
            f"producer cell {rank+1} does not contain exact replay",
        )
    normalized = {
        "lo": [fraction_hex(box.lo, upper=False) for box in cell],
        "hi": [fraction_hex(box.hi, upper=True) for box in cell],
    }
    gaps = {
        f"{left+1}{right+1}": str(cell[right].lo - cell[left].hi)
        for left, right in ((0, 1), (2, 3), (3, 4))
    }
    return (
        cell,
        {"normalized": json.dumps(normalized, sort_keys=True), **gaps},
        endpoint_points,
    )


def normalized_branches(root: dict[str, Any]) -> list[dict[str, Any]]:
    raw_branches = root["branches"]
    require(isinstance(raw_branches, list) and len(raw_branches) == 2, "two branches required")
    output: list[dict[str, Any]] = []
    for index, raw in enumerate(raw_branches):
        item = exact_keys(
            raw,
            {
                "rank",
                "phase_sign",
                "phase_correlation",
                "sample_nodes_numerators",
                "sample_nodes_denominator",
                "sample_labels",
                "sample_bounds",
                "g_sample_bounds",
                "producer_power_bounds",
                "producer_g_power_bounds",
                "polynomial_degrees",
                "sample_reconstruction_degree",
                "subdivision_depth",
                "selected_residual_mode",
                "selected_defect_interpretation",
                "producer_epsilon_upper",
                "producer_gamma_lower",
                "producer_energy_angle_upper",
                "producer_sigma_range",
                "producer_rayleigh_range",
                "sigma0_source_hex",
                "sigma1_source_hex",
            },
            label=f"branch[{index}]",
        )
        require(item["rank"] == (1, 4)[index], "branch order is not [1,4]")
        require(item["sample_nodes_numerators"] == list(range(7)), "sample nodes differ")
        require(item["sample_nodes_denominator"] == 6, "sample denominator differs")
        require(item["sample_labels"] == list(kernel.SAMPLE_LABELS), "sample labels differ")
        require(item["polynomial_degrees"] == list(kernel.POLYNOMIAL_DEGREES), "degrees differ")
        require(item["sample_reconstruction_degree"] == 6, "reconstruction degree differs")
        require(item["subdivision_depth"] == 8, "subdivision depth differs")
        require(
            isinstance(item["phase_sign"], int)
            and not isinstance(item["phase_sign"], bool)
            and item["phase_sign"] in (-1, 1),
            "phase sign is not +/-1",
        )
        phase = parse_hex_array(
            item["phase_correlation"], f"branch[{index}].phase_correlation"
        )
        require(
            product(phase.shape) == 2
            and 0 < phase.values[0] <= phase.values[1],
            "phase correlation is not certified positive",
        )
        samples = parse_hex_bounds(item["sample_bounds"], f"branch[{index}].samples")
        g_samples = parse_hex_bounds(item["g_sample_bounds"], f"branch[{index}].g")
        require(samples.shape == (7, 7), "sample matrix shape differs")
        require(product(g_samples.shape) == 7, "g sample shape differs")
        sample_matrix = [
            [
                kernel.Interval(
                    matrix_entry(samples.lower, samples.shape, row, column),
                    matrix_entry(samples.upper, samples.shape, row, column),
                )
                for column in range(7)
            ]
            for row in range(7)
        ]
        replayed_power = kernel.reconstruct_power_from_seven_samples(
            sample_matrix
        )
        producer_power = parse_hex_bounds(
            item["producer_power_bounds"],
            f"branch[{index}].producer_power_bounds",
        )
        require(producer_power.shape == (7, 7), "producer power shape differs")
        for polynomial in range(7):
            for coefficient in range(7):
                replayed = replayed_power[polynomial][coefficient]
                producer_lo = matrix_entry(
                    producer_power.lower,
                    producer_power.shape,
                    polynomial,
                    coefficient,
                )
                producer_hi = matrix_entry(
                    producer_power.upper,
                    producer_power.shape,
                    polynomial,
                    coefficient,
                )
                require(
                    producer_lo <= replayed.lo
                    and replayed.hi <= producer_hi,
                    "producer power interval does not contain exact replay",
                )
        g_matrix = [[kernel.Interval(lo, hi)] for lo, hi in zip(
            g_samples.lower, g_samples.upper, strict=True
        )]
        replayed_g_power = kernel.reconstruct_power_from_seven_samples(
            g_matrix
        )[0]
        producer_g_power = parse_hex_bounds(
            item["producer_g_power_bounds"],
            f"branch[{index}].producer_g_power_bounds",
        )
        require(
            producer_g_power.shape == (1, 7), "producer g-power shape differs"
        )
        for coefficient, replayed in enumerate(replayed_g_power):
            require(
                producer_g_power.lower[coefficient] <= replayed.lo
                and replayed.hi <= producer_g_power.upper[coefficient],
                "producer g-power interval does not contain exact replay",
            )
        sigma = []
        for endpoint in (0, 1):
            source = word_fraction(
                item[f"sigma{endpoint}_source_hex"],
                f"branch[{index}].sigma{endpoint}_source",
            )
            value = Fraction(Decimal(format(float(source), ".17g")))
            require(value > 0, "sigma is nonpositive")
            sigma.append(
                {
                    "lo": fraction_hex(value, upper=False),
                    "hi": fraction_hex(value, upper=True),
                }
            )
        output.append(
            {
                "rank": item["rank"],
                "sample_bounds": bounds_matrix_json(samples, 7, 7),
                "g_sample_bounds": bounds_vector_json(g_samples),
                "sigma_endpoints": sigma,
            }
        )
    require(
        output[0]["g_sample_bounds"] == output[1]["g_sample_bounds"],
        "rank-one and rank-four g samples differ",
    )
    return output


def validate_branch_claims(
    raw_branches: list[dict[str, Any]],
    branches: Sequence[kernel.BranchReplay],
) -> None:
    for index, (raw, replayed) in enumerate(
        zip(raw_branches, branches, strict=True)
    ):
        epsilon = word_fraction(
            raw["producer_epsilon_upper"],
            f"branch[{index}].producer_epsilon_upper",
        )
        gamma = word_fraction(
            raw["producer_gamma_lower"],
            f"branch[{index}].producer_gamma_lower",
        )
        angle = word_fraction(
            raw["producer_energy_angle_upper"],
            f"branch[{index}].producer_energy_angle_upper",
        )
        sigma = parse_hex_array(
            raw["producer_sigma_range"], f"branch[{index}].producer_sigma_range"
        )
        rayleigh = parse_hex_array(
            raw["producer_rayleigh_range"],
            f"branch[{index}].producer_rayleigh_range",
        )
        require(
            product(sigma.shape) == 2
            and sigma.values[0] <= replayed.sigma_range.lo
            and replayed.sigma_range.hi <= sigma.values[1],
            "producer sigma interval does not contain exact replay",
        )
        require(
            product(rayleigh.shape) == 2
            and rayleigh.values[0] <= replayed.rayleigh_range.lo
            and replayed.rayleigh_range.hi <= rayleigh.values[1],
            "producer Rayleigh interval does not contain exact replay",
        )
        require(
            epsilon >= replayed.epsilon_upper,
            "producer epsilon upper bound is too small",
        )
        require(
            0 < gamma <= replayed.gamma,
            "producer gamma lower bound is not conservative",
        )
        require(
            angle >= replayed.angle_upper,
            "producer energy-angle upper bound is too small",
        )
        require(
            raw["selected_residual_mode"] == replayed.selected_mode,
            "producer residual-mode selection differs",
        )
        expected_defect = (
            "div(q)+u"
            if replayed.selected_mode == "A"
            else "div(r)+sigma*u"
        )
        require(
            raw["selected_defect_interpretation"] == expected_defect,
            "producer defect interpretation differs",
        )


def classify_value(object_name: str, ratio: kernel.Interval) -> tuple[bool, str]:
    a, b = Fraction(2968, 1000), Fraction(3)
    if object_name == "separator":
        return ratio.lo > a, "above_a" if ratio.lo > a else "unresolved"
    if object_name == "path":
        return ratio.hi < b, "below_b" if ratio.hi < b else "unresolved"
    if ratio.hi < a:
        return True, "below_a"
    if ratio.lo > b:
        return True, "above_b"
    return False, "boundary_band_unresolved"


def verify(root: dict[str, Any], receipt_path: Path) -> dict[str, Any]:
    common = {
        "schema",
        "kind",
        "completed",
        "scientific_authority",
        "independent_replay_required",
        "run_host",
        "matlab_version",
        "computer",
        "intlab_root",
        "geometry",
        "levels",
        "segment_mat_file",
        "segment_text_file",
        "fixed_mesh_file",
        "interval_runtime_manifest_file",
        "scientific_source_manifest_file",
        "v11_source_manifest_file",
        "producer_source_manifest_file",
        "audit_wrapper_manifest_file",
        "derivative_overlay_manifest_file",
        "polynomial_identity_file",
        "polynomial_identity",
        "gap_execution_receipt_file",
        "segment_execution_receipt_file",
        "endpoint_receipts",
        "transport_center_lower",
        "transport_center_upper",
        "transport_metric_lower",
        "transport_metric_upper",
        "producer_lower_by_endpoint",
        "producer_upper_by_endpoint",
        "producer_cell_lower",
        "producer_cell_upper",
        "branches",
        "source_files",
        "segment_executable_files",
        "exporter_file",
    }
    kind = root.get("kind")
    optional = {"producer_value"} if kind == "value" else {"producer_derivative"}
    root = exact_keys(root, common | optional, label="receipt")
    require(root["schema"] == SCHEMA, "wrong exporter schema")
    require(kind in ("value", "boundary_derivative"), "unknown receipt kind")
    require(root["completed"] is True, "producer did not complete")
    require(root["scientific_authority"] is False, "producer self-declared authority")
    require(root["independent_replay_required"] is True, "replay-required flag absent")
    require(root["run_host"] == "liulab-hpc2023", "wrong computation host")
    require(root["levels"] == ["2.968", "3.000"], "level contract differs")
    require(
        isinstance(root["matlab_version"], str) and root["matlab_version"],
        "MATLAB version is absent",
    )
    require(
        isinstance(root["computer"], str) and root["computer"],
        "MATLAB computer identifier is absent",
    )
    require(
        root["intlab_root"] == INTLAB_ROOT,
        "INTLAB runtime root differs from the frozen environment",
    )

    (
        verified_files,
        prefix_replays,
        execution_audits,
        polynomial_audit,
    ) = validate_files(root, receipt_path.parent)
    endpoint_items = root["endpoint_receipts"]
    cell, gap_summary, endpoint_points = replay_transport(
        root, endpoint_items, prefix_replays
    )
    normalized = normalized_branches(root)
    geometry_json, chosen_sign = build_geometry(root, endpoint_items, root["branches"])
    geometry = kernel.replay_geometry(geometry_json, 256)
    piece = root["geometry"]["piece"]
    number_of_pieces = root["geometry"]["number_of_pieces"]
    q0 = Fraction(-1) + 2 * Fraction(
        piece - 1, number_of_pieces
    )
    q1 = Fraction(-1) + 2 * Fraction(piece, number_of_pieces)
    segment_geometry = {
        "object": root["geometry"]["object"],
        "piece": piece,
        "number_of_pieces": number_of_pieces,
        "q_interval_exact": [str(q0), str(q1)],
        "endpoint_coordinates_exact": [
            item["coordinate_rational"] for item in endpoint_points
        ],
        "lineage": {
            "piece": piece,
            "number_of_pieces": number_of_pieces,
        },
    }
    object_name = segment_geometry["object"]
    if kind == "boundary_derivative":
        counterclockwise_direction = global_direction(
            ccw_local(object_name)
        )
        parameter_scale = boundary_parameter_scale(object_name)
        parameter_velocity = tuple(
            parameter_scale * value
            for value in counterclockwise_direction
        )
        segment_geometry.update(
            {
                "counterclockwise_coordinate_direction_global_exact": [
                    str(value) for value in counterclockwise_direction
                ],
                "boundary_parameter_velocity_global_exact": [
                    str(value) for value in parameter_velocity
                ],
                "boundary_parameter_scale_exact": str(
                    parameter_scale
                ),
            }
        )
    expected_execution_identities = [
        (
            f"endpoint:{object_name}:nsub={number_of_pieces:05d}:"
            f"node={piece - 1:05d}"
        ),
        (
            f"endpoint:{object_name}:nsub={number_of_pieces:05d}:"
            f"node={piece:05d}"
        ),
        (
            f"{kind}_gap:{object_name}:nsub={number_of_pieces:05d}:"
            f"piece={piece:05d}"
        ),
        (
            f"{kind}_segment:{object_name}:nsub={number_of_pieces:05d}:"
            f"piece={piece:05d}"
        ),
    ]
    require(
        [item["identity"] for item in execution_audits]
        == expected_execution_identities,
        "execution identities differ from the exact leaf geometry",
    )
    branches = [
        kernel.replay_branch(
            item,
            cell_eigenvalues=cell,
            geometry=geometry,
            subdivision_depth=8,
            sqrt_bits=256,
        )
        for item in normalized
    ]
    require([branch.rank for branch in branches] == [1, 4], "branch replay order differs")
    validate_branch_claims(root["branches"], branches)

    common_output: dict[str, Any] = {
        "schema": RESULT_SCHEMA,
        "input_sha256": sha256(receipt_path),
        "verifier_sha256": sha256(Path(__file__).resolve()),
        "proof_kernel_sha256": sha256(Path(kernel.__file__).resolve()),
        "kind": kind,
        "independent_replay": True,
        "scientific_authority": True,
        "verified_file_count": len(verified_files),
        "execution_receipts": execution_audits,
        "polynomial_identity": polynomial_audit,
        "required_gaps_exact": gap_summary,
        "branch_selected_modes": [branch.selected_mode for branch in branches],
        "branch_energy_angle_upper_exact": [
            str(branch.angle_upper) for branch in branches
        ],
        "segment_geometry": segment_geometry,
        "endpoint_points": endpoint_points,
    }

    if kind == "value":
        sigma = [
            [
                Fraction(
                    Decimal(
                        format(
                            float(
                                word_fraction(
                                    root["branches"][rank_index][
                                        f"sigma{endpoint}_source_hex"
                                    ],
                                    f"branch[{rank_index}].sigma{endpoint}_source",
                                )
                            ),
                            ".17g",
                        )
                    )
                )
                for rank_index in range(2)
            ]
            for endpoint in range(2)
        ]
        value = kernel.replay_value_ratio(
            branches[0], branches[1], cell, sigma, 256
        )
        accepted, value_class = classify_value(root["geometry"]["object"], value.ratio_range)
        producer = exact_keys(
            root["producer_value"],
            {"accepted", "value_class", "ratio_range", "s_upper", "d_upper"},
            label="producer_value",
        )
        producer_ratio = parse_hex_array(producer["ratio_range"], "producer ratio")
        require(product(producer_ratio.shape) == 2, "producer ratio count")
        require(
            producer_ratio.values[0] <= value.ratio_range.lo
            and value.ratio_range.hi <= producer_ratio.values[1],
            "producer value interval does not contain independent replay",
        )
        producer_s = parse_hex_array(producer["s_upper"], "producer s")
        producer_d = parse_hex_array(producer["d_upper"], "producer d")
        require(
            product(producer_s.shape) == 2
            and product(producer_d.shape) == 2,
            "producer s/d count differs",
        )
        for index in range(2):
            require(
                producer_s.values[index] >= value.s_upper[index],
                f"producer s[{index}] is below independent replay",
            )
            require(
                producer_d.values[index] >= value.d_upper[index],
                f"producer d[{index}] is below independent replay",
            )
        require(producer["accepted"] is accepted, "producer value acceptance differs")
        require(
            (producer["value_class"] == value_class)
            or (not accepted and "unresolved" in producer["value_class"]),
            "producer value class differs",
        )
        common_output.update(
            {
                "accepted": accepted,
                "value_class": value_class,
                "ratio_range_exact": [
                    str(value.ratio_range.lo),
                    str(value.ratio_range.hi),
                ],
                "s_upper_exact": [str(item) for item in value.s_upper],
                "d_upper_exact": [str(item) for item in value.d_upper],
            }
        )
    else:
        derivative = kernel.replay_derivative(branches[0], branches[1], geometry, 10)
        producer = exact_keys(
            root["producer_derivative"],
            {
                "mu_difference",
                "angle_error",
                "verified_margin",
                "oriented_log_ratio_derivative",
                "oriented_tangential_derivative",
            },
            label="producer_derivative",
        )
        mu = parse_hex_array(producer["mu_difference"], "producer mu")
        require(product(mu.shape) == 2, "producer mu count")
        require(
            mu.values[0] <= derivative.mu_difference.lo
            and derivative.mu_difference.hi <= mu.values[1],
            "producer mu interval does not contain independent replay",
        )
        angle_error = word_fraction(producer["angle_error"], "producer angle error")
        margin = word_fraction(producer["verified_margin"], "producer margin")
        require(
            angle_error >= derivative.angle_error_upper,
            "producer angle error is not outward",
        )
        require(
            margin <= derivative.verified_margin_lower,
            "producer margin is not a lower bound",
        )
        accepted = derivative.verified_margin_lower > 0
        oriented = parse_hex_array(
            producer["oriented_log_ratio_derivative"], "producer oriented log derivative"
        )
        require(product(oriented.shape) == 2, "producer oriented derivative count")
        chosen_log = kernel.Interval(
            derivative.mu_difference.lo - derivative.angle_error_upper,
            derivative.mu_difference.hi + derivative.angle_error_upper,
        )
        independent_oriented = (
            chosen_log
            if chosen_sign == 1
            else kernel.Interval(-chosen_log.hi, -chosen_log.lo)
        )
        require(
            oriented.values[0] <= independent_oriented.lo
            and independent_oriented.hi <= oriented.values[1],
            "producer oriented log derivative does not contain exact replay",
        )
        oriented_sign = (
            1
            if independent_oriented.lo > 0
            else -1
            if independent_oriented.hi < 0
            else 0
        )
        require(
            accepted and oriented_sign == chosen_sign,
            "counterclockwise oriented derivative sign differs",
        )
        ratio = kernel.Interval(
            cell[3].lo / cell[0].hi,
            cell[3].hi / cell[0].lo,
        )
        independent_tangential = ratio * independent_oriented
        producer_tangential = parse_hex_array(
            producer["oriented_tangential_derivative"],
            "producer oriented tangential derivative",
        )
        require(
            product(producer_tangential.shape) == 2
            and producer_tangential.values[0] <= independent_tangential.lo
            and independent_tangential.hi
            <= producer_tangential.values[1],
            "producer tangential derivative does not contain exact replay",
        )
        common_output.update(
            {
                "accepted": accepted,
                "chosen_direction_sign": chosen_sign,
                "counterclockwise_derivative_sign": oriented_sign,
                "counterclockwise_log_ratio_derivative_absolute_lower_exact": (
                    str(derivative.verified_margin_lower)
                ),
                "boundary_parameter_log_ratio_derivative_absolute_lower_exact": (
                    str(
                        boundary_parameter_scale(object_name)
                        * derivative.verified_margin_lower
                    )
                ),
                "mu_difference_exact": [
                    str(derivative.mu_difference.lo),
                    str(derivative.mu_difference.hi),
                ],
                "angle_error_upper_exact": str(derivative.angle_error_upper),
            }
        )
    return common_output


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        with args.receipt.open("r", encoding="utf-8") as stream:
            root = json.load(stream, object_pairs_hook=json_no_duplicates)
        require(isinstance(root, dict), "receipt root is not an object")
        result = verify(root, args.receipt.resolve())
    except (OSError, json.JSONDecodeError, Reject, kernel.ReceiptError) as error:
        print(f"REJECTED: {error}", file=sys.stderr)
        return 2
    encoded = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(encoded, encoding="utf-8")
    else:
        print(encoded, end="")
    return 0 if result["accepted"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

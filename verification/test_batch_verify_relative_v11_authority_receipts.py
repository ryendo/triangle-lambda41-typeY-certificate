#!/usr/bin/env python3
"""Acceptance and mutation tests for the final inventory batch verifier."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import batch_verify_relative_v11_authority_receipts as batch
import replay_v11_segment as kernel
import verify_relative_v11_authority_receipt as leaf_verifier


def cache_digest(label: str) -> str:
    return hashlib.sha256(label.encode("ascii")).hexdigest()


def coordinate_output(
    endpoint_index: int,
    coordinate: tuple[batch.Fraction, batch.Fraction],
    cache_label: str,
    *,
    cache_suffix: str = "",
    lower: str = "14/5",
    upper: str = "29/10",
) -> dict:
    return {
        "endpoint_index": endpoint_index,
        "coordinate_rational": [str(value) for value in coordinate],
        "ratio_enclosure_exact": [lower, upper],
        "endpoint_cache_sha256": cache_digest(
            cache_label + cache_suffix
        ),
    }


def point_output(
    endpoint_index: int,
    point_id: str,
    *,
    cache_suffix: str = "",
    lower: str = "14/5",
    upper: str = "29/10",
) -> dict:
    coordinate, _ = batch.EXPECTED_POINT_CONTRACT[point_id]
    return coordinate_output(
        endpoint_index,
        coordinate,
        point_id,
        cache_suffix=cache_suffix,
        lower=lower,
        upper=upper,
    )


def geometry_output(object_name: str) -> dict:
    endpoints = [
        batch.global_point(object_name, batch.Fraction(sign))
        for sign in (-1, 1)
    ]
    return {
        "object": object_name,
        "piece": 1,
        "number_of_pieces": 1,
        "q_interval_exact": ["-1", "1"],
        "endpoint_coordinates_exact": [
            [str(value) for value in point] for point in endpoints
        ],
        "lineage": {"piece": 1, "number_of_pieces": 1},
    }


class TestBatchAuthorityInventory(unittest.TestCase):
    def make_execution_audit(
        self,
        leaf_id: str,
        execution_kind: str,
    ) -> dict:
        directory = self.root / "execution" / leaf_id / execution_kind
        directory.mkdir(parents=True, exist_ok=True)
        stdout = directory / "stdout"
        stderr = directory / "stderr"
        stdout.write_bytes(
            f"synthetic {leaf_id} {execution_kind}\n".encode("ascii")
        )
        stderr.write_bytes(b"")
        receipt = directory / "execution_receipt.json"

        def relative_path(path: Path) -> str:
            return os.path.relpath(
                path.resolve(), receipt.parent.resolve()
            )

        source_streams = [
            {
                "role": "stdout",
                "path": relative_path(stdout),
                "sha256": batch.sha256(stdout),
                "byte_count": stdout.stat().st_size,
            },
            {
                "role": "stderr",
                "path": relative_path(stderr),
                "sha256": batch.sha256(stderr),
                "byte_count": 0,
            },
        ]
        audit_streams = [
            {
                **item,
                "path": str(
                    _path.resolve()
                ),
                "warning_token_count": 0,
            }
            for item, _path in zip(
                source_streams, (stdout, stderr), strict=True
            )
        ]
        source_artifacts = []
        audit_artifacts = []
        artifact_paths: dict[str, Path] = {}
        for role in leaf_verifier.EXECUTION_ARTIFACT_ROLES[
            execution_kind
        ]:
            artifact = directory / f"{role}.artifact"
            if role == "raw_mat_auditor_stderr":
                artifact.write_bytes(b"")
            else:
                artifact.write_bytes(
                    (
                        f"synthetic {leaf_id} {execution_kind} "
                        f"{role}\n"
                    ).encode("ascii")
                )
            artifact_paths[role] = artifact
            source_artifacts.append(
                {
                    "role": role,
                    "path": relative_path(artifact),
                    "sha256": batch.sha256(artifact),
                    "byte_count": artifact.stat().st_size,
                }
            )
            audit_artifacts.append(
                {
                    "role": role,
                    "path": str(artifact.resolve()),
                    "sha256": batch.sha256(artifact),
                    "byte_count": artifact.stat().st_size,
                }
            )
        receipt.write_text(
            json.dumps(
                {
                    "schema": leaf_verifier.EXECUTION_RECEIPT_SCHEMA,
                    "kind": execution_kind,
                    "identity": f"{leaf_id}:{execution_kind}",
                    "completed": True,
                    "exit_code": 0,
                    "execution_streams": source_streams,
                    "execution_artifacts": source_artifacts,
                    "warning_scan_token": "Warning:",
                    "warning_token_count": 0,
                    "warning_free": True,
                    "launcher_file": {
                        "path": relative_path(self.launcher),
                        "sha256": batch.sha256(self.launcher),
                    },
                },
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
        result = {
            "kind": execution_kind,
            "identity": f"{leaf_id}:{execution_kind}",
            "receipt_path": str(receipt.resolve()),
            "receipt_sha256": batch.sha256(receipt),
            "launcher_file": {
                "path": str(self.launcher.resolve()),
                "sha256": batch.sha256(self.launcher),
            },
            "execution_streams": [
                copy.deepcopy(stream) for stream in audit_streams
            ],
            "execution_artifacts": copy.deepcopy(audit_artifacts),
            "warning_scan_token": "Warning:",
            "warning_token_count": 0,
            "warning_free": True,
        }
        if execution_kind == "value_segment":
            result["raw_value_mat_audit"] = {
                "schema": leaf_verifier.RAW_VALUE_AUDIT_SCHEMA,
                "completed": True,
                "passed": True,
                "input_sha256": {
                    "segment": batch.sha256(
                        artifact_paths["segment_mat"]
                    ),
                    "endpoint0": "0" * 64,
                    "endpoint1": "1" * 64,
                },
                "auditor_source_sha256": batch.sha256(
                    artifact_paths["raw_mat_auditor_source"]
                ),
                "audit_file_sha256": batch.sha256(
                    artifact_paths["raw_mat_audit"]
                ),
                "stdout_sha256": batch.sha256(
                    artifact_paths["raw_mat_auditor_stdout"]
                ),
                "stderr_sha256": batch.sha256(
                    artifact_paths["raw_mat_auditor_stderr"]
                ),
            }
        return result

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.inventory_path = self.root / "inventory.json"
        self.launcher = self.root / "authority" / "launcher.py"
        self.launcher.parent.mkdir()
        self.launcher.write_bytes(b"# synthetic launcher\n")
        identity_source = (
            Path(leaf_verifier.__file__).resolve().parent
            / "affine_piola_polynomial_identity_v1.json"
        )
        polynomial_identity = {
            "schema": leaf_verifier.POLYNOMIAL_IDENTITY_SCHEMA,
            "identity_source_path": str(identity_source),
            "identity_source_sha256": batch.sha256(identity_source),
            "sample_nodes_exact": [
                str(value) for value in kernel.SAMPLE_NODES
            ],
            "polynomial_degrees": list(kernel.POLYNOMIAL_DEGREES),
            "vandermonde_inverse_exact": [
                list(row) for row in kernel._VANDERMONDE_INVERSE_TEXT
            ],
            "polynomial_worker_source_sha256": (
                leaf_verifier.POLYNOMIAL_WORKER_SHA256
            ),
            "bernstein_source_sha256": leaf_verifier.BERNSTEIN_SHA256,
            "bernstein_outward_rounding_certified": True,
            "exact_inverse_vandermonde_verified": True,
            "affine_piola_degree_derivation_verified": True,
        }
        endpoint_layout = {
            "boundary_bottom": (
                "boundary_derivative",
                [
                    point_output(0, "corner_bl", cache_suffix="-bottom"),
                    point_output(1, "corner_br"),
                ],
            ),
            "boundary_left": (
                "boundary_derivative",
                [
                    point_output(0, "corner_tl"),
                    point_output(
                        1,
                        "corner_bl",
                        cache_suffix="-left",
                        lower="141/50",
                        upper="291/100",
                    ),
                ],
            ),
            "boundary_right": (
                "boundary_derivative",
                [
                    point_output(0, "corner_br"),
                    point_output(1, "corner_tr", cache_suffix="-right"),
                ],
            ),
            "boundary_top": (
                "boundary_derivative",
                [
                    point_output(
                        0,
                        "corner_tr",
                        cache_suffix="-top",
                        lower="281/100",
                        upper="291/100",
                    ),
                    point_output(1, "corner_tl"),
                ],
            ),
            "seed_path": (
                "value",
                [
                    point_output(0, "seed_minus"),
                    point_output(1, "seed_plus"),
                ],
            ),
            "separator": (
                "value",
                [
                    coordinate_output(
                        0,
                        batch.global_point(
                            "separator", batch.Fraction(-1)
                        ),
                        "separator-minus",
                        lower="297/100",
                        upper="299/100",
                    ),
                    coordinate_output(
                        1,
                        batch.global_point(
                            "separator", batch.Fraction(1)
                        ),
                        "separator-plus",
                        lower="297/100",
                        upper="299/100",
                    ),
                ],
            ),
        }
        self.fake_results: dict[str, dict] = {}
        leaves = []
        for leaf_id in sorted(endpoint_layout):
            kind, endpoint_points = endpoint_layout[leaf_id]
            receipt_path = self.root / f"{leaf_id}.json"
            receipt_path.write_text(
                json.dumps(
                    {
                        "synthetic_schema": "ok",
                        "kind": kind,
                        "leaf_id": leaf_id,
                    },
                    sort_keys=True,
                )
                + "\n",
                encoding="ascii",
            )
            result = {
                "schema": leaf_verifier.RESULT_SCHEMA,
                "kind": kind,
                "independent_replay": True,
                "scientific_authority": True,
                "accepted": True,
                "endpoint_points": endpoint_points,
                "execution_receipts": [
                    self.make_execution_audit(leaf_id, "endpoint"),
                    self.make_execution_audit(
                        f"{leaf_id}-endpoint1", "endpoint"
                    ),
                    self.make_execution_audit(
                        leaf_id, f"{kind}_gap"
                    ),
                    self.make_execution_audit(
                        leaf_id, f"{kind}_segment"
                    ),
                ],
                "polynomial_identity": copy.deepcopy(
                    polynomial_identity
                ),
            }
            if kind == "value":
                endpoint0_artifacts = {
                    item["role"]: item
                    for item in result["execution_receipts"][0][
                        "execution_artifacts"
                    ]
                }
                endpoint1_artifacts = {
                    item["role"]: item
                    for item in result["execution_receipts"][1][
                        "execution_artifacts"
                    ]
                }
                raw_inputs = result["execution_receipts"][-1][
                    "raw_value_mat_audit"
                ]["input_sha256"]
                raw_inputs["endpoint0"] = endpoint0_artifacts[
                    "endpoint_mat"
                ]["sha256"]
                raw_inputs["endpoint1"] = endpoint1_artifacts[
                    "endpoint_mat"
                ]["sha256"]
            object_name = (
                leaf_id.removeprefix("boundary_")
                if leaf_id.startswith("boundary_")
                else "path"
                if leaf_id == "seed_path"
                else "separator"
            )
            result["segment_geometry"] = geometry_output(object_name)
            if kind == "boundary_derivative":
                direction = batch.boundary_counterclockwise_direction(
                    object_name
                )
                scale = batch.boundary_parameter_scale(object_name)
                result["segment_geometry"].update(
                    {
                        "counterclockwise_coordinate_direction_global_exact": [
                            str(value) for value in direction
                        ],
                        "boundary_parameter_velocity_global_exact": [
                            str(scale * value) for value in direction
                        ],
                        "boundary_parameter_scale_exact": str(scale),
                    }
                )
            if kind == "value":
                if object_name == "separator":
                    result.update(
                        {
                            "value_class": "above_a",
                            "ratio_range_exact": [
                                "297/100",
                                "299/100",
                            ],
                        }
                    )
                else:
                    result.update(
                        {
                            "value_class": "below_b",
                            "ratio_range_exact": ["14/5", "29/10"],
                        }
                    )
            else:
                scale = batch.boundary_parameter_scale(object_name)
                result[
                    "counterclockwise_log_ratio_derivative_absolute_lower_exact"
                ] = "1/10"
                result[
                    "boundary_parameter_log_ratio_derivative_absolute_lower_exact"
                ] = str(scale / 10)
            self.fake_results[str(receipt_path.resolve())] = result
            leaves.append(
                {
                    "leaf_id": leaf_id,
                    "kind": kind,
                    "receipt_path": str(receipt_path),
                    "receipt_sha256": batch.sha256(receipt_path),
                }
            )

        expected_points = [
            {
                "point_id": point_id,
                "coordinate_rational": [
                    str(value)
                    for value in batch.EXPECTED_POINT_CONTRACT[point_id][0]
                ],
                "required_class": batch.EXPECTED_POINT_CONTRACT[point_id][1],
            }
            for point_id in sorted(batch.EXPECTED_POINT_CONTRACT)
        ]
        self.inventory = {
            "schema": batch.INVENTORY_SCHEMA,
            "campaign_id": "synthetic-relative-v11",
            "expected_leaf_ids": [leaf["leaf_id"] for leaf in leaves],
            "expected_counts_by_kind": {
                "value": 2,
                "boundary_derivative": 4,
            },
            "expected_points": expected_points,
            "leaves": leaves,
        }
        self.write_inventory(self.inventory)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def write_inventory(self, value: dict) -> None:
        self.inventory_path.write_text(
            json.dumps(value, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    def fake_verify(self, root: dict, receipt_path: Path) -> dict:
        if root.get("synthetic_schema") != "ok":
            raise leaf_verifier.Reject("synthetic receipt rejected")
        return copy.deepcopy(self.fake_results[str(receipt_path.resolve())])

    def run_batch_case(self, name: str = "batch-output") -> dict:
        output = self.root / name
        with mock.patch.object(
            leaf_verifier, "verify", side_effect=self.fake_verify
        ):
            return batch.run_batch(self.inventory_path, output)

    def assert_batch_rejected(self, name: str) -> None:
        with self.assertRaises(
            (
                batch.BatchReject,
                leaf_verifier.Reject,
                kernel.ReceiptError,
            )
        ):
            self.run_batch_case(name)
        self.assertFalse((self.root / name).exists())

    def result_for(self, leaf_id: str) -> dict:
        path = next(
            leaf["receipt_path"]
            for leaf in self.inventory["leaves"]
            if leaf["leaf_id"] == leaf_id
        )
        return self.fake_results[str(Path(path).resolve())]

    def test_complete_inventory_is_hash_bound_and_canonical(self) -> None:
        result = self.run_batch_case()
        output = self.root / "batch-output"
        self.assertTrue(result["all_accepted"])
        self.assertEqual(result["leaf_count"], 6)
        self.assertEqual(result["point_count"], 8)
        self.assertEqual(result["point_occurrence_count"], 12)
        self.assertEqual(result["expected_point_count"], 6)
        self.assertEqual(result["exact_segment_cover_count"], 6)
        self.assertEqual(
            {
                item["object"] for item in result["exact_segment_covers"]
            },
            set(batch.COVER_OBJECTS),
        )
        for cover in result["exact_segment_covers"]:
            self.assertEqual(cover["q_union_exact"], ["-1", "1"])
            self.assertEqual(cover["gap_count"], 0)
            self.assertEqual(cover["overlap_count"], 0)
        self.assertGreater(
            batch.Fraction(result["minimum_point_clearance_exact"]), 0
        )
        aggregates = {
            item["point_id"]: item
            for item in result["point_aggregates"]
            if item["point_id"] is not None
        }
        self.assertEqual(set(aggregates), set(batch.EXPECTED_POINT_CONTRACT))
        self.assertEqual(aggregates["corner_bl"]["occurrence_count"], 2)
        self.assertEqual(
            len(aggregates["corner_bl"]["endpoint_cache_sha256_list"]), 2
        )
        self.assertEqual(
            result["counts_by_kind"],
            {
                "value": {"total": 2, "accepted": 2},
                "boundary_derivative": {"total": 4, "accepted": 4},
            },
        )
        self.assertGreater(
            batch.Fraction(result["minimum_value_clearance_exact"]), 0
        )
        self.assertGreater(
            batch.Fraction(
                result[
                    "minimum_counterclockwise_coordinate_log_derivative_margin_exact"
                ]
            ),
            0,
        )
        self.assertGreater(
            batch.Fraction(
                result[
                    "minimum_boundary_parameter_log_derivative_margin_exact"
                ]
            ),
            0,
        )
        summary_path = output / "summary.json"
        summary = json.loads(summary_path.read_text(encoding="ascii"))
        self.assertEqual(
            summary_path.read_bytes(), batch.canonical_json_bytes(summary)
        )
        self.assertEqual(batch.sha256(summary_path), result["summary_sha256"])
        manifest_lines = (output / "SHA256SUMS").read_text(
            encoding="ascii"
        ).splitlines()
        self.assertEqual(len(manifest_lines), 7)
        for line in manifest_lines:
            digest, relative = line.split("  ", 1)
            self.assertEqual(batch.sha256(output / relative), digest)
        for item in summary["output_results"]:
            result_path = output / item["path"]
            parsed = json.loads(result_path.read_text(encoding="ascii"))
            self.assertEqual(
                result_path.read_bytes(), batch.canonical_json_bytes(parsed)
            )
            self.assertEqual(batch.sha256(result_path), item["sha256"])

    def test_inventory_mutations_fail_closed_without_partial_output(self) -> None:
        mutations = {
            "unknown_root": lambda root: root.__setitem__("extra", True),
            "unknown_leaf": lambda root: root["leaves"][0].__setitem__(
                "extra", True
            ),
            "duplicate_leaf_id": lambda root: root["leaves"][1].__setitem__(
                "leaf_id", root["leaves"][0]["leaf_id"]
            ),
            "duplicate_path": lambda root: (
                root["leaves"][1].__setitem__(
                    "receipt_path", root["leaves"][0]["receipt_path"]
                ),
                root["leaves"][1].__setitem__(
                    "receipt_sha256", root["leaves"][0]["receipt_sha256"]
                ),
            ),
            "missing_leaf": lambda root: root["leaves"].pop(),
            "unsorted": lambda root: root["leaves"].reverse(),
            "mutated_hash": lambda root: root["leaves"][0].__setitem__(
                "receipt_sha256", "0" * 64
            ),
            "missing_receipt": lambda root: root["leaves"][0].__setitem__(
                "receipt_path", str(self.root / "absent.json")
            ),
            "unknown_kind": lambda root: root["leaves"][0].__setitem__(
                "kind", "derivative"
            ),
            "wrong_counts": lambda root: root[
                "expected_counts_by_kind"
            ].__setitem__("value", 3),
            "unknown_point": lambda root: root["expected_points"][0].__setitem__(
                "extra", True
            ),
            "missing_expected_point": lambda root: root[
                "expected_points"
            ].pop(),
            "mutated_expected_coordinate": lambda root: root[
                "expected_points"
            ][0]["coordinate_rational"].__setitem__(0, "1/2"),
            "mutated_expected_class": lambda root: root[
                "expected_points"
            ][0].__setitem__("required_class", "above_b"),
            "duplicate_expected_coordinate": lambda root: root[
                "expected_points"
            ][1].__setitem__(
                "coordinate_rational",
                root["expected_points"][0]["coordinate_rational"],
            ),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                candidate = copy.deepcopy(self.inventory)
                mutate(candidate)
                self.write_inventory(candidate)
                self.assert_batch_rejected(f"rejected-{name}")
        self.write_inventory(self.inventory)

    def test_endpoint_point_mutations_fail_closed(self) -> None:
        baseline = copy.deepcopy(self.fake_results)
        mutations = {
            "missing_endpoint": lambda: self.result_for("seed_path")[
                "endpoint_points"
            ].pop(),
            "unknown_endpoint_field": lambda: self.result_for("seed_path")[
                "endpoint_points"
            ][0].__setitem__("extra", True),
            "malformed_cache_hash": lambda: self.result_for("seed_path")[
                "endpoint_points"
            ][0].__setitem__("endpoint_cache_sha256", "0"),
            "missing_point_coverage": lambda: self.result_for("seed_path")[
                "endpoint_points"
            ][0].__setitem__("coordinate_rational", ["1/2", "1/2"]),
            "strict_clearance_failure": lambda: self.result_for("seed_path")[
                "endpoint_points"
            ][0].__setitem__(
                "ratio_enclosure_exact", ["29/10", "297/100"]
            ),
            "different_cache_empty_intersection": lambda: self.result_for(
                "boundary_left"
            )["endpoint_points"][1].__setitem__(
                "ratio_enclosure_exact", ["31/10", "16/5"]
            ),
            "same_cache_different_interval": lambda: self.result_for(
                "boundary_right"
            )["endpoint_points"][0].__setitem__(
                "ratio_enclosure_exact", ["281/100", "29/10"]
            ),
            "same_cache_different_coordinate": lambda: self.result_for(
                "boundary_right"
            )["endpoint_points"][0].__setitem__(
                "coordinate_rational",
                list(
                    self.result_for("boundary_right")["endpoint_points"][1][
                        "coordinate_rational"
                    ]
                ),
            ),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                self.fake_results = copy.deepcopy(baseline)
                mutate()
                self.assert_batch_rejected(f"rejected-point-{name}")
        self.fake_results = baseline

    def test_exact_cover_and_geometry_mutations_fail_closed(self) -> None:
        baseline_results = copy.deepcopy(self.fake_results)

        # A self-consistent inventory may not silently omit one of the six
        # geometric objects.
        candidate = copy.deepcopy(self.inventory)
        candidate["leaves"] = [
            leaf
            for leaf in candidate["leaves"]
            if leaf["leaf_id"] != "separator"
        ]
        candidate["expected_leaf_ids"] = [
            leaf["leaf_id"] for leaf in candidate["leaves"]
        ]
        candidate["expected_counts_by_kind"]["value"] = 1
        self.write_inventory(candidate)
        self.assert_batch_rejected("rejected-cover-omission")

        self.write_inventory(self.inventory)
        geometry_mutations = {
            "lineage_mismatch": lambda: self.result_for(
                "boundary_bottom"
            )["segment_geometry"]["lineage"].__setitem__("piece", 2),
            "endpoint_geometry_mismatch": lambda: self.result_for(
                "boundary_bottom"
            )["segment_geometry"]["endpoint_coordinates_exact"][0].__setitem__(
                0, "0"
            ),
            "wrong_object": lambda: self.result_for(
                "boundary_left"
            )["segment_geometry"].__setitem__("object", "bottom"),
            "invalid_q_lineage": lambda: self.result_for(
                "seed_path"
            )["segment_geometry"]["q_interval_exact"].__setitem__(1, "0"),
            "derivative_direction": lambda: self.result_for(
                "boundary_bottom"
            )["segment_geometry"][
                "counterclockwise_coordinate_direction_global_exact"
            ].__setitem__(0, "0"),
            "derivative_velocity": lambda: self.result_for(
                "boundary_right"
            )["segment_geometry"][
                "boundary_parameter_velocity_global_exact"
            ].__setitem__(1, "0"),
            "derivative_scale": lambda: self.result_for(
                "boundary_top"
            )["segment_geometry"].__setitem__(
                "boundary_parameter_scale_exact", "1"
            ),
            "derivative_scaled_margin": lambda: self.result_for(
                "boundary_left"
            ).__setitem__(
                "boundary_parameter_log_ratio_derivative_absolute_lower_exact",
                "1/10",
            ),
        }
        for name, mutate in geometry_mutations.items():
            with self.subTest(name=name):
                self.fake_results = copy.deepcopy(baseline_results)
                mutate()
                self.assert_batch_rejected(f"rejected-geometry-{name}")

        # This is a valid first half of the bottom edge as an individual
        # leaf, but the batch must reject the uncovered second half.
        self.fake_results = copy.deepcopy(baseline_results)
        bottom = self.result_for("boundary_bottom")
        bottom["segment_geometry"] = {
            "object": "bottom",
            "piece": 1,
            "number_of_pieces": 2,
            "q_interval_exact": ["-1", "0"],
            "endpoint_coordinates_exact": [
                [
                    str(value)
                    for value in batch.global_point(
                        "bottom", batch.Fraction(-1)
                    )
                ],
                [
                    str(value)
                    for value in batch.global_point(
                        "bottom", batch.Fraction(0)
                    )
                ],
            ],
            "lineage": {"piece": 1, "number_of_pieces": 2},
        }
        bottom["endpoint_points"][1] = coordinate_output(
            1,
            batch.global_point("bottom", batch.Fraction(0)),
            "bottom-midpoint",
        )
        self.assert_batch_rejected("rejected-cover-gap")
        self.fake_results = baseline_results

    def test_missing_adjacent_corner_incidence_fails_closed(self) -> None:
        occurrences = []
        for receipt_path, result in self.fake_results.items():
            leaf_id = Path(receipt_path).stem
            geometry = batch.segment_geometry(
                result, leaf_id, result["kind"]
            )
            occurrences.extend(
                batch.endpoint_occurrences(result, leaf_id, geometry)
            )
        corner, _ = batch.EXPECTED_POINT_CONTRACT["corner_bl"]
        removed = False
        retained = []
        for occurrence in occurrences:
            coordinate = tuple(
                batch.Fraction(value)
                for value in occurrence["coordinate_rational"]
            )
            if (
                not removed
                and coordinate == corner
                and occurrence["object"] == "bottom"
            ):
                removed = True
                continue
            retained.append(occurrence)
        self.assertTrue(removed)
        expected_points = batch.validate_expected_points(
            self.inventory["expected_points"]
        )
        with self.assertRaisesRegex(
            batch.BatchReject, "endpoint incidence"
        ):
            batch.aggregate_endpoint_points(
                retained,
                expected_points,
            )

    def test_duplicate_json_key_and_rejected_receipt_fail_batch(self) -> None:
        self.inventory_path.write_text(
            f'{{"schema":"{batch.INVENTORY_SCHEMA}",'
            f'"schema":"{batch.INVENTORY_SCHEMA}"}}\n',
            encoding="utf-8",
        )
        self.assert_batch_rejected("rejected-duplicate-json-key")

        leaf = self.inventory["leaves"][-1]
        receipt_path = Path(leaf["receipt_path"])
        receipt_path.write_text(
            '{"synthetic_schema":"wrong","kind":"value"}\n',
            encoding="ascii",
        )
        candidate = copy.deepcopy(self.inventory)
        candidate["leaves"][-1]["receipt_sha256"] = batch.sha256(receipt_path)
        self.write_inventory(candidate)
        self.assert_batch_rejected("rejected-leaf-receipt")

    def test_existing_output_directory_is_rejected(self) -> None:
        output = self.root / "already-there"
        output.mkdir()
        with self.assertRaises(batch.BatchReject):
            with mock.patch.object(
                leaf_verifier, "verify", side_effect=self.fake_verify
            ):
                batch.run_batch(self.inventory_path, output)


if __name__ == "__main__":
    unittest.main()

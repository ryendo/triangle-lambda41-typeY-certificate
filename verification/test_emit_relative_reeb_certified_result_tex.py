#!/usr/bin/env python3
"""Fixture and mutation tests for the Certified Result TeX emitter."""

from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import emit_relative_reeb_certified_result_tex as emitter
import test_finalize_relative_reeb_global_authority as global_tests


def payload(value: object) -> bytes:
    return emitter.canonical_json_bytes(value)


class CertifiedResultEmitterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.atlas = self.root / "atlas"
        self.one_d = self.root / "one-d"
        self.global_output = self.root / "global"
        self.atlas.mkdir()
        self.one_d.mkdir()
        self.global_output.mkdir()
        self.inventory_path = self.root / "inventory.json"
        self.summary_path = self.one_d / "summary.json"
        self.margin_values = {
            "minimum_gap34_exact_dyadic": "5/64",
            "minimum_gap45_exact_dyadic": "7/64",
            "minimum_value_clearance_exact": "3/1000",
            (
                "minimum_counterclockwise_coordinate_"
                "log_derivative_margin_exact"
            ): "9/100",
            (
                "minimum_boundary_parameter_"
                "log_derivative_margin_exact"
            ): "9/1000",
            "minimum_point_clearance_exact": "1/500",
        }
        self.leaf_contract = [
            ("bottom_0001", "value", "bottom"),
            ("left_0001", "boundary_derivative", "left"),
            ("path_0001", "value", "path"),
            ("right_0001", "boundary_derivative", "right"),
            ("separator_0001", "value", "separator"),
            ("top_0001", "value", "top"),
        ]
        self.build_inventory()
        self.build_one_d()
        self.build_atlas()
        self.build_global()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_minimal_dyadic_lower_exponent_boundary_cases(self) -> None:
        cases = {
            Fraction(3, 2): 0,
            Fraction(1): 0,
            Fraction(3, 4): 1,
            Fraction(1, 2): 1,
            Fraction(1, 3): 2,
            Fraction(1, 4): 2,
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                exponent = emitter.minimal_dyadic_lower_exponent(value)
                self.assertEqual(exponent, expected)
                bound = Fraction(1, 1 << exponent)
                self.assertLessEqual(bound, value)
                if exponent > 0:
                    self.assertGreater(2 * bound, value)
        for value in (Fraction(0), Fraction(-1, 7)):
            with self.subTest(value=value):
                with self.assertRaises(emitter.Reject):
                    emitter.minimal_dyadic_lower_exponent(value)

    def test_minimal_dyadic_lower_exponent_for_huge_fractions(self) -> None:
        exact_power = Fraction(1, 1 << 8192)
        non_dyadic = Fraction(1, 3 * (1 << 4096))
        self.assertEqual(
            emitter.minimal_dyadic_lower_exponent(exact_power),
            8192,
        )
        self.assertEqual(
            emitter.minimal_dyadic_lower_exponent(non_dyadic),
            4098,
        )
        exponent = emitter.minimal_dyadic_lower_exponent(non_dyadic)
        bound = Fraction(1, 1 << exponent)
        self.assertLessEqual(bound, non_dyadic)
        self.assertGreater(2 * bound, non_dyadic)

    def test_tex_hash_has_breaks_between_16_character_chunks(self) -> None:
        value = "0123456789abcdef" * 4
        rendered = emitter.tex_hash(value)
        self.assertEqual(rendered.count(r"\allowbreak"), 3)
        self.assertEqual(
            rendered,
            r"\texttt{0123456789abcdef}"
            r"\allowbreak\texttt{0123456789abcdef}"
            r"\allowbreak\texttt{0123456789abcdef}"
            r"\allowbreak\texttt{0123456789abcdef}",
        )

    def write_json(self, path: Path, value: object) -> None:
        path.write_bytes(payload(value))

    def rebuild_manifest(self, root: Path) -> None:
        files = sorted(
            path
            for path in root.rglob("*")
            if path.is_file() and path.name != "SHA256SUMS"
        )
        (root / "SHA256SUMS").write_text(
            "".join(
                f"{emitter.sha256(path)}  {path.relative_to(root)}\n"
                for path in files
            ),
            encoding="ascii",
        )

    def source_hashes(self) -> dict[str, str]:
        base = Path(emitter.__file__).resolve().parent
        return {
            "global_finalizer_sha256": emitter.sha256(
                base / "finalize_relative_reeb_global_authority.py"
            ),
            "atlas_collector_sha256": emitter.sha256(
                base.parent / "collect_adaptive_simplicity_atlas.py"
            ),
            "batch_verifier_sha256": emitter.sha256(
                base / "batch_verify_relative_v11_authority_receipts.py"
            ),
            "leaf_verifier_sha256": emitter.sha256(
                base / "verify_relative_v11_authority_receipt.py"
            ),
            "proof_kernel_sha256": emitter.sha256(
                base / "replay_v11_segment.py"
            ),
        }

    def build_inventory(self) -> None:
        leaves = [
            {
                "leaf_id": leaf_id,
                "kind": kind,
                "receipt_path": f"/frozen-authority/{leaf_id}.json",
                "receipt_sha256": hashlib.sha256(
                    leaf_id.encode("ascii")
                ).hexdigest(),
            }
            for leaf_id, kind, _ in self.leaf_contract
        ]
        inventory = {
            "schema": emitter.INVENTORY_SCHEMA,
            "campaign_id": "fixture-campaign",
            "expected_leaf_ids": [
                leaf_id for leaf_id, _, _ in self.leaf_contract
            ],
            "expected_counts_by_kind": {
                "value": 4,
                "boundary_derivative": 2,
            },
            "expected_points": [
                {
                    "point_id": point_id,
                    "coordinate_rational": ["0", "0"],
                    "required_class": "outside_band",
                }
                for point_id in (
                    "corner_bl",
                    "corner_br",
                    "corner_tl",
                    "corner_tr",
                    "seed_minus",
                    "seed_plus",
                )
            ],
            "leaves": leaves,
        }
        self.write_json(self.inventory_path, inventory)

    def build_one_d(self) -> None:
        output_results = []
        input_receipts = []
        covers = []
        for leaf_id, kind, object_name in self.leaf_contract:
            relative = f"results/{leaf_id}.json"
            result_path = self.one_d / relative
            result_path.parent.mkdir(exist_ok=True)
            self.write_json(result_path, {"leaf_id": leaf_id})
            output_results.append(
                {
                    "leaf_id": leaf_id,
                    "kind": kind,
                    "path": relative,
                    "sha256": emitter.sha256(result_path),
                }
            )
            input_receipts.append(
                {
                    "leaf_id": leaf_id,
                    "kind": kind,
                    "receipt_path": f"/frozen-authority/{leaf_id}.json",
                    "receipt_sha256": hashlib.sha256(
                        leaf_id.encode("ascii")
                    ).hexdigest(),
                }
            )
            covers.append(
                {
                    "object": object_name,
                    "leaf_count": 1,
                    "q_union_exact": ["-1", "1"],
                    "gap_count": 0,
                    "overlap_count": 0,
                    "leaves": [
                        {
                            "leaf_id": leaf_id,
                            "kind": kind,
                            "q_interval_exact": ["-1", "1"],
                            "lineage": [1, 1],
                        }
                    ],
                }
            )
        covers.sort(key=lambda item: emitter.COVER_OBJECTS.index(item["object"]))
        hashes = self.source_hashes()
        summary = {
            "schema": emitter.BATCH_SCHEMA,
            "campaign_id": "fixture-campaign",
            "inventory_path": str(self.inventory_path),
            "inventory_sha256": emitter.sha256(self.inventory_path),
            "batch_verifier_sha256": hashes["batch_verifier_sha256"],
            "leaf_verifier_sha256": hashes["leaf_verifier_sha256"],
            "proof_kernel_sha256": hashes["proof_kernel_sha256"],
            "leaf_count": 6,
            "point_count": 6,
            "point_occurrence_count": 6,
            "expected_point_count": 6,
            "exact_segment_cover_count": 6,
            "exact_segment_covers": covers,
            "counts_by_kind": {
                "value": {"total": 4, "accepted": 4},
                "boundary_derivative": {"total": 2, "accepted": 2},
            },
            "all_accepted": True,
            "input_receipts": input_receipts,
            "output_results": output_results,
            "minimum_value_clearance_exact": (
                self.margin_values["minimum_value_clearance_exact"]
            ),
            "minimum_value_clearance_leaf_id": "bottom_0001",
            (
                "minimum_counterclockwise_coordinate_"
                "log_derivative_margin_exact"
            ): self.margin_values[
                "minimum_counterclockwise_coordinate_"
                "log_derivative_margin_exact"
            ],
            (
                "minimum_counterclockwise_coordinate_"
                "log_derivative_margin_leaf_id"
            ): "left_0001",
            (
                "minimum_boundary_parameter_"
                "log_derivative_margin_exact"
            ): self.margin_values[
                "minimum_boundary_parameter_"
                "log_derivative_margin_exact"
            ],
            (
                "minimum_boundary_parameter_"
                "log_derivative_margin_leaf_id"
            ): "left_0001",
            "minimum_point_clearance_exact": (
                self.margin_values["minimum_point_clearance_exact"]
            ),
            "minimum_point_clearance_point_id": "corner_bl",
            "point_aggregates": [{"point_id": str(index)} for index in range(6)],
        }
        self.write_json(self.summary_path, summary)
        self.rebuild_manifest(self.one_d)

    def build_atlas(self) -> None:
        hashes = self.source_hashes()
        summary = {
            "schema": emitter.ATLAS_SCHEMA,
            "completed": True,
            "accepted": True,
            "collector": {
                "path": "/frozen/collect_adaptive_simplicity_atlas.py",
                "sha256": hashes["atlas_collector_sha256"],
            },
            "leaf_count": 7,
            "minimum_gap34_exact_dyadic": (
                self.margin_values["minimum_gap34_exact_dyadic"]
            ),
            "minimum_gap45_exact_dyadic": (
                self.margin_values["minimum_gap45_exact_dyadic"]
            ),
        }
        self.write_json(self.atlas / "summary.json", summary)
        self.rebuild_manifest(self.atlas)

    def tree_binding(self, root: Path) -> dict[str, object]:
        manifest = root / "SHA256SUMS"
        line_count = len(manifest.read_text(encoding="ascii").splitlines())
        return {
            "path": str(root),
            "summary_sha256": emitter.sha256(root / "summary.json"),
            "artifact_manifest_sha256": emitter.sha256(manifest),
            "artifact_count": line_count,
        }

    def build_global(self) -> None:
        points = [{"point_id": str(index)} for index in range(6)]
        summary = {
            "schema": emitter.GLOBAL_SCHEMA,
            "completed": True,
            "accepted": True,
            "scientific_authority": True,
            "authority_scope": (
                "lambda4/lambda1 non-boundary sublevel merger on the "
                "frozen rectangle"
            ),
            "two_dimensional_atlas": self.tree_binding(self.atlas),
            "one_dimensional_batch": self.tree_binding(self.one_d),
            "warning_log_audit": {
                "warning_scan_token": "Warning:",
                "two_dimensional_log_count": 1,
                "one_dimensional_execution_receipt_count": 6,
                "one_dimensional_stream_count": 12,
                "one_dimensional_execution_artifact_count": 24,
                "one_dimensional_raw_auditor_log_count": 4,
                "total_log_count": 17,
                "all_required_stdout_and_2d_logs_nonempty": True,
                "all_stderr_captures_exist": True,
                "all_nonstderr_execution_artifacts_nonempty": True,
                "all_raw_auditor_stderr_captures_empty": True,
                "all_logs_hash_verified": True,
                "all_logs_warning_free": True,
            },
            "two_dimensional_attempt_history": {"completed": True},
            "polynomial_identity": {"completed": True},
            "point_inventory": {
                "source_inventory_path": str(self.inventory_path),
                "source_inventory_sha256": emitter.sha256(
                    self.inventory_path
                ),
                "point_count": 6,
                "points": points,
                "minimum_clearance_exact": (
                    self.margin_values["minimum_point_clearance_exact"]
                ),
            },
            "strict_margins": copy.deepcopy(self.margin_values),
            "boundary_derivative_normalization": {"exact": True},
            "verified_numerical_conditions": {
                (
                    "lambda3_lt_lambda4_lt_lambda5_"
                    "on_closed_rectangle"
                ): True,
                "separator_above_a": True,
                "joining_path_below_b": True,
                "boundary_band_has_no_tangential_critical_point": True,
                (
                    "boundary_derivative_directions_and_"
                    "parameter_scalings_are_exact"
                ): True,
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
            "source_files": self.source_hashes(),
        }
        self.write_json(self.global_output / "summary.json", summary)
        self.rebuild_manifest(self.global_output)

    def global_summary(self) -> dict:
        return json.loads(
            (self.global_output / "summary.json").read_text(encoding="ascii")
        )

    def rewrite_global(self, summary: dict) -> None:
        self.write_json(self.global_output / "summary.json", summary)
        self.rebuild_manifest(self.global_output)

    def one_d_summary(self) -> dict:
        return json.loads(self.summary_path.read_text(encoding="ascii"))

    def rewrite_one_d(self, summary: dict) -> None:
        self.write_json(self.summary_path, summary)
        self.rebuild_manifest(self.one_d)
        global_summary = self.global_summary()
        global_summary["one_dimensional_batch"] = self.tree_binding(self.one_d)
        self.rewrite_global(global_summary)

    def rewrite_atlas(self, summary: dict) -> None:
        self.write_json(self.atlas / "summary.json", summary)
        self.rebuild_manifest(self.atlas)
        global_summary = self.global_summary()
        global_summary["two_dimensional_atlas"] = self.tree_binding(self.atlas)
        self.rewrite_global(global_summary)

    def test_valid_fixture_emits_bound_certified_result(self) -> None:
        fragment = emitter.generate(
            self.global_output, self.summary_path, self.inventory_path
        )
        self.assertIn("7\\) simplicity cells", fragment)
        self.assertIn("6\\) one-dimensional", fragment)
        self.assertIn("2\\) value records for the path and separator", fragment)
        self.assertIn("2\\) boundary value", fragment)
        self.assertIn("2\\) boundary derivative", fragment)
        self.assertIn(r"\delta_{34}&\ge 2^{-4}>0", fragment)
        self.assertNotIn(r"\frac{5}{64}", fragment)
        self.assertIn(
            "path--separator merger is not produced on "
            r"\(\partial N\)",
            fragment,
        )
        self.assertIn(r"\label{cert:thm2}", fragment)
        self.assertIn("Type~O or a Type~Y configuration", fragment)
        self.assertIn(r"\ref{cor:boundary-regular-path-separator}", fragment)
        self.assertIsNone(emitter.PLACEHOLDER_RE.search(fragment))
        global_digest = emitter.sha256(
            self.global_output / "summary.json"
        )
        leaf_digest = self.source_hashes()["leaf_verifier_sha256"]
        self.assertIn(rf"\texttt{{{global_digest[:16]}}}", fragment)
        self.assertIn(
            rf"\texttt{{{global_digest[16:32]}}}",
            fragment,
        )
        self.assertIn(rf"\texttt{{{leaf_digest[32:48]}}}", fragment)
        self.assertIn(rf"\texttt{{{leaf_digest[48:]}}}", fragment)

    def test_current_global_finalizer_fixture_is_accepted(self) -> None:
        fixture = global_tests.GlobalAuthorityTests(
            methodName="test_global_authority_binds_all_three_components"
        )
        fixture.setUp()
        try:
            fixture.run_case("emitter-integration-global")
            global_output = fixture.root / "emitter-integration-global"
            one_d_summary = fixture.one_d_output / "summary.json"
            one_d = json.loads(one_d_summary.read_text(encoding="ascii"))
            fragment = emitter.generate(
                global_output,
                one_d_summary,
                Path(one_d["inventory_path"]),
            )
        finally:
            fixture.tearDown()
        self.assertIn(
            r"D_{\tau_E}\log f_{41}(x)\ne0",
            fragment,
        )

    def test_wrong_global_schema_is_rejected(self) -> None:
        summary = self.global_summary()
        summary["schema"] = "relative-reeb-global-authority-v999"
        self.rewrite_global(summary)
        with self.assertRaises(emitter.Reject):
            emitter.generate(
                self.global_output, self.summary_path, self.inventory_path
            )

    def test_unaccepted_global_authority_is_rejected(self) -> None:
        summary = self.global_summary()
        summary["accepted"] = False
        self.rewrite_global(summary)
        with self.assertRaises(emitter.Reject):
            emitter.generate(
                self.global_output, self.summary_path, self.inventory_path
            )

    def test_unaccepted_upstream_summary_is_rejected(self) -> None:
        summary = self.one_d_summary()
        summary["all_accepted"] = False
        self.rewrite_one_d(summary)
        with self.assertRaises(emitter.Reject):
            emitter.generate(
                self.global_output, self.summary_path, self.inventory_path
            )

    def test_wrong_or_unaccepted_atlas_summary_is_rejected(self) -> None:
        original = json.loads(
            (self.atlas / "summary.json").read_text(encoding="ascii")
        )
        for key, value in (
            ("schema", "adaptive-lambda4-simplicity-atlas-summary-v999"),
            ("accepted", False),
        ):
            with self.subTest(key=key):
                summary = copy.deepcopy(original)
                summary[key] = value
                self.rewrite_atlas(summary)
                with self.assertRaises(emitter.Reject):
                    emitter.generate(
                        self.global_output,
                        self.summary_path,
                        self.inventory_path,
                    )
        self.rewrite_atlas(original)

    def test_every_nonpositive_global_margin_is_rejected(self) -> None:
        for key in self.margin_values:
            for value in ("0", "-1/7"):
                with self.subTest(key=key, value=value):
                    summary = self.global_summary()
                    summary["strict_margins"][key] = value
                    self.rewrite_global(summary)
                    with self.assertRaises(emitter.Reject):
                        emitter.generate(
                            self.global_output,
                            self.summary_path,
                            self.inventory_path,
                        )
                    summary["strict_margins"][key] = self.margin_values[key]
                    self.rewrite_global(summary)

    def test_placeholder_hidden_in_authority_is_rejected(self) -> None:
        summary = self.global_summary()
        summary["two_dimensional_attempt_history"]["note"] = "TODO"
        self.rewrite_global(summary)
        with self.assertRaises(emitter.Reject):
            emitter.generate(
                self.global_output, self.summary_path, self.inventory_path
            )

    def test_wrong_batch_schema_is_rejected(self) -> None:
        summary = self.one_d_summary()
        summary["schema"] = "relative-v11-authority-batch-summary-v999"
        self.rewrite_one_d(summary)
        with self.assertRaises(emitter.Reject):
            emitter.generate(
                self.global_output, self.summary_path, self.inventory_path
            )

    def test_wrong_inventory_schema_is_rejected(self) -> None:
        inventory = json.loads(
            self.inventory_path.read_text(encoding="ascii")
        )
        inventory["schema"] = "relative-v11-authority-inventory-v999"
        self.write_json(self.inventory_path, inventory)
        one_d = self.one_d_summary()
        one_d["inventory_sha256"] = emitter.sha256(self.inventory_path)
        self.rewrite_one_d(one_d)
        global_summary = self.global_summary()
        global_summary["point_inventory"]["source_inventory_sha256"] = (
            emitter.sha256(self.inventory_path)
        )
        self.rewrite_global(global_summary)
        with self.assertRaises(emitter.Reject):
            emitter.generate(
                self.global_output, self.summary_path, self.inventory_path
            )

    def test_tampered_global_manifest_is_rejected(self) -> None:
        manifest = self.global_output / "SHA256SUMS"
        manifest.write_text(
            "0" * 64 + "  summary.json\n",
            encoding="ascii",
        )
        with self.assertRaises(emitter.Reject):
            emitter.generate(
                self.global_output, self.summary_path, self.inventory_path
            )

    def test_current_verifier_hash_mismatch_is_rejected(self) -> None:
        summary = self.global_summary()
        summary["source_files"]["leaf_verifier_sha256"] = "0" * 64
        self.rewrite_global(summary)
        with self.assertRaises(emitter.Reject):
            emitter.generate(
                self.global_output, self.summary_path, self.inventory_path
            )

    def test_cover_count_mismatch_is_rejected(self) -> None:
        summary = self.one_d_summary()
        summary["exact_segment_covers"][0]["leaf_count"] = 2
        self.rewrite_one_d(summary)
        with self.assertRaises(emitter.Reject):
            emitter.generate(
                self.global_output, self.summary_path, self.inventory_path
            )

    def test_cli_rejection_does_not_create_output(self) -> None:
        summary = self.global_summary()
        summary["accepted"] = False
        self.rewrite_global(summary)
        output = self.root / "fragment.tex"
        completed = subprocess.run(
            [
                sys.executable,
                str(Path(emitter.__file__).resolve()),
                str(self.global_output),
                str(self.summary_path),
                str(self.inventory_path),
                "--output",
                str(output),
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(completed.returncode, 2)
        self.assertIn("REJECTED:", completed.stderr)
        self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()

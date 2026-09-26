#!/usr/bin/env python3
"""Adversarial tests for the exporter-schema v11 authority checker."""

from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import struct
import sys
import tempfile
import unittest
from fractions import Fraction
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import replay_v11_segment as kernel
import verify_relative_v11_authority_receipt as verifier


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _resolve_recorded(path_text: str, base: Path) -> Path:
    path = Path(path_text)
    return path.resolve() if path.is_absolute() else (base / path).resolve()


def _word(value: float) -> str:
    return struct.pack(">d", value).hex()


def _outward_word(value: Fraction, *, upper: bool) -> str:
    candidate = float(value)
    exact = Fraction.from_float(candidate)
    if upper and exact < value:
        candidate = math.nextafter(candidate, math.inf)
    if not upper and exact > value:
        candidate = math.nextafter(candidate, -math.inf)
    return _word(candidate)


def _flat_f(matrix: list[list[Fraction]]) -> list[Fraction]:
    rows = len(matrix)
    columns = len(matrix[0])
    return [matrix[row][column] for column in range(columns) for row in range(rows)]


def _hex_array(values: list[Fraction], shape: list[int]) -> dict:
    if math.prod(shape) != len(values):
        raise AssertionError("shape mismatch")
    return {
        "shape": shape,
        "order": "F",
        "hex": [_outward_word(value, upper=True) for value in values],
    }


def _bounds_array(
    lower: list[Fraction], upper: list[Fraction], shape: list[int]
) -> dict:
    if not (math.prod(shape) == len(lower) == len(upper)):
        raise AssertionError("shape mismatch")
    return {
        "shape": shape,
        "order": "F",
        "lower_hex": [
            _outward_word(value, upper=False) for value in lower
        ],
        "upper_hex": [
            _outward_word(value, upper=True) for value in upper
        ],
    }


def _integer_array(values: list[int], shape: list[int]) -> dict:
    if math.prod(shape) != len(values):
        raise AssertionError("shape mismatch")
    return {"shape": shape, "order": "F", "values": values}


def _boolean_array(values: list[bool], shape: list[int]) -> dict:
    if math.prod(shape) != len(values):
        raise AssertionError("shape mismatch")
    return {"shape": shape, "order": "F", "values": values}


def _qtext(value: Fraction) -> str:
    return f"{value.numerator}/{value.denominator}"


def _interval_samples(
    exact_matrix: list[list[Fraction]],
) -> tuple[dict, list[list[kernel.Interval]]]:
    rows = len(exact_matrix)
    columns = len(exact_matrix[0])
    lower_matrix: list[list[Fraction]] = []
    upper_matrix: list[list[Fraction]] = []
    intervals: list[list[kernel.Interval]] = []
    for row in range(rows):
        lower_row: list[Fraction] = []
        upper_row: list[Fraction] = []
        interval_row: list[kernel.Interval] = []
        for column in range(columns):
            lo_word = _outward_word(exact_matrix[row][column], upper=False)
            hi_word = _outward_word(exact_matrix[row][column], upper=True)
            lo = verifier.word_fraction(lo_word, "test lower")
            hi = verifier.word_fraction(hi_word, "test upper")
            lower_row.append(lo)
            upper_row.append(hi)
            interval_row.append(kernel.Interval(lo, hi))
        lower_matrix.append(lower_row)
        upper_matrix.append(upper_row)
        intervals.append(interval_row)
    return (
        _bounds_array(
            _flat_f(lower_matrix), _flat_f(upper_matrix), [rows, columns]
        ),
        intervals,
    )


class AuthorityFixture:
    def __init__(self, root: Path, *, kind: str, chosen_sign: int = 1):
        self.root = root
        self.kind = kind
        self.chosen_sign = chosen_sign
        self.files: dict[str, Path] = {}
        self._create_manifest_targets()
        self.receipt, self.pins = self._build_receipt()
        self.receipt_path = root / "authority.json"
        self.write()

    def write(self) -> None:
        self.receipt_path.write_text(
            json.dumps(self.receipt, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    def _make_file(self, name: str, content: str | None = None) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content if content is not None else name, encoding="utf-8")
        self.files[name] = path
        return path

    @staticmethod
    def _record(path: Path) -> dict[str, str]:
        return {"path": str(path), "sha256": _sha(path)}

    def _portable_record(
        self,
        name: str,
        path: Path,
        role: str,
        *,
        recorded_original_path: str | None = None,
    ) -> dict:
        root_name = verifier.MANIFEST_ROOT_NAMES[role]
        suffix = path.relative_to(self.root / root_name).as_posix()
        return {
            "name": name,
            "manifest_role": role,
            "manifest_suffix": suffix,
            "recorded_original_path": (
                recorded_original_path
                if recorded_original_path is not None
                else str(path)
            ),
            "resolved_file": self._record(path),
            "sha256": _sha(path),
        }

    def _execution_receipt(
        self,
        name: str,
        kind: str,
        launcher: Path,
        artifacts: list[tuple[str, Path]],
        identity: str,
    ) -> Path:
        receipt = self.root / "execution" / f"{name}.json"
        stdout = self._make_file(
            f"execution/{name}.stdout",
            f"synthetic {name} stdout\n",
        )
        stderr = self._make_file(f"execution/{name}.stderr", "")

        def relative_path(path: Path) -> str:
            return os.path.relpath(
                path.resolve(), receipt.parent.resolve()
            )

        payload = {
            "schema": verifier.EXECUTION_RECEIPT_SCHEMA,
            "kind": kind,
            "identity": identity,
            "completed": True,
            "exit_code": 0,
            "execution_streams": [
                {
                    "role": "stdout",
                    "path": relative_path(stdout),
                    "sha256": _sha(stdout),
                    "byte_count": stdout.stat().st_size,
                },
                {
                    "role": "stderr",
                    "path": relative_path(stderr),
                    "sha256": _sha(stderr),
                    "byte_count": stderr.stat().st_size,
                },
            ],
            "execution_artifacts": [
                {
                    "role": role,
                    "path": relative_path(path),
                    "sha256": _sha(path),
                    "byte_count": path.stat().st_size,
                }
                for role, path in artifacts
            ],
            "warning_scan_token": "Warning:",
            "warning_token_count": 0,
            "warning_free": True,
            "launcher_file": {
                "path": relative_path(launcher),
                "sha256": _sha(launcher),
            },
        }
        receipt.write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        self.files[f"execution/{name}.json"] = receipt
        return receipt

    def _create_manifest_targets(self) -> None:
        targets: list[Path] = []
        for index in range(20):
            targets.append(
                self._make_file(
                    (
                        f"{verifier.MANIFEST_ROOT_NAMES['INTLAB']}/"
                        f"manifest_targets/file_{index:02d}.dat"
                    ),
                    f"manifest target {index}\n",
                )
            )
        self.runtime_targets = targets
        lines = [
            f"{_sha(path)}  {path.relative_to(self.root)}"
            for path in sorted(targets)
        ]
        text = "\n".join(lines) + "\n"
        self.runtime_manifest = self._make_file("intlab.sha256", text)
        self.runtime_manifest_entry_count = len(targets)
        self.source_manifest = self._make_file("sources.sha256", "")
        self.v11_manifest = self._make_file("v11.sha256", "")
        self.producer_manifest = self._make_file("producer.sha256", "")
        self.audit_manifest = self._make_file("audit.sha256", "")
        self.derivative_overlay_manifest = self._make_file(
            "derivative_overlay.sha256", ""
        )
        self.source_manifest_entry_count = 0
        self.v11_manifest_entry_count = 0
        self.producer_manifest_entry_count = 0
        self.audit_manifest_entry_count = 0
        self.derivative_overlay_manifest_entry_count = 0

    def _write_code_manifest(
        self, manifest: Path, code_paths: list[Path]
    ) -> int:
        lines = [
            f"{_sha(path)}  {path.relative_to(self.root)}"
            for path in sorted(code_paths)
        ]
        manifest.write_text(
            ("\n".join(lines) + "\n") if lines else "",
            encoding="utf-8",
        )
        return len(code_paths)

    def _refresh_code_manifests(
        self,
        source_files: list[dict],
        executable_files: list[dict],
        dependencies: list[dict[str, str]],
    ) -> None:
        role_paths: dict[str, set[Path]] = {
            role: set() for role in verifier.MANIFEST_ROOT_NAMES
        }
        for item in source_files + executable_files:
            role_paths[item["manifest_role"]].add(
                Path(item["resolved_file"]["path"])
            )
        for item in dependencies:
            role_paths[item["role"]].add(Path(item["current_path"]))
        role_paths["INTLAB"].update(self.runtime_targets)
        self.audit_postflight = self._make_file(
            (
                f"{verifier.MANIFEST_ROOT_NAMES['audit']}/"
                "relative_value_postflight_manifest.m"
            ),
            "% audit postflight\n",
        )
        self.audit_transport = self._make_file(
            (
                f"{verifier.MANIFEST_ROOT_NAMES['audit']}/"
                "relative_value_transport_gap_receipt.m"
            ),
            "% audit transport\n",
        )
        role_paths["audit"].update(
            (self.audit_postflight, self.audit_transport)
        )
        executable_by_name = {
            item["name"]: Path(item["resolved_file"]["path"])
            for item in executable_files
        }
        self.overlay_worker = executable_by_name.get(
            "hpc_pilot_typeY_lambda41_endpoint_segment_patch"
        )
        if self.overlay_worker is None:
            self.overlay_worker = self._make_file(
                f"{verifier.MANIFEST_ROOT_NAMES['derivative-overlay']}/"
                "hpc_pilot_typeY_lambda41_endpoint_segment_patch.m",
                "% derivative overlay worker\n",
            )
        self.overlay_patch = executable_by_name.get(
            "hpc_relative_boundary_v11_segment_patch"
        )
        if self.overlay_patch is None:
            self.overlay_patch = self._make_file(
                (
                    f"{verifier.MANIFEST_ROOT_NAMES['derivative-overlay']}/"
                    "hpc_relative_boundary_v11_segment_patch.m"
                ),
                "% derivative overlay patch\n",
            )
        self.overlay_geometry = executable_by_name.get(
            "typeY_lambda41_rational_rectangle_endpoint"
        )
        if self.overlay_geometry is None:
            self.overlay_geometry = self._make_file(
                (
                    f"{verifier.MANIFEST_ROOT_NAMES['derivative-overlay']}/"
                    "typeY_lambda41_rational_rectangle_endpoint.m"
                ),
                "% derivative overlay geometry\n",
            )
        role_paths["derivative-overlay"].update(
            (self.overlay_worker, self.overlay_patch, self.overlay_geometry)
        )
        role_manifest_pairs = (
            ("INTLAB", self.runtime_manifest, "runtime_manifest_entry_count"),
            (
                "scientific",
                self.source_manifest,
                "source_manifest_entry_count",
            ),
            ("v11", self.v11_manifest, "v11_manifest_entry_count"),
            (
                "producer",
                self.producer_manifest,
                "producer_manifest_entry_count",
            ),
            (
                "audit",
                self.audit_manifest,
                "audit_manifest_entry_count",
            ),
            (
                "derivative-overlay",
                self.derivative_overlay_manifest,
                "derivative_overlay_manifest_entry_count",
            ),
        )
        for role, manifest, count_attribute in role_manifest_pairs:
            count = self._write_code_manifest(
                manifest, sorted(role_paths[role])
            )
            setattr(self, count_attribute, count)

    def _source_inventory(self) -> tuple[list[dict], dict[str, str]]:
        names = (
            "veigs",
            "calc_eigen_bounds_fixed_mesh_cr_prefix5_hardened",
            "typeY_endpoint_candidate_polynomial_enclosure",
            "typeY_generalized_residual_angle_bound",
            "typeY_interval_polynomial_bernstein_range",
            "typeY_positive_polynomial_over_affine_upper",
            "typeY_intersect_endpoint_eigenvalue_bounds",
        )
        records: list[dict] = []
        pins: dict[str, str] = {}
        repository = Path(__file__).resolve().parents[1]
        exact_source_names = {
            "typeY_endpoint_candidate_polynomial_enclosure",
            "typeY_interval_polynomial_bernstein_range",
        }
        for name in names:
            content = (
                (
                    repository
                    / "computation" / "v11_frozen_value_v4"
                    / f"{name}.m"
                ).read_text(encoding="utf-8")
                if name in exact_source_names
                else f"% {name}\n"
            )
            path = self._make_file(
                f"{verifier.MANIFEST_ROOT_NAMES['v11']}/{name}.m",
                content,
            )
            digest = _sha(path)
            records.append(self._portable_record(name, path, "v11"))
            pins[name] = digest
        return records, pins

    def _dependency_inventory(
        self, source_files: list[dict]
    ) -> list[dict[str, str]]:
        source_by_name = {
            item["name"]: item for item in source_files
        }
        records: list[dict[str, str]] = []
        for name in verifier.ENDPOINT_DEPENDENCY_NAMES:
            source_item = source_by_name.get(name)
            if source_item is not None:
                path = Path(source_item["resolved_file"]["path"])
                role = source_item["manifest_role"]
                suffix = source_item["manifest_suffix"]
            else:
                if (
                    name == "setup_intlab"
                    or name.startswith("I_")
                    or name in {"intval", "infsup"}
                ):
                    role = "INTLAB"
                elif (
                    name.startswith("typeY_")
                    or name.startswith("RT_")
                    or name.startswith("P3_")
                ):
                    role = "v11"
                else:
                    role = "scientific"
                root_name = verifier.MANIFEST_ROOT_NAMES[role]
                path = self._make_file(
                    f"{root_name}/dependencies/{name}.m",
                    f"% dependency {name}\n",
                )
                suffix = path.relative_to(self.root / root_name).as_posix()
            records.append(
                {
                    "name": name,
                    "path": str(path),
                    "current_path": str(path),
                    "role": role,
                    "suffix": suffix,
                    "sha256": _sha(path),
                }
            )
        return records

    @staticmethod
    def _dependency_manifest_text(
        dependencies: list[dict[str, str]],
    ) -> str:
        lines = [
            "schema=triangle-type-y-endpoint-dependency-manifest-v2",
            "matlab_version=24.2",
            "computer=GLNXA64",
        ]
        for item in dependencies:
            lines.extend(
                (
                    f"function={item['name']}",
                    f"path={item['path']}",
                    f"sha256={item['sha256']}",
                )
            )
        return "\n".join(lines) + "\n"

    def _executables(self) -> list[dict]:
        names = (
            (
                "run_relative_value_segment",
                "relative_value_from_v11_residual",
                "relative_value_exact_geometry",
            )
            if self.kind == "value"
            else (
                "hpc_pilot_typeY_lambda41_endpoint_segment_patch",
                "hpc_relative_boundary_v11_segment_patch",
                "typeY_lambda41_rational_rectangle_endpoint",
            )
        )
        result: list[dict] = []
        for name in names:
            if self.kind == "value":
                role = "producer"
            else:
                role = "derivative-overlay"
            path = self._make_file(
                f"{verifier.MANIFEST_ROOT_NAMES[role]}/{name}.m",
                f"% {name}\n",
            )
            result.append(self._portable_record(name, path, role))
        return result

    def _rank_receipts(
        self,
        veigs_sha: str,
        prefix_sha: str,
        continuum_lower: list[Fraction],
        continuum_upper: list[Fraction],
    ) -> tuple[dict, dict]:
        common = {
            "veigs_index_range": _integer_array([1, 2, 3, 4, 5], [1, 5]),
            "veigs_returned_count": 5,
            "requested_prefix_count": 5,
            "prefix_index_map_certified": True,
            "warning_free_certified": True,
            "cr_constant_rational": "19/100",
            "veigs_source_sha256": veigs_sha,
            "prefix5_source_sha256": prefix_sha,
        }
        receipt = {
            "schema": "triangle-type-y-lambda41-cr-rank-receipt-v1",
            **common,
        }
        selected = [
            (continuum_lower[index] + continuum_upper[index]) / 2
            for index in range(5)
        ]
        selected_bounds = _bounds_array(selected, selected, [5, 1])
        corrected_bounds = _bounds_array(
            continuum_lower, continuum_upper, [5, 1]
        )
        conforming_bounds = _bounds_array(
            continuum_upper, continuum_upper, [5, 1]
        )
        continuum_bounds = _bounds_array(
            continuum_lower, continuum_upper, [5, 1]
        )
        mapped_mesh = {
            "all_element_edges_present": True,
            "all_boundary_edges_present": True,
            "reference_connectivity_certified": True,
            "positive_map_determinant_lower": _word(0.5),
            "orientation": "positive",
            "minimum_abs_twice_area_lower": _word(0.01),
            "element_count": 10,
            "edge_count": 20,
            "boundary_edge_count": 5,
        }
        details = {
            "schema": verifier.PREFIX5_DETAILS_SCHEMA,
            "canonical_triangle_coordinates_certified": True,
            "interval_mode_entry_certified": True,
            "interval_mode_return_certified": True,
            "warning_to_error_policy_certified": True,
            "dense_full_eig_fallback_forbidden": True,
            "symmetric_interval_hull_certified": True,
            "mapped_area_reference_determinant_certified": True,
            "cr_interior_dof_count": 10,
            "cg_interior_dof_count": 10,
            "cr_mapped_mesh_audit": copy.deepcopy(mapped_mesh),
            "cg_mapped_mesh_audit": copy.deepcopy(mapped_mesh),
            "hmax_interval": _bounds_array(
                [Fraction(1, 100)], [Fraction(1, 100)], [1, 1]
            ),
            "raw_all_edge_max_interval": _bounds_array(
                [Fraction(9, 1000)], [Fraction(9, 1000)], [1, 1]
            ),
            "cr_constant_rational": "19/100",
            "liu_theorem_constant_rational": "1893/10000",
            "veigs_index_range": _integer_array(
                [1, 2, 3, 4, 5], [1, 5]
            ),
            "veigs_returned_count": 5,
            "requested_prefix_count": 5,
            "prefix_index_map_certified": True,
            "warning_free_certified": True,
            "whole_computation_warning_free": True,
            "whole_computation_warning_message": "",
            "whole_computation_warning_id": "",
            "warning_audit": {
                "schema": verifier.PREFIX5_WARNING_AUDIT_SCHEMA,
                "all_warnings_enabled": True,
                "cr_assembly_message": "",
                "cr_assembly_id": "",
                "eigs_preflight_message": "",
                "eigs_preflight_id": "",
                "verified_eigensolver_message": "",
                "verified_eigensolver_id": "",
                "post_eigensolve_message": "",
                "post_eigensolve_id": "",
            },
            "veigs_source_path": "/synthetic/veigs.m",
            "veigs_source_sha256": veigs_sha,
            "prefix5_source_path": (
                "/synthetic/"
                "calc_eigen_bounds_fixed_mesh_cr_prefix5_hardened.m"
            ),
            "prefix5_source_sha256": prefix_sha,
            "cr_selected_ordered_rank_labels": _integer_array(
                [1, 2, 3, 4, 5], [1, 5]
            ),
            "cr_raw_returned_discrete_interval": copy.deepcopy(
                selected_bounds
            ),
            "cr_discrete_interval": copy.deepcopy(selected_bounds),
            "cr_corrected_interval": corrected_bounds,
            "projected_dimension": 5,
            "fixed_conforming_basis_used": True,
            "fixed_conforming_basis_numeric_rank": 5,
            "nested_projected_dimensions": _integer_array(
                [1, 2, 3, 4, 5], [1, 5]
            ),
            "nested_projected_mass_verified_spd": _boolean_array(
                [True] * 5, [1, 5]
            ),
            "shifted_pencil_verified_spd": _boolean_array(
                [True] * 5, [1, 5]
            ),
            "shifted_pencil_upper_search_iterations": _integer_array(
                [1] * 5, [1, 5]
            ),
            "conforming_minmax_upper_rank_labels": _integer_array(
                [1, 2, 3, 4, 5], [1, 5]
            ),
            "conforming_minmax_upper_interval": conforming_bounds,
            "continuum_interval": continuum_bounds,
        }
        return receipt, details

    def _branch(
        self,
        rank: int,
        sigma: Fraction,
        g_values: list[Fraction],
        *,
        derivative_mu: Fraction,
    ) -> dict:
        exact_samples = []
        for g in g_values:
            energy = sigma
            hf = energy * derivative_mu
            exact_samples.append(
                [
                    Fraction(1),
                    g * energy,
                    g * g * hf,
                    Fraction(0),
                    Fraction(0),
                    Fraction(0),
                    Fraction(0),
                ]
            )
        sample_bounds, sample_intervals = _interval_samples(exact_samples)
        g_matrix = [[value] for value in g_values]
        g_bounds, g_intervals_matrix = _interval_samples(g_matrix)
        replayed_power = kernel.reconstruct_power_from_seven_samples(
            sample_intervals
        )
        replayed_g = kernel.reconstruct_power_from_seven_samples(
            g_intervals_matrix
        )[0]
        producer_power_lower = [
            [replayed_power[row][column].lo for column in range(7)]
            for row in range(7)
        ]
        producer_power_upper = [
            [replayed_power[row][column].hi for column in range(7)]
            for row in range(7)
        ]
        producer_g_lower = [[value.lo for value in replayed_g]]
        producer_g_upper = [[value.hi for value in replayed_g]]
        sigma_lo = verifier.word_fraction(
            _outward_word(sigma, upper=False), "sigma lower"
        )
        sigma_hi = verifier.word_fraction(
            _outward_word(sigma, upper=True), "sigma upper"
        )
        rayleigh = (Fraction(1), Fraction(10))
        return {
            "rank": rank,
            "phase_sign": 1,
            "phase_correlation": _hex_array(
                [Fraction(9, 10), Fraction(11, 10)], [1, 2]
            ),
            "sample_nodes_numerators": list(range(7)),
            "sample_nodes_denominator": 6,
            "sample_labels": list(kernel.SAMPLE_LABELS),
            "sample_bounds": sample_bounds,
            "g_sample_bounds": g_bounds,
            "producer_power_bounds": _bounds_array(
                _flat_f(producer_power_lower),
                _flat_f(producer_power_upper),
                [7, 7],
            ),
            "producer_g_power_bounds": _bounds_array(
                _flat_f(producer_g_lower),
                _flat_f(producer_g_upper),
                [1, 7],
            ),
            "polynomial_degrees": list(kernel.POLYNOMIAL_DEGREES),
            "sample_reconstruction_degree": 6,
            "subdivision_depth": 8,
            "selected_residual_mode": "A",
            "selected_defect_interpretation": "div(q)+u",
            "producer_epsilon_upper": _word(0.0),
            "producer_gamma_lower": _word(0.1),
            "producer_energy_angle_upper": _word(0.0),
            "producer_sigma_range": _hex_array(
                [sigma_lo, sigma_hi], [1, 2]
            ),
            "producer_rayleigh_range": _hex_array(list(rayleigh), [1, 2]),
            "sigma0_source_hex": _word(float(sigma)),
            "sigma1_source_hex": _word(float(sigma)),
        }

    def _build_receipt(self) -> tuple[dict, dict[str, str]]:
        source_files, source_pins = self._source_inventory()
        dependencies = self._dependency_inventory(source_files)
        executable_files = self._executables()
        self._refresh_code_manifests(
            source_files, executable_files, dependencies
        )
        dependency_text = self._dependency_manifest_text(dependencies)
        fixed = self._make_file("fixed.mat", "fixed mesh\n")
        endpoint_worker = self._make_file(
            "sources/hpc_build_typeY_lambda41_endpoint_cache.m",
            "% endpoint worker\n",
        )
        exporter_source = (
            Path(verifier.__file__).resolve().parent
            / "export_relative_v11_authority_receipt.m"
        )
        exporter = self.root / "exporter.m"
        exporter.write_bytes(exporter_source.read_bytes())
        segment_mat = self._make_file("segment.mat", "segment mat\n")
        segment_text = self._make_file("segment.txt", "segment text\n")
        launcher = self._make_file(
            "authority/launcher.py",
            "# synthetic launcher\n",
        )
        execution_audit_manifest = self._make_file(
            "execution/audit_dependency_manifest.sha256",
            "synthetic audit dependency manifest\n",
        )
        transported_gaps_mat = self._make_file(
            "execution/transported_gaps.mat",
            "synthetic transported gaps MAT\n",
        )
        transported_gaps_text = self._make_file(
            "execution/transported_gaps.txt",
            "synthetic transported gaps text\n",
        )
        replay_input = self._make_file(
            "execution/replay_input.mat",
            "synthetic replay input\n",
        )
        producer_residual_audit = self._make_file(
            "execution/producer_residual_audit.json",
            '{"synthetic":true}\n',
        )
        identity_source = (
            Path(verifier.__file__).resolve().parent
            / "affine_piola_polynomial_identity_v1.json"
        )
        polynomial_identity = self._make_file(
            "affine_piola_polynomial_identity_v1.json",
            identity_source.read_text(encoding="utf-8"),
        )
        object_name = "separator" if self.kind == "value" else "bottom"
        piece = 50
        nsub = 100
        gap_execution = self._execution_receipt(
            "gap",
            f"{self.kind}_gap",
            launcher,
            [
                ("transported_gaps_mat", transported_gaps_mat),
                ("transported_gaps_text", transported_gaps_text),
            ],
            (
                f"{self.kind}_gap:{object_name}:"
                f"nsub={nsub:05d}:piece={piece:05d}"
            ),
        )
        segment_artifacts = (
            [
                ("segment_mat", segment_mat),
                ("segment_text", segment_text),
                ("replay_input", replay_input),
                ("runtime_manifest", self.runtime_manifest),
                (
                    "audit_dependency_manifest",
                    execution_audit_manifest,
                ),
            ]
            if self.kind == "value"
            else [
                ("segment_mat", segment_mat),
                ("segment_text", segment_text),
                ("producer_residual_audit", producer_residual_audit),
            ]
        )
        q0 = Fraction(-1) + 2 * Fraction(piece - 1, nsub)
        q1 = Fraction(-1) + 2 * Fraction(piece, nsub)
        local0 = verifier.exact_local(object_name, q0)
        local1 = verifier.exact_local(object_name, q1)
        point0 = verifier.affine_point(local0)
        point1 = verifier.affine_point(local1)
        if self.kind == "value":
            local_direction = verifier.value_local_direction(object_name)
        else:
            local_direction = verifier.ccw_local(object_name)
        ccw_direction = tuple(
            local_direction[0] * verifier.EP[index]
            + local_direction[1] * verifier.EM[index]
            for index in range(2)
        )
        midpoint_t = (point0[1] + point1[1]) / 2
        g_values = [
            ((1 - theta) * point0[1] + theta * point1[1]) / midpoint_t
            for theta in kernel.SAMPLE_NODES
        ]
        branches = [
            self._branch(
                1,
                Fraction(3, 2),
                g_values,
                derivative_mu=Fraction(0),
            ),
            self._branch(
                4,
                Fraction(9, 2),
                g_values,
                derivative_mu=Fraction(1)
                if self.kind == "boundary_derivative"
                else Fraction(0),
            ),
        ]

        lower_exact = [
            Fraction(14, 10),
            Fraction(22, 10),
            Fraction(32, 10),
            Fraction(44, 10),
            Fraction(55, 10),
        ]
        upper_exact = [
            Fraction(16, 10),
            Fraction(24, 10),
            Fraction(34, 10),
            Fraction(46, 10),
            Fraction(58, 10),
        ]
        center_lower = [
            verifier.word_fraction(_outward_word(value, upper=False), "L")
            for value in lower_exact
        ]
        center_upper = [
            verifier.word_fraction(_outward_word(value, upper=True), "U")
            for value in upper_exact
        ]
        center_lower_matrix = [center_lower[:], center_lower[:]]
        center_upper_matrix = [center_upper[:], center_upper[:]]
        metric_lower = [Fraction(1), Fraction(1)]
        metric_upper = [Fraction(1), Fraction(1)]
        lower_by_endpoint = center_lower_matrix
        upper_by_endpoint = center_upper_matrix
        cell_lower = center_lower
        cell_upper = center_upper

        endpoint_receipts = []
        endpoint_mat_paths: list[Path] = []
        rank_receipt, prefix_details = self._rank_receipts(
            source_pins["veigs"],
            source_pins["calc_eigen_bounds_fixed_mesh_cr_prefix5_hardened"],
            center_lower,
            center_upper,
        )
        for index, point in enumerate((point0, point1)):
            endpoint_mat = self._make_file(
                f"endpoint{index}/endpoint.mat", f"endpoint {index}\n"
            )
            endpoint_mat_paths.append(endpoint_mat)
            endpoint_text = self._make_file(
                f"endpoint{index}/endpoint.txt", f"endpoint text {index}\n"
            )
            dependency = self._make_file(
                f"endpoint{index}/dependency_manifest.txt",
                dependency_text,
            )
            endpoint_execution = self._execution_receipt(
                f"endpoint{index}",
                "endpoint",
                launcher,
                [
                    ("endpoint_mat", endpoint_mat),
                    ("endpoint_text", endpoint_text),
                    ("dependency_manifest", dependency),
                    ("runtime_manifest", self.runtime_manifest),
                    (
                        "audit_dependency_manifest",
                        execution_audit_manifest,
                    ),
                ],
                (
                    f"endpoint:{object_name}:nsub={nsub:05d}:"
                    f"node={piece - 1 + index:05d}"
                ),
            )
            point_lower = [
                verifier.word_fraction(
                    _outward_word(value, upper=False), "point lower"
                )
                for value in point
            ]
            point_upper = [
                verifier.word_fraction(
                    _outward_word(value, upper=True), "point upper"
                )
                for value in point
            ]
            endpoint_receipts.append(
                {
                    "mat_file": self._record(endpoint_mat),
                    "text_file": self._record(endpoint_text),
                    "dependency_manifest_file": self._record(dependency),
                    "execution_receipt_file": self._record(
                        endpoint_execution
                    ),
                    "schema": "triangle-type-y-lambda41-endpoint-cache-v2",
                    "endpoint_rational": [_qtext(value) for value in point],
                    "endpoint_interval": _bounds_array(
                        point_lower, point_upper, [1, 2]
                    ),
                    "center": _hex_array(list(point), [1, 2]),
                    "metric_factors": _hex_array(
                        [Fraction(1, 2), Fraction(2)], [1, 2]
                    ),
                    "center_lower": _hex_array(center_lower, [1, 5]),
                    "center_upper": _hex_array(center_upper, [1, 5]),
                    "endpoint_lower": _hex_array(center_lower, [1, 5]),
                    "endpoint_upper": _hex_array(center_upper, [1, 5]),
                    "cr_rank_receipt": copy.deepcopy(rank_receipt),
                    "prefix5_details": copy.deepcopy(prefix_details),
                    "whole_computation_warning_free": True,
                    "whole_computation_warning_message": "",
                    "whole_computation_warning_id": "",
                    "whole_computation_warning_audit": {
                        "schema": verifier.ENDPOINT_WARNING_AUDIT_SCHEMA,
                        "all_warnings_enabled": True,
                        "pre_prefix_message": "",
                        "pre_prefix_id": "",
                        "prefix_message": "",
                        "prefix_id": "",
                        "prefix_audit": copy.deepcopy(
                            prefix_details["warning_audit"]
                        ),
                        "post_prefix_message": "",
                        "post_prefix_id": "",
                    },
                    "fixed_mesh_sha256": _sha(fixed),
                    "worker_sha256": _sha(endpoint_worker),
                    "dependency_manifest_sha256": _sha(dependency),
                }
            )

        if self.kind == "value":
            raw_auditor_source = self._make_file(
                "authority/raw_value_auditor/"
                "verify_relative_value_raw_mat.py",
                "# synthetic independent raw MAT auditor\n",
            )
            raw_audit_payload = {
                "schema": verifier.RAW_VALUE_AUDIT_SCHEMA,
                "completed": True,
                "passed": True,
                "accepted": True,
                "segment_value_inequality_accepted": True,
                "value_class": "above_a",
                "object": object_name,
                "piece": piece,
                "number_of_pieces": nsub,
                "mat_formats": {
                    "segment": "synthetic",
                    "endpoint0": "synthetic",
                    "endpoint1": "synthetic",
                },
                "sha256": {
                    "segment": _sha(segment_mat),
                    "endpoint0": _sha(endpoint_mat_paths[0]),
                    "endpoint1": _sha(endpoint_mat_paths[1]),
                },
                "auditor_source_role": "raw_mat_auditor_source",
                "auditor_source_sha256": _sha(raw_auditor_source),
                "cr_lambda_1_through_5": {
                    "lower": [1, 2, 3, 4, 5],
                    "upper": [2, 3, 4, 5, 6],
                },
                "q_sigma_range": [0, 1],
                "residual_ratio_range": [0, 1],
                "transport_ratio_range": [0, 1],
                "final_value_interval": [3.1, 3.2],
                "s_upper": [0, 0],
                "d_upper": [0, 0],
                "residual_reconstruction_authority": {
                    "synthetic": True
                },
                "scope": "synthetic raw MAT replay",
                "limitation": "synthetic fixture",
            }
            raw_audit_text = (
                json.dumps(raw_audit_payload, indent=2, sort_keys=True)
                + "\n"
            )
            raw_mat_audit = self._make_file(
                "execution/raw_mat_audit.json", raw_audit_text
            )
            raw_mat_auditor_stdout = self._make_file(
                "execution/raw_mat_auditor.stdout", raw_audit_text
            )
            raw_mat_auditor_stderr = self._make_file(
                "execution/raw_mat_auditor.stderr", ""
            )
            segment_artifacts.extend(
                [
                    ("raw_mat_audit", raw_mat_audit),
                    ("raw_mat_auditor_stdout", raw_mat_auditor_stdout),
                    ("raw_mat_auditor_stderr", raw_mat_auditor_stderr),
                    ("raw_mat_auditor_source", raw_auditor_source),
                ]
            )
        else:
            raw_auditor_source = None
        segment_execution = self._execution_receipt(
            "segment",
            f"{self.kind}_segment",
            launcher,
            segment_artifacts,
            (
                f"{self.kind}_segment:{object_name}:"
                f"nsub={nsub:05d}:piece={piece:05d}"
            ),
        )

        independent_metric_lower: list[Fraction] = []
        independent_metric_upper: list[Fraction] = []
        metric_lower = []
        metric_upper = []
        endpoint_box_records = [
            verifier.parse_hex_bounds(
                endpoint["endpoint_interval"],
                f"fixture endpoint[{index}].interval",
            )
            for index, endpoint in enumerate(endpoint_receipts)
        ]
        segment_box = verifier.FlatBounds(
            (1, 2),
            tuple(
                min(
                    endpoint_box_records[0].lower[coordinate],
                    endpoint_box_records[1].lower[coordinate],
                )
                for coordinate in range(2)
            ),
            tuple(
                max(
                    endpoint_box_records[0].upper[coordinate],
                    endpoint_box_records[1].upper[coordinate],
                )
                for coordinate in range(2)
            ),
        )
        for index, endpoint in enumerate(endpoint_receipts):
            center_record = verifier.parse_hex_array(
                endpoint["center"], f"fixture endpoint[{index}].center"
            )
            own_lower, own_upper = verifier.replay_affine_metric(
                center_record,
                endpoint_box_records[index],
                f"fixture endpoint[{index}].own",
            )
            exact_lower, exact_upper = verifier.replay_affine_metric(
                center_record,
                segment_box,
                f"fixture endpoint[{index}].segment",
            )
            independent_metric_lower.append(exact_lower)
            independent_metric_upper.append(exact_upper)
            safe_lower = verifier.word_fraction(
                _outward_word(exact_lower, upper=False), "safe metric lower"
            )
            safe_upper = verifier.word_fraction(
                _outward_word(exact_upper, upper=True), "safe metric upper"
            )
            metric_lower.append(safe_lower)
            metric_upper.append(safe_upper)
            own_safe_lower = verifier.word_fraction(
                _outward_word(own_lower, upper=False), "own metric lower"
            )
            own_safe_upper = verifier.word_fraction(
                _outward_word(own_upper, upper=True), "own metric upper"
            )
            endpoint["metric_factors"] = _hex_array(
                [own_safe_lower, own_safe_upper], [1, 2]
            )

        lower_by_endpoint = []
        upper_by_endpoint = []
        for endpoint_index in range(2):
            replayed_lower = [
                independent_metric_lower[endpoint_index] * value
                for value in center_lower
            ]
            replayed_upper = [
                independent_metric_upper[endpoint_index] * value
                for value in center_upper
            ]
            safe_lower = [
                verifier.word_fraction(
                    _outward_word(value, upper=False), "safe transported lower"
                )
                for value in replayed_lower
            ]
            safe_upper = [
                verifier.word_fraction(
                    _outward_word(value, upper=True), "safe transported upper"
                )
                for value in replayed_upper
            ]
            lower_by_endpoint.append(safe_lower)
            upper_by_endpoint.append(safe_upper)
            endpoint_receipts[endpoint_index]["endpoint_lower"] = _hex_array(
                safe_lower, [1, 5]
            )
            endpoint_receipts[endpoint_index]["endpoint_upper"] = _hex_array(
                safe_upper, [1, 5]
            )
        cell_lower = [
            max(
                lower_by_endpoint[0][rank],
                lower_by_endpoint[1][rank],
            )
            for rank in range(5)
        ]
        cell_upper = [
            min(
                upper_by_endpoint[0][rank],
                upper_by_endpoint[1][rank],
            )
            for rank in range(5)
        ]

        if self.kind == "value":
            geometry = {
                "object": object_name,
                "piece": piece,
                "number_of_pieces": nsub,
                "q0_rational": _qtext(q0),
                "q1_rational": _qtext(q1),
                "endpoint0_rational": [_qtext(value) for value in point0],
                "endpoint1_rational": [_qtext(value) for value in point1],
                "direction_rational": [
                    _qtext(value) for value in ccw_direction
                ],
            }
            producer_result = {
                "producer_value": {
                    "accepted": True,
                    "value_class": "above_a",
                    "ratio_range": _hex_array(
                        [Fraction(299, 100), Fraction(301, 100)], [1, 2]
                    ),
                    "s_upper": _hex_array([Fraction(0), Fraction(0)], [1, 2]),
                    "d_upper": _hex_array([Fraction(0), Fraction(0)], [1, 2]),
                }
            }
        else:
            geometry = {
                "object": object_name,
                "piece": piece,
                "number_of_pieces": nsub,
                "endpoint0_rational": [_qtext(value) for value in point0],
                "endpoint1_rational": [_qtext(value) for value in point1],
                "ccw_direction_rational": [
                    _qtext(value) for value in ccw_direction
                ],
                "chosen_direction_sign": self.chosen_sign,
            }
            if self.chosen_sign == 1:
                oriented_log = [Fraction(1, 2), Fraction(2)]
                tangential = [Fraction(1), Fraction(10)]
            else:
                oriented_log = [Fraction(-2), Fraction(-1, 2)]
                tangential = [Fraction(-10), Fraction(-1)]
            producer_result = {
                "producer_derivative": {
                    "mu_difference": _hex_array(
                        [Fraction(0), Fraction(2)], [1, 2]
                    ),
                    "angle_error": _word(0.0),
                    "verified_margin": _word(0.0),
                    "oriented_log_ratio_derivative": _hex_array(
                        oriented_log, [1, 2]
                    ),
                    "oriented_tangential_derivative": _hex_array(
                        tangential, [1, 2]
                    ),
                }
            }

        receipt = {
            "schema": verifier.SCHEMA,
            "kind": self.kind,
            "completed": True,
            "scientific_authority": False,
            "independent_replay_required": True,
            "run_host": "liulab-hpc2023",
            "matlab_version": "24.2",
            "computer": "GLNXA64",
            "intlab_root": "/tmp/test-intlab-v12-frozen-v3",
            "geometry": geometry,
            "levels": ["2.968", "3.000"],
            "segment_mat_file": self._record(segment_mat),
            "segment_text_file": self._record(segment_text),
            "fixed_mesh_file": self._record(fixed),
            "interval_runtime_manifest_file": self._record(
                self.runtime_manifest
            ),
            "scientific_source_manifest_file": self._record(
                self.source_manifest
            ),
            "v11_source_manifest_file": self._record(self.v11_manifest),
            "producer_source_manifest_file": self._record(
                self.producer_manifest
            ),
            "audit_wrapper_manifest_file": self._record(
                self.audit_manifest
            ),
            "derivative_overlay_manifest_file": self._record(
                self.derivative_overlay_manifest
            ),
            "polynomial_identity_file": self._record(
                polynomial_identity
            ),
            "polynomial_identity": {
                "schema": verifier.POLYNOMIAL_IDENTITY_SCHEMA,
                "sample_nodes_exact": [
                    str(value) for value in kernel.SAMPLE_NODES
                ],
                "sample_labels": list(kernel.SAMPLE_LABELS),
                "polynomial_degrees": list(
                    kernel.POLYNOMIAL_DEGREES
                ),
                "vandermonde_inverse_exact": [
                    list(row)
                    for row in kernel._VANDERMONDE_INVERSE_TEXT
                ],
                "affine_piola_degree_identity_sha256": (
                    verifier.POLYNOMIAL_IDENTITY_SHA256
                ),
                "polynomial_worker_source_sha256": (
                    source_pins[
                        "typeY_endpoint_candidate_polynomial_enclosure"
                    ]
                ),
                "bernstein_source_sha256": source_pins[
                    "typeY_interval_polynomial_bernstein_range"
                ],
                "bernstein_outward_rounding_certified": True,
            },
            "gap_execution_receipt_file": self._record(
                gap_execution
            ),
            "segment_execution_receipt_file": self._record(
                segment_execution
            ),
            "endpoint_receipts": endpoint_receipts,
            "transport_center_lower": _hex_array(
                _flat_f(center_lower_matrix), [2, 5]
            ),
            "transport_center_upper": _hex_array(
                _flat_f(center_upper_matrix), [2, 5]
            ),
            "transport_metric_lower": _hex_array(metric_lower, [2, 1]),
            "transport_metric_upper": _hex_array(metric_upper, [2, 1]),
            "producer_lower_by_endpoint": _hex_array(
                _flat_f(lower_by_endpoint), [2, 5]
            ),
            "producer_upper_by_endpoint": _hex_array(
                _flat_f(upper_by_endpoint), [2, 5]
            ),
            "producer_cell_lower": _hex_array(cell_lower, [5, 1]),
            "producer_cell_upper": _hex_array(cell_upper, [5, 1]),
            "branches": branches,
            "source_files": source_files,
            "segment_executable_files": executable_files,
            "exporter_file": self._record(exporter),
            **producer_result,
        }
        pins = {
            "VEIGS_SHA256": source_pins["veigs"],
            "PREFIX5_SHA256": source_pins[
                "calc_eigen_bounds_fixed_mesh_cr_prefix5_hardened"
            ],
            "ENDPOINT_WORKER_SHA256": _sha(endpoint_worker),
            "FIXED_MESH_SHA256": _sha(fixed),
            "POLYNOMIAL_WORKER_SHA256": source_pins[
                "typeY_endpoint_candidate_polynomial_enclosure"
            ],
            "GENERALIZED_RESIDUAL_SHA256": source_pins[
                "typeY_generalized_residual_angle_bound"
            ],
            "BERNSTEIN_SHA256": source_pins[
                "typeY_interval_polynomial_bernstein_range"
            ],
            "POSITIVE_RATIONAL_SHA256": source_pins[
                "typeY_positive_polynomial_over_affine_upper"
            ],
            "INTERSECTION_SHA256": source_pins[
                "typeY_intersect_endpoint_eigenvalue_bounds"
            ],
            "INTLAB_ROOT": "/tmp/test-intlab-v12-frozen-v3",
            "RUNTIME_MANIFEST_SHA256": _sha(self.runtime_manifest),
            "SCIENTIFIC_SOURCE_MANIFEST_SHA256": _sha(
                self.source_manifest
            ),
            "V11_SOURCE_MANIFEST_SHA256": _sha(self.v11_manifest),
            "PRODUCER_SOURCE_MANIFEST_SHA256": _sha(
                self.producer_manifest
            ),
            "AUDIT_WRAPPER_MANIFEST_SHA256": _sha(
                self.audit_manifest
            ),
            "AUDIT_WRAPPER_POSTFLIGHT_SHA256": _sha(
                self.audit_postflight
            ),
            "AUDIT_WRAPPER_TRANSPORT_SHA256": _sha(
                self.audit_transport
            ),
            "DERIVATIVE_OVERLAY_MANIFEST_SHA256": _sha(
                self.derivative_overlay_manifest
            ),
            "DERIVATIVE_OVERLAY_WORKER_SHA256": _sha(
                self.overlay_worker
            ),
            "DERIVATIVE_OVERLAY_PATCH_SHA256": _sha(
                self.overlay_patch
            ),
            "DERIVATIVE_OVERLAY_GEOMETRY_SHA256": _sha(
                self.overlay_geometry
            ),
            "RUNTIME_MANIFEST_ENTRY_COUNT": (
                self.runtime_manifest_entry_count
            ),
            "SCIENTIFIC_SOURCE_MANIFEST_ENTRY_COUNT": (
                self.source_manifest_entry_count
            ),
            "V11_SOURCE_MANIFEST_ENTRY_COUNT": (
                self.v11_manifest_entry_count
            ),
            "PRODUCER_SOURCE_MANIFEST_ENTRY_COUNT": (
                self.producer_manifest_entry_count
            ),
            "AUDIT_WRAPPER_MANIFEST_ENTRY_COUNT": (
                self.audit_manifest_entry_count
            ),
            "DERIVATIVE_OVERLAY_MANIFEST_ENTRY_COUNT": (
                self.derivative_overlay_manifest_entry_count
            ),
            "VALUE_LAUNCHER_SHA256": _sha(launcher),
            "BOUNDARY_DERIVATIVE_LAUNCHER_SHA256": _sha(launcher),
            "RAW_VALUE_AUDITOR_SHA256": (
                _sha(raw_auditor_source)
                if raw_auditor_source is not None
                else None
            ),
        }
        if self.kind == "boundary_derivative":
            executable_by_name = {
                item["name"]: item for item in executable_files
            }
            pins["DERIVATIVE_OVERLAY_PATCH_SHA256"] = (
                executable_by_name[
                    "hpc_relative_boundary_v11_segment_patch"
                ]["sha256"]
            )
            pins["DERIVATIVE_OVERLAY_GEOMETRY_SHA256"] = (
                executable_by_name[
                    "typeY_lambda41_rational_rectangle_endpoint"
                ]["sha256"]
            )
        return receipt, pins

    def verify(self) -> dict:
        self.write()
        with mock.patch.multiple(verifier, **self.pins):
            return verifier.verify(self.receipt, self.receipt_path)


class TestAuthorityReceipt(unittest.TestCase):
    def test_transport_and_point_enclosures_are_separate(self) -> None:
        verifier.require_endpoint_transport_and_point_enclosures(
            producer_lower=Fraction(0),
            replayed_lower=Fraction(1),
            replayed_upper=Fraction(9),
            producer_upper=Fraction(10),
            endpoint_lower=Fraction(4),
            point_lower=Fraction(9, 2),
            point_upper=Fraction(11, 2),
            endpoint_upper=Fraction(6),
        )
        with self.assertRaisesRegex(
            verifier.Reject, "producer endpoint transport"
        ):
            verifier.require_endpoint_transport_and_point_enclosures(
                producer_lower=Fraction(2),
                replayed_lower=Fraction(1),
                replayed_upper=Fraction(9),
                producer_upper=Fraction(10),
                endpoint_lower=Fraction(4),
                point_lower=Fraction(9, 2),
                point_upper=Fraction(11, 2),
                endpoint_upper=Fraction(6),
            )
        with self.assertRaisesRegex(
            verifier.Reject, "point enclosure"
        ):
            verifier.require_endpoint_transport_and_point_enclosures(
                producer_lower=Fraction(0),
                replayed_lower=Fraction(1),
                replayed_upper=Fraction(9),
                producer_upper=Fraction(10),
                endpoint_lower=Fraction(5),
                point_lower=Fraction(9, 2),
                point_upper=Fraction(11, 2),
                endpoint_upper=Fraction(6),
            )

    def test_manifest_line_grammar_is_strict(self) -> None:
        digest = "a" * 64
        valid = (
            f"{digest}  /path with spaces/a.m",
            f"{digest}  relative/path with  internal spaces/b.m",
        )
        invalid = (
            f"{digest} /one-space.m",
            f"{digest}   /three-spaces.m",
            f"{digest}  /trailing-space.m ",
            f"{digest}  \t/leading-tab.m",
            f"{digest}  /trailing-tab.m\t",
            f"{digest}  /internal\ttab.m",
            f"{digest}  /non-ascii-\N{SNOWMAN}.m",
            f"{digest}  ",
        )
        for line in valid:
            self.assertIsNotNone(verifier._MANIFEST_LINE.fullmatch(line))
        for line in invalid:
            self.assertIsNone(verifier._MANIFEST_LINE.fullmatch(line))

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def assert_rejected(self, fixture: AuthorityFixture) -> None:
        with self.assertRaises((verifier.Reject, kernel.ReceiptError)):
            fixture.verify()

    def test_synthetic_value_receipt_is_accepted(self) -> None:
        fixture = AuthorityFixture(self.root, kind="value")
        result = fixture.verify()
        self.assertTrue(result["accepted"])
        self.assertEqual(result["value_class"], "above_a")
        self.assertEqual(len(result["execution_receipts"]), 4)
        self.assertEqual(
            [item["kind"] for item in result["execution_receipts"]],
            ["endpoint", "endpoint", "value_gap", "value_segment"],
        )
        for receipt in result["execution_receipts"]:
            self.assertEqual(receipt["warning_token_count"], 0)
            self.assertTrue(receipt["warning_free"])
            self.assertEqual(
                [
                    item["role"]
                    for item in receipt["execution_artifacts"]
                ],
                list(
                    verifier.EXECUTION_ARTIFACT_ROLES[receipt["kind"]]
                ),
            )
            self.assertTrue(
                all(
                    item["byte_count"] > 0
                    or item["role"] == "raw_mat_auditor_stderr"
                    for item in receipt["execution_artifacts"]
                )
            )
        self.assertEqual(
            result["polynomial_identity"]["polynomial_degrees"],
            [3, 4, 4, 6, 4, 4, 6],
        )
        raw_audit = result["execution_receipts"][-1][
            "raw_value_mat_audit"
        ]
        self.assertTrue(raw_audit["completed"])
        self.assertTrue(raw_audit["passed"])
        self.assertTrue(
            result["polynomial_identity"][
                "exact_inverse_vandermonde_verified"
            ]
        )
        piece = fixture.receipt["geometry"]["piece"]
        number_of_pieces = fixture.receipt["geometry"][
            "number_of_pieces"
        ]
        q0 = Fraction(-1) + 2 * Fraction(
            piece - 1, number_of_pieces
        )
        q1 = Fraction(-1) + 2 * Fraction(piece, number_of_pieces)
        self.assertEqual(
            result["segment_geometry"],
            {
                "object": "separator",
                "piece": piece,
                "number_of_pieces": number_of_pieces,
                "q_interval_exact": [str(q0), str(q1)],
                "endpoint_coordinates_exact": [
                    endpoint["endpoint_rational"]
                    for endpoint in fixture.receipt["endpoint_receipts"]
                ],
                "lineage": {
                    "piece": piece,
                    "number_of_pieces": number_of_pieces,
                },
            },
        )
        self.assertEqual(len(result["endpoint_points"]), 2)
        for index, point in enumerate(result["endpoint_points"]):
            endpoint = fixture.receipt["endpoint_receipts"][index]
            center = verifier.parse_hex_array(
                endpoint["center"], f"test endpoint[{index}].center"
            )
            box = verifier.parse_hex_bounds(
                endpoint["endpoint_interval"],
                f"test endpoint[{index}].interval",
            )
            metric_lower, metric_upper = verifier.replay_affine_metric(
                center, box, f"test endpoint[{index}].own_box"
            )
            prefix_lower = verifier.parse_hex_array(
                endpoint["center_lower"],
                f"test endpoint[{index}].center_lower",
            ).values
            prefix_upper = verifier.parse_hex_array(
                endpoint["center_upper"],
                f"test endpoint[{index}].center_upper",
            ).values
            expected_ratio = [
                str(metric_lower * prefix_lower[3] / (metric_upper * prefix_upper[0])),
                str(metric_upper * prefix_upper[3] / (metric_lower * prefix_lower[0])),
            ]
            self.assertEqual(point["endpoint_index"], index)
            self.assertEqual(
                point["coordinate_rational"], endpoint["endpoint_rational"]
            )
            self.assertEqual(
                point["endpoint_cache_sha256"],
                endpoint["mat_file"]["sha256"],
            )
            self.assertEqual(
                point["ratio_enclosure_exact"], expected_ratio
            )

    def test_negative_chosen_direction_is_accepted_and_oriented(self) -> None:
        fixture = AuthorityFixture(
            self.root, kind="boundary_derivative", chosen_sign=-1
        )
        result = fixture.verify()
        self.assertTrue(result["accepted"])
        self.assertEqual(result["counterclockwise_derivative_sign"], -1)
        self.assertEqual(
            result["segment_geometry"][
                "counterclockwise_coordinate_direction_global_exact"
            ],
            [str(value) for value in verifier.EP],
        )
        self.assertEqual(
            result["segment_geometry"][
                "boundary_parameter_velocity_global_exact"
            ],
            [str(verifier.RX * value) for value in verifier.EP],
        )
        self.assertEqual(
            result["segment_geometry"][
                "boundary_parameter_scale_exact"
            ],
            str(verifier.RX),
        )
        coordinate_margin = Fraction(
            result[
                "counterclockwise_log_ratio_derivative_absolute_lower_exact"
            ]
        )
        parameter_margin = Fraction(
            result[
                "boundary_parameter_log_ratio_derivative_absolute_lower_exact"
            ]
        )
        self.assertEqual(
            parameter_margin,
            verifier.RX * coordinate_margin,
        )
        self.assertEqual(
            [item["kind"] for item in result["execution_receipts"]],
            [
                "endpoint",
                "endpoint",
                "boundary_derivative_gap",
                "boundary_derivative_segment",
            ],
        )
        self.assertEqual(
            [item["identity"] for item in result["execution_receipts"]],
            [
                "endpoint:bottom:nsub=00100:node=00049",
                "endpoint:bottom:nsub=00100:node=00050",
                (
                    "boundary_derivative_gap:bottom:"
                    "nsub=00100:piece=00050"
                ),
                (
                    "boundary_derivative_segment:bottom:"
                    "nsub=00100:piece=00050"
                ),
            ],
        )

    def test_warning_token_in_hash_bound_log_is_rejected(self) -> None:
        directory = self.root / "warning-log"
        directory.mkdir()
        fixture = AuthorityFixture(directory, kind="value")
        execution_path = Path(
            fixture.receipt["segment_execution_receipt_file"]["path"]
        )
        execution = json.loads(execution_path.read_text(encoding="utf-8"))
        stdout = _resolve_recorded(
            execution["execution_streams"][0]["path"],
            execution_path.parent,
        )
        stdout.write_bytes(b"run\n\x08Warning: synthetic warning\n")
        execution["execution_streams"][0]["sha256"] = _sha(stdout)
        execution["execution_streams"][0][
            "byte_count"
        ] = stdout.stat().st_size
        execution_path.write_text(
            json.dumps(execution, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        fixture.receipt["segment_execution_receipt_file"][
            "sha256"
        ] = _sha(execution_path)
        self.assert_rejected(fixture)

    def test_schema_num2hex_shape_order_and_unknown_field_mutations(self) -> None:
        mutations = {
            "schema": lambda root: root.__setitem__("schema", "wrong"),
            "unknown": lambda root: root.__setitem__("unexpected", 1),
            "num2hex": lambda root: root["branches"][0]["sample_bounds"][
                "lower_hex"
            ].__setitem__(0, "7ff0000000000000"),
            "shape": lambda root: root["branches"][0]["sample_bounds"].__setitem__(
                "shape", [49, 1]
            ),
            "order": lambda root: root["branches"][0]["sample_bounds"].__setitem__(
                "order", "C"
            ),
            "branch_unknown": lambda root: root["branches"][0].__setitem__(
                "extra", True
            ),
            "polynomial_degree": lambda root: root[
                "polynomial_identity"
            ]["polynomial_degrees"].__setitem__(0, 4),
            "vandermonde_inverse": lambda root: root[
                "polynomial_identity"
            ]["vandermonde_inverse_exact"][1].__setitem__(0, "-14"),
            "bernstein_rounding": lambda root: root[
                "polynomial_identity"
            ].__setitem__(
                "bernstein_outward_rounding_certified", False
            ),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                directory = self.root / name
                directory.mkdir()
                fixture = AuthorityFixture(directory, kind="value")
                mutate(fixture.receipt)
                self.assert_rejected(fixture)

    def test_execution_receipt_stream_mutations_fail_closed(self) -> None:
        def wrong_kind(execution, _path):
            execution["kind"] = "value_segment"

        def wrong_role(execution, _path):
            execution["execution_streams"][0]["role"] = "combined"

        def empty_stdout(execution, _path):
            stdout = _resolve_recorded(
                execution["execution_streams"][0]["path"],
                _path.parent,
            )
            stdout.write_bytes(b"")
            execution["execution_streams"][0]["sha256"] = _sha(stdout)
            execution["execution_streams"][0]["byte_count"] = 0

        def structured_identity(execution, _path):
            execution["identity"] = {"piece": 1}

        def cross_leaf_identity(execution, _path):
            execution["identity"] = (
                "value_gap:path:nsub=00100:piece=00050"
            )

        for name, mutate in {
            "wrong_kind": wrong_kind,
            "wrong_role": wrong_role,
            "empty_stdout": empty_stdout,
            "structured_identity": structured_identity,
            "cross_leaf_identity": cross_leaf_identity,
        }.items():
            with self.subTest(name=name):
                directory = self.root / f"execution-{name}"
                directory.mkdir()
                fixture = AuthorityFixture(directory, kind="value")
                execution_path = Path(
                    fixture.receipt["gap_execution_receipt_file"][
                        "path"
                    ]
                )
                execution = json.loads(
                    execution_path.read_text(encoding="utf-8")
                )
                mutate(execution, execution_path)
                execution_path.write_text(
                    json.dumps(
                        execution, indent=2, sort_keys=True
                    )
                    + "\n",
                    encoding="utf-8",
                )
                fixture.receipt["gap_execution_receipt_file"][
                    "sha256"
                ] = _sha(execution_path)
                self.assert_rejected(fixture)

    def test_execution_artifact_inventory_mutations_fail_closed(self) -> None:
        def wrong_role(execution, _path):
            execution["execution_artifacts"][0]["role"] = "wrong"

        def wrong_order(execution, _path):
            execution["execution_artifacts"][0:2] = reversed(
                execution["execution_artifacts"][0:2]
            )

        def missing(execution, _path):
            execution["execution_artifacts"].pop()

        def empty(execution, execution_path):
            artifact = execution["execution_artifacts"][0]
            path = _resolve_recorded(
                artifact["path"], execution_path.parent
            )
            path.write_bytes(b"")
            artifact.update(
                {
                    "sha256": _sha(path),
                    "byte_count": 0,
                }
            )

        for name, mutate in {
            "wrong_role": wrong_role,
            "wrong_order": wrong_order,
            "missing": missing,
            "empty": empty,
        }.items():
            with self.subTest(name=name):
                directory = self.root / f"execution-artifact-{name}"
                directory.mkdir()
                fixture = AuthorityFixture(directory, kind="value")
                execution_path = Path(
                    fixture.receipt["gap_execution_receipt_file"][
                        "path"
                    ]
                )
                execution = json.loads(
                    execution_path.read_text(encoding="utf-8")
                )
                mutate(execution, execution_path)
                execution_path.write_text(
                    json.dumps(
                        execution, indent=2, sort_keys=True
                    )
                    + "\n",
                    encoding="utf-8",
                )
                fixture.receipt["gap_execution_receipt_file"][
                    "sha256"
                ] = _sha(execution_path)
                self.assert_rejected(fixture)

    def test_raw_value_mat_audit_mutations_fail_closed(self) -> None:
        def mutate_json(
            execution: dict,
            execution_path: Path,
            mutate,
        ) -> None:
            by_role = {
                item["role"]: item
                for item in execution["execution_artifacts"]
            }
            audit_record = by_role["raw_mat_audit"]
            stdout_record = by_role["raw_mat_auditor_stdout"]
            audit_path = _resolve_recorded(
                audit_record["path"], execution_path.parent
            )
            stdout_path = _resolve_recorded(
                stdout_record["path"], execution_path.parent
            )
            payload = json.loads(audit_path.read_text(encoding="utf-8"))
            mutate(payload)
            encoded = (
                json.dumps(payload, indent=2, sort_keys=True) + "\n"
            )
            audit_path.write_text(encoded, encoding="utf-8")
            stdout_path.write_text(encoded, encoding="utf-8")
            for record, path in (
                (audit_record, audit_path),
                (stdout_record, stdout_path),
            ):
                record["sha256"] = _sha(path)
                record["byte_count"] = path.stat().st_size

        def false_pass(execution, execution_path):
            mutate_json(
                execution,
                execution_path,
                lambda payload: payload.__setitem__("passed", False),
            )

        def wrong_input_hash(execution, execution_path):
            mutate_json(
                execution,
                execution_path,
                lambda payload: payload["sha256"].__setitem__(
                    "endpoint0", "0" * 64
                ),
            )

        def wrong_geometry(execution, execution_path):
            mutate_json(
                execution,
                execution_path,
                lambda payload: payload.__setitem__(
                    "number_of_pieces", 101
                ),
            )

        def unknown_json_key(execution, execution_path):
            mutate_json(
                execution,
                execution_path,
                lambda payload: payload.__setitem__("unexpected", True),
            )

        def stdout_differs(execution, execution_path):
            record = next(
                item
                for item in execution["execution_artifacts"]
                if item["role"] == "raw_mat_auditor_stdout"
            )
            path = _resolve_recorded(record["path"], execution_path.parent)
            path.write_bytes(path.read_bytes() + b"\n")
            record["sha256"] = _sha(path)
            record["byte_count"] = path.stat().st_size

        def nonempty_stderr(execution, execution_path):
            record = next(
                item
                for item in execution["execution_artifacts"]
                if item["role"] == "raw_mat_auditor_stderr"
            )
            path = _resolve_recorded(record["path"], execution_path.parent)
            path.write_text("raw auditor diagnostic\n", encoding="utf-8")
            record["sha256"] = _sha(path)
            record["byte_count"] = path.stat().st_size

        for name, mutate in {
            "false_pass": false_pass,
            "wrong_input_hash": wrong_input_hash,
            "wrong_geometry": wrong_geometry,
            "unknown_json_key": unknown_json_key,
            "stdout_differs": stdout_differs,
            "nonempty_stderr": nonempty_stderr,
        }.items():
            with self.subTest(name=name):
                directory = self.root / f"raw-audit-{name}"
                directory.mkdir()
                fixture = AuthorityFixture(directory, kind="value")
                execution_path = Path(
                    fixture.receipt["segment_execution_receipt_file"][
                        "path"
                    ]
                )
                execution = json.loads(
                    execution_path.read_text(encoding="utf-8")
                )
                mutate(execution, execution_path)
                execution_path.write_text(
                    json.dumps(execution, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8",
                )
                fixture.receipt["segment_execution_receipt_file"][
                    "sha256"
                ] = _sha(execution_path)
                self.assert_rejected(fixture)

    def test_rehashed_swapped_and_mixed_execution_artifacts_fail_closed(
        self,
    ) -> None:
        for name in ("swapped_endpoint", "mixed_segment"):
            with self.subTest(name=name):
                directory = self.root / name
                directory.mkdir()
                fixture = AuthorityFixture(directory, kind="value")
                if name == "swapped_endpoint":
                    receipt_record = fixture.receipt[
                        "endpoint_receipts"
                    ][0]["execution_receipt_file"]
                    execution_path = Path(receipt_record["path"])
                    execution = json.loads(
                        execution_path.read_text(encoding="utf-8")
                    )
                    first = execution["execution_artifacts"][0]
                    second = execution["execution_artifacts"][1]
                    for field in ("path", "sha256", "byte_count"):
                        first[field], second[field] = (
                            second[field],
                            first[field],
                        )
                else:
                    receipt_record = fixture.receipt[
                        "segment_execution_receipt_file"
                    ]
                    execution_path = Path(receipt_record["path"])
                    execution = json.loads(
                        execution_path.read_text(encoding="utf-8")
                    )
                    endpoint_mat = fixture.receipt[
                        "endpoint_receipts"
                    ][0]["mat_file"]
                    endpoint_path = Path(endpoint_mat["path"])
                    execution["execution_artifacts"][0].update(
                        {
                            "path": str(endpoint_path),
                            "sha256": _sha(endpoint_path),
                            "byte_count": endpoint_path.stat().st_size,
                        }
                    )
                execution_path.write_text(
                    json.dumps(
                        execution, indent=2, sort_keys=True
                    )
                    + "\n",
                    encoding="utf-8",
                )
                receipt_record["sha256"] = _sha(execution_path)
                self.assert_rejected(fixture)

    def test_exporter_source_is_exactly_pinned(self) -> None:
        fixture = AuthorityFixture(self.root, kind="value")
        exporter = Path(fixture.receipt["exporter_file"]["path"])
        exporter.write_text("% changed exporter\n", encoding="utf-8")
        fixture.receipt["exporter_file"]["sha256"] = _sha(exporter)
        self.assert_rejected(fixture)

    def test_rehashed_launcher_mutation_fails_exact_pin(self) -> None:
        fixture = AuthorityFixture(self.root, kind="value")
        launcher_record = json.loads(
            Path(
                fixture.receipt["gap_execution_receipt_file"]["path"]
            ).read_text(encoding="utf-8")
        )["launcher_file"]
        execution_path = Path(
            fixture.receipt["gap_execution_receipt_file"]["path"]
        )
        launcher = _resolve_recorded(
            launcher_record["path"], execution_path.parent
        )
        launcher.write_bytes(b"# changed synthetic launcher\n")
        new_launcher_digest = _sha(launcher)
        receipt_records = [
            endpoint["execution_receipt_file"]
            for endpoint in fixture.receipt["endpoint_receipts"]
        ] + [
            fixture.receipt["gap_execution_receipt_file"],
            fixture.receipt["segment_execution_receipt_file"],
        ]
        for receipt_record in receipt_records:
            execution_path = Path(receipt_record["path"])
            execution = json.loads(
                execution_path.read_text(encoding="utf-8")
            )
            execution["launcher_file"]["sha256"] = new_launcher_digest
            execution_path.write_text(
                json.dumps(execution, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            receipt_record["sha256"] = _sha(execution_path)
        self.assert_rejected(fixture)

    def test_absolute_execution_paths_are_rejected(self) -> None:
        for role in ("launcher", "stream", "artifact"):
            with self.subTest(role=role):
                directory = self.root / f"absolute-{role}"
                directory.mkdir()
                fixture = AuthorityFixture(directory, kind="value")
                receipt_record = fixture.receipt[
                    "gap_execution_receipt_file"
                ]
                execution_path = Path(receipt_record["path"])
                execution = json.loads(
                    execution_path.read_text(encoding="utf-8")
                )
                if role == "launcher":
                    record = execution["launcher_file"]
                elif role == "stream":
                    record = execution["execution_streams"][0]
                else:
                    record = execution["execution_artifacts"][0]
                record["path"] = str(
                    _resolve_recorded(
                        record["path"], execution_path.parent
                    )
                )
                execution_path.write_text(
                    json.dumps(
                        execution, indent=2, sort_keys=True
                    )
                    + "\n",
                    encoding="utf-8",
                )
                receipt_record["sha256"] = _sha(execution_path)
                self.assert_rejected(fixture)

    def test_execution_receipt_survives_campaign_tree_move(self) -> None:
        original = self.root / "portable-original"
        original.mkdir()
        AuthorityFixture(original, kind="value")
        moved = self.root / "portable-moved"
        original.rename(moved)
        self.assertFalse(original.exists())
        execution_path = moved / "execution" / "segment.json"
        audit = verifier.validate_execution_receipt(
            execution_path,
            _sha(execution_path),
            expected_kind="value_segment",
            label="moved value segment",
            expected_artifact_bindings={
                "segment_mat": (
                    moved / "segment.mat",
                    _sha(moved / "segment.mat"),
                ),
                "segment_text": (
                    moved / "segment.txt",
                    _sha(moved / "segment.txt"),
                ),
            },
        )
        self.assertEqual(
            audit["launcher_file"]["path"],
            str((moved / "authority" / "launcher.py").resolve()),
        )

    def test_portable_sources_and_endpoint_dependencies_ignore_absent_original(
        self,
    ) -> None:
        moved = self.root / "portable-authority-moved"
        moved.mkdir()
        fixture = AuthorityFixture(moved, kind="value")
        absent = self.root / "portable-authority-original"
        self.assertFalse(absent.exists())

        for item in (
            fixture.receipt["source_files"]
            + fixture.receipt["segment_executable_files"]
        ):
            item["recorded_original_path"] = str(
                absent
                / verifier.MANIFEST_ROOT_NAMES[item["manifest_role"]]
                / item["manifest_suffix"]
            )

        for endpoint in fixture.receipt["endpoint_receipts"]:
            dependency_path = Path(
                endpoint["dependency_manifest_file"]["path"]
            )
            lines = dependency_path.read_text(
                encoding="utf-8"
            ).splitlines()
            for offset in range(
                3, len(lines), 3
            ):
                name = lines[offset].split("=", 1)[1]
                original = lines[offset + 1].split("=", 1)[1]
                digest = lines[offset + 2].split("=", 1)[1]
                entry = verifier.semantic_manifest_binding(
                    recorded_path=original,
                    name=name,
                    digest=digest,
                    manifests=self._manifest_union_for_fixture(fixture),
                    label=f"test dependency {name}",
                )
                lines[offset + 1] = (
                    "path="
                    + str(
                        absent
                        / verifier.MANIFEST_ROOT_NAMES[entry.role]
                        / entry.suffix
                    )
                )
            dependency_path.write_text(
                "\n".join(lines) + "\n", encoding="utf-8"
            )
            dependency_digest = _sha(dependency_path)
            endpoint["dependency_manifest_file"][
                "sha256"
            ] = dependency_digest
            endpoint["dependency_manifest_sha256"] = dependency_digest
            execution_path = Path(
                endpoint["execution_receipt_file"]["path"]
            )
            execution = json.loads(
                execution_path.read_text(encoding="utf-8")
            )
            dependency_artifact = next(
                item
                for item in execution["execution_artifacts"]
                if item["role"] == "dependency_manifest"
            )
            dependency_artifact["sha256"] = dependency_digest
            dependency_artifact[
                "byte_count"
            ] = dependency_path.stat().st_size
            execution_path.write_text(
                json.dumps(execution, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            endpoint["execution_receipt_file"]["sha256"] = _sha(
                execution_path
            )
        result = fixture.verify()
        self.assertTrue(result["accepted"])
        self.assertFalse(absent.exists())

    def _manifest_union_for_fixture(
        self, fixture: AuthorityFixture
    ) -> dict:
        specifications = (
            (
                "INTLAB",
                fixture.runtime_manifest,
                fixture.runtime_manifest_entry_count,
            ),
            (
                "scientific",
                fixture.source_manifest,
                fixture.source_manifest_entry_count,
            ),
            (
                "v11",
                fixture.v11_manifest,
                fixture.v11_manifest_entry_count,
            ),
            (
                "producer",
                fixture.producer_manifest,
                fixture.producer_manifest_entry_count,
            ),
            (
                "audit",
                fixture.audit_manifest,
                fixture.audit_manifest_entry_count,
            ),
            (
                "derivative-overlay",
                fixture.derivative_overlay_manifest,
                fixture.derivative_overlay_manifest_entry_count,
            ),
        )
        return verifier.merge_manifest_entries(
            [
                (
                    role,
                    verifier.verify_sha_manifest(
                        path,
                        expected_count=count,
                        label=f"test {role}",
                        role=role,
                    ),
                )
                for role, path, count in specifications
            ]
        )

    def test_portable_source_collision_duplicate_and_substitution_reject(
        self,
    ) -> None:
        mutations = ("collision", "duplicate", "name_substitution")
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                directory = self.root / f"portable-{mutation}"
                directory.mkdir()
                fixture = AuthorityFixture(directory, kind="value")
                source = fixture.receipt["source_files"][0]
                if mutation == "name_substitution":
                    source["manifest_suffix"] = (
                        "substituted/" + source["manifest_suffix"]
                    )
                elif mutation == "duplicate":
                    lines = fixture.v11_manifest.read_text(
                        encoding="utf-8"
                    ).splitlines()
                    lines.append(lines[0])
                    fixture.v11_manifest.write_text(
                        "\n".join(sorted(lines)) + "\n",
                        encoding="utf-8",
                    )
                    digest = _sha(fixture.v11_manifest)
                    fixture.receipt["v11_source_manifest_file"][
                        "sha256"
                    ] = digest
                    fixture.pins["V11_SOURCE_MANIFEST_SHA256"] = digest
                    fixture.pins["V11_SOURCE_MANIFEST_ENTRY_COUNT"] += 1
                else:
                    digest = source["sha256"]
                    basename = f"{source['name']}.m"
                    v11_suffix = (
                        "collision/"
                        + verifier.MANIFEST_ROOT_NAMES["producer"]
                        + "/nested/"
                        + basename
                    )
                    producer_suffix = "nested/" + basename
                    v11_collision = fixture._make_file(
                        (
                            verifier.MANIFEST_ROOT_NAMES["v11"]
                            + "/"
                            + v11_suffix
                        ),
                        Path(
                            source["resolved_file"]["path"]
                        ).read_text(encoding="utf-8"),
                    )
                    producer_collision = fixture._make_file(
                        (
                            verifier.MANIFEST_ROOT_NAMES["producer"]
                            + "/"
                            + producer_suffix
                        ),
                        v11_collision.read_text(encoding="utf-8"),
                    )
                    self.assertEqual(_sha(v11_collision), digest)
                    self.assertEqual(_sha(producer_collision), digest)
                    for manifest, collision_path, pin_name, count_name in (
                        (
                            fixture.v11_manifest,
                            v11_collision,
                            "V11_SOURCE_MANIFEST_SHA256",
                            "V11_SOURCE_MANIFEST_ENTRY_COUNT",
                        ),
                        (
                            fixture.producer_manifest,
                            producer_collision,
                            "PRODUCER_SOURCE_MANIFEST_SHA256",
                            "PRODUCER_SOURCE_MANIFEST_ENTRY_COUNT",
                        ),
                    ):
                        lines = manifest.read_text(
                            encoding="utf-8"
                        ).splitlines()
                        lines.append(
                            f"{digest}  "
                            f"{collision_path.relative_to(fixture.root)}"
                        )
                        manifest.write_text(
                            "\n".join(sorted(lines)) + "\n",
                            encoding="utf-8",
                        )
                        manifest_digest = _sha(manifest)
                        receipt_key = {
                            fixture.v11_manifest: "v11_source_manifest_file",
                            fixture.producer_manifest: (
                                "producer_source_manifest_file"
                            ),
                        }[manifest]
                        fixture.receipt[receipt_key][
                            "sha256"
                        ] = manifest_digest
                        fixture.pins[pin_name] = manifest_digest
                        fixture.pins[count_name] += 1
                    source["recorded_original_path"] = str(
                        fixture.root
                        / verifier.MANIFEST_ROOT_NAMES["v11"]
                        / v11_suffix
                    )
                self.assert_rejected(fixture)

    def test_old_exporter_receipt_schema_is_rejected(self) -> None:
        fixture = AuthorityFixture(self.root, kind="value")
        fixture.receipt["schema"] = (
            "relative-v11-replay-complete-receipt-v3"
        )
        self.assert_rejected(fixture)

    def test_prefix_and_endpoint_warning_audits_fail_closed(self) -> None:
        mutations = {
            "prefix_v3_schema": lambda endpoint: endpoint[
                "prefix5_details"
            ].__setitem__("schema", "hardened-cr-cg-prefix5-details-v3"),
            "prefix_outer_flag": lambda endpoint: endpoint[
                "prefix5_details"
            ].__setitem__("whole_computation_warning_free", False),
            "prefix_outer_message": lambda endpoint: endpoint[
                "prefix5_details"
            ].__setitem__(
                "whole_computation_warning_message", "recorded warning"
            ),
            "prefix_inner_message": lambda endpoint: endpoint[
                "prefix5_details"
            ]["warning_audit"].__setitem__(
                "verified_eigensolver_message", "recorded warning"
            ),
            "prefix_inner_extra": lambda endpoint: endpoint[
                "prefix5_details"
            ]["warning_audit"].__setitem__("extra", ""),
            "endpoint_outer_flag": lambda endpoint: endpoint.__setitem__(
                "whole_computation_warning_free", False
            ),
            "endpoint_outer_id": lambda endpoint: endpoint.__setitem__(
                "whole_computation_warning_id", "warning:id"
            ),
            "endpoint_inner_message": lambda endpoint: endpoint[
                "whole_computation_warning_audit"
            ].__setitem__("post_prefix_message", "recorded warning"),
            "endpoint_inner_extra": lambda endpoint: endpoint[
                "whole_computation_warning_audit"
            ].__setitem__("extra", ""),
            "nested_prefix_disagreement": lambda endpoint: endpoint[
                "whole_computation_warning_audit"
            ]["prefix_audit"].__setitem__(
                "cr_assembly_message", "recorded warning"
            ),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                directory = self.root / f"warning-audit-{name}"
                directory.mkdir()
                fixture = AuthorityFixture(directory, kind="value")
                mutate(fixture.receipt["endpoint_receipts"][0])
                self.assert_rejected(fixture)

    def test_rehashed_polynomial_identity_mutation_fails_closed(
        self,
    ) -> None:
        directory = self.root / "polynomial-source"
        directory.mkdir()
        fixture = AuthorityFixture(directory, kind="value")
        path = Path(fixture.receipt["polynomial_identity_file"]["path"])
        path.write_bytes(path.read_bytes() + b"\n")
        fixture.receipt["polynomial_identity_file"]["sha256"] = _sha(path)
        self.assert_rejected(fixture)

    def test_rank_prefix_transport_and_power_mutations(self) -> None:
        mutations = {
            "nonprefix": lambda root: (
                root["endpoint_receipts"][0]["cr_rank_receipt"][
                    "veigs_index_range"
                ]["values"].__setitem__(3, 5),
                root["endpoint_receipts"][0]["prefix5_details"][
                    "veigs_index_range"
                ]["values"].__setitem__(3, 5),
            ),
            "prefix_disagreement": lambda root: root["endpoint_receipts"][0][
                "prefix5_details"
            ].__setitem__("warning_free_certified", False),
            "negative_metric": lambda root: root["transport_metric_lower"][
                "hex"
            ].__setitem__(0, _word(-1.0)),
            "own_box_metric_used_for_segment": lambda root: (
                root["transport_metric_lower"]["hex"].__setitem__(
                    0,
                    root["endpoint_receipts"][0]["metric_factors"]["hex"][0],
                ),
                root["transport_metric_upper"]["hex"].__setitem__(
                    0,
                    root["endpoint_receipts"][0]["metric_factors"]["hex"][1],
                ),
            ),
            "transport_too_high": lambda root: root[
                "producer_lower_by_endpoint"
            ]["hex"].__setitem__(0, _word(2.0)),
            "cr_correction_formula": lambda root: root["endpoint_receipts"][0][
                "prefix5_details"
            ]["cr_corrected_interval"]["lower_hex"].__setitem__(0, _word(2.0)),
            "power_too_narrow": lambda root: root["branches"][0][
                "producer_power_bounds"
            ]["lower_hex"].__setitem__(0, _word(1.1)),
            "wrong_exact_endpoint": lambda root: root["geometry"][
                "endpoint0_rational"
            ].__setitem__(0, "3/4"),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                directory = self.root / name
                directory.mkdir()
                fixture = AuthorityFixture(directory, kind="value")
                mutate(fixture.receipt)
                self.assert_rejected(fixture)

    def test_manifest_count_path_and_hash_mutations(self) -> None:
        def repin_manifest(fixture: AuthorityFixture) -> None:
            digest = _sha(fixture.source_manifest)
            fixture.receipt["scientific_source_manifest_file"][
                "sha256"
            ] = digest
            fixture.pins["SCIENTIFIC_SOURCE_MANIFEST_SHA256"] = digest

        for name in ("omission", "path", "hash"):
            with self.subTest(name=name):
                directory = self.root / f"manifest-{name}"
                directory.mkdir()
                fixture = AuthorityFixture(directory, kind="value")
                lines = fixture.source_manifest.read_text(
                    encoding="utf-8"
                ).splitlines()
                if name == "omission":
                    lines.pop()
                elif name == "path":
                    digest, _ = lines[0].split("  ", 1)
                    lines[0] = f"{digest}  absent-source.m"
                else:
                    _, path = lines[0].split("  ", 1)
                    lines[0] = f"{'0' * 64}  {path}"
                fixture.source_manifest.write_text(
                    "\n".join(lines) + "\n", encoding="utf-8"
                )
                repin_manifest(fixture)
                self.assert_rejected(fixture)

        fixture = AuthorityFixture(
            self.root / "manifest-unbound-artifact", kind="value"
        )
        unbound = fixture._make_file(
            "unbound/run_relative_value_segment.m",
            "% unbound executable\n",
        )
        fixture.receipt["segment_executable_files"][0].update(
            {"path": str(unbound), "sha256": _sha(unbound)}
        )
        self.assert_rejected(fixture)

        fixture = AuthorityFixture(
            self.root / "manifest-overlay-omission",
            kind="boundary_derivative",
        )
        overlay_lines = fixture.derivative_overlay_manifest.read_text(
            encoding="utf-8"
        ).splitlines()
        fixture.derivative_overlay_manifest.write_text(
            "\n".join(overlay_lines[:-1]) + "\n",
            encoding="utf-8",
        )
        overlay_digest = _sha(fixture.derivative_overlay_manifest)
        fixture.receipt["derivative_overlay_manifest_file"][
            "sha256"
        ] = overlay_digest
        fixture.pins["DERIVATIVE_OVERLAY_MANIFEST_SHA256"] = (
            overlay_digest
        )
        self.assert_rejected(fixture)

    def test_endpoint_dependency_manifest_mutations(self) -> None:
        def repin_endpoint_manifest(
            fixture: AuthorityFixture, endpoint_index: int
        ) -> None:
            endpoint = fixture.receipt["endpoint_receipts"][endpoint_index]
            path = Path(endpoint["dependency_manifest_file"]["path"])
            digest = _sha(path)
            endpoint["dependency_manifest_file"]["sha256"] = digest
            endpoint["dependency_manifest_sha256"] = digest

        for name in ("omission", "malformed", "digest", "unbound_path"):
            with self.subTest(name=name):
                directory = self.root / f"endpoint-dependency-{name}"
                directory.mkdir()
                fixture = AuthorityFixture(directory, kind="value")
                endpoint = fixture.receipt["endpoint_receipts"][0]
                path = Path(endpoint["dependency_manifest_file"]["path"])
                lines = path.read_text(encoding="utf-8").splitlines()
                if name == "omission":
                    del lines[-3:]
                elif name == "malformed":
                    lines[3] = "function=unexpected_dependency"
                elif name == "digest":
                    lines[5] = f"sha256={'0' * 64}"
                else:
                    unbound = fixture._make_file(
                        "unbound/setup_hpc_dependencies.m",
                        "% unbound dependency\n",
                    )
                    lines[4] = f"path={unbound}"
                    lines[5] = f"sha256={_sha(unbound)}"
                path.write_text(
                    "\n".join(lines) + "\n", encoding="utf-8"
                )
                repin_endpoint_manifest(fixture, 0)
                self.assert_rejected(fixture)

    def test_derivative_margin_and_orientation_mutations(self) -> None:
        mutations = {
            "margin_too_large": lambda root: root["producer_derivative"].__setitem__(
                "verified_margin", _word(2.0)
            ),
            "wrong_oriented_log": lambda root: root["producer_derivative"].__setitem__(
                "oriented_log_ratio_derivative",
                _hex_array([Fraction(1, 2), Fraction(3, 2)], [1, 2]),
            ),
            "wrong_tangential": lambda root: root["producer_derivative"].__setitem__(
                "oriented_tangential_derivative",
                _hex_array([Fraction(1), Fraction(5)], [1, 2]),
            ),
            "bad_sign": lambda root: root["geometry"].__setitem__(
                "chosen_direction_sign", 0
            ),
            "wrong_ccw_direction": lambda root: root["geometry"][
                "ccw_direction_rational"
            ].__setitem__(0, "0/1"),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                directory = self.root / name
                directory.mkdir()
                fixture = AuthorityFixture(
                    directory, kind="boundary_derivative", chosen_sign=-1
                )
                mutate(fixture.receipt)
                self.assert_rejected(fixture)


if __name__ == "__main__":
    unittest.main()

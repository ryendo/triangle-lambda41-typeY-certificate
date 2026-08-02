#!/usr/bin/env python3
"""Independent, fail-closed replay of a v11 endpoint-segment receipt.

The replay deliberately does not import NumPy, SciPy, INTLAB output readers,
or any producer source.  Every finite IEEE-754 binary64 endpoint is converted
to its exact rational value.  All polynomial and interval operations are then
performed with :class:`fractions.Fraction`.

This module audits the *derived* part of a v11 receipt.  It does not reconstruct
finite-element matrices from endpoint coefficient vectors.  Consequently the
seven producer-exported sample intervals and the certified cell eigenvalue
boxes are numerical axioms of this replay.  Their provenance is bound by the
required SHA-256 artifact inventory.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import sys
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
from typing import Any, Iterable, Sequence


SCHEMA = "triangle-v11-segment-independent-replay-input-v1"
RESULT_SCHEMA = "triangle-v11-segment-independent-replay-result-v1"
SAMPLE_LABELS = (
    "mass",
    "g_times_energy",
    "g2_times_hf",
    "g_times_mismatch_a_squared",
    "g_times_defect_a_squared",
    "g_times_mismatch_b_squared",
    "g_times_effective_defect_b_squared",
)
POLYNOMIAL_DEGREES = (3, 4, 4, 6, 4, 4, 6)
SAMPLE_NODES = tuple(Fraction(j, 6) for j in range(7))
REQUIRED_ARTIFACT_ROLES = frozenset(
    {
        "endpoint0_cache",
        "endpoint1_cache",
        "fixed_mesh",
        "dependency_manifest",
        "segment_worker",
        "polynomial_worker",
        "bernstein_helper",
        "positive_rational_helper",
        "tight_mu_helper",
        "residual_helper",
    }
)
_HEX_RE = re.compile(
    r"^-?0x(?:0(?:\.0+)?|1\.[0-9a-f]{13})p[+-][0-9]+$"
)
_SHA_RE = re.compile(r"^[0-9a-f]{64}$")


class ReceiptError(ValueError):
    """A malformed, incomplete, or mathematically inconsistent receipt."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ReceiptError(message)


def _exact_keys(
    value: Any,
    required: Iterable[str],
    *,
    optional: Iterable[str] = (),
    context: str,
) -> dict[str, Any]:
    _require(isinstance(value, dict), f"{context} must be an object")
    required_set = set(required)
    optional_set = set(optional)
    keys = set(value)
    missing = required_set - keys
    extra = keys - required_set - optional_set
    _require(not missing, f"{context} is missing keys: {sorted(missing)}")
    _require(not extra, f"{context} has unknown keys: {sorted(extra)}")
    return value


def _json_no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ReceiptError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def load_receipt(path: Path) -> dict[str, Any]:
    try:
        with path.open("r", encoding="utf-8") as stream:
            value = json.load(stream, object_pairs_hook=_json_no_duplicates)
    except (OSError, json.JSONDecodeError) as exc:
        raise ReceiptError(f"cannot read receipt {path}: {exc}") from exc
    _require(isinstance(value, dict), "receipt root must be an object")
    return value


def parse_fraction(text: Any, *, context: str) -> Fraction:
    _require(isinstance(text, str) and text, f"{context} must be a string")
    _require(
        re.fullmatch(r"-?(?:0|[1-9][0-9]*)(?:/[1-9][0-9]*)?", text)
        is not None,
        f"{context} is not a canonical rational",
    )
    try:
        value = Fraction(text)
    except (ValueError, ZeroDivisionError) as exc:
        raise ReceiptError(f"{context} is not a rational") from exc
    _require(str(value) == text, f"{context} is not reduced/canonical")
    return value


def parse_binary64_hex(text: Any, *, context: str) -> Fraction:
    """Return the exact rational represented by a canonical finite binary64."""

    _require(isinstance(text, str), f"{context} must be a hex string")
    _require(_HEX_RE.fullmatch(text) is not None, f"{context} is noncanonical")
    try:
        value = float.fromhex(text)
    except ValueError as exc:
        raise ReceiptError(f"{context} is not a binary64 hex value") from exc
    _require(math.isfinite(value), f"{context} must be finite")
    _require(value != 0.0 or not text.startswith("-"), f"{context} is -0")
    _require(value.hex() == text, f"{context} is not canonical binary64 hex")
    return Fraction.from_float(value)


@dataclass(frozen=True)
class Interval:
    lo: Fraction
    hi: Fraction

    def __post_init__(self) -> None:
        if self.lo > self.hi:
            raise ReceiptError(f"empty interval [{self.lo},{self.hi}]")

    @staticmethod
    def point(value: Fraction | int) -> "Interval":
        q = Fraction(value)
        return Interval(q, q)

    def contains(self, value: Fraction) -> bool:
        return self.lo <= value <= self.hi

    def overlaps(self, other: "Interval") -> bool:
        return self.lo <= other.hi and other.lo <= self.hi

    def contains_zero(self) -> bool:
        return self.lo <= 0 <= self.hi

    def __add__(self, other: "Interval") -> "Interval":
        return Interval(self.lo + other.lo, self.hi + other.hi)

    def __sub__(self, other: "Interval") -> "Interval":
        return Interval(self.lo - other.hi, self.hi - other.lo)

    def __neg__(self) -> "Interval":
        return Interval(-self.hi, -self.lo)

    def __mul__(self, other: "Interval") -> "Interval":
        products = (
            self.lo * other.lo,
            self.lo * other.hi,
            self.hi * other.lo,
            self.hi * other.hi,
        )
        return Interval(min(products), max(products))

    def __truediv__(self, other: "Interval") -> "Interval":
        _require(
            not other.contains_zero(), "division by an interval containing zero"
        )
        reciprocals = (Fraction(1, 1) / other.lo, Fraction(1, 1) / other.hi)
        return self * Interval(min(reciprocals), max(reciprocals))

    def scale(self, scalar: Fraction) -> "Interval":
        return self * Interval.point(scalar)


def parse_interval(value: Any, *, context: str) -> Interval:
    obj = _exact_keys(value, {"lo", "hi"}, context=context)
    return Interval(
        parse_binary64_hex(obj["lo"], context=f"{context}.lo"),
        parse_binary64_hex(obj["hi"], context=f"{context}.hi"),
    )


def parse_interval_vector(
    value: Any, length: int, *, context: str
) -> list[Interval]:
    obj = _exact_keys(value, {"lo", "hi"}, context=context)
    lo = obj["lo"]
    hi = obj["hi"]
    _require(
        isinstance(lo, list) and isinstance(hi, list),
        f"{context}.lo/.hi must be arrays",
    )
    _require(
        len(lo) == length and len(hi) == length,
        f"{context} must have length {length}",
    )
    return [
        Interval(
            parse_binary64_hex(lo[j], context=f"{context}.lo[{j}]"),
            parse_binary64_hex(hi[j], context=f"{context}.hi[{j}]"),
        )
        for j in range(length)
    ]


def parse_interval_matrix(
    value: Any, rows: int, columns: int, *, context: str
) -> list[list[Interval]]:
    obj = _exact_keys(value, {"lo", "hi"}, context=context)
    lo = obj["lo"]
    hi = obj["hi"]
    _require(
        isinstance(lo, list) and isinstance(hi, list),
        f"{context}.lo/.hi must be matrices",
    )
    _require(
        len(lo) == rows and len(hi) == rows,
        f"{context} must have {rows} rows",
    )
    result: list[list[Interval]] = []
    for i in range(rows):
        _require(
            isinstance(lo[i], list)
            and isinstance(hi[i], list)
            and len(lo[i]) == columns
            and len(hi[i]) == columns,
            f"{context}[{i}] must have {columns} columns",
        )
        result.append(
            [
                Interval(
                    parse_binary64_hex(
                        lo[i][j], context=f"{context}.lo[{i}][{j}]"
                    ),
                    parse_binary64_hex(
                        hi[i][j], context=f"{context}.hi[{i}][{j}]"
                    ),
                )
                for j in range(columns)
            ]
        )
    return result


def interval_horner(coefficients: Sequence[Interval], x: Fraction) -> Interval:
    _require(bool(coefficients), "empty polynomial")
    value = coefficients[-1]
    point = Interval.point(x)
    for coefficient in reversed(coefficients[:-1]):
        value = value * point + coefficient
    return value


_VANDERMONDE_INVERSE_TEXT = (
    ("1", "0", "0", "0", "0", "0", "0"),
    ("-147/10", "36", "-45", "40", "-45/2", "36/5", "-1"),
    ("406/5", "-1566/5", "1053/2", "-508", "297", "-486/5", "137/10"),
    ("-441/2", "1044", "-4149/2", "2232", "-2763/2", "468", "-135/2"),
    ("315", "-1674", "3699", "-4356", "2889", "-1026", "153"),
    ("-1134/5", "1296", "-3078", "3888", "-2754", "5184/5", "-162"),
    ("324/5", "-1944/5", "972", "-1296", "972", "-1944/5", "324/5"),
)
VANDERMONDE_INVERSE = tuple(
    tuple(Fraction(entry) for entry in row)
    for row in _VANDERMONDE_INVERSE_TEXT
)


def exact_linear_combination(
    weights: Sequence[Fraction], values: Sequence[Interval]
) -> Interval:
    _require(len(weights) == len(values), "linear combination size mismatch")
    total = Interval.point(0)
    for weight, value in zip(weights, values, strict=True):
        total = total + value.scale(weight)
    return total


def reconstruct_power_from_seven_samples(
    samples: Sequence[Sequence[Interval]],
) -> list[list[Interval]]:
    """Return one ascending power-coefficient row per sample column."""

    _require(len(samples) == 7, "exactly seven sample rows are required")
    width = len(samples[0])
    _require(width > 0, "sample matrix has no columns")
    _require(all(len(row) == width for row in samples), "ragged samples")
    power: list[list[Interval]] = []
    for column in range(width):
        column_samples = [samples[row][column] for row in range(7)]
        coefficients = [
            exact_linear_combination(weights, column_samples)
            for weights in VANDERMONDE_INVERSE
        ]
        for node, original in zip(SAMPLE_NODES, column_samples, strict=True):
            _require(
                interval_horner(coefficients, node).overlaps(original),
                "Vandermonde reconstruction misses an input sample",
            )
        power.append(coefficients)
    return power


def power_to_bernstein(coefficients: Sequence[Interval]) -> list[Interval]:
    degree = len(coefficients) - 1
    _require(degree >= 0, "empty coefficient row")
    result: list[Interval] = []
    for bernstein_index in range(degree + 1):
        weights = [
            Fraction(
                math.comb(bernstein_index, power_index),
                math.comb(degree, power_index),
            )
            for power_index in range(bernstein_index + 1)
        ]
        result.append(
            exact_linear_combination(
                weights, coefficients[: bernstein_index + 1]
            )
        )
    _require(result[0].overlaps(coefficients[0]), "Bernstein endpoint 0 audit")
    endpoint_one = Interval.point(0)
    for coefficient in coefficients:
        endpoint_one = endpoint_one + coefficient
    _require(result[-1].overlaps(endpoint_one), "Bernstein endpoint 1 audit")
    return result


def split_bernstein_half(
    coefficients: Sequence[Interval],
) -> tuple[list[Interval], list[Interval]]:
    degree = len(coefficients) - 1
    work = list(coefficients)
    left = [work[0]]
    right: list[Interval | None] = [None] * (degree + 1)
    right[degree] = work[-1]
    half = Fraction(1, 2)
    for level in range(1, degree + 1):
        active = degree + 1 - level
        work = [
            (work[j] + work[j + 1]).scale(half) for j in range(active)
        ]
        left.append(work[0])
        right[degree - level] = work[-1]
    _require(all(value is not None for value in right), "subdivision failure")
    return left, [value for value in right if value is not None]


def _bernstein_leaf_ranges(
    coefficients: Sequence[Interval], depth: int
) -> list[Interval]:
    if depth == 0:
        return [Interval(min(c.lo for c in coefficients), max(c.hi for c in coefficients))]
    left, right = split_bernstein_half(coefficients)
    return _bernstein_leaf_ranges(left, depth - 1) + _bernstein_leaf_ranges(
        right, depth - 1
    )


def bernstein_range(
    power_coefficients: Sequence[Interval], depth: int
) -> Interval:
    _require(0 <= depth <= 12, "Bernstein depth must lie in [0,12]")
    bernstein = power_to_bernstein(power_coefficients)
    initial = Interval(
        min(c.lo for c in bernstein), max(c.hi for c in bernstein)
    )
    leaves = _bernstein_leaf_ranges(bernstein, depth)
    raw = Interval(
        min(leaf.lo for leaf in leaves), max(leaf.hi for leaf in leaves)
    )
    refined = Interval(max(initial.lo, raw.lo), min(initial.hi, raw.hi))
    _require(
        initial.lo <= refined.lo <= refined.hi <= initial.hi,
        "invalid Bernstein refinement",
    )
    return refined


def _positive_ratio_leaf_uppers(
    numerator: Sequence[Interval],
    denominator: Sequence[Interval],
    depth: int,
) -> list[Fraction]:
    _require(len(denominator) == 2, "denominator must be affine Bernstein data")
    if depth == 0:
        numerator_upper = max(value.hi for value in numerator)
        denominator_lower = min(value.lo for value in denominator)
        _require(
            numerator_upper >= 0,
            "Bernstein data contradict nonnegative-numerator provenance",
        )
        _require(denominator_lower > 0, "nonpositive affine denominator")
        return [numerator_upper / denominator_lower]
    num_left, num_right = split_bernstein_half(numerator)
    den_mid = (denominator[0] + denominator[1]).scale(Fraction(1, 2))
    return _positive_ratio_leaf_uppers(
        num_left, (denominator[0], den_mid), depth - 1
    ) + _positive_ratio_leaf_uppers(
        num_right, (den_mid, denominator[1]), depth - 1
    )


def positive_polynomial_over_affine_upper(
    numerator_power: Sequence[Interval],
    denominator_power: Sequence[Interval],
    depth: int,
) -> Fraction:
    _require(len(denominator_power) == 2, "affine denominator expected")
    numerator_bernstein = power_to_bernstein(numerator_power)
    denominator_bernstein = (
        denominator_power[0],
        denominator_power[0] + denominator_power[1],
    )
    _require(
        min(value.lo for value in denominator_bernstein) > 0,
        "affine denominator is not positive",
    )
    return max(
        _positive_ratio_leaf_uppers(
            numerator_bernstein, denominator_bernstein, depth
        )
    )


def polynomial_convolution(
    first: Sequence[Interval], second: Sequence[Interval]
) -> list[Interval]:
    result = [Interval.point(0) for _ in range(len(first) + len(second) - 1)]
    for i, left in enumerate(first):
        for j, right in enumerate(second):
            result[i + j] = result[i + j] + left * right
    return result


def polynomial_subtract(
    first: Sequence[Interval], second: Sequence[Interval]
) -> list[Interval]:
    _require(len(first) == len(second), "polynomial subtraction size mismatch")
    return [left - right for left, right in zip(first, second, strict=True)]


def sqrt_fraction_bounds(value: Fraction, bits: int) -> tuple[Fraction, Fraction]:
    """Dyadic lower and upper bounds for ``sqrt(value)``."""

    _require(value >= 0, "square root of a negative rational")
    _require(64 <= bits <= 4096, "sqrt_bits must lie in [64,4096]")
    if value == 0:
        return Fraction(0), Fraction(0)
    scale = 1 << bits
    scaled_numerator = value.numerator * scale * scale
    quotient_floor = scaled_numerator // value.denominator
    root_floor = math.isqrt(quotient_floor)
    lower = Fraction(root_floor, scale)
    if root_floor * root_floor * value.denominator == scaled_numerator:
        return lower, lower
    return lower, Fraction(root_floor + 1, scale)


def interval_sqrt(value: Interval, bits: int) -> Interval:
    _require(value.lo >= 0, "square root interval has a negative lower endpoint")
    lower, _ = sqrt_fraction_bounds(value.lo, bits)
    _, upper = sqrt_fraction_bounds(value.hi, bits)
    return Interval(lower, upper)


def _hull(values: Sequence[Interval]) -> Interval:
    _require(bool(values), "empty hull")
    return Interval(min(value.lo for value in values), max(value.hi for value in values))


def _interval_power(value: Interval, exponent: int) -> Interval:
    _require(exponent >= 0, "negative interval exponent")
    result = Interval.point(1)
    for _ in range(exponent):
        result = result * value
    return result


def _parse_exact_vector(value: Any, length: int, *, context: str) -> list[Fraction]:
    _require(
        isinstance(value, list) and len(value) == length,
        f"{context} must have length {length}",
    )
    return [
        parse_fraction(entry, context=f"{context}[{index}]")
        for index, entry in enumerate(value)
    ]


def _affine_point(
    origin: Sequence[Fraction],
    basis_xi: Sequence[Fraction],
    basis_eta: Sequence[Fraction],
    local: Sequence[Fraction],
) -> list[Fraction]:
    return [
        origin[j] + local[0] * basis_xi[j] + local[1] * basis_eta[j]
        for j in range(2)
    ]


@dataclass(frozen=True)
class GeometryReplay:
    endpoint0: tuple[Fraction, Fraction]
    endpoint1: tuple[Fraction, Fraction]
    direction: tuple[Fraction, Fraction]
    endpoint0_bounds: tuple[Interval, Interval]
    endpoint1_bounds: tuple[Interval, Interval]
    direction_bounds: tuple[Interval, Interval]
    t_reference: Interval
    t_lower: Fraction
    direction_norm_upper: Fraction
    direction_orientation: int


def replay_geometry(value: Any, sqrt_bits: int) -> GeometryReplay:
    obj = _exact_keys(
        value,
        {
            "origin_exact",
            "basis_xi_exact",
            "basis_eta_exact",
            "endpoint0_local_exact",
            "endpoint1_local_exact",
            "direction_local_exact",
            "endpoint0_bounds",
            "endpoint1_bounds",
            "direction_bounds",
            "t_reference_bounds",
        },
        context="geometry",
    )
    origin = _parse_exact_vector(obj["origin_exact"], 2, context="geometry.origin_exact")
    basis_xi = _parse_exact_vector(
        obj["basis_xi_exact"], 2, context="geometry.basis_xi_exact"
    )
    basis_eta = _parse_exact_vector(
        obj["basis_eta_exact"], 2, context="geometry.basis_eta_exact"
    )
    local0 = _parse_exact_vector(
        obj["endpoint0_local_exact"], 2, context="geometry.endpoint0_local_exact"
    )
    local1 = _parse_exact_vector(
        obj["endpoint1_local_exact"], 2, context="geometry.endpoint1_local_exact"
    )
    direction_local = _parse_exact_vector(
        obj["direction_local_exact"], 2, context="geometry.direction_local_exact"
    )
    endpoint0 = _affine_point(origin, basis_xi, basis_eta, local0)
    endpoint1 = _affine_point(origin, basis_xi, basis_eta, local1)
    direction = [
        direction_local[0] * basis_xi[j] + direction_local[1] * basis_eta[j]
        for j in range(2)
    ]
    _require(direction != [0, 0], "zero segment direction")

    delta = [endpoint1[j] - endpoint0[j] for j in range(2)]
    _require(delta != [0, 0], "coincident exact segment endpoints")
    _require(
        delta[0] * direction[1] - delta[1] * direction[0] == 0,
        "segment endpoints and declared direction are not collinear",
    )
    orientation_dot = delta[0] * direction[0] + delta[1] * direction[1]
    _require(orientation_dot != 0, "segment direction is orthogonal to its chord")
    direction_orientation = 1 if orientation_dot > 0 else -1

    endpoint0_bounds = parse_interval_vector(
        obj["endpoint0_bounds"], 2, context="geometry.endpoint0_bounds"
    )
    endpoint1_bounds = parse_interval_vector(
        obj["endpoint1_bounds"], 2, context="geometry.endpoint1_bounds"
    )
    direction_bounds = parse_interval_vector(
        obj["direction_bounds"], 2, context="geometry.direction_bounds"
    )
    for index in range(2):
        _require(
            endpoint0_bounds[index].contains(endpoint0[index]),
            f"endpoint0 exact coordinate {index} escapes its bounds",
        )
        _require(
            endpoint1_bounds[index].contains(endpoint1[index]),
            f"endpoint1 exact coordinate {index} escapes its bounds",
        )
        _require(
            direction_bounds[index].contains(direction[index]),
            f"direction exact coordinate {index} escapes its bounds",
        )

    t_reference = parse_interval(
        obj["t_reference_bounds"], context="geometry.t_reference_bounds"
    )
    _require(t_reference.lo > 0, "t_reference is not positive")
    t_lower = min(endpoint0[1], endpoint1[1])
    _require(t_lower > 0, "segment height is not positive")
    s_hull = (min(endpoint0[0], endpoint1[0]), max(endpoint0[0], endpoint1[0]))
    t_hull = (min(endpoint0[1], endpoint1[1]), max(endpoint0[1], endpoint1[1]))
    _require(s_hull[0] > Fraction(1, 2), "segment leaves s>1/2")
    corner_norms = (
        s_hull[0] ** 2 + t_hull[0] ** 2,
        s_hull[0] ** 2 + t_hull[1] ** 2,
        s_hull[1] ** 2 + t_hull[0] ** 2,
        s_hull[1] ** 2 + t_hull[1] ** 2,
    )
    _require(max(corner_norms) < 1, "segment leaves the normalized triangle domain")

    direction_square_upper = sum(
        max(abs(component.lo), abs(component.hi)) ** 2
        for component in direction_bounds
    )
    _, direction_norm_upper = sqrt_fraction_bounds(
        direction_square_upper, sqrt_bits
    )
    return GeometryReplay(
        endpoint0=tuple(endpoint0),
        endpoint1=tuple(endpoint1),
        direction=tuple(direction),
        endpoint0_bounds=tuple(endpoint0_bounds),
        endpoint1_bounds=tuple(endpoint1_bounds),
        direction_bounds=tuple(direction_bounds),
        t_reference=t_reference,
        t_lower=t_lower,
        direction_norm_upper=direction_norm_upper,
        direction_orientation=direction_orientation,
    )


def verify_g_samples(
    g_samples: Sequence[Interval], geometry: GeometryReplay
) -> None:
    y0 = geometry.endpoint0[1]
    y1 = geometry.endpoint1[1]
    for index, (theta, sample) in enumerate(
        zip(SAMPLE_NODES, g_samples, strict=True)
    ):
        exact_height = (1 - theta) * y0 + theta * y1
        geometric_g = Interval.point(exact_height) / geometry.t_reference
        _require(
            geometric_g.overlaps(sample),
            f"g sample {index} is inconsistent with exact geometry",
        )


@dataclass(frozen=True)
class BranchReplay:
    rank: int
    power: tuple[tuple[Interval, ...], ...]
    g_power: tuple[Interval, Interval]
    mass_range: Interval
    energy_numerator_range: Interval
    hf_numerator_range: Interval
    g_range: Interval
    energy_range: Interval
    rayleigh_range: Interval
    sigma_range: Interval
    gamma: Fraction
    epsilon_a_upper: Fraction
    epsilon_b_upper: Fraction
    selected_mode: str
    epsilon_upper: Fraction
    angle_upper: Fraction


def _parse_settings(value: Any) -> tuple[int, int, int]:
    obj = _exact_keys(
        value,
        {
            "sample_nodes_exact",
            "sample_labels",
            "polynomial_degrees",
            "subdivision_depth",
            "mu_subdivision_depth",
            "sqrt_bits",
        },
        context="settings",
    )
    nodes = obj["sample_nodes_exact"]
    _require(isinstance(nodes, list) and len(nodes) == 7, "seven nodes required")
    parsed_nodes = tuple(
        parse_fraction(node, context=f"settings.sample_nodes_exact[{index}]")
        for index, node in enumerate(nodes)
    )
    _require(parsed_nodes == SAMPLE_NODES, "sample nodes are not j/6")
    _require(
        obj["sample_labels"] == list(SAMPLE_LABELS), "sample labels/order changed"
    )
    _require(
        obj["polynomial_degrees"] == list(POLYNOMIAL_DEGREES),
        "polynomial degree contract changed",
    )
    subdivision_depth = obj["subdivision_depth"]
    mu_depth = obj["mu_subdivision_depth"]
    sqrt_bits = obj["sqrt_bits"]
    _require(
        isinstance(subdivision_depth, int)
        and not isinstance(subdivision_depth, bool)
        and subdivision_depth == 8,
        "v11 subdivision_depth must be 8",
    )
    _require(
        isinstance(mu_depth, int)
        and not isinstance(mu_depth, bool)
        and mu_depth == 10,
        "v11 mu_subdivision_depth must be 10",
    )
    _require(
        isinstance(sqrt_bits, int) and not isinstance(sqrt_bits, bool),
        "sqrt_bits must be an integer",
    )
    _require(64 <= sqrt_bits <= 4096, "sqrt_bits outside [64,4096]")
    return subdivision_depth, mu_depth, sqrt_bits


def _parse_cell_eigenvalues(value: Any) -> tuple[Interval, ...]:
    boxes = parse_interval_vector(value, 5, context="cell_eigenvalues")
    _require(all(box.lo > 0 for box in boxes), "nonpositive eigenvalue lower bound")
    for lower_index, upper_index in ((0, 1), (2, 3), (3, 4)):
        _require(
            boxes[upper_index].lo - boxes[lower_index].hi > 0,
            "required eigenvalue gap "
            f"{lower_index + 1}/{upper_index + 1} is not positive",
        )
    return tuple(boxes)


def replay_branch(
    value: Any,
    *,
    cell_eigenvalues: Sequence[Interval],
    geometry: GeometryReplay,
    subdivision_depth: int,
    sqrt_bits: int,
) -> BranchReplay:
    obj = _exact_keys(
        value,
        {"rank", "sample_bounds", "g_sample_bounds", "sigma_endpoints"},
        context="branch",
    )
    rank = obj["rank"]
    _require(
        isinstance(rank, int)
        and not isinstance(rank, bool)
        and rank in (1, 4),
        "branch rank must be 1 or 4",
    )
    samples = parse_interval_matrix(
        obj["sample_bounds"], 7, 7, context=f"branch[{rank}].sample_bounds"
    )
    g_samples = parse_interval_vector(
        obj["g_sample_bounds"], 7, context=f"branch[{rank}].g_sample_bounds"
    )
    sigma_endpoints_raw = obj["sigma_endpoints"]
    _require(
        isinstance(sigma_endpoints_raw, list) and len(sigma_endpoints_raw) == 2,
        f"branch[{rank}] needs two sigma endpoints",
    )
    sigma_endpoints = [
        parse_interval(
            entry, context=f"branch[{rank}].sigma_endpoints[{index}]"
        )
        for index, entry in enumerate(sigma_endpoints_raw)
    ]
    _require(
        all(sigma.lo > 0 for sigma in sigma_endpoints),
        f"branch[{rank}] has a nonpositive shift",
    )
    verify_g_samples(g_samples, geometry)

    power = reconstruct_power_from_seven_samples(samples)
    g_power_full = reconstruct_power_from_seven_samples([[x] for x in g_samples])[0]
    for label, coefficients, degree in zip(
        SAMPLE_LABELS, power, POLYNOMIAL_DEGREES, strict=True
    ):
        for index, coefficient in enumerate(coefficients[degree + 1 :], degree + 1):
            _require(
                coefficient.contains_zero(),
                f"branch[{rank}] {label} coefficient {index} contradicts degree {degree}",
            )
    for index, coefficient in enumerate(g_power_full[2:], 2):
        _require(
            coefficient.contains_zero(),
            f"branch[{rank}] g coefficient {index} contradicts affine dependence",
        )

    trimmed = [
        tuple(coefficients[: degree + 1])
        for coefficients, degree in zip(power, POLYNOMIAL_DEGREES, strict=True)
    ]
    g_power = tuple(g_power_full[:2])
    mass_range = bernstein_range(trimmed[0], subdivision_depth)
    energy_numerator_range = bernstein_range(trimmed[1], subdivision_depth)
    hf_numerator_range = bernstein_range(trimmed[2], subdivision_depth)
    g_range = bernstein_range(g_power, subdivision_depth)
    _require(mass_range.lo > 0, f"branch[{rank}] mass is not positive")
    _require(g_range.lo > 0, f"branch[{rank}] g is not positive")

    mismatch_a_upper = positive_polynomial_over_affine_upper(
        trimmed[3], g_power, subdivision_depth
    )
    defect_a_upper = positive_polynomial_over_affine_upper(
        trimmed[4], g_power, subdivision_depth
    )
    mismatch_b_upper = positive_polynomial_over_affine_upper(
        trimmed[5], g_power, subdivision_depth
    )
    defect_b_upper = positive_polynomial_over_affine_upper(
        trimmed[6], g_power, subdivision_depth
    )
    energy_upper = positive_polynomial_over_affine_upper(
        trimmed[1], g_power, subdivision_depth
    )
    energy_lower = max(
        cell_eigenvalues[0].lo * mass_range.lo,
        max(Fraction(0), energy_numerator_range.lo) / g_range.hi,
    )
    _require(
        energy_lower > 0 and energy_upper >= energy_lower,
        f"branch[{rank}] invalid energy enclosure",
    )
    energy_range = Interval(energy_lower, energy_upper)
    rayleigh_from_forms = energy_range / mass_range
    rayleigh_range = Interval(
        max(cell_eigenvalues[0].lo, rayleigh_from_forms.lo),
        rayleigh_from_forms.hi,
    )
    _require(rayleigh_range.lo > 0, f"branch[{rank}] nonpositive Rayleigh bound")

    sigma_range = _hull(sigma_endpoints)
    if rank == 1:
        gamma = Fraction(1) - sigma_range.hi / cell_eigenvalues[1].lo
    else:
        gamma = min(
            sigma_range.lo / cell_eigenvalues[2].hi - 1,
            Fraction(1) - sigma_range.hi / cell_eigenvalues[4].lo,
        )
    _require(gamma > 0, f"branch[{rank}] relative gap is not positive")

    sqrt_mismatch_a = interval_sqrt(
        Interval(Fraction(0), mismatch_a_upper), sqrt_bits
    ).hi
    sqrt_defect_a = interval_sqrt(
        Interval(Fraction(0), defect_a_upper), sqrt_bits
    ).hi
    sqrt_mismatch_b = interval_sqrt(
        Interval(Fraction(0), mismatch_b_upper), sqrt_bits
    ).hi
    sqrt_defect_b = interval_sqrt(
        Interval(Fraction(0), defect_b_upper), sqrt_bits
    ).hi
    sqrt_lambda1_lower = sqrt_fraction_bounds(
        cell_eigenvalues[0].lo, sqrt_bits
    )[0]
    sqrt_mass_lower = sqrt_fraction_bounds(mass_range.lo, sqrt_bits)[0]
    sqrt_rayleigh_lower = sqrt_fraction_bounds(
        rayleigh_range.lo, sqrt_bits
    )[0]
    _require(
        sqrt_lambda1_lower > 0
        and sqrt_mass_lower > 0
        and sqrt_rayleigh_lower > 0,
        f"branch[{rank}] square-root denominator is not positive",
    )
    epsilon_a = (
        sqrt_mismatch_a
        + sigma_range.hi * sqrt_defect_a / sqrt_lambda1_lower
    ) / sqrt_mass_lower
    epsilon_b = (
        sqrt_mismatch_b + sqrt_defect_b / sqrt_lambda1_lower
    ) / sqrt_mass_lower
    if epsilon_a <= epsilon_b:
        selected_mode = "A"
        epsilon = epsilon_a
    else:
        selected_mode = "B"
        epsilon = epsilon_b
    angle = epsilon / (gamma * sqrt_rayleigh_lower)
    _require(angle < 1, f"branch[{rank}] residual angle is not informative")
    return BranchReplay(
        rank=rank,
        power=tuple(tuple(row) for row in trimmed),
        g_power=g_power,
        mass_range=mass_range,
        energy_numerator_range=energy_numerator_range,
        hf_numerator_range=hf_numerator_range,
        g_range=g_range,
        energy_range=energy_range,
        rayleigh_range=rayleigh_range,
        sigma_range=sigma_range,
        gamma=gamma,
        epsilon_a_upper=epsilon_a,
        epsilon_b_upper=epsilon_b,
        selected_mode=selected_mode,
        epsilon_upper=epsilon,
        angle_upper=angle,
    )


@dataclass(frozen=True)
class DerivativeReplay:
    mu_difference: Interval
    denominator_range: Interval
    angle_error_upper: Fraction
    verified_margin_lower: Fraction


@dataclass(frozen=True)
class ValueReplay:
    s_upper: tuple[Fraction, Fraction]
    d_upper: tuple[Fraction, Fraction]
    sigma_quotient_range: Interval
    residual_ratio_range: Interval
    transport_ratio_range: Interval
    ratio_range: Interval


def replay_value_ratio(
    rank1: BranchReplay,
    rank4: BranchReplay,
    cell_eigenvalues: Sequence[Interval],
    sigma_by_endpoint: Sequence[Sequence[Fraction]],
    sqrt_bits: int,
) -> ValueReplay:
    """Replay the residual enclosure of ``lambda_4/lambda_1``.

    ``sigma_by_endpoint[e][r]`` uses endpoint index ``e`` and rank-column
    order ``r=0,1`` for ranks one and four.
    """

    _require(rank1.rank == 1 and rank4.rank == 4, "branch order mismatch")
    _require(
        len(sigma_by_endpoint) == 2
        and all(len(row) == 2 for row in sigma_by_endpoint),
        "sigma_by_endpoint must be 2 by 2",
    )
    _require(
        all(value > 0 for row in sigma_by_endpoint for value in row),
        "sigma_by_endpoint contains a nonpositive value",
    )
    branches = (rank1, rank4)
    s_values: list[Fraction] = []
    d_values: list[Fraction] = []
    for branch in branches:
        # This is algebraically the same quantity as branch.angle_upper, but
        # recomputing it here keeps the value certificate independent of any
        # producer label or stored s-value.
        sqrt_rayleigh_lower = sqrt_fraction_bounds(
            branch.rayleigh_range.lo, sqrt_bits
        )[0]
        _require(sqrt_rayleigh_lower > 0, "nonpositive Rayleigh square root")
        s_upper = branch.epsilon_upper / (
            branch.gamma * sqrt_rayleigh_lower
        )
        _require(s_upper < 1, f"rank {branch.rank}: s is not below one")
        denominator_squared = branch.rayleigh_range.lo * (
            1 - s_upper * s_upper
        )
        sqrt_denominator_lower = sqrt_fraction_bounds(
            denominator_squared, sqrt_bits
        )[0]
        _require(
            sqrt_denominator_lower > 0,
            f"rank {branch.rank}: d denominator is not positive",
        )
        d_upper = branch.epsilon_upper / sqrt_denominator_lower
        _require(d_upper < 1, f"rank {branch.rank}: d is not below one")
        s_values.append(s_upper)
        d_values.append(d_upper)

    sigma_quotients = [
        sigma_by_endpoint[index][1] / sigma_by_endpoint[index][0]
        for index in range(2)
    ]
    sigma_quotient_range = Interval(
        min(sigma_quotients), max(sigma_quotients)
    )
    d1, d4 = d_values
    residual_ratio_range = Interval(
        sigma_quotient_range.lo * (1 - d1) / (1 + d4),
        sigma_quotient_range.hi * (1 + d1) / (1 - d4),
    )
    transport_ratio_range = Interval(
        cell_eigenvalues[3].lo / cell_eigenvalues[0].hi,
        cell_eigenvalues[3].hi / cell_eigenvalues[0].lo,
    )
    ratio_range = Interval(
        max(residual_ratio_range.lo, transport_ratio_range.lo),
        min(residual_ratio_range.hi, transport_ratio_range.hi),
    )
    return ValueReplay(
        s_upper=(s_values[0], s_values[1]),
        d_upper=(d_values[0], d_values[1]),
        sigma_quotient_range=sigma_quotient_range,
        residual_ratio_range=residual_ratio_range,
        transport_ratio_range=transport_ratio_range,
        ratio_range=ratio_range,
    )


def replay_derivative(
    rank1: BranchReplay,
    rank4: BranchReplay,
    geometry: GeometryReplay,
    mu_depth: int,
) -> DerivativeReplay:
    _require(rank1.rank == 1 and rank4.rank == 4, "branch order mismatch")
    _require(
        rank1.g_power == rank4.g_power,
        "rank-one and rank-four g reconstructions are not identical",
    )
    energy1 = rank1.power[1]
    hf1 = rank1.power[2]
    energy4 = rank4.power[1]
    hf4 = rank4.power[2]
    numerator = polynomial_subtract(
        polynomial_convolution(hf4, energy1),
        polynomial_convolution(hf1, energy4),
    )
    denominator = polynomial_convolution(
        rank1.g_power, polynomial_convolution(energy1, energy4)
    )
    _require(
        len(numerator) == 9 and len(denominator) == 10,
        "tight derivative polynomial degrees are wrong",
    )
    numerator_range = bernstein_range(numerator, mu_depth)
    denominator_bernstein_range = bernstein_range(denominator, mu_depth)
    known_denominator_lower = (
        min(rank1.g_range.lo, rank4.g_range.lo) ** 3
        * rank1.energy_range.lo
        * rank4.energy_range.lo
    )
    denominator_range = Interval(
        max(known_denominator_lower, denominator_bernstein_range.lo),
        denominator_bernstein_range.hi,
    )
    _require(
        denominator_range.lo > 0
        and denominator_range.hi >= denominator_range.lo,
        "tight derivative denominator is not positive",
    )
    mu_difference = numerator_range / denominator_range
    angle_error = (
        2
        * geometry.direction_norm_upper
        / geometry.t_lower
        * (rank1.angle_upper + rank4.angle_upper)
    )
    margin = mu_difference.lo - angle_error
    return DerivativeReplay(
        mu_difference=mu_difference,
        denominator_range=denominator_range,
        angle_error_upper=angle_error,
        verified_margin_lower=margin,
    )


def verify_artifacts(
    value: Any, *, receipt_path: Path, artifacts_root: Path | None
) -> dict[str, str]:
    _require(isinstance(value, list), "artifacts must be an array")
    root = (
        artifacts_root.resolve()
        if artifacts_root is not None
        else receipt_path.parent.resolve()
    )
    roles: set[str] = set()
    paths: set[str] = set()
    verified: dict[str, str] = {}
    for index, raw in enumerate(value):
        obj = _exact_keys(
            raw, {"role", "path", "sha256"}, context=f"artifacts[{index}]"
        )
        role = obj["role"]
        relative = obj["path"]
        digest = obj["sha256"]
        _require(
            isinstance(role, str) and role,
            f"artifacts[{index}].role must be nonempty",
        )
        _require(role not in roles, f"duplicate artifact role: {role}")
        _require(
            isinstance(relative, str)
            and relative
            and not os.path.isabs(relative)
            and "\\" not in relative,
            f"artifact {role} path must be a portable relative path",
        )
        pure_parts = Path(relative).parts
        _require(
            ".." not in pure_parts and "." not in pure_parts,
            f"artifact {role} path contains traversal",
        )
        _require(relative not in paths, f"duplicate artifact path: {relative}")
        _require(
            isinstance(digest, str) and _SHA_RE.fullmatch(digest) is not None,
            f"artifact {role} has a malformed SHA-256",
        )
        path = (root / relative).resolve()
        try:
            path.relative_to(root)
        except ValueError as exc:
            raise ReceiptError(f"artifact {role} escapes artifact root") from exc
        _require(path.is_file(), f"artifact {role} is missing: {path}")
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        _require(actual == digest, f"artifact {role} SHA-256 mismatch")
        roles.add(role)
        paths.add(relative)
        verified[role] = digest
    _require(
        roles == REQUIRED_ARTIFACT_ROLES,
        "artifact roles differ from required inventory: "
        f"missing={sorted(REQUIRED_ARTIFACT_ROLES - roles)}, "
        f"extra={sorted(roles - REQUIRED_ARTIFACT_ROLES)}",
    )
    return verified


def _fraction_outward_hex(value: Fraction, *, upper: bool) -> str:
    candidate = float(value)
    _require(math.isfinite(candidate), "result does not fit binary64")
    exact_candidate = Fraction.from_float(candidate)
    if upper and exact_candidate < value:
        candidate = math.nextafter(candidate, math.inf)
    if not upper and exact_candidate > value:
        candidate = math.nextafter(candidate, -math.inf)
    return candidate.hex()


def _fraction_json(value: Fraction, *, direction: str) -> dict[str, str]:
    _require(direction in {"lower", "upper"}, "unknown rounding direction")
    return {
        "exact": str(value),
        "binary64_hex": _fraction_outward_hex(
            value, upper=(direction == "upper")
        ),
        "rounding": direction,
    }


def _interval_json(value: Interval) -> dict[str, Any]:
    return {
        "lo": _fraction_json(value.lo, direction="lower"),
        "hi": _fraction_json(value.hi, direction="upper"),
    }


def _check_claims(value: Any, branches: Sequence[BranchReplay], derivative: DerivativeReplay) -> None:
    obj = _exact_keys(
        value,
        {
            "branch_epsilon_upper",
            "branch_angle_upper",
            "mu_difference",
            "angle_error_upper",
            "verified_margin_lower",
        },
        context="claims",
    )
    eps = parse_interval_vector(
        {"lo": obj["branch_epsilon_upper"], "hi": obj["branch_epsilon_upper"]},
        2,
        context="claims.branch_epsilon_upper",
    )
    angles = parse_interval_vector(
        {"lo": obj["branch_angle_upper"], "hi": obj["branch_angle_upper"]},
        2,
        context="claims.branch_angle_upper",
    )
    for index, branch in enumerate(branches):
        _require(
            eps[index].hi >= branch.epsilon_upper,
            f"producer epsilon claim {index} is below independent replay",
        )
        _require(
            angles[index].hi >= branch.angle_upper,
            f"producer angle claim {index} is below independent replay",
        )
    mu = parse_interval(obj["mu_difference"], context="claims.mu_difference")
    _require(
        mu.lo <= derivative.mu_difference.lo
        and derivative.mu_difference.hi <= mu.hi,
        "producer mu-difference interval does not contain independent replay",
    )
    angle_error = parse_binary64_hex(
        obj["angle_error_upper"], context="claims.angle_error_upper"
    )
    margin = parse_binary64_hex(
        obj["verified_margin_lower"], context="claims.verified_margin_lower"
    )
    _require(
        angle_error >= derivative.angle_error_upper,
        "producer angle-error upper bound is too small",
    )
    _require(
        margin <= derivative.verified_margin_lower,
        "producer margin lower bound is too large",
    )


def replay_receipt(
    receipt: dict[str, Any],
    *,
    receipt_path: Path,
    artifacts_root: Path | None = None,
) -> dict[str, Any]:
    root = _exact_keys(
        receipt,
        {
            "schema",
            "piece_id",
            "settings",
            "geometry",
            "cell_eigenvalues",
            "branches",
            "artifacts",
        },
        optional={"claims"},
        context="receipt",
    )
    _require(root["schema"] == SCHEMA, f"unsupported schema {root['schema']!r}")
    _require(
        isinstance(root["piece_id"], str)
        and root["piece_id"]
        and re.fullmatch(r"[A-Za-z0-9_.-]+", root["piece_id"]) is not None,
        "piece_id is malformed",
    )
    subdivision_depth, mu_depth, sqrt_bits = _parse_settings(root["settings"])
    verified_artifacts = verify_artifacts(
        root["artifacts"],
        receipt_path=receipt_path,
        artifacts_root=artifacts_root,
    )
    geometry = replay_geometry(root["geometry"], sqrt_bits)
    cell_eigenvalues = _parse_cell_eigenvalues(root["cell_eigenvalues"])
    branches_raw = root["branches"]
    _require(
        isinstance(branches_raw, list) and len(branches_raw) == 2,
        "exactly two branches are required",
    )
    branches = [
        replay_branch(
            branch,
            cell_eigenvalues=cell_eigenvalues,
            geometry=geometry,
            subdivision_depth=subdivision_depth,
            sqrt_bits=sqrt_bits,
        )
        for branch in branches_raw
    ]
    _require([branch.rank for branch in branches] == [1, 4], "branch order is not [1,4]")
    derivative = replay_derivative(branches[0], branches[1], geometry, mu_depth)
    if "claims" in root:
        _check_claims(root["claims"], branches, derivative)
    accepted = derivative.verified_margin_lower > 0
    return {
        "schema": RESULT_SCHEMA,
        "input_schema": SCHEMA,
        "piece_id": root["piece_id"],
        "accepted": accepted,
        "strict_derivative_sign": "positive" if accepted else "not_certified",
        "artifact_sha256": verified_artifacts,
        "required_cell_gaps": {
            f"{left+1}{right+1}": _fraction_json(
                cell_eigenvalues[right].lo - cell_eigenvalues[left].hi,
                direction="lower",
            )
            for left, right in ((0, 1), (2, 3), (3, 4))
        },
        "branches": [
            {
                "rank": branch.rank,
                "mass_range": _interval_json(branch.mass_range),
                "g_range": _interval_json(branch.g_range),
                "energy_range": _interval_json(branch.energy_range),
                "rayleigh_range": _interval_json(branch.rayleigh_range),
                "sigma_range": _interval_json(branch.sigma_range),
                "gamma_lower": _fraction_json(branch.gamma, direction="lower"),
                "epsilon_a_upper": _fraction_json(
                    branch.epsilon_a_upper, direction="upper"
                ),
                "epsilon_b_upper": _fraction_json(
                    branch.epsilon_b_upper, direction="upper"
                ),
                "selected_mode": branch.selected_mode,
                "epsilon_upper": _fraction_json(
                    branch.epsilon_upper, direction="upper"
                ),
                "energy_angle_upper": _fraction_json(
                    branch.angle_upper, direction="upper"
                ),
            }
            for branch in branches
        ],
        "mu_difference": _interval_json(derivative.mu_difference),
        "tight_denominator_range": _interval_json(
            derivative.denominator_range
        ),
        "angle_error_upper": _fraction_json(
            derivative.angle_error_upper, direction="upper"
        ),
        "verified_margin_lower": _fraction_json(
            derivative.verified_margin_lower, direction="lower"
        ),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path)
    parser.add_argument(
        "--artifacts-root",
        type=Path,
        help="base directory for artifact paths (default: receipt directory)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="write canonical replay JSON here (default: stdout)",
    )
    args = parser.parse_args(argv)
    try:
        receipt = load_receipt(args.receipt)
        result = replay_receipt(
            receipt,
            receipt_path=args.receipt,
            artifacts_root=args.artifacts_root,
        )
    except ReceiptError as exc:
        print(f"REJECTED: {exc}", file=sys.stderr)
        return 2
    encoded = json.dumps(
        result, sort_keys=True, indent=2, ensure_ascii=True
    ) + "\n"
    if args.output is None:
        sys.stdout.write(encoded)
    else:
        try:
            args.output.write_text(encoded, encoding="utf-8")
        except OSError as exc:
            print(f"cannot write {args.output}: {exc}", file=sys.stderr)
            return 2
    if not result["accepted"]:
        print("REJECTED: strict derivative sign was not certified", file=sys.stderr)
        return 1
    print(
        f"ACCEPTED {result['piece_id']}: independently replayed positive margin",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

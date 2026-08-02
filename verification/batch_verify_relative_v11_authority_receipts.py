#!/usr/bin/env python3
"""Fail-closed batch verification for a complete relative-v11 inventory."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
from fractions import Fraction
from pathlib import Path
from typing import Any, Iterable, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))

import replay_v11_segment as kernel
import verify_relative_v11_authority_receipt as leaf_verifier


INVENTORY_SCHEMA = "relative-v11-authority-inventory-v2"
SUMMARY_SCHEMA = "relative-v11-authority-batch-summary-v5"
LEAF_RESULT_SCHEMA = "relative-v11-authority-batch-leaf-result-v5"
KINDS = ("value", "boundary_derivative")
BOUNDARY_OBJECTS = ("bottom", "right", "top", "left")
COVER_OBJECTS = ("separator", "path", *BOUNDARY_OBJECTS)
_LEAF_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,159}$")
_CAMPAIGN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,159}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")

LEVEL_A = Fraction(2968, 1000)
LEVEL_B = Fraction(3)
P0 = (Fraction(78536, 100000), Fraction(31506, 100000))
EP = (Fraction(98258, 100000), Fraction(-18584, 100000))
EM = (Fraction(18584, 100000), Fraction(98258, 100000))
RX = Fraction(12, 100)
RY = Fraction(9, 100)
RS = Fraction(85, 1000)
EXPECTED_POINT_CONTRACT: dict[
    str, tuple[tuple[Fraction, Fraction], str]
] = {
    "corner_bl": (
        (Fraction(406703, 625000), Fraction(1244643, 5000000)),
        "outside_band",
    ),
    "corner_br": (
        (Fraction(55409, 62500), Fraction(204327, 1000000)),
        "outside_band",
    ),
    "corner_tl": (
        (Fraction(42761, 62500), Fraction(425793, 1000000)),
        "outside_band",
    ),
    "corner_tr": (
        (Fraction(574997, 625000), Fraction(1905957, 5000000)),
        "outside_band",
    ),
    "seed_minus": (
        (Fraction(1923909, 2500000), Fraction(2315407, 10000000)),
        "below_a",
    ),
    "seed_plus": (
        (Fraction(2002891, 2500000), Fraction(3985793, 10000000)),
        "below_a",
    ),
}
EXPECTED_POINT_INCIDENCES: dict[str, set[tuple[str, Fraction]]] = {
    "seed_minus": {("path", Fraction(-1))},
    "seed_plus": {("path", Fraction(1))},
    "corner_bl": {
        ("bottom", Fraction(-1)),
        ("left", Fraction(1)),
    },
    "corner_br": {
        ("bottom", Fraction(1)),
        ("right", Fraction(-1)),
    },
    "corner_tr": {
        ("right", Fraction(1)),
        ("top", Fraction(-1)),
    },
    "corner_tl": {
        ("top", Fraction(1)),
        ("left", Fraction(-1)),
    },
}
POINT_CLASSES = {"below_a", "above_b", "outside_band"}


class BatchReject(RuntimeError):
    """The inventory or at least one leaf failed closed."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise BatchReject(message)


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


def json_no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    output: dict[str, Any] = {}
    for key, value in pairs:
        require(key not in output, f"duplicate JSON key {key!r}")
        output[key] = value
    return output


def load_json(path: Path, label: str) -> dict[str, Any]:
    try:
        with path.open("r", encoding="utf-8") as stream:
            value = json.load(stream, object_pairs_hook=json_no_duplicates)
    except (OSError, json.JSONDecodeError) as error:
        raise BatchReject(f"{label}: cannot read JSON: {error}") from error
    require(isinstance(value, dict), f"{label}: root is not an object")
    return value


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def canonical_json_bytes(value: Any) -> bytes:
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


def write_canonical_json(path: Path, value: Any) -> str:
    payload = canonical_json_bytes(value)
    path.write_bytes(payload)
    return hashlib.sha256(payload).hexdigest()


def strict_nonnegative_integer(value: Any, label: str) -> int:
    require(
        isinstance(value, int) and not isinstance(value, bool) and value >= 0,
        f"{label}: expected a nonnegative integer",
    )
    return value


def canonical_fraction(value: Any, label: str) -> Fraction:
    require(isinstance(value, str) and value, f"{label}: expected a rational string")
    try:
        parsed = Fraction(value)
    except (ValueError, ZeroDivisionError) as error:
        raise BatchReject(f"{label}: malformed rational") from error
    require(value == str(parsed), f"{label}: rational is not canonical")
    return parsed


def rational_coordinate(value: Any, label: str) -> tuple[Fraction, Fraction]:
    require(
        isinstance(value, list) and len(value) == 2,
        f"{label}: expected two rational coordinates",
    )
    return (
        canonical_fraction(value[0], f"{label}[0]"),
        canonical_fraction(value[1], f"{label}[1]"),
    )


def local_point(
    object_name: str, q: Fraction
) -> tuple[Fraction, Fraction]:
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
    raise BatchReject(f"unknown cover object {object_name!r}")


def global_point(
    object_name: str, q: Fraction
) -> tuple[Fraction, Fraction]:
    xi, eta = local_point(object_name, q)
    return tuple(
        P0[index] + xi * EP[index] + eta * EM[index]
        for index in range(2)
    )  # type: ignore[return-value]


def boundary_counterclockwise_direction(
    object_name: str,
) -> tuple[Fraction, Fraction]:
    return {
        "bottom": EP,
        "right": EM,
        "top": tuple(-value for value in EP),
        "left": tuple(-value for value in EM),
    }[object_name]  # type: ignore[return-value]


def boundary_parameter_scale(object_name: str) -> Fraction:
    return {
        "bottom": RX,
        "right": RY,
        "top": RX,
        "left": RY,
    }[object_name]


def segment_geometry(
    result: dict[str, Any], leaf_id: str, kind: str
) -> dict[str, Any]:
    derivative_geometry_fields = {
        "counterclockwise_coordinate_direction_global_exact",
        "boundary_parameter_velocity_global_exact",
        "boundary_parameter_scale_exact",
    }
    raw = exact_keys(
        result.get("segment_geometry"),
        {
            "object",
            "piece",
            "number_of_pieces",
            "q_interval_exact",
            "endpoint_coordinates_exact",
            "lineage",
        },
        optional=(
            derivative_geometry_fields
            if kind == "boundary_derivative"
            else set()
        ),
        label=f"receipt {leaf_id}.segment_geometry",
    )
    object_name = raw["object"]
    require(
        object_name in COVER_OBJECTS,
        f"receipt {leaf_id}: unknown geometry object",
    )
    if kind == "boundary_derivative":
        require(
            object_name in BOUNDARY_OBJECTS,
            f"receipt {leaf_id}: derivative leaf is not on the boundary",
        )
    piece = strict_nonnegative_integer(
        raw["piece"], f"receipt {leaf_id}.segment_geometry.piece"
    )
    number_of_pieces = strict_nonnegative_integer(
        raw["number_of_pieces"],
        f"receipt {leaf_id}.segment_geometry.number_of_pieces",
    )
    require(
        number_of_pieces >= 1 and 1 <= piece <= number_of_pieces,
        f"receipt {leaf_id}: invalid uniform-partition lineage",
    )
    lineage = exact_keys(
        raw["lineage"],
        {"piece", "number_of_pieces"},
        label=f"receipt {leaf_id}.segment_geometry.lineage",
    )
    require(
        lineage["piece"] == piece
        and lineage["number_of_pieces"] == number_of_pieces,
        f"receipt {leaf_id}: lineage differs from piece metadata",
    )
    q_raw = raw["q_interval_exact"]
    require(
        isinstance(q_raw, list) and len(q_raw) == 2,
        f"receipt {leaf_id}: q interval must have two endpoints",
    )
    q0 = canonical_fraction(
        q_raw[0], f"receipt {leaf_id}.segment_geometry.q0"
    )
    q1 = canonical_fraction(
        q_raw[1], f"receipt {leaf_id}.segment_geometry.q1"
    )
    expected_q0 = Fraction(-1) + 2 * Fraction(
        piece - 1, number_of_pieces
    )
    expected_q1 = Fraction(-1) + 2 * Fraction(
        piece, number_of_pieces
    )
    require(
        (q0, q1) == (expected_q0, expected_q1) and q0 < q1,
        f"receipt {leaf_id}: exact q interval differs from its lineage",
    )
    endpoints_raw = raw["endpoint_coordinates_exact"]
    require(
        isinstance(endpoints_raw, list) and len(endpoints_raw) == 2,
        f"receipt {leaf_id}: two exact endpoint coordinates are required",
    )
    endpoints = [
        rational_coordinate(
            value,
            f"receipt {leaf_id}.segment_geometry.endpoint[{index}]",
        )
        for index, value in enumerate(endpoints_raw)
    ]
    require(
        endpoints == [
            global_point(object_name, q0),
            global_point(object_name, q1),
        ],
        f"receipt {leaf_id}: exact endpoints do not match the frozen geometry",
    )
    if object_name == "separator":
        require(
            kind == "value" and result.get("value_class") == "above_a",
            f"receipt {leaf_id}: separator leaf does not prove f>a",
        )
    elif object_name == "path":
        require(
            kind == "value" and result.get("value_class") == "below_b",
            f"receipt {leaf_id}: path leaf does not prove f<b",
        )
    elif kind == "value":
        require(
            result.get("value_class") in {"below_a", "above_b"},
            f"receipt {leaf_id}: boundary value leaf meets [a,b]",
        )
    normalized = {
        "leaf_id": leaf_id,
        "kind": kind,
        "object": object_name,
        "piece": piece,
        "number_of_pieces": number_of_pieces,
        "q": (q0, q1),
        "q_interval_exact": [str(q0), str(q1)],
        "endpoint_coordinates_exact": [
            [str(value) for value in point] for point in endpoints
        ],
        "lineage": {
            "piece": piece,
            "number_of_pieces": number_of_pieces,
        },
    }
    if kind == "boundary_derivative":
        require(
            derivative_geometry_fields <= set(raw),
            f"receipt {leaf_id}: derivative normalization is absent",
        )
        direction = rational_coordinate(
            raw[
                "counterclockwise_coordinate_direction_global_exact"
            ],
            f"receipt {leaf_id}.segment_geometry."
            "counterclockwise_coordinate_direction_global_exact",
        )
        velocity = rational_coordinate(
            raw["boundary_parameter_velocity_global_exact"],
            f"receipt {leaf_id}.segment_geometry."
            "boundary_parameter_velocity_global_exact",
        )
        scale = canonical_fraction(
            raw["boundary_parameter_scale_exact"],
            f"receipt {leaf_id}.segment_geometry."
            "boundary_parameter_scale_exact",
        )
        expected_direction = boundary_counterclockwise_direction(
            object_name
        )
        expected_scale = boundary_parameter_scale(object_name)
        require(
            direction == expected_direction
            and scale == expected_scale
            and velocity
            == tuple(scale * value for value in direction),
            f"receipt {leaf_id}: derivative normalization differs",
        )
        normalized.update(
            {
                "counterclockwise_coordinate_direction_global_exact": [
                    str(value) for value in direction
                ],
                "boundary_parameter_velocity_global_exact": [
                    str(value) for value in velocity
                ],
                "boundary_parameter_scale_exact": str(scale),
            }
        )
    return normalized


def verify_exact_segment_covers(
    geometries: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    summaries: list[dict[str, Any]] = []
    for object_name in COVER_OBJECTS:
        leaves = sorted(
            (
                geometry
                for geometry in geometries
                if geometry["object"] == object_name
            ),
            key=lambda geometry: (
                geometry["q"][0],
                geometry["q"][1],
                geometry["leaf_id"],
            ),
        )
        require(leaves, f"{object_name}: exact cover is empty")
        previous = Fraction(-1)
        for geometry in leaves:
            q0, q1 = geometry["q"]
            require(
                q0 == previous,
                f"{object_name}: exact cover has a gap or overlap before "
                f"{geometry['leaf_id']}",
            )
            require(
                q0 < q1,
                f"{object_name}: degenerate or reversed exact interval",
            )
            previous = q1
        require(
            previous == 1,
            f"{object_name}: exact cover does not end at 1",
        )
        summaries.append(
            {
                "object": object_name,
                "leaf_count": len(leaves),
                "q_union_exact": ["-1", "1"],
                "gap_count": 0,
                "overlap_count": 0,
                "leaves": [
                    {
                        "leaf_id": geometry["leaf_id"],
                        "kind": geometry["kind"],
                        "q_interval_exact": geometry[
                            "q_interval_exact"
                        ],
                        "lineage": geometry["lineage"],
                    }
                    for geometry in leaves
                ],
            }
        )
    require(
        sum(item["leaf_count"] for item in summaries) == len(geometries),
        "a leaf escaped the six-object exact-cover partition",
    )
    return summaries


def validate_expected_points(
    value: Any,
) -> list[dict[str, Any]]:
    require(isinstance(value, list), "expected_points: expected an array")
    points: list[dict[str, Any]] = []
    for index, raw in enumerate(value):
        point = exact_keys(
            raw,
            {"point_id", "coordinate_rational", "required_class"},
            label=f"expected_points[{index}]",
        )
        point_id = point["point_id"]
        require(
            isinstance(point_id, str)
            and _LEAF_ID.fullmatch(point_id) is not None,
            f"expected_points[{index}]: malformed point_id",
        )
        coordinate = rational_coordinate(
            point["coordinate_rational"],
            f"expected_points[{index}].coordinate_rational",
        )
        required_class = point["required_class"]
        require(
            required_class in POINT_CLASSES,
            f"expected_points[{index}]: unknown required_class",
        )
        points.append(
            {
                "point_id": point_id,
                "coordinate": coordinate,
                "coordinate_rational": [str(item) for item in coordinate],
                "required_class": required_class,
            }
        )
    point_ids = [point["point_id"] for point in points]
    require(
        point_ids == sorted(point_ids)
        and len(point_ids) == len(set(point_ids)),
        "expected_points: point IDs are not strictly sorted and unique",
    )
    coordinates = [point["coordinate"] for point in points]
    require(
        len(coordinates) == len(set(coordinates)),
        "expected_points: duplicate coordinates",
    )
    normalized = {
        point["point_id"]: (point["coordinate"], point["required_class"])
        for point in points
    }
    require(
        normalized == EXPECTED_POINT_CONTRACT,
        "expected_points: entries differ from the frozen six-point contract",
    )
    return points


def resolve_receipt_path(path_text: Any, inventory_path: Path, label: str) -> Path:
    require(isinstance(path_text, str) and path_text, f"{label}: missing path")
    path = Path(path_text)
    if not path.is_absolute():
        path = (inventory_path.parent / path).resolve()
    require(path.is_file(), f"{label}: receipt is missing: {path}")
    return path


def validate_inventory(
    root: dict[str, Any], inventory_path: Path
) -> tuple[str, list[dict[str, Any]], list[dict[str, Any]]]:
    item = exact_keys(
        root,
        {
            "schema",
            "campaign_id",
            "expected_leaf_ids",
            "expected_counts_by_kind",
            "expected_points",
            "leaves",
        },
        label="inventory",
    )
    require(item["schema"] == INVENTORY_SCHEMA, "inventory: wrong schema")
    campaign_id = item["campaign_id"]
    require(
        isinstance(campaign_id, str)
        and _CAMPAIGN_ID.fullmatch(campaign_id) is not None,
        "inventory: malformed campaign_id",
    )
    expected_ids = item["expected_leaf_ids"]
    require(
        isinstance(expected_ids, list)
        and expected_ids
        and all(
            isinstance(leaf_id, str)
            and _LEAF_ID.fullmatch(leaf_id) is not None
            for leaf_id in expected_ids
        ),
        "inventory: malformed or empty expected_leaf_ids",
    )
    require(
        expected_ids == sorted(expected_ids)
        and len(expected_ids) == len(set(expected_ids)),
        "inventory: expected_leaf_ids are not strictly sorted and unique",
    )
    expected_counts = exact_keys(
        item["expected_counts_by_kind"], set(KINDS), label="expected_counts_by_kind"
    )
    expected_counts = {
        kind: strict_nonnegative_integer(
            expected_counts[kind], f"expected_counts_by_kind.{kind}"
        )
        for kind in KINDS
    }
    require(
        all(expected_counts[kind] >= 1 for kind in KINDS),
        "inventory: final batch must contain both value and derivative leaves",
    )
    require(
        sum(expected_counts.values()) == len(expected_ids),
        "inventory: expected kind counts do not sum to expected leaf count",
    )

    raw_leaves = item["leaves"]
    require(isinstance(raw_leaves, list), "inventory: leaves is not an array")
    leaves: list[dict[str, Any]] = []
    seen_paths: set[Path] = set()
    actual_counts = {kind: 0 for kind in KINDS}
    for index, raw in enumerate(raw_leaves):
        leaf = exact_keys(
            raw,
            {"leaf_id", "kind", "receipt_path", "receipt_sha256"},
            label=f"leaves[{index}]",
        )
        leaf_id = leaf["leaf_id"]
        require(
            isinstance(leaf_id, str)
            and _LEAF_ID.fullmatch(leaf_id) is not None,
            f"leaves[{index}]: malformed leaf_id",
        )
        kind = leaf["kind"]
        require(kind in KINDS, f"leaves[{index}]: unknown kind")
        digest = leaf["receipt_sha256"]
        require(
            isinstance(digest, str) and _SHA256.fullmatch(digest) is not None,
            f"leaves[{index}]: malformed receipt SHA-256",
        )
        receipt_path = resolve_receipt_path(
            leaf["receipt_path"], inventory_path, f"leaves[{index}]"
        )
        require(
            receipt_path not in seen_paths,
            f"leaves[{index}]: duplicate resolved receipt path",
        )
        require(
            sha256(receipt_path) == digest,
            f"leaves[{index}]: receipt SHA-256 mismatch",
        )
        seen_paths.add(receipt_path)
        actual_counts[kind] += 1
        leaves.append(
            {
                "leaf_id": leaf_id,
                "kind": kind,
                "receipt_path": receipt_path,
                "receipt_path_recorded": leaf["receipt_path"],
                "receipt_sha256": digest,
            }
        )
    actual_ids = [leaf["leaf_id"] for leaf in leaves]
    require(
        actual_ids == sorted(actual_ids)
        and len(actual_ids) == len(set(actual_ids)),
        "inventory: leaves are not strictly sorted and unique",
    )
    require(
        actual_ids == expected_ids,
        "inventory: leaves differ from expected_leaf_ids",
    )
    require(
        actual_counts == expected_counts,
        "inventory: actual kind counts differ from expected counts",
    )
    expected_points = validate_expected_points(item["expected_points"])
    return campaign_id, leaves, expected_points


def value_clearance(result: dict[str, Any]) -> Fraction:
    ratio = result.get("ratio_range_exact")
    require(
        isinstance(ratio, list) and len(ratio) == 2,
        "value result: missing ratio_range_exact",
    )
    try:
        lower, upper = Fraction(ratio[0]), Fraction(ratio[1])
    except (ValueError, ZeroDivisionError, TypeError) as error:
        raise BatchReject("value result: malformed exact ratio") from error
    require(0 < lower <= upper, "value result: invalid ratio interval")
    value_class = result.get("value_class")
    a, b = LEVEL_A, LEVEL_B
    if value_class == "above_a":
        clearance = lower - a
    elif value_class == "below_b":
        clearance = b - upper
    elif value_class == "below_a":
        clearance = a - upper
    elif value_class == "above_b":
        clearance = lower - b
    else:
        raise BatchReject(f"value result: nonaccepted class {value_class!r}")
    require(clearance > 0, "value result: clearance is not positive")
    return clearance


def derivative_margins(
    result: dict[str, Any],
) -> tuple[Fraction, Fraction]:
    coordinate_text = result.get(
        "counterclockwise_log_ratio_derivative_absolute_lower_exact"
    )
    parameter_text = result.get(
        "boundary_parameter_log_ratio_derivative_absolute_lower_exact"
    )
    require(
        isinstance(coordinate_text, str)
        and isinstance(parameter_text, str),
        "derivative result: exact normalized margins are absent",
    )
    try:
        coordinate_margin = Fraction(coordinate_text)
        parameter_margin = Fraction(parameter_text)
    except (ValueError, ZeroDivisionError) as error:
        raise BatchReject(
            "derivative result: malformed exact normalized margin"
        ) from error
    geometry = result.get("segment_geometry")
    require(
        isinstance(geometry, dict),
        "derivative result: segment geometry is absent",
    )
    scale = canonical_fraction(
        geometry.get("boundary_parameter_scale_exact"),
        "derivative result: boundary parameter scale",
    )
    require(
        coordinate_margin > 0
        and parameter_margin > 0
        and parameter_margin == scale * coordinate_margin,
        "derivative result: normalized margins are inconsistent",
    )
    return coordinate_margin, parameter_margin


def endpoint_occurrences(
    result: dict[str, Any],
    leaf_id: str,
    geometry: dict[str, Any],
) -> list[dict[str, Any]]:
    raw_points = result.get("endpoint_points")
    require(
        isinstance(raw_points, list) and len(raw_points) == 2,
        f"receipt {leaf_id}: verifier result must contain two endpoint points",
    )
    occurrences: list[dict[str, Any]] = []
    for index, raw in enumerate(raw_points):
        point = exact_keys(
            raw,
            {
                "endpoint_index",
                "coordinate_rational",
                "ratio_enclosure_exact",
                "endpoint_cache_sha256",
            },
            label=f"receipt {leaf_id}.endpoint_points[{index}]",
        )
        require(
            point["endpoint_index"] == index,
            f"receipt {leaf_id}: endpoint indices differ from [0,1]",
        )
        coordinate = rational_coordinate(
            point["coordinate_rational"],
            f"receipt {leaf_id}.endpoint_points[{index}].coordinate_rational",
        )
        expected_coordinate = tuple(
            canonical_fraction(
                value,
                f"receipt {leaf_id}.segment_geometry."
                f"endpoint_coordinates_exact[{index}]",
            )
            for value in geometry["endpoint_coordinates_exact"][index]
        )
        require(
            coordinate == expected_coordinate,
            f"receipt {leaf_id}: endpoint point differs from exact segment "
            "geometry",
        )
        raw_ratio = point["ratio_enclosure_exact"]
        require(
            isinstance(raw_ratio, list) and len(raw_ratio) == 2,
            f"receipt {leaf_id}.endpoint_points[{index}]: malformed ratio enclosure",
        )
        ratio = (
            canonical_fraction(
                raw_ratio[0],
                f"receipt {leaf_id}.endpoint_points[{index}].ratio_lower",
            ),
            canonical_fraction(
                raw_ratio[1],
                f"receipt {leaf_id}.endpoint_points[{index}].ratio_upper",
            ),
        )
        require(
            0 < ratio[0] <= ratio[1],
            f"receipt {leaf_id}.endpoint_points[{index}]: invalid ratio enclosure",
        )
        cache_sha256 = point["endpoint_cache_sha256"]
        require(
            isinstance(cache_sha256, str)
            and _SHA256.fullmatch(cache_sha256) is not None,
            f"receipt {leaf_id}.endpoint_points[{index}]: malformed cache SHA-256",
        )
        occurrences.append(
            {
                "leaf_id": leaf_id,
                "endpoint_index": index,
                "object": geometry["object"],
                "piece": geometry["piece"],
                "number_of_pieces": geometry["number_of_pieces"],
                "q_exact": geometry["q_interval_exact"][index],
                "coordinate": coordinate,
                "coordinate_rational": [str(item) for item in coordinate],
                "ratio": ratio,
                "ratio_enclosure_exact": [
                    str(ratio[0]),
                    str(ratio[1]),
                ],
                "endpoint_cache_sha256": cache_sha256,
            }
        )
    return occurrences


def point_clearance(
    interval: tuple[Fraction, Fraction],
    required_class: str,
    point_id: str,
) -> Fraction:
    lower, upper = interval
    if required_class == "below_a":
        clearance = LEVEL_A - upper
    elif required_class == "above_b":
        clearance = lower - LEVEL_B
    elif required_class == "outside_band":
        if upper < LEVEL_A:
            clearance = LEVEL_A - upper
        elif lower > LEVEL_B:
            clearance = lower - LEVEL_B
        else:
            raise BatchReject(
                f"expected point {point_id}: enclosure is not outside [a,b]"
            )
    else:
        raise BatchReject(
            f"expected point {point_id}: unknown required class {required_class!r}"
        )
    require(
        clearance > 0,
        f"expected point {point_id}: strict clearance failed",
    )
    return clearance


def aggregate_endpoint_points(
    occurrences: list[dict[str, Any]],
    expected_points: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], Fraction, str]:
    require(occurrences, "batch contains no endpoint point occurrences")
    grouped: dict[
        tuple[Fraction, Fraction], list[dict[str, Any]]
    ] = {}
    cache_claims: dict[
        str,
        tuple[
            tuple[Fraction, Fraction],
            tuple[Fraction, Fraction],
        ],
    ] = {}
    for occurrence in occurrences:
        coordinate = occurrence["coordinate"]
        ratio = occurrence["ratio"]
        digest = occurrence["endpoint_cache_sha256"]
        previous_claim = cache_claims.get(digest)
        if previous_claim is None:
            cache_claims[digest] = (coordinate, ratio)
        else:
            require(
                previous_claim == (coordinate, ratio),
                "one endpoint cache SHA-256 claims different coordinates or "
                "ratio enclosures",
            )
        grouped.setdefault(coordinate, []).append(occurrence)

    expected_by_coordinate = {
        point["coordinate"]: point for point in expected_points
    }
    missing = sorted(
        point["point_id"]
        for point in expected_points
        if point["coordinate"] not in grouped
    )
    require(
        not missing,
        f"expected point coverage is incomplete: missing={missing}",
    )

    aggregates: list[dict[str, Any]] = []
    clearances: list[tuple[Fraction, str]] = []
    for coordinate in sorted(grouped):
        point_occurrences = sorted(
            grouped[coordinate],
            key=lambda item: (item["leaf_id"], item["endpoint_index"]),
        )
        lower = max(item["ratio"][0] for item in point_occurrences)
        upper = min(item["ratio"][1] for item in point_occurrences)
        require(
            lower <= upper,
            "ratio enclosures for one exact point have empty intersection",
        )
        expected = expected_by_coordinate.get(coordinate)
        clearance: Fraction | None = None
        if expected is not None:
            allowed_incidences = EXPECTED_POINT_INCIDENCES[
                expected["point_id"]
            ]
            actual_incidences = {
                (
                    item["object"],
                    canonical_fraction(
                        item["q_exact"],
                        f"expected point {expected['point_id']}.q_exact",
                    ),
                )
                for item in point_occurrences
            }
            require(
                actual_incidences == allowed_incidences,
                f"expected point {expected['point_id']}: endpoint incidence "
                "does not match the frozen geometry",
            )
            clearance = point_clearance(
                (lower, upper),
                expected["required_class"],
                expected["point_id"],
            )
            clearances.append((clearance, expected["point_id"]))
        aggregates.append(
            {
                "point_id": None if expected is None else expected["point_id"],
                "coordinate_rational": [str(item) for item in coordinate],
                "required_class": (
                    None if expected is None else expected["required_class"]
                ),
                "aggregate_ratio_enclosure_exact": [
                    str(lower),
                    str(upper),
                ],
                "strict_clearance_exact": (
                    None if clearance is None else str(clearance)
                ),
                "occurrence_count": len(point_occurrences),
                "endpoint_cache_sha256_list": sorted(
                    {
                        item["endpoint_cache_sha256"]
                        for item in point_occurrences
                    }
                ),
                "occurrences": [
                    {
                        "leaf_id": item["leaf_id"],
                        "endpoint_index": item["endpoint_index"],
                        "object": item["object"],
                        "piece": item["piece"],
                        "number_of_pieces": item[
                            "number_of_pieces"
                        ],
                        "q_exact": item["q_exact"],
                        "ratio_enclosure_exact": item[
                            "ratio_enclosure_exact"
                        ],
                        "endpoint_cache_sha256": item[
                            "endpoint_cache_sha256"
                        ],
                    }
                    for item in point_occurrences
                ],
            }
        )
    require(
        len(clearances) == len(expected_points),
        "not every expected point has a strict clearance",
    )
    minimum_clearance, minimum_point_id = min(clearances)
    return aggregates, minimum_clearance, minimum_point_id


def verify_leaf(leaf: dict[str, Any]) -> tuple[dict[str, Any], Fraction]:
    receipt_path: Path = leaf["receipt_path"]
    require(
        sha256(receipt_path) == leaf["receipt_sha256"],
        f"receipt {leaf['leaf_id']}: hash changed before replay",
    )
    receipt = load_json(receipt_path, f"receipt {leaf['leaf_id']}")
    require(
        receipt.get("kind") == leaf["kind"],
        f"receipt {leaf['leaf_id']}: kind differs from inventory",
    )
    try:
        result = leaf_verifier.verify(receipt, receipt_path)
    except (leaf_verifier.Reject, kernel.ReceiptError) as error:
        raise BatchReject(f"receipt {leaf['leaf_id']} rejected: {error}") from error
    require(
        sha256(receipt_path) == leaf["receipt_sha256"],
        f"receipt {leaf['leaf_id']}: hash changed during replay",
    )
    require(
        isinstance(result, dict)
        and result.get("schema") == leaf_verifier.RESULT_SCHEMA,
        f"receipt {leaf['leaf_id']}: verifier returned wrong schema",
    )
    require(
        result.get("kind") == leaf["kind"],
        f"receipt {leaf['leaf_id']}: result kind differs",
    )
    require(
        result.get("independent_replay") is True
        and result.get("scientific_authority") is True,
        f"receipt {leaf['leaf_id']}: result is not authoritative replay",
    )
    require(
        result.get("accepted") is True,
        f"receipt {leaf['leaf_id']}: numerical certificate not accepted",
    )
    metric = (
        value_clearance(result)
        if leaf["kind"] == "value"
        else derivative_margins(result)[0]
    )
    return result, metric


def run_batch(inventory_path: Path, output_directory: Path) -> dict[str, Any]:
    inventory_path = inventory_path.resolve()
    output_directory = output_directory.resolve()
    require(inventory_path.is_file(), f"inventory is missing: {inventory_path}")
    require(
        not output_directory.exists(),
        f"output directory already exists: {output_directory}",
    )
    require(
        output_directory.parent.is_dir(),
        f"output parent is missing: {output_directory.parent}",
    )
    inventory_sha256 = sha256(inventory_path)
    inventory = load_json(inventory_path, "inventory")
    require(
        sha256(inventory_path) == inventory_sha256,
        "inventory hash changed while it was read",
    )
    campaign_id, leaves, expected_points = validate_inventory(
        inventory, inventory_path
    )

    temporary = Path(
        tempfile.mkdtemp(
            prefix=f".{output_directory.name}.tmp.",
            dir=output_directory.parent,
        )
    )
    try:
        results_directory = temporary / "results"
        results_directory.mkdir()
        counts = {
            kind: {"total": 0, "accepted": 0}
            for kind in KINDS
        }
        input_receipts: list[dict[str, str]] = []
        output_results: list[dict[str, str]] = []
        value_metrics: list[tuple[Fraction, str]] = []
        derivative_metrics: list[tuple[Fraction, str]] = []
        derivative_parameter_metrics: list[
            tuple[Fraction, str]
        ] = []
        point_occurrences: list[dict[str, Any]] = []
        segment_geometries: list[dict[str, Any]] = []
        for leaf in leaves:
            result, metric = verify_leaf(leaf)
            geometry = segment_geometry(
                result, leaf["leaf_id"], leaf["kind"]
            )
            segment_geometries.append(geometry)
            point_occurrences.extend(
                endpoint_occurrences(
                    result, leaf["leaf_id"], geometry
                )
            )
            leaf_result = {
                "schema": LEAF_RESULT_SCHEMA,
                "leaf_id": leaf["leaf_id"],
                "kind": leaf["kind"],
                "receipt_sha256": leaf["receipt_sha256"],
                "verifier_result": result,
            }
            relative_output = f"results/{leaf['leaf_id']}.json"
            output_path = temporary / relative_output
            output_sha256 = write_canonical_json(output_path, leaf_result)
            counts[leaf["kind"]]["total"] += 1
            counts[leaf["kind"]]["accepted"] += 1
            input_receipts.append(
                {
                    "leaf_id": leaf["leaf_id"],
                    "kind": leaf["kind"],
                    "receipt_path": leaf["receipt_path_recorded"],
                    "receipt_sha256": leaf["receipt_sha256"],
                }
            )
            output_results.append(
                {
                    "leaf_id": leaf["leaf_id"],
                    "kind": leaf["kind"],
                    "path": relative_output,
                    "sha256": output_sha256,
                }
            )
            target = (
                value_metrics
                if leaf["kind"] == "value"
                else derivative_metrics
            )
            target.append((metric, leaf["leaf_id"]))
            if leaf["kind"] == "boundary_derivative":
                _, parameter_metric = derivative_margins(result)
                derivative_parameter_metrics.append(
                    (parameter_metric, leaf["leaf_id"])
                )

        require(
            value_metrics and derivative_metrics,
            "batch lacks a value or derivative metric",
        )
        minimum_value, minimum_value_leaf = min(value_metrics)
        minimum_derivative, minimum_derivative_leaf = min(derivative_metrics)
        (
            minimum_parameter_derivative,
            minimum_parameter_derivative_leaf,
        ) = min(derivative_parameter_metrics)
        exact_segment_covers = verify_exact_segment_covers(
            segment_geometries
        )
        (
            point_aggregates,
            minimum_point_clearance,
            minimum_point_id,
        ) = aggregate_endpoint_points(point_occurrences, expected_points)
        summary = {
            "schema": SUMMARY_SCHEMA,
            "campaign_id": campaign_id,
            "inventory_path": str(inventory_path),
            "inventory_sha256": inventory_sha256,
            "batch_verifier_sha256": sha256(Path(__file__).resolve()),
            "leaf_verifier_sha256": sha256(
                Path(leaf_verifier.__file__).resolve()
            ),
            "proof_kernel_sha256": sha256(Path(kernel.__file__).resolve()),
            "leaf_count": len(leaves),
            "point_count": len(point_aggregates),
            "point_occurrence_count": len(point_occurrences),
            "expected_point_count": len(expected_points),
            "exact_segment_cover_count": len(exact_segment_covers),
            "exact_segment_covers": exact_segment_covers,
            "counts_by_kind": counts,
            "all_accepted": True,
            "input_receipts": input_receipts,
            "output_results": output_results,
            "minimum_value_clearance_exact": str(minimum_value),
            "minimum_value_clearance_leaf_id": minimum_value_leaf,
            "minimum_counterclockwise_coordinate_log_derivative_margin_exact": (
                str(minimum_derivative)
            ),
            "minimum_counterclockwise_coordinate_log_derivative_margin_leaf_id": (
                minimum_derivative_leaf
            ),
            "minimum_boundary_parameter_log_derivative_margin_exact": (
                str(minimum_parameter_derivative)
            ),
            "minimum_boundary_parameter_log_derivative_margin_leaf_id": (
                minimum_parameter_derivative_leaf
            ),
            "minimum_point_clearance_exact": str(
                minimum_point_clearance
            ),
            "minimum_point_clearance_point_id": minimum_point_id,
            "point_aggregates": point_aggregates,
        }
        summary_sha256 = write_canonical_json(temporary / "summary.json", summary)
        artifact_lines = [
            f"{item['sha256']}  {item['path']}" for item in output_results
        ]
        artifact_lines.append(f"{summary_sha256}  summary.json")
        artifact_lines.sort(key=lambda line: line.split("  ", 1)[1])
        manifest_payload = ("\n".join(artifact_lines) + "\n").encode("ascii")
        (temporary / "SHA256SUMS").write_bytes(manifest_payload)
        require(
            sha256(inventory_path) == inventory_sha256,
            "inventory hash changed during batch replay",
        )
        require(
            not output_directory.exists(),
            "output directory appeared during batch replay",
        )
        os.replace(temporary, output_directory)
        return {
            **summary,
            "summary_sha256": summary_sha256,
            "artifact_manifest_sha256": hashlib.sha256(
                manifest_payload
            ).hexdigest(),
            "output_directory": str(output_directory),
        }
    except BaseException:
        shutil.rmtree(temporary, ignore_errors=True)
        raise


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("output_directory", type=Path)
    args = parser.parse_args(argv)
    try:
        result = run_batch(args.inventory, args.output_directory)
    except (
        OSError,
        BatchReject,
        leaf_verifier.Reject,
        kernel.ReceiptError,
    ) as error:
        print(f"REJECTED: {error}", file=sys.stderr)
        return 2
    print(canonical_json_bytes(result).decode("ascii"), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Emit a Certified Result fragment from the accepted global authority."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
from fractions import Fraction
from pathlib import Path
from typing import Any, Sequence


GLOBAL_SCHEMA = "relative-reeb-global-authority-v5"
ATLAS_SCHEMA = "adaptive-lambda4-simplicity-atlas-summary-v5"
BATCH_SCHEMA = "relative-v11-authority-batch-summary-v5"
INVENTORY_SCHEMA = "relative-v11-authority-inventory-v2"
KINDS = ("value", "boundary_derivative")
BOUNDARY_OBJECTS = ("bottom", "right", "top", "left")
COVER_OBJECTS = ("separator", "path", *BOUNDARY_OBJECTS)
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SAFE_PATH_RE = re.compile(r"^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*$")
LEAF_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,159}$")
PLACEHOLDER_RE = re.compile(
    r"(?i)(placeholder|todo|tbd|xxx|\[(?:count|margin|hash)\s*:)"
)
MARGIN_KEYS = (
    "minimum_gap34_exact_dyadic",
    "minimum_gap45_exact_dyadic",
    "minimum_value_clearance_exact",
    "minimum_counterclockwise_coordinate_log_derivative_margin_exact",
    "minimum_boundary_parameter_log_derivative_margin_exact",
    "minimum_point_clearance_exact",
)
SOURCE_NAMES = {
    "global_finalizer_sha256": "finalize_relative_reeb_global_authority.py",
    "batch_verifier_sha256": (
        "batch_verify_relative_v11_authority_receipts.py"
    ),
    "leaf_verifier_sha256": "verify_relative_v11_authority_receipt.py",
    "proof_kernel_sha256": "replay_v11_segment.py",
}


class Reject(RuntimeError):
    """The requested fragment is not supported by accepted artifacts."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise Reject(message)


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


def no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def reject_placeholders(value: Any, label: str) -> None:
    if isinstance(value, str):
        require(
            PLACEHOLDER_RE.search(value) is None,
            f"{label}: placeholder text is forbidden",
        )
    elif isinstance(value, list):
        for item in value:
            reject_placeholders(item, label)
    elif isinstance(value, dict):
        for item in value.values():
            reject_placeholders(item, label)


def load_json(path: Path, label: str, *, canonical: bool = False) -> dict:
    require(path.is_file() and not path.is_symlink(), f"{label}: absent")
    try:
        value = json.loads(
            path.read_text(encoding="utf-8"),
            object_pairs_hook=no_duplicates,
        )
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise Reject(f"{label}: unreadable JSON: {error}") from error
    require(isinstance(value, dict), f"{label}: expected an object")
    reject_placeholders(value, label)
    if canonical:
        require(
            path.read_bytes() == canonical_json_bytes(value),
            f"{label}: JSON is not canonical",
        )
    return value


def keys(value: Any, required: set[str], label: str) -> dict:
    require(isinstance(value, dict), f"{label}: expected an object")
    missing = required - set(value)
    require(not missing, f"{label}: missing keys {sorted(missing)}")
    return value


def digest(value: Any, label: str) -> str:
    require(
        isinstance(value, str) and SHA256_RE.fullmatch(value) is not None,
        f"{label}: malformed SHA-256",
    )
    return value


def count(value: Any, label: str, *, positive: bool = False) -> int:
    require(
        isinstance(value, int)
        and not isinstance(value, bool)
        and value >= int(positive),
        f"{label}: invalid count",
    )
    return value


def margin(value: Any, label: str) -> Fraction:
    require(isinstance(value, str) and value, f"{label}: absent")
    try:
        result = Fraction(value)
    except (ValueError, ZeroDivisionError) as error:
        raise Reject(f"{label}: malformed rational") from error
    require(str(result) == value, f"{label}: rational is not canonical")
    require(result > 0, f"{label}: margin is not positive")
    return result


def manifest(
    root: Path, label: str, expected_sha256: str | None = None
) -> dict[str, str]:
    root = root.resolve()
    require(root.is_dir() and not root.is_symlink(), f"{label}: absent")
    source = root / "SHA256SUMS"
    require(
        source.is_file() and not source.is_symlink(),
        f"{label}: SHA256SUMS is absent",
    )
    if expected_sha256 is not None:
        require(
            sha256(source) == digest(expected_sha256, f"{label} manifest"),
            f"{label}: manifest hash differs",
        )
    try:
        lines = source.read_text(encoding="ascii").splitlines()
    except (OSError, UnicodeError) as error:
        raise Reject(f"{label}: unreadable manifest: {error}") from error
    entries: dict[str, str] = {}
    previous = ""
    for number, line in enumerate(lines, 1):
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        require(match is not None, f"{label}: malformed line {number}")
        item_sha, relative = match.groups()
        require(
            SAFE_PATH_RE.fullmatch(relative) is not None
            and relative > previous,
            f"{label}: unsafe, duplicate, or unsorted path",
        )
        previous = relative
        item = root / relative
        require(
            item.is_file()
            and not item.is_symlink()
            and sha256(item) == item_sha,
            f"{label}: file/hash mismatch at {relative}",
        )
        entries[relative] = item_sha
    actual = {
        str(path.relative_to(root))
        for path in root.rglob("*")
        if path.is_file() and path.name != "SHA256SUMS"
    }
    require(entries and actual == set(entries), f"{label}: inventory differs")
    return entries


def tree_binding(value: Any, label: str) -> dict:
    item = keys(
        value,
        {
            "path",
            "summary_sha256",
            "artifact_manifest_sha256",
            "artifact_count",
        },
        label,
    )
    require(isinstance(item["path"], str) and item["path"], f"{label}: path")
    digest(item["summary_sha256"], f"{label}: summary")
    digest(item["artifact_manifest_sha256"], f"{label}: manifest")
    count(item["artifact_count"], f"{label}: artifact count", positive=True)
    return item


def global_authority(root: Path) -> tuple[dict, str, str]:
    entries = manifest(root, "global authority")
    require(
        entries.keys() == {"summary.json"},
        "global authority: expected only summary.json",
    )
    path = root.resolve() / "summary.json"
    summary = load_json(path, "global summary", canonical=True)
    keys(
        summary,
        {
            "schema",
            "completed",
            "accepted",
            "scientific_authority",
            "authority_scope",
            "two_dimensional_atlas",
            "one_dimensional_batch",
            "warning_log_audit",
            "point_inventory",
            "strict_margins",
            "verified_numerical_conditions",
            "theorem_consequences",
            "conclusion",
            "source_files",
        },
        "global summary",
    )
    require(summary["schema"] == GLOBAL_SCHEMA, "global summary: wrong schema")
    require(
        summary["completed"] is True
        and summary["accepted"] is True
        and summary["scientific_authority"] is True,
        "global summary: accepted is not true",
    )
    require(
        summary["authority_scope"]
        == (
            "lambda4/lambda1 non-boundary sublevel merger on the "
            "frozen rectangle"
        ),
        "global summary: authority scope differs",
    )
    tree_binding(summary["two_dimensional_atlas"], "atlas binding")
    tree_binding(summary["one_dimensional_batch"], "batch binding")
    warning = keys(
        summary["warning_log_audit"],
        {
            "all_required_stdout_and_2d_logs_nonempty",
            "all_stderr_captures_exist",
            "all_nonstderr_execution_artifacts_nonempty",
            "all_raw_auditor_stderr_captures_empty",
            "all_logs_hash_verified",
            "all_logs_warning_free",
        },
        "warning audit",
    )
    require(
        all(warning[name] is True for name in warning if name.startswith("all_")),
        "global summary: warning/log audit failed",
    )
    conditions = keys(
        summary["verified_numerical_conditions"],
        {
            "lambda3_lt_lambda4_lt_lambda5_on_closed_rectangle",
            "path_separator_value_conditions_verified",
            "boundary_regular_on_closed_level_band",
            "path_separator_geometry_exact",
        },
        "verified numerical conditions",
    )
    require(
        all(value is True for value in conditions.values()),
        "global summary: a numerical condition failed",
    )
    consequences = keys(
        summary["theorem_consequences"],
        {
            "boundary_alternative_excluded_at_minimax_level",
            "merger_occurs_in_the_interior",
        },
        "theorem consequences",
    )
    require(
        all(value is True for value in consequences.values()),
        "global summary: an interior merger is not certified",
    )
    conclusion = keys(
        summary["conclusion"],
        {
            "type_O_or_type_Y_configuration_exists_in_rectangle",
            "type_Y_alone_certified",
        },
        "conclusion",
    )
    require(
        conclusion["type_O_or_type_Y_configuration_exists_in_rectangle"]
        is True
        and conclusion["type_Y_alone_certified"] is False,
        "global summary: conclusion is not exactly Type O or Type Y",
    )
    return summary, entries["summary.json"], sha256(root / "SHA256SUMS")


def source_hashes(summary: dict) -> dict[str, str]:
    source = keys(
        summary["source_files"],
        set(SOURCE_NAMES) | {"atlas_collector_sha256"},
        "source hashes",
    )
    base = Path(__file__).resolve().parent
    files = {
        name: base / filename for name, filename in SOURCE_NAMES.items()
    }
    files["atlas_collector_sha256"] = (
        base.parent / "collect_adaptive_simplicity_atlas.py"
    )
    result: dict[str, str] = {}
    for name, path in files.items():
        expected = digest(source[name], f"source hashes.{name}")
        require(
            path.is_file()
            and not path.is_symlink()
            and sha256(path) == expected,
            f"source hashes.{name}: current source differs",
        )
        result[name] = expected
    return result


def atlas_data(summary: dict) -> tuple[dict, int]:
    binding = summary["two_dimensional_atlas"]
    root = Path(binding["path"])
    entries = manifest(
        root, "atlas", binding["artifact_manifest_sha256"]
    )
    require(
        len(entries) == binding["artifact_count"]
        and entries.get("summary.json") == binding["summary_sha256"],
        "atlas: binding differs",
    )
    atlas = load_json(root / "summary.json", "atlas summary")
    keys(
        atlas,
        {
            "schema",
            "completed",
            "accepted",
            "collector",
            "leaf_count",
            "minimum_gap34_exact_dyadic",
            "minimum_gap45_exact_dyadic",
        },
        "atlas summary",
    )
    require(atlas["schema"] == ATLAS_SCHEMA, "atlas summary: wrong schema")
    require(
        atlas["completed"] is True and atlas["accepted"] is True,
        "atlas summary: accepted is not true",
    )
    collector = keys(atlas["collector"], {"sha256"}, "atlas collector")
    require(
        collector["sha256"]
        == summary["source_files"]["atlas_collector_sha256"],
        "atlas summary: collector hash differs",
    )
    return atlas, count(atlas["leaf_count"], "atlas leaf count", positive=True)


def inventory_data(path: Path, expected_sha256: str) -> tuple[dict, list[str]]:
    require(
        sha256(path) == digest(expected_sha256, "inventory hash"),
        "inventory: hash differs",
    )
    inventory = load_json(path, "inventory")
    keys(
        inventory,
        {
            "schema",
            "campaign_id",
            "expected_leaf_ids",
            "expected_counts_by_kind",
            "expected_points",
            "leaves",
        },
        "inventory",
    )
    require(inventory["schema"] == INVENTORY_SCHEMA, "inventory: wrong schema")
    ids = inventory["expected_leaf_ids"]
    require(
        isinstance(ids, list)
        and ids
        and ids == sorted(set(ids))
        and all(
            isinstance(item, str) and LEAF_ID_RE.fullmatch(item)
            for item in ids
        ),
        "inventory: leaf ids differ",
    )
    expected = keys(
        inventory["expected_counts_by_kind"], set(KINDS), "inventory counts"
    )
    declared = {
        kind: count(expected[kind], f"inventory counts.{kind}", positive=True)
        for kind in KINDS
    }
    leaves = inventory["leaves"]
    require(
        isinstance(leaves, list) and len(leaves) == len(ids),
        "inventory: leaves differ",
    )
    actual = {kind: 0 for kind in KINDS}
    actual_ids: list[str] = []
    for raw in leaves:
        leaf = keys(raw, {"leaf_id", "kind", "receipt_sha256"}, "inventory leaf")
        require(leaf["kind"] in KINDS, "inventory: unknown leaf kind")
        digest(leaf["receipt_sha256"], "inventory receipt hash")
        actual[leaf["kind"]] += 1
        actual_ids.append(leaf["leaf_id"])
    require(
        actual_ids == ids
        and actual == declared
        and sum(declared.values()) == len(ids),
        "inventory: declared leaves or counts differ",
    )
    require(
        isinstance(inventory["expected_points"], list)
        and len(inventory["expected_points"]) == 6,
        "inventory: expected-point contract differs",
    )
    return inventory, ids


def batch_data(
    global_summary: dict, summary_path: Path, inventory_path: Path
) -> tuple[dict, dict[str, int]]:
    binding = global_summary["one_dimensional_batch"]
    root = summary_path.resolve().parent
    require(summary_path.resolve() == root / "summary.json", "batch summary path")
    entries = manifest(
        root, "one-dimensional batch", binding["artifact_manifest_sha256"]
    )
    require(
        len(entries) == binding["artifact_count"]
        and entries.get("summary.json") == binding["summary_sha256"],
        "one-dimensional batch: binding differs",
    )
    batch = load_json(summary_path, "batch summary", canonical=True)
    keys(
        batch,
        {
            "schema",
            "campaign_id",
            "inventory_sha256",
            "batch_verifier_sha256",
            "leaf_verifier_sha256",
            "proof_kernel_sha256",
            "leaf_count",
            "expected_point_count",
            "exact_segment_cover_count",
            "exact_segment_covers",
            "counts_by_kind",
            "all_accepted",
            *MARGIN_KEYS[2:],
        },
        "batch summary",
    )
    require(batch["schema"] == BATCH_SCHEMA, "batch summary: wrong schema")
    require(batch["all_accepted"] is True, "batch summary: accepted is not true")
    for name in SOURCE_NAMES:
        if name != "global_finalizer_sha256":
            require(
                batch[name] == global_summary["source_files"][name],
                f"batch summary: {name} differs",
            )
    inventory_sha = digest(batch["inventory_sha256"], "batch inventory hash")
    require(
        inventory_sha
        == global_summary["point_inventory"]["source_inventory_sha256"],
        "batch summary: global inventory hash differs",
    )
    inventory, ids = inventory_data(inventory_path.resolve(), inventory_sha)
    require(
        batch["campaign_id"] == inventory["campaign_id"]
        and count(batch["leaf_count"], "batch leaf count", positive=True)
        == len(ids),
        "batch summary: inventory contract differs",
    )
    counts = keys(batch["counts_by_kind"], set(KINDS), "batch counts")
    for kind in KINDS:
        record = keys(counts[kind], {"total", "accepted"}, f"batch {kind}")
        require(
            count(record["total"], f"batch {kind} total", positive=True)
            == inventory["expected_counts_by_kind"][kind]
            and record["accepted"] == record["total"],
            f"batch summary: {kind} count differs",
        )
    require(
        batch["expected_point_count"] == 6
        and global_summary["point_inventory"]["point_count"] == 6
        and batch["exact_segment_cover_count"] == 6,
        "batch summary: point or cover count differs",
    )
    covers = batch["exact_segment_covers"]
    require(isinstance(covers, list) and len(covers) == 6, "batch covers")
    split = {
        "path_separator_value": 0,
        "boundary_value": 0,
        "boundary_derivative": 0,
    }
    covered: list[str] = []
    objects: list[str] = []
    for raw in covers:
        cover = keys(
            raw, {"object", "leaf_count", "q_union_exact", "leaves"}, "cover"
        )
        name = cover["object"]
        require(
            name in COVER_OBJECTS
            and name not in objects
            and cover["q_union_exact"] == ["-1", "1"]
            and isinstance(cover["leaves"], list)
            and count(cover["leaf_count"], f"{name} cover", positive=True)
            == len(cover["leaves"]),
            f"batch summary: invalid {name!r} cover",
        )
        objects.append(name)
        for leaf in cover["leaves"]:
            leaf = keys(leaf, {"leaf_id", "kind"}, f"{name} cover leaf")
            require(
                leaf["leaf_id"] in ids and leaf["kind"] in KINDS,
                f"batch summary: malformed {name} cover leaf",
            )
            if name in {"separator", "path"}:
                require(leaf["kind"] == "value", f"{name}: derivative leaf")
                split["path_separator_value"] += 1
            elif leaf["kind"] == "value":
                split["boundary_value"] += 1
            else:
                split["boundary_derivative"] += 1
            covered.append(leaf["leaf_id"])
    require(
        objects == list(COVER_OBJECTS)
        and sorted(covered) == ids
        and len(covered) == len(set(covered)),
        "batch summary: covers do not partition the inventory",
    )
    return batch, split


def strict_margins(global_summary: dict, atlas: dict, batch: dict) -> dict:
    source = keys(global_summary["strict_margins"], set(MARGIN_KEYS), "margins")
    result = {name: margin(source[name], name) for name in MARGIN_KEYS}
    require(
        all(source[name] == atlas[name] for name in MARGIN_KEYS[:2])
        and all(source[name] == batch[name] for name in MARGIN_KEYS[2:])
        and source["minimum_point_clearance_exact"]
        == global_summary["point_inventory"]["minimum_clearance_exact"],
        "global, atlas, and batch margins differ",
    )
    return result


def minimal_dyadic_lower_exponent(value: Fraction) -> int:
    """Return the least ``q >= 0`` such that ``2**(-q) <= value``."""

    require(
        isinstance(value, Fraction) and value > 0,
        "dyadic lower bound requires a positive exact fraction",
    )
    if value >= 1:
        return 0

    q = max(
        0,
        value.denominator.bit_length() - value.numerator.bit_length(),
    )
    candidate = Fraction(1, 1 << q)
    while candidate > value:
        q += 1
        candidate /= 2
    while q > 0 and 2 * candidate <= value:
        q -= 1
        candidate *= 2
    require(
        candidate <= value
        and (q == 0 or 2 * candidate > value),
        "internal dyadic lower-bound minimality check failed",
    )
    return q


def tex_dyadic_lower_bound(value: Fraction) -> str:
    q = minimal_dyadic_lower_exponent(value)
    return "1" if q == 0 else rf"2^{{-{q}}}"


def tex_hash(value: str) -> str:
    digest(value, "LaTeX hash")
    return r"\allowbreak".join(
        rf"\texttt{{{value[index:index + 16]}}}"
        for index in range(0, len(value), 16)
    )


def render(
    atlas_cells: int,
    batch: dict,
    split: dict[str, int],
    margins: dict[str, Fraction],
    hashes: dict[str, str],
) -> str:
    rows = (
        ("34", MARGIN_KEYS[0]),
        ("45", MARGIN_KEYS[1]),
        (r"\mathrm{val}", MARGIN_KEYS[2]),
        (r"\tau", MARGIN_KEYS[3]),
        ("q", MARGIN_KEYS[4]),
        (r"\mathrm{pt}", MARGIN_KEYS[5]),
    )
    margin_lines = []
    for index, (symbol, name) in enumerate(rows):
        ending = "." if index == len(rows) - 1 else (r",\\" if index % 2 else ",&")
        margin_lines.append(
            rf"\delta_{{{symbol}}}&\ge "
            rf"{tex_dyadic_lower_bound(margins[name])}>0"
            + ending
        )
    hash_labels = (
        ("global summary", "global_summary"),
        ("global manifest", "global_manifest"),
        ("one-dimensional summary", "one_d_summary"),
        ("one-dimensional inventory", "inventory"),
        ("global finalizer", "global_finalizer_sha256"),
        ("batch verifier", "batch_verifier_sha256"),
        ("leaf verifier", "leaf_verifier_sha256"),
        ("proof kernel", "proof_kernel_sha256"),
    )
    hash_lines = [
        rf"\item {label}: {tex_hash(hashes[name])}"
        + ("." if index == len(hash_labels) - 1 else ";")
        for index, (label, name) in enumerate(hash_labels)
    ]
    text = "\n".join(
        [
            "% Generated from an accepted relative-Reeb global authority.",
            "% Do not edit the numerical data or SHA-256 identities by hand.",
            r"\begin{certifiedresult}[Interval certificate for "
            r"\(\lambda _4/\lambda _1\)]",
            r"\label{cert:thm2}",
            (
                f"The independent replay accepted \\({atlas_cells}\\) "
                "simplicity cells and "
                f"\\({batch['leaf_count']}\\) one-dimensional records, "
                f"consisting of \\({split['path_separator_value']}\\) "
                "value records for the path and separator, "
                f"\\({split['boundary_value']}\\) boundary value records, "
                f"and \\({split['boundary_derivative']}\\) boundary "
                "derivative records."
            ),
            (
                "The exact margins satisfy the following certified "
                "dyadic lower bounds:"
            ),
            r"\[",
            r"\begin{aligned}",
            *margin_lines,
            r"\end{aligned}",
            r"\]",
            (
                "The accepted enclosures certify "
                "\\(\\lambda _3<\\lambda _4<\\lambda _5\\) on "
                "\\(\\overline N\\),"
            ),
            r"\[",
            r"\max\{f_{41}(x_-),f_{41}(x_+)\}<a<\inf_S f_{41},",
            r"\qquad",
            r"\sup_P f_{41}<b,",
            r"\]",
            r"\[",
            r"f_{41}(v)\notin[a,b]",
            r"\qquad(v\in\mathcal V(N)),",
            r"\]",
            "and",
            r"\[",
            r"D_{\tau_E}\log f_{41}(x)\ne0",
            r"\qquad",
            (
                r"(E\in\mathcal E(N),\ x\in E,\ "
                r"f_{41}(x)\in[a,b])."
            ),
            r"\]",
            (
                "Consequently, the path--separator merger is not "
                "produced on \\(\\partial N\\)."
            ),
            (
                "By Corollary~\\ref{cor:boundary-regular-path-separator}, "
                "\\(f_{41}\\) has a Type~O or a Type~Y configuration."
            ),
            "The audited SHA-256 identities are",
            r"\begin{itemize}[leftmargin=2.2em]",
            *hash_lines,
            r"\end{itemize}",
            r"\end{certifiedresult}",
            "",
        ]
    )
    require(
        PLACEHOLDER_RE.search(text) is None,
        "generated LaTeX contains a placeholder",
    )
    return text


def generate(
    global_output: Path, one_d_summary: Path, inventory: Path
) -> str:
    global_data, global_sha, global_manifest = global_authority(global_output)
    sources = source_hashes(global_data)
    atlas, atlas_cells = atlas_data(global_data)
    batch, split = batch_data(global_data, one_d_summary, inventory)
    margins = strict_margins(global_data, atlas, batch)
    hashes = {
        **sources,
        "global_summary": global_sha,
        "global_manifest": global_manifest,
        "one_d_summary": sha256(one_d_summary.resolve()),
        "inventory": sha256(inventory.resolve()),
    }
    require(
        hashes["one_d_summary"]
        == global_data["one_dimensional_batch"]["summary_sha256"]
        and hashes["inventory"]
        == global_data["point_inventory"]["source_inventory_sha256"],
        "input hash changed during validation",
    )
    return render(atlas_cells, batch, split, margins, hashes)


def write_new(path: Path, text: str) -> None:
    path = path.resolve()
    require(not path.exists() and path.parent.is_dir(), "invalid output path")
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.tmp.", dir=path.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(text)
        require(not path.exists(), "output appeared during generation")
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("global_output", type=Path)
    parser.add_argument("one_d_summary", type=Path)
    parser.add_argument("one_d_inventory", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        text = generate(
            args.global_output, args.one_d_summary, args.one_d_inventory
        )
        if args.output is None:
            print(text, end="")
        else:
            write_new(args.output, text)
    except (OSError, Reject) as error:
        print(f"REJECTED: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

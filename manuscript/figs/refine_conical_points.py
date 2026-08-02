#!/usr/bin/env python3
"""Recompute conical candidates on a finer finite-element mesh."""

from __future__ import annotations

import argparse
import json
import math
import multiprocessing as mp
from pathlib import Path

import compute_conical_points as conical


def point_to_candidate(point):
    x = float(point["x"])
    y = float(point["y"])
    theta = math.atan2(y, x)
    radius = math.hypot(x, y)
    inner_radius = 0.5 / math.cos(theta)
    radial = (radius - inner_radius) / (1.0 - inner_radius)
    return theta, radial, int(point["level"]) - 1, 0.012


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--mesh", type=int, default=112)
    parser.add_argument("--workers", type=int, default=90)
    args = parser.parse_args()

    source = json.loads(args.input.read_text())
    levels = int(source["levels"])
    conical.base.NEV = levels + 2
    (
        conical.base.SXX,
        conical.base.SXY,
        conical.base.SYY,
        conical.base.MASS,
    ) = conical.base.assemble(args.mesh)
    candidates = [point_to_candidate(point) for point in source["points"]]
    print(
        f"fine-mesh verification: mesh={args.mesh}, "
        f"dof={conical.base.MASS.shape[0]}, candidates={len(candidates)}",
        flush=True,
    )

    with mp.get_context("fork").Pool(args.workers) as pool:
        refined = list(
            pool.imap(conical.refine_and_verify, candidates, chunksize=1)
        )
    accepted = [point for point in refined if point["accepted"]]
    accepted = conical.base.dedup(accepted, tol=1.0e-4)
    result = {
        "mesh": args.mesh,
        "dof": int(conical.base.MASS.shape[0]),
        "grid": source["grid"],
        "levels": levels,
        "method": source["method"] + f"; independent refinement on mesh {args.mesh}",
        "source_candidate_count": len(candidates),
        "points": accepted,
    }
    args.output.write_text(json.dumps(result, indent=2))
    print(f"wrote {args.output}: {len(accepted)} verified conical points", flush=True)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Efficiently locate and verify conical eigenvalue collisions.

Candidate cells are detected by the Z2 Berry sign.  Each candidate is refined
by Newton iteration on the traceless part of the two-dimensional effective
Hamiltonian.  The smallest singular value of its parameter derivative verifies
linear opening in every direction.
"""

from __future__ import annotations

import argparse
import json
import multiprocessing as mp
import os
import time
from pathlib import Path

os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("MKL_NUM_THREADS", "1")

import numpy as np
import scipy.sparse.linalg as sla

import compute_diabolical_points as base


def stiffness_and_derivatives(x: float, y: float):
    y2 = y * y
    y3 = y2 * y
    k = (
        (1.0 + x * x / y2) * base.SXX
        - (x / y2) * base.SXY
        + (1.0 / y2) * base.SYY
    )
    kx = (2.0 * x / y2) * base.SXX - (1.0 / y2) * base.SXY
    ky = (
        (-2.0 * x * x / y3) * base.SXX
        + (2.0 * x / y3) * base.SXY
        - (2.0 / y3) * base.SYY
    )
    return k.tocsc(), kx, ky


def pair_data(x: float, y: float, j: int):
    k, kx, ky = stiffness_and_derivatives(x, y)
    nev = min(base.NEV, j + 3)
    values, vectors = sla.eigsh(
        k,
        k=nev,
        M=base.MASS,
        sigma=0.0,
        which="LM",
        return_eigenvectors=True,
        tol=1.0e-11,
        maxiter=30000,
        ncv=min(base.MASS.shape[0] - 1, max(2 * nev + 20, 80)),
    )
    order = np.argsort(values)
    values = np.real(values[order])
    vectors = np.real(vectors[:, order])
    v = vectors[:, j : j + 2]

    def reduced(matrix):
        return np.asarray(v.T @ (matrix @ v), dtype=float)

    ax = reduced(kx)
    ay = reduced(ky)
    jacobian = np.array(
        [
            [0.5 * (ax[0, 0] - ax[1, 1]), 0.5 * (ay[0, 0] - ay[1, 1])],
            [ax[0, 1], ay[0, 1]],
        ]
    )
    mean = 0.5 * (values[j] + values[j + 1])
    relative_gap = (values[j + 1] - values[j]) / mean
    return values, jacobian, float(mean), float(relative_gap)


def in_interior(x: float, y: float, margin: float = 2.0e-5) -> bool:
    return x > 0.5 + margin and y > margin and x * x + y * y < 1.0 - margin


def refine_and_verify(candidate):
    theta, radial, j, step_cap = candidate
    x, y = base.xy_from_uv(theta, radial)
    converged = False

    for iteration in range(12):
        values, jacobian, mean, relative_gap = pair_data(x, y, j)
        target = np.array(
            [-0.5 * (values[j] - values[j + 1]), 0.0], dtype=float
        )
        try:
            step = np.linalg.solve(jacobian, target)
        except np.linalg.LinAlgError:
            break
        length = float(np.linalg.norm(step))
        if length > step_cap:
            step *= step_cap / length

        accepted = False
        for power in range(12):
            trial = np.array([x, y]) + step / (2**power)
            if in_interior(float(trial[0]), float(trial[1])):
                x, y = float(trial[0]), float(trial[1])
                accepted = True
                break
        if not accepted:
            break
        if relative_gap < 1.0e-10 and length < 1.0e-8:
            converged = True
            break

    values, jacobian, mean, relative_gap = pair_data(x, y, j)
    singular = np.linalg.svd(jacobian, compute_uv=False)
    opening_min = 2.0 * float(singular[-1]) / mean
    opening_max = 2.0 * float(singular[0]) / mean
    condition_ratio = float(singular[-1] / singular[0])
    accepted = (
        in_interior(x, y)
        and relative_gap < 1.0e-8
        and opening_min > 1.0e-5
        and condition_ratio > 1.0e-4
    )
    return {
        "level": j + 1,
        "x": x,
        "y": y,
        "relative_gap": relative_gap,
        "opening_min": opening_min,
        "opening_max": opening_max,
        "condition_ratio": condition_ratio,
        "newton_converged": converged,
        "accepted": accepted,
        "kind": "conical",
    }


def main() -> None:
    global_step_start = time.time()
    parser = argparse.ArgumentParser()
    parser.add_argument("--mesh", type=int, default=96)
    parser.add_argument("--grid", type=int, default=97)
    parser.add_argument("--levels", type=int, default=100)
    parser.add_argument("--workers", type=int, default=90)
    parser.add_argument("--out", type=Path, default=Path("conical_points.json"))
    args = parser.parse_args()

    base.NEV = args.levels + 2
    base.SXX, base.SXY, base.SYY, base.MASS = base.assemble(args.mesh)
    print(
        f"FEM dof={base.MASS.shape[0]}, grid={args.grid}^2, "
        f"eigenvalues={base.NEV}",
        flush=True,
    )

    thetas = np.linspace(0.008, np.pi / 3.0 - 0.001, args.grid)
    radial = np.linspace(0.001, 0.999, args.grid)
    jobs = [(theta, r) for theta in thetas for r in radial]
    with mp.get_context("fork").Pool(args.workers) as pool:
        results = list(pool.imap(base.worker, jobs, chunksize=2))

    values = np.empty((args.grid, args.grid, base.NEV))
    vectors = np.empty(
        (args.grid, args.grid, base.MASS.shape[0], base.NEV), dtype=np.float32
    )
    for index, (eigenvalues, eigenvectors) in enumerate(results):
        i, k = divmod(index, args.grid)
        values[i, k] = eigenvalues
        vectors[i, k] = eigenvectors
    del results
    print(
        f"grid eigensystems complete in {(time.time()-global_step_start)/60:.1f} min",
        flush=True,
    )

    candidates = []
    for i in range(args.grid - 1):
        for k in range(args.grid - 1):
            corners = [
                vectors[i, k],
                vectors[i + 1, k],
                vectors[i + 1, k + 1],
                vectors[i, k + 1],
            ]
            overlaps = []
            for u, v in zip(corners, corners[1:] + corners[:1]):
                overlaps.append(np.sum(u * (base.MASS @ v), axis=0))
            holonomy = np.prod(np.sign(np.asarray(overlaps)), axis=0)
            pairs = np.where(
                (holonomy[: args.levels] < 0)
                & (holonomy[1 : args.levels + 1] < 0)
            )[0]
            for j in pairs:
                if j < 1 or j >= args.levels:
                    continue
                corner_gaps = []
                for ii, kk in ((i, k), (i + 1, k), (i + 1, k + 1), (i, k + 1)):
                    e = values[ii, kk]
                    corner_gaps.append(
                        (e[j + 1] - e[j]) / (0.5 * (e[j + 1] + e[j]))
                    )
                if min(corner_gaps) > 0.06:
                    continue
                theta = 0.5 * (thetas[i] + thetas[i + 1])
                r = 0.5 * (radial[k] + radial[k + 1])
                candidates.append((theta, r, int(j), 0.03))
    del vectors, values
    print(f"Berry candidates={len(candidates)}; Newton refinement", flush=True)

    with mp.get_context("fork").Pool(args.workers) as pool:
        refined = list(pool.imap(refine_and_verify, candidates, chunksize=1))
    accepted = [point for point in refined if point["accepted"]]
    accepted = base.dedup(accepted, tol=1.0e-4)
    rejected = len(refined) - len([point for point in refined if point["accepted"]])

    output = {
        "mesh": args.mesh,
        "dof": int(base.MASS.shape[0]),
        "grid": args.grid,
        "levels": args.levels,
        "method": (
            "P1 FEM; Z2 Berry-holonomy candidate detection; Newton refinement "
            "of the two-level effective Hamiltonian; positive minimum conical opening"
        ),
        "candidate_count": len(candidates),
        "rejected_count": rejected,
        "points": accepted,
    }
    args.out.write_text(json.dumps(output, indent=2))
    print(
        f"wrote {args.out}: {len(accepted)} conical points; "
        f"total time={(time.time()-global_step_start)/60:.1f} min",
        flush=True,
    )


if __name__ == "__main__":
    main()

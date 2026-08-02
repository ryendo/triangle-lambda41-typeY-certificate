#!/usr/bin/env python3
"""Plot numerically detected diabolical points in the triangle moduli space."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import matplotlib

matplotlib.use("pdf")
import matplotlib.pyplot as plt
import numpy as np


def draw_moduli_space(ax: plt.Axes) -> None:
    theta = np.linspace(0.0, np.pi / 3.0, 400)
    ax.plot(np.cos(theta), np.sin(theta), color="black", linewidth=1.2)
    ax.plot([0.5, 0.5], [0.0, np.sqrt(3.0) / 2.0], color="black", linewidth=1.2)
    ax.set_xlim(0.47, 1.02)
    ax.set_ylim(0.0, 0.9)
    ax.set_aspect("equal")
    ax.set_xlabel(r"$s$")
    ax.set_ylabel(r"$t$", rotation=0, labelpad=10)
    ax.set_xticks([0.5, 0.75, 1.0])
    ax.set_yticks([0.0, 0.25, 0.5, 0.75])
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--data",
        type=Path,
        default=Path(__file__).with_name("conical_points_k100_final.json"),
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path(__file__).with_name("diabolical_points_Omega.pdf"),
    )
    args = parser.parse_args()

    result = json.loads(args.data.read_text())
    points = list(result["points"])

    plt.rcParams.update(
        {
            "font.size": 10,
            "mathtext.fontset": "cm",
            "pdf.fonttype": 42,
            "axes.linewidth": 0.8,
        }
    )
    fig, axes = plt.subplots(1, 3, figsize=(11.8, 3.85))

    for ax, cutoff, panel, size in zip(
        axes,
        (20, 40, 100),
        ("(a)", "(b)", "(c)"),
        (7.0, 4.0, 1.6),
    ):
        selected = [point for point in points if point["level"] <= cutoff]
        ax.scatter(
            [point["x"] for point in selected],
            [point["y"] for point in selected],
            s=size,
            c="black",
            marker="o",
            linewidths=0,
            rasterized=False,
            zorder=3,
        )
        draw_moduli_space(ax)
        ax.text(
            0.98,
            0.98,
            rf"{panel} $1\leq k\leq {cutoff}$",
            transform=ax.transAxes,
            ha="right",
            va="top",
        )

    fig.tight_layout(w_pad=1.0)
    fig.savefig(args.output, bbox_inches="tight", pad_inches=0.02)
    counts = [sum(point["level"] <= cutoff for point in points) for cutoff in (20, 40, 100)]
    print(f"wrote {args.output}: panel counts={counts}")


if __name__ == "__main__":
    main()

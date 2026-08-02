#!/usr/bin/env python3
"""Generate the monochrome vector figures used in Section 4."""

from pathlib import Path
from math import gamma

import matplotlib.pyplot as plt
import numpy as np


OUT = Path(__file__).resolve().parent


def configure() -> None:
    plt.rcParams.update(
        {
            "font.family": "serif",
            "font.size": 9,
            "axes.linewidth": 0.7,
            "pdf.fonttype": 42,
            "ps.fonttype": 42,
        }
    )


def airy_data(xmax: float = 8.0, step: float = 0.001):
    """Integrate A''(x)=-xA(x), where A(x)=Ai(-x), by RK4."""
    x = np.arange(0.0, xmax + step, step)
    y = np.empty((x.size, 2), dtype=float)
    y[0, 0] = 1.0 / (3.0 ** (2.0 / 3.0) * gamma(2.0 / 3.0))
    y[0, 1] = 1.0 / (3.0 ** (1.0 / 3.0) * gamma(1.0 / 3.0))

    def rhs(t, state):
        return np.array([state[1], -t * state[0]])

    for n in range(x.size - 1):
        t = x[n]
        yn = y[n]
        k1 = rhs(t, yn)
        k2 = rhs(t + step / 2.0, yn + step * k1 / 2.0)
        k3 = rhs(t + step / 2.0, yn + step * k2 / 2.0)
        k4 = rhs(t + step, yn + step * k3)
        y[n + 1] = yn + step * (k1 + 2.0 * k2 + 2.0 * k3 + k4) / 6.0

    A, Ap = y[:, 0], y[:, 1]
    F = 2.0 * A * Ap / (Ap * Ap + x * A * A)
    theta = np.unwrap(np.arctan2(np.sqrt(x) * A, Ap))
    return x, A, Ap, F, theta


def crossing(x, y, value=0.0):
    z = y - value
    indices = np.flatnonzero(z[:-1] * z[1:] < 0.0)
    roots = []
    for i in indices:
        roots.append(x[i] - z[i] * (x[i + 1] - x[i]) / (z[i + 1] - z[i]))
    return np.asarray(roots)


def interpolate(x, y, point):
    return float(np.interp(point, x, y))


def save(fig, name: str) -> None:
    fig.savefig(
        OUT / name,
        format="pdf",
        bbox_inches="tight",
        pad_inches=0.02,
        metadata={"Creator": "generate_collapsing_figures.py"},
    )
    plt.close(fig)


def geometry_figure() -> None:
    fig, ax = plt.subplots(figsize=(5.6, 2.0))
    a, h = 0.42, 1.10
    ax.plot([-1, 1, a, -1], [0, 0, h, 0], color="black", lw=1.3)
    ax.fill([-1, 1, a], [0, 0, h], color="0.92")
    ax.plot([a, a], [0, h], color="0.35", lw=0.8, ls=(0, (3, 2)))
    ax.annotate(
        "",
        xy=(1.15, h),
        xytext=(1.15, 0),
        arrowprops={"arrowstyle": "<->", "color": "black", "lw": 0.8},
    )
    ax.text(1.23, h / 2, r"$h$", ha="left", va="center")
    ax.text(a + 0.04, h + 0.03, r"$p=(a,h)$", ha="left", va="bottom")
    ax.text(-1, -0.10, r"$(-1,0)$", ha="center", va="top")
    ax.text(1, -0.10, r"$(1,0)$", ha="center", va="top")
    ax.annotate(
        r"$h\to0^+$",
        xy=(-1.16, 0.04),
        xytext=(-1.16, 0.82),
        arrowprops={"arrowstyle": "->", "color": "black", "lw": 0.9},
        ha="center",
    )
    ax.plot([-1, 1], [-0.28, -0.28], color="black", lw=0.7)
    ax.plot([-1, -1], [-0.25, -0.31], color="black", lw=0.7)
    ax.plot([1, 1], [-0.25, -0.31], color="black", lw=0.7)
    ax.text(0, -0.36, "fixed base length 2", ha="center", va="top")
    ax.set_xlim(-1.42, 1.40)
    ax.set_ylim(-0.48, 1.33)
    ax.set_aspect("equal")
    ax.axis("off")
    save(fig, "collapsing_geometry.pdf")


def airy_profile_figure(x, A, Ap, F, theta) -> None:
    alpha = crossing(x, A)
    beta = crossing(x, Ap)
    xi = [
        crossing(x, theta, (r + 0.25) * np.pi)[0]
        for r in range(1, 4)
    ]
    zeta = [
        crossing(x, theta, (r + 0.75) * np.pi)[0]
        for r in range(1, 4)
    ]

    fig, axes = plt.subplots(1, 2, figsize=(7.0, 2.45))
    ax = axes[0]
    ax.plot(x, A, color="black", lw=1.15)
    ax.axhline(0, color="0.45", lw=0.65)
    for point, label in [
        (beta[0], r"$\beta_1$"),
        (alpha[0], r"$\alpha_1$"),
        (beta[1], r"$\beta_2$"),
        (alpha[1], r"$\alpha_2$"),
        (beta[2], r"$\beta_3$"),
        (alpha[2], r"$\alpha_3$"),
    ]:
        ax.plot(point, 0, marker="o", ms=3.0, mfc="white", mec="black", mew=0.8)
        ax.text(
            point,
            -0.085,
            label,
            ha="center",
            va="top",
            bbox={"facecolor": "white", "edgecolor": "none", "pad": 0.8},
        )
    ax.set_xlim(0, 7.2)
    ax.set_ylim(-0.48, 0.58)
    ax.set_xlabel(r"$x$")
    ax.set_ylabel(r"$A(x)=\operatorname{Ai}(-x)$")
    ax.spines[["top", "right"]].set_visible(False)

    ax = axes[1]
    ax.plot(x, F, color="black", lw=1.15)
    ax.axhline(0, color="0.45", lw=0.65)
    marked_points = [
        (xi[r - 1], rf"$\xi_{r}$", "bottom")
        for r in range(1, 4)
    ] + [
        (zeta[r - 1], rf"$\zeta_{r}$", "top")
        for r in range(1, 4)
    ]
    for point, label, valign in marked_points:
        value = interpolate(x, F, point)
        ax.plot(point, value, marker="o", ms=3.2, color="black")
        offset = 0.16 if valign == "bottom" else -0.16
        ax.text(
            point,
            value + offset,
            label,
            ha="center",
            va=valign,
            bbox={"facecolor": "white", "edgecolor": "none", "pad": 0.8},
        )
    for point in [
        beta[0], alpha[0], beta[1], alpha[1], beta[2], alpha[2]
    ]:
        ax.plot(point, 0, marker="o", ms=2.8, mfc="white", mec="black", mew=0.8)
    ax.set_xlim(0, 7.2)
    # Keep the bottom spine below the \zeta_1 label and its white text box.
    ax.set_ylim(-1.08, 2.9)
    ax.set_yticks([0, 1, 2])
    ax.set_xlabel(r"$x$")
    ax.set_ylabel(r"$\mathcal{F}(x)$")
    ax.spines[["top", "right"]].set_visible(False)
    fig.subplots_adjust(wspace=0.28)
    save(fig, "airy_profile.pdf")


def chord_figure(x, A, Ap, F, theta) -> None:
    alpha = crossing(x, A)
    beta = crossing(x, Ap)
    x_i = alpha[0]
    x_j = crossing(x, theta, 5.0 * np.pi / 4.0)[0]
    x_k = beta[1]
    points = np.array([x_i, x_j, x_k])
    values = np.interp(points, x, F)
    chord_j = values[0] + (values[2] - values[0]) * (x_j - x_i) / (x_k - x_i)

    fig, ax = plt.subplots(figsize=(5.8, 2.35))
    mask = (x >= x_i - 0.30) & (x <= x_k + 0.35)
    ax.plot(x[mask], F[mask], color="black", lw=1.25, label=r"$\mathcal F$")
    ax.plot(
        [x_i, x_k],
        [values[0], values[2]],
        color="0.35",
        lw=1.0,
        ls=(0, (5, 2)),
        label="chord",
    )
    ax.plot(points, values, "o", color="black", ms=3.4)
    for point, value, label in zip(
        points, values, [r"$x_i^-$", r"$x_j^-$", r"$x_k^-$"]
    ):
        ax.plot([point, point], [-0.08, value], color="0.55", lw=0.7, ls=(0, (2, 2)))
        ax.text(point, -0.12, label, ha="center", va="top")
    ax.annotate(
        "",
        xy=(x_j, values[1]),
        xytext=(x_j, chord_j),
        arrowprops={"arrowstyle": "<->", "color": "black", "lw": 0.9},
    )
    ax.text(
        x_j + 0.10,
        values[1] * 1.18,
        r"$\Delta^{\mathrm{ch}}_{i,j,k}(a)>0$",
        ha="left",
        va="bottom",
        bbox={"facecolor": "white", "edgecolor": "none", "pad": 1.2},
    )
    ax.axhline(0, color="0.55", lw=0.6)
    ax.text(x_k + 0.28, 0.02, r"$x$", ha="right", va="bottom")
    ax.set_xlim(x_i - 0.30, x_k + 0.35)
    ax.set_ylim(-0.38, max(values[1] * 1.55, 0.86))
    ax.set_ylabel(r"$\mathcal{F}(x)$")
    ax.set_xticks([])
    ax.set_yticks([])
    ax.spines[["top", "right", "bottom"]].set_visible(False)
    save(fig, "chord_defect.pdf")


def main() -> None:
    configure()
    x, A, Ap, F, theta = airy_data()
    geometry_figure()
    airy_profile_figure(x, A, Ap, F, theta)
    chord_figure(x, A, Ap, F, theta)


if __name__ == "__main__":
    main()

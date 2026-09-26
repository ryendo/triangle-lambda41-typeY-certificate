# Computer-assisted proof for λ₄/λ₁ on triangles

This repository contains the numerical sources and verification records supporting **Theorem II** of the paper

> Lorenzo Cavallina, Ryoki Endo, and Xuefeng Liu,
> *Topological obstructions that prevent us from hearing the shape of a triangular drum by three of its tones.*

The theorem proves that **{1, 4, k} is unhearable for every k ∈ ℕ ∖ {1, 4}**. In other words, for each such k there exist two noncongruent triangles T and T′ with

```text
λ₁(T) = λ₁(T′),    λ₄(T) = λ₄(T′),    λₖ(T) = λₖ(T′).
```

The mathematical references below follow the 32-page **`ver10a_3.tex` manuscript compiled on 26 September 2026**, including §5.2, Algorithm 5.12, Certified Result 5.13, and Table 1. The files in [manuscript/](manuscript/) are an earlier snapshot. The [detailed paper-to-code map](docs/manuscript-map.md) records the current notation, equation labels, and the algebraic refinements used by the saved computation.

## Background and purpose

For a triangle T, let 0 < λ₁(T) < λ₂(T) ≤ λ₃(T) ≤ ⋯ denote its Dirichlet Laplace eigenvalues, counted with multiplicity. After normalizing the longest side to have length 1, a triangle is represented by the vertices (0, 0), (1, 0), and p = (s, t), with

```text
Ω = { (s, t) ∈ ℝ² : s ≥ 1/2, t > 0, s² + t² ≤ 1 },
f₄₁(p) = λ₄(p) / λ₁(p).
```

Eigenvalue ratios are unchanged by scaling. Lemma 2.1 reduces hearability of {1, 4, k} to injectivity of the map

```text
p ↦ (λ₄(p)/λ₁(p), λₖ(p)/λ₁(p)).
```

Theorem 3.6 gives a topological obstruction to this injectivity. It applies when a level set of f₄₁ contains either of the following configurations in the interior of Ω:

- **Type O** — a simple closed curve (Definition 3.4).
- **Type Y** — three injective arcs meeting only at a common endpoint (Definition 3.5).

The numerical certificate establishes **Type O or Type Y** in a specified polygon. Theorem 3.6 then yields the unhearability conclusion for every k above, without a separate computation for each k. The stronger assertion that λ₄/λ₁ has a **Type Y** configuration remains **Conjecture 6.3**; the certificate does not distinguish the two alternatives.

## Certified result

### Geometry and levels

Section 5.2 fixes the following data. All terminating decimals are interpreted as **exact decimal rationals**.

```text
p₀ = (0.78536, 0.31506)
e₊ = (0.98258, −0.18584),    e₋ = (0.18584, 0.98258)

N  = { p₀ + κe₊ + ζe₋ : |κ| < 0.12, |ζ| < 0.09 }
S  = { p₀ + κe₊       : |κ| ≤ 0.12 }
P  = { p₀ + ζe₋       : |ζ| ≤ 0.085 }
x₋ = p₀ − 0.085e₋,          x₊ = p₀ + 0.085e₋
a  = 2.968,                  b  = 3.000
```

The closed parallelogram N̄ lies in the interior of Ω. The segment S separates x₋ from x₊, while P joins them. Corollary 5.5 applies once the computation establishes

```text
λ₃ < λ₄ < λ₅  on N̄,
max{f₄₁(x₋), f₄₁(x₊)} < a < inf {f₄₁(p) : p ∈ S},
sup {f₄₁(p) : p ∈ P} < b.
```

together with the boundary conditions (9) and (10): every vertex value avoids [a, b], and the tangential derivative is nonzero wherever an open boundary edge meets f₄₁⁻¹([a, b]). The simplicity of λ₄, together with simplicity of λ₁, supplies the analyticity used in the argument.

For the boundary derivatives, Dτ denotes differentiation along the prescribed counterclockwise vectors **e₊, e₋, −e₊, −e₋** on the bottom, right, top, and left edges. These are the directions used in Table 1.

### Bounds in Table 1

| Verification | Quantity | Certified bound |
| :--- | :--- | ---: |
| Eigenvalue gaps | inf over N̄ of (λ₄ − λ₃) | > 0.06850 |
| | inf over N̄ of (λ₅ − λ₄) | > 0.09821 |
| Function values | a − max{f₄₁(x₋), f₄₁(x₊)} | > 0.03496 |
| | inf over S of f₄₁ − a | > 0.00723 |
| | b − sup over P of f₄₁ | > 0.01172 |
| Condition (9) | dist(f₄₁(V(N)), [a, b]) | > 0.00497 |
| Condition (10) | inf over E, x of ∣Dτ log f₄₁(x)∣ | > 0.20517 |

V(N) denotes the vertices of N. In the last row, E ranges over the open boundary edges and x ∈ E ∩ f₄₁⁻¹([a, b]). All displayed lower bounds are rounded down from the exact rational or dyadic bounds in the verification records.

The [global summary](artifacts/final_authority_20260802/global/summary.json) records `completed=true`, `accepted=true`, and the Type O-or-Type Y conclusion. The [one-dimensional batch summary](artifacts/final_authority_20260802/batch/summary.json) records:

| Recorded check | Result |
| :--- | ---: |
| Accepted value segments | 89 / 89 |
| Accepted boundary derivative segments | 96 / 96 |
| Accepted segment certificates | 185 / 185 |
| Exact segment covers: S, P, and the four boundary edges | 6 / 6 |

## Method

The proof combines the topological criterion of §5.1 with the interval computations of §5.2:

1. **Certify simplicity on N̄.** A two-dimensional finite-element atlas proves λ₃ < λ₄ < λ₅ throughout the closed parallelogram.
2. **Enclose function values.** Endpoint eigenvalue bounds, residual estimates, and polynomial enclosures give strict bounds on S, P, the seed points, and the vertices.
3. **Check boundary regularity.** Algorithm 5.12 computes tangential derivative enclosures on boundary cells whose value enclosure meets [a, b]. Since f₄₁ > 0, Dτ log f₄₁ and Dτ f₄₁ have the same zeros. This excludes a merger caused by contact with the polygon boundary.
4. **Replay and combine the records.** The Python verifiers reconstruct the derived interval inequalities, check exact covers and source/data hashes, and combine the segment certificates with the simplicity atlas. Corollary 5.5 yields Type O or Type Y; Theorem 3.6 gives Theorem II.

The certificate uses function values and first tangential derivatives on the boundary; it does not require an interior critical-point or Hessian computation. Finite-element assembly and the initial interval data are MATLAB/INTLAB computations. The Python replay independently checks the derived quantities and their bindings to those recorded inputs; it does not reassemble the finite-element problem.

## Notation in the current manuscript

Superscript **h** denotes finite-element data; a tilde denotes interpolation on the perturbed domains. In particular, (25) uses **wₙ,ᵣʰ** at the endpoints and **w̃ₙʰ(θ)** along a segment, with n ∈ {1, 4} and r ∈ {0, 1}.

```text
mₙ = ‖w̃ₙʰ‖²,    Eₙ = ‖∇w̃ₙʰ‖²,    ρₙ = Eₙ/mₙ,
δₙ = εₙ/(γₙ√ρₙ),    dₙ = εₙ/√(ρₙ(1 − δₙ²)),
σ̃ₙʰ/(1 + dₙ) ≤ λₙ ≤ σ̃ₙʰ/(1 − dₙ).
```

The residual estimate is (27); the eigenvalue enclosure is (13). Endpoint rescaling remains part of the computation even though “raw” has been removed from the paper's notation. The two flux choices in (25) correspond to modes A and B in the saved data. See the [notation and polynomial-degree tables](docs/manuscript-map.md#notation-in-2227) for their precise correspondence.

## Core libraries and dependencies

| Task | Requirements |
| :--- | :--- |
| Read the saved summaries and run the Python verification tests | Python 3.10 or later, standard library only |
| Check the supplied SHA-256 manifest | `sha256sum`, or `shasum -a 256` |
| Generate the numerical data | MATLAB R2023b, INTLAB Version 12, Gmsh, and the finite-element dependencies identified by the recorded manifests |

INTLAB is not distributed here. The frozen MATLAB sources and source manifests are in [computation/](computation/); the recorded campaign also depended on external runtime and scientific-source trees.

## Project structure

```text
.
├── README.md
├── CITATION.cff
├── artifacts/final_authority_20260802/
│   ├── global/             # Combined certificate summary and its SHA-256 digest
│   ├── batch/              # Segment summary and recorded batch manifest
│   └── final_inventory/    # Inventory and finalization receipt
├── docs/manuscript-map.md  # Current equations, notation, and code correspondence
├── verification/           # Receipt exporter, Python replay, finalizer, and tests
├── computation/            # MATLAB sources matching the certificate and their manifests
├── collect_adaptive_simplicity_atlas.py
├── hpc/                    # Launch and retry scripts from the recorded campaign
├── scripts/                # Exploratory MATLAB drivers
└── manuscript/             # Earlier manuscript snapshot, bibliography, and figures
```

The published artifacts are **summaries and inventories**. The original raw MAT files, endpoint caches, full atlas output, execution logs, and individual replay files are not included. Paths in the receipts identify the original campaign locations. Full replay requires these inputs and the pinned dependencies; the local checks below can be run from a fresh clone.

## Installation and usage

### 1. Clone the repository

```sh
git clone https://github.com/ryendo/triangle-lambda41-typeY-certificate.git
cd triangle-lambda41-typeY-certificate
```

Run the following commands from the repository root.

### 2. Check the published sources and saved summary

```sh
python3 -B verification/check_published_contract.py
(cd artifacts/final_authority_20260802/global && sha256sum -c SHA256SUMS)
```

The first command verifies the five Python source hashes recorded by the global certificate, the MATLAB exporter, all 35 MATLAB files in the four pinned manifests, and the bindings between the supplied summaries and inventory. It does not require the original campaign paths or MATLAB.

The source check reports `published_contract_matches: true`; the checksum command reports `summary.json: OK`. On systems without `sha256sum`, use `shasum -a 256 -c SHA256SUMS` in the same directory.

Read the recorded conclusion and acceptance counts:

```sh
python3 - <<'PYTHON'
import json
from pathlib import Path

root = Path("artifacts/final_authority_20260802")
global_result = json.loads((root / "global/summary.json").read_text())
batch = json.loads((root / "batch/summary.json").read_text())

assert global_result["schema"] == "relative-reeb-global-authority-v5"
assert global_result["completed"] and global_result["accepted"]
assert global_result["conclusion"]["type_O_or_type_Y_configuration_exists_in_rectangle"]
assert not global_result["conclusion"]["type_Y_alone_certified"]
assert batch["all_accepted"] and batch["leaf_count"] == 185
assert batch["exact_segment_cover_count"] == 6
for kind in ("value", "boundary_derivative"):
    counts = batch["counts_by_kind"][kind]
    assert counts["accepted"] == counts["total"]
    print(f"{kind}: {counts['accepted']}/{counts['total']} accepted")
print("Recorded conclusion: Type O or Type Y; 185 accepted segments; 6 exact covers.")
PYTHON
```

These commands check the supplied sources and summary bindings and read the recorded assertions. Replaying the numerical proof additionally requires the original campaign data. In particular, the batch manifest lists individual replay files that are not part of this checkout.

### 3. Run the verification tests

```sh
python3 -B -m unittest discover -s verification -p 'test_*.py'
```

The verification tests exercise synthetic receipts, exact-cover checks, deliberately invalid inputs, the global finalizer, and LaTeX result generation. Additional source-contract tests detect a mismatch between the packaged implementation and the saved certificate. They require no MATLAB installation or raw campaign data and do not repeat the finite-element computation.

### 4. Replay a complete receipt

With the original raw data, source manifests, and dependencies restored, an exported receipt can be replayed with

```sh
python3 verification/verify_relative_v11_authority_receipt.py /path/to/authority_receipt.json
```

The [verification guide](verification/README.md) describes the receipt format, required inputs, MATLAB exporter, batch replay, and global finalization. Its campaign paths refer to the original working tree. The verifiers require every referenced file and source digest to match before accepting a receipt.

## Paper-to-code correspondence

| Current manuscript | Role in the proof | Implementation or saved record |
| :--- | :--- | :--- |
| Theorem II; Theorem 3.6 | Type O or Type Y implies unhearability of every {1, 4, k} | Topological implication in the paper; numerical hypotheses recorded in [global/summary.json](artifacts/final_authority_20260802/global/summary.json) |
| §5.2: N, S, P, x₋, x₊, a, b | Exact geometry and distinguished points | [relative_value_exact_geometry.m](computation/relative_value_producer_frozen_v5/relative_value_exact_geometry.m); [final_inventory.json](artifacts/final_authority_20260802/final_inventory/final_inventory.json) |
| §5.2, Lemma 5.10 | Ordered eigenvalue bounds and simplicity | [calc_eigen_bounds_fixed_mesh_cr_prefix5_hardened.m](computation/v11_frozen_value_v4/calc_eigen_bounds_fixed_mesh_cr_prefix5_hardened.m); [atlas collector](collect_adaptive_simplicity_atlas.py) |
| Equations (25)–(29); Algorithm 5.12 | Residual and polynomial enclosures on parameter segments | [typeY_lambda41_rational_rectangle_endpoint.m](computation/v11_frozen_value_v4/typeY_lambda41_rational_rectangle_endpoint.m); [Bernstein enclosure](computation/v11_frozen_value_v4/typeY_interval_polynomial_bernstein_range.m); [segment replay](verification/replay_v11_segment.py) |
| Conditions (9)–(10); Corollary 5.5 | Vertex exclusion, boundary regularity, and path/separator inequalities | [boundary derivative producer](computation/relative_boundary_derivative_overlay_frozen_v9/hpc_relative_boundary_v11_segment_patch.m); [batch verifier](verification/batch_verify_relative_v11_authority_receipts.py); [global finalizer](verification/finalize_relative_reeb_global_authority.py) |
| Certified Result 5.13 (`cert:thm2`); Table 1 | Strict margins and resulting conclusion; the exporter provides an extended audit fragment | [result exporter](verification/emit_relative_reeb_certified_result_tex.py); [global summary](artifacts/final_authority_20260802/global/summary.json); [batch summary](artifacts/final_authority_20260802/batch/summary.json) |

## Citation and provenance

Please cite the paper named above and this software repository when using the certificate. Machine-readable software citation metadata is in [CITATION.cff](CITATION.cff).

The recorded verification was finalized on **2 August 2026**. The [global summary](artifacts/final_authority_20260802/global/summary.json) and [finalization receipt](artifacts/final_authority_20260802/final_inventory/finalization_receipt.json) bind the result to the source hashes, inventory, and execution records. The mathematical presentation in this README follows the later manuscript revision identified above.

The September 2026 synchronization restores the exact final verifiers/exporter and the producer/wrapper versions bound to the saved certificate. The numerical summaries remain the original results. The published-source check above guards against packaging a verifier from a different campaign revision.

# Current manuscript and implementation

References follow **`papers_endo/ver10a_3.tex`, 26 September 2026**
(32-page PDF). The source SHA-256 and 39 compiled labels are recorded in
[manuscript_reference.json](../verification/manuscript_reference.json).
The manuscript itself is not maintained by this repository; `manuscript/`
contains an earlier snapshot.

## Mathematical correspondence

| Paper reference | Formula or purpose | Implementation |
| :--- | :--- | :--- |
| Theorem II; Theorem 3.6 (`thm:typeOY`) | Type O or Type Y for f₄₁ implies unhearability of every {1, 4, k}, k ≠ 1, 4 | The topological implication is proved in the paper; [global summary](../artifacts/final_authority_20260802/global/summary.json) records its numerical hypotheses |
| Corollary 5.5 (`cor:boundary-regular-path-separator`) | Path P, separator S, seeds x₋ and x₊, levels a and b | [Exact geometry](../computation/relative_value_producer_frozen_v5/relative_value_exact_geometry.m); exact-cover and point checks in the [batch verifier](../verification/batch_verify_relative_v11_authority_receipts.py) |
| (9)–(10) | Vertex values avoid [a, b]; tangential derivatives do not vanish on the boundary band | [Boundary producer](../computation/relative_boundary_derivative_overlay_frozen_v9/hpc_relative_boundary_v11_segment_patch.m); [global finalizer](../verification/finalize_relative_reeb_global_authority.py) |
| (11); Lemma 5.7 | Pξ and the Hadamard formula for Dξ log λₙ | `hf_value` in [polynomial enclosure](../computation/v11_frozen_value_v4/typeY_endpoint_candidate_polynomial_enclosure.m) |
| (12)–(17); Lemma 5.9 | Residual dual norm, relative spectral gap γ, energy angle δ, and eigenvalue/derivative bounds | [Residual-angle bound](../computation/v11_frozen_value_v4/typeY_generalized_residual_angle_bound.m); [value enclosure](../computation/relative_value_producer_frozen_v5/relative_value_from_v11_residual.m); [exact replay](../verification/replay_v11_segment.py) |
| Lemma 5.10 | Ordered CR lower and conforming P₂ upper bounds for λ₁,…,λ₅ | [Prefix solver](../computation/v11_frozen_value_v4/calc_eigen_bounds_fixed_mesh_cr_prefix5_hardened.m), using `veigs` and INTLAB |
| (18)–(19) | p(θ), affine maps Φθ, determinant Jθ = t(θ)/t̂ | [Polynomial enclosure](../computation/v11_frozen_value_v4/typeY_endpoint_candidate_polynomial_enclosure.m), variables `point`, `shape_map`, `g` |
| (20)–(22) | Cubic endpoint trial functions, numerical rescaling, Rayleigh shifts | [Endpoint cache](../computation/v11_frozen_value_v4/hpc_build_typeY_lambda41_endpoint_cache.m) |
| (23)–(24) | RT₃/DG₃ mixed flux problem | [RT candidate](../computation/v11_frozen_value_v4/RT_Hdiv_sparse_candidate_dirichlet.m) |
| (25) | Scalar and Piola interpolation; two flux choices | [Polynomial enclosure](../computation/v11_frozen_value_v4/typeY_endpoint_candidate_polynomial_enclosure.m), `evaluate_theta_endpoint` |
| (26)–(27); Lemma 5.11 | mₙ, Eₙ, Hₙ,ξ, and normalized residual εₙ | Same polynomial worker; [residual-angle bound](../computation/v11_frozen_value_v4/typeY_generalized_residual_angle_bound.m) |
| (28)–(29) | Polynomial degrees and outward-rounded Bernstein ranges | [Polynomial identity](../verification/affine_piola_polynomial_identity_v1.json); [Bernstein helper](../computation/v11_frozen_value_v4/typeY_interval_polynomial_bernstein_range.m) |
| Algorithm 5.12 | Combine the enclosures on each parameter segment | [Value producer](../computation/relative_value_producer_frozen_v5/run_relative_value_segment.m), boundary producer, and exact replay; see the algebraic refinements below |
| Certified Result 5.13 (`cert:thm2`); Table 1 | Seven strict lower bounds | [README table](../README.md#bounds-in-table-1) and saved summaries; the [TeX exporter](../verification/emit_relative_reeb_certified_result_tex.py) emits a longer audit fragment with the current result label |
| Conjecture 6.3 (`conj:typeY-41`) | Type Y specifically for λ₄/λ₁ | Remains a conjecture: the certificate proves **Type O or Type Y** |

## Notation in (22)–(27)

The paper uses a superscript **h** for finite-element data and a tilde for
their interpolants on the perturbed domains. The index n is 1 or 4;
the endpoint index r is 0 or 1.

| Paper quantity | Stored field or local variable | Meaning |
| :--- | :--- | :--- |
| wₙ,ᵣʰ | `endpoint.candidates(...).u`, `.u_full` | Cubic trial coefficients, after numerical rescaling |
| σₙ,ᵣʰ | `candidate.sigma` | Approximate midpoint of the enclosed Rayleigh quotient |
| qₙ,ᵣʰ | `candidate.q` | RT coefficients, scaled with the trial function |
| w̃ₙʰ(θ) | `u`, `uFull` in `evaluate_theta_endpoint` | Affine interpolation of scalar pullback coefficients |
| q̃ₙʰ(θ) | `q` | Affine interpolation of RT coefficients in the Piola-compatible basis |
| σ̃ₙʰ(θ) | `sigma` | Affine interpolation of endpoint shifts |
| z̃ₙ,₀ʰ(θ) | `sigma*q` — residual mode **A** | Product of the interpolated shift and flux |
| z̃ₙ,₁ʰ(θ) | `r` — residual mode **B** | Affine interpolation of the endpoint products σₙ,ᵣʰqₙ,ᵣʰ |
| Jθ | `g` | Affine determinant / height ratio |
| mₙ, Eₙ, Hₙ,ξ | `mass`, `energy`, `hf_value` | Unnormalized integral quantities |
| δₙ | `energy_angle_upper`, `angle_upper`, or `s_upper` | Residual bound divided by γₙ√ρₙ |
| dₙ | `d_upper` | Relative eigenvalue error used in (13) |

The code variable `mu` represents **Hₙ,ξ/Eₙ**, the approximate logarithmic
derivative. It is different from the paper's endpoint discrete eigenvalue
μₙ,ᵣʰ. The historical field names remain unchanged so that existing MAT
files and their SHA-256 bindings can be replayed.

The saved local-coordinate fields `xi` and `eta` correspond to the paper's
κ and ζ. They are distinct from the direction vector ξ in Pξ.

The absence of “raw” in wₙ,ᵣʰ does **not** remove numerical rescaling.
The endpoint cache still divides by √mid[‖wₙ,ᵣʰ‖²] and applies the same
factor to its flux. This is not assumed to give an exact unit norm.
Equation (27) subsequently accounts for the actual interpolated mass:

```text
w = w̃ₙʰ / √mₙ,    z = z̃ₙ,νʰ / √mₙ.

εₙ ≤ min{εₙ,A, εₙ,B},
δₙ = εₙ / (γₙ√ρₙ),
dₙ = εₙ / √(ρₙ(1 − δₙ²)),
σ̃ₙʰ/(1 + dₙ) ≤ λₙ ≤ σ̃ₙʰ/(1 − dₙ).
```

Both flux choices include their divergence defects. The floating-point
mixed solve is not treated as satisfying div q + w = 0 exactly.

## Polynomial degrees in (28)

The paper states a common upper bound of six for the squared residual
numerators. The stored seven-column degree vector is more specific:

| Stored sample | Polynomial being enclosed | Degree at most |
| :--- | :--- | ---: |
| `mass` | mₙ | 3 |
| `g_times_energy` | JθEₙ | 4 |
| `g2_times_hf` | Jθ²Hₙ,ξ | 4 |
| `g_times_mismatch_a_squared` | Jθ‖∇w̃ₙʰ − σ̃ₙʰq̃ₙʰ‖² | 6 |
| `g_times_defect_a_squared` | Jθ‖div q̃ₙʰ + w̃ₙʰ‖² | 4 |
| `g_times_mismatch_b_squared` | Jθ‖∇w̃ₙʰ − z̃ₙ,₁ʰ‖² | 4 |
| `g_times_effective_defect_b_squared` | Jθ‖div z̃ₙ,₁ʰ + σ̃ₙʰw̃ₙʰ‖² | 6 |

Mode A stores the **unscaled** divergence defect. Multiplication by
(σ̃ₙʰ)² gives the full squared defect in (28), whose degree is at most
six. Its residual bound therefore includes the factor `shift_upper`.
Mode B already stores the full defect and needs no additional shift
factor. All seven samples are enclosed at θ = 0, 1/6, …, 1.

The worker recovers power coefficients using the exact rational inverse
Vandermonde matrix, then uses Bernstein bounds and subdivision. For
known lower-degree polynomials it can use that degree; degree elevation
to six gives another valid form of the enclosure in (29).

## Algebraic refinements of Algorithm 5.12

The saved implementation uses the same residual estimates as the paper,
with two refinements that preserve parameter dependence:

1. **Values.** The ratio σ̃₄ʰ(θ)/σ̃₁ʰ(θ) is a ratio of positive affine
   functions, so its extrema occur at the endpoints. The value worker
   encloses this ratio before applying the two relative-error factors,
   and intersects the result with the transported eigenvalue-ratio
   bound. Algorithm 5.12 instead displays division of two separately
   enclosed eigenvalues. These are valid, potentially different
   interval bounds; the saved margins come from the recorded worker.
2. **Derivatives.** The worker encloses H₄/E₄ − H₁/E₁ as a single
   rational expression before adding the error
   2 sup(|ξ|/t)(δ₁ + δ₄) from (17). Its combined numerator and
   denominator have degree at most eight and nine. These degrees concern
   this optional combined expression, not the individual quantities in
   (28).

The lower Rayleigh bound is also intersected with the certified λ₁
lower bound, using the min–max principle. These refinements do not
assume that a numerical shift is an exact eigenvalue or Rayleigh quotient.

## Source versions bound to the certificate

The saved global certificate identifies five Python source files by
hash. Its leaf verifier also fixes the MATLAB exporter and these source
manifests:

| Directory | Number of pinned MATLAB files |
| :--- | ---: |
| `v11_frozen_value_v4` | 26 |
| `relative_value_producer_frozen_v5` | 4 |
| `relative_value_audit_wrapper_frozen_v7` | 2 |
| `relative_boundary_derivative_overlay_frozen_v9` | 3 |

The September 2026 repository update restores the exact final verifier
and exporter files and supplies the matching producer/wrapper versions.
In particular, the finalizer reconstructs the accepted adaptive cells
from the full refinement tree; it does not count rejected parents as
final cells. The original certificate summaries and numerical source
hashes are retained. No new finite-element computation is needed for
this synchronization.

From a fresh clone, check these source bindings with:

```sh
python3 -B verification/check_published_contract.py
```

To check the paper references as well, supply the unchanged source and
its compiled `.aux` file. This command only reads them:

```sh
python3 -B verification/check_published_contract.py \
  --tex /path/to/papers_endo/ver10a_3.tex \
  --aux /path/to/build/ver10a_3.aux
```

The TeX exporter retains an extended audit presentation with exact
dyadic margins and source hashes; it is **not** a generator of the
seven rounded rows of Table 1. It requires the complete bound atlas and
batch records, not only the summaries distributed here.

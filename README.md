# Interval certificate for \(\lambda_4/\lambda_1\)

This repository contains the sources and audit records for a
computer-assisted proof concerning
\[
f_{41}=\lambda_4/\lambda_1
\]
on the normalized moduli space of triangles. The certificate proves that the
specified polygon contains a Type O or a Type Y level-set configuration. It
does not distinguish the two alternatives.

## Certified result

The final authority result is complete and accepted. In particular,

- the two-dimensional simplicity computation contains 540 raw cells and 469
  cells in the final adaptive subdivision;
- the one-dimensional computation contains 89 value segments and 96 boundary
  derivative segments;
- independent replay accepts all 185 segment certificates and verifies six
  exact covers; and
- the global conclusion is `Type O or Type Y`; Type Y alone is not certified.

The decimal lower bounds used in the manuscript are:

| Quantity | Certified lower bound |
| --- | ---: |
| \(\inf(\lambda_4-\lambda_3)\) | 0.06850 |
| \(\inf(\lambda_5-\lambda_4)\) | 0.09821 |
| seed-point clearance | 0.03496 |
| separator clearance above \(a\) | 0.00723 |
| path clearance below \(b\) | 0.01172 |
| vertex clearance from \([a,b]\) | 0.00497 |
| boundary value of \(|D_\tau\log f_{41}|\) | 0.20517 |

All displayed decimals are rounded down from exact rational or dyadic bounds.

## Repository layout

- `artifacts/final_authority_20260802/` contains the final batch, global, and
  inventory receipts. The authoritative global file has schema
  `relative-reeb-global-authority-v5` with `completed=true` and
  `accepted=true`.
- `verification/` contains the authority exporter, independent leaf replay,
  batch verifier, global finalizer, and regression tests.
- `computation/` contains the frozen MATLAB/INTLAB value and boundary
  derivative sources together with their SHA-256 pins.
- `manuscript/` contains the corresponding LaTeX, bibliography, figures, and
  compiled PDF.

The original raw HPC campaign tree is not duplicated here. The final
inventory records the hashes and bindings of the accepted authority receipts.
The global summary can be checked locally with

```sh
cd artifacts/final_authority_20260802/global
shasum -a 256 -c SHA256SUMS
```

## Method

The numerical proof consists of:

1. an interval finite-element atlas proving
   \(\lambda_3<\lambda_4<\lambda_5\) on the closed polygon;
2. strict interval inequalities for \(f_{41}\) on a path, a separator, two
   seed points, and the polygon vertices;
3. strict tangential-derivative enclosures only on artificial-boundary boxes
   whose value intervals meet the closed level band; and
4. an independent, hash-bound replay of every accepted leaf and of the global
   conclusion.

No derivative is evaluated in the interior. The boundary derivative is used
only to exclude a merger caused by contact with the artificial boundary. Every
numerical alternative is a strict outward-rounded interval inequality.

## Dependencies

- MATLAB R2023b
- INTLAB Version 12
- Gmsh
- the finite-element dependencies recorded in the runtime manifests

INTLAB is not distributed in this repository.

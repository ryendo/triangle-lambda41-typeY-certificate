# Independent v11 receipt replay

This directory contains the fail-closed replay path for the interval
certificate for λ₄/λ₁ in §5.2 of `ver10a_3.tex` (26 September 2026).
The [paper-to-code map](../docs/manuscript-map.md) explains (11)–(29),
Algorithm 5.12, and the current superscript-h/tilde notation.

All commands below run from the repository root. First check that the
published source files match the saved certificate:

```sh
python3 -B verification/check_published_contract.py
```

This check reads the distributed summaries and manifests; it does not
replay the unavailable raw campaign data or repeat finite-element assembly.

The MATLAB exporter reads one raw segment MAT file and its two endpoint
caches.  It does not declare scientific authority.  Every binary64
scientific value is exported as a MATLAB `num2hex` word with explicit
shape and Fortran order; integer and logical fields have distinct strict
schemas.  Raw files, source files, the fixed mesh, six frozen
source/runtime manifests, and the run log are SHA-256 bound.
The verifier reads the log as raw bytes, requires it to be nonempty,
and rejects every occurrence of the token `Warning:`; this also catches
MATLAB warning lines preceded by control characters.

The Python verifier independently reconstructs:

- the ordered CR prefix receipt and the \(19/100\) correction formula;
- the conforming-prefix/continuum interval assembly;
- transport from the two endpoint boxes, using the hull of both boxes;
- both endpoint point ratios from the own-box metric and prefix bounds;
- the degree-six power coefficients from the seven sample intervals;
- Bernstein ranges, residual and energy-angle bounds;
- the value-ratio or boundary-derivative conclusion.

The finite-element assembly and the initial sample enclosures remain
producer computations.  They are not silently treated as Python
recomputations; instead they are bound to the raw MAT files, pinned
scientific sources, fixed mesh, runtime manifest, and strict replay of
all derived inequalities.

The verifier checks exactly 3826 runtime, 334 scientific, 26 v11,
4 producer, 2 audit-wrapper, and 3 derivative-overlay manifest entries.
Every source and segment executable is bound by resolved path and digest
to the union of these manifests.  Each endpoint dependency manifest is
parsed in its fixed 22-function order; every dependency is re-hashed and
bound to the same union.

Run the adversarial synthetic tests from the repository root:

```sh
python3 -B -m unittest discover -s verification -p 'test_*.py'
```

Export one receipt in MATLAB after restoring the original raw data,
fixed mesh, and the six pinned source/runtime manifests. Add
`verification/` to the MATLAB path first:

```matlab
addpath('verification');
export_relative_v11_authority_receipt( ...
    'segment_mat','/RAW/segment.mat', ...
    'endpoint0_mat','/RAW/endpoint0/endpoint.mat', ...
    'endpoint1_mat','/RAW/endpoint1/endpoint.mat', ...
    'fixed_mesh_file','/RAW/fixed_mesh.mat', ...
    'interval_runtime_manifest','/RAW/intlab_runtime.sha256', ...
    'scientific_source_manifest','/RAW/scientific_sources.sha256', ...
    'v11_source_manifest','/RAW/v11_frozen_value_v4.sha256', ...
    'producer_source_manifest', ...
        '/RAW/relative_value_producer_frozen_v5.sha256', ...
    'audit_wrapper_manifest','/RAW/relative_value_audit_wrapper_frozen_v7.sha256', ...
    'derivative_overlay_manifest', ...
        '/RAW/relative_boundary_derivative_overlay_frozen_v9.sha256', ...
    'polynomial_identity_file', ...
        '/PINNED/affine_piola_polynomial_identity_v1.json', ...
    'endpoint0_execution_receipt', ...
        '/RAW/endpoint0/execution_receipt.json', ...
    'endpoint1_execution_receipt', ...
        '/RAW/endpoint1/execution_receipt.json', ...
    'gap_execution_receipt', ...
        '/RAW/gap/execution_receipt.json', ...
    'segment_execution_receipt', ...
        '/RAW/segment/execution_receipt.json', ...
    'output_json','/RAW/authority_receipt.json');
```

Replay it independently:

```sh
python3 verification/verify_relative_v11_authority_receipt.py \
  /RAW/authority_receipt.json \
  --output /RAW/authority_replay.json
```

The six SHA-256 manifests use sorted `sha256sum` format:
`64-lowercase-hex`, two spaces, then an absolute or manifest-relative
path.  Every listed file must still exist and match.

For a complete campaign, prepare a sorted inventory with schema
`relative-v11-authority-inventory-v2` and run:

```sh
python3 verification/batch_verify_relative_v11_authority_receipts.py \
  /RAW/final_inventory.json /RAW/final_batch_replay
```

The batch verifier requires at least one value leaf and one boundary
derivative leaf.  It atomically writes canonical per-leaf results,
`summary.json`, and `SHA256SUMS`.  The summary binds the inventory,
every input receipt, every replay output, both verifiers, and the proof
kernel.  The verifier reconstructs the exact rational parameter interval
of every leaf from `(piece, number_of_pieces)`.  Independently of the
self-declared leaf count, the accepted leaves for each of `separator`,
`path`, `bottom`, `right`, `top`, and `left` must cover `[-1,1]` exactly,
with shared endpoints but no gap or overlap.  Exact segment endpoints are
recomputed from the frozen affine frame.

The inventory must contain the frozen two seed points and four corners
with exact rational coordinates and the correct path/boundary incidence.
Repeated endpoint occurrences must have compatible ratio enclosures, and
equal cache hashes must give identical enclosures.  The summary records
the six exact covers, all point aggregates, and the least strict point,
value, and derivative clearances.  Any missing, duplicated, unsorted,
conflicting, hash-mismatched, geometrically incomplete, or rejected leaf
aborts the complete batch without a final output directory.

This one-dimensional batch is local numerical authority only.  The
global theorem certificate must additionally bind an independently
verified exact cover of the two-dimensional rectangle proving
`lambda_3 < lambda_4 < lambda_5`; without that atlas,
`lambda_4/lambda_1` has not been certified real analytic on the whole
rectangle.

Each v2 one-dimensional authority receipt binds four successful
`relative-boundary-execution-receipt-v2` records: two endpoint runs, one
transported-gap run, and one value or derivative segment run.  Every
record contains the actual `stdout` and `stderr` path, SHA-256, and byte
count.  The checker requires nonempty `stdout`, permits empty `stderr`,
and scans both byte streams for `Warning:`.  Its ordered
`execution_artifacts` inventory binds every endpoint MAT/text/dependency
record and every segment MAT/text record to the exporter receipt, while
all additional inputs and audits are rehashed and required to be
nonempty.  All four executions must use one launcher whose SHA-256
equals the frozen value or boundary-derivative launcher pin. Both final
pins are installed in the distributed verifier; a mismatch fails closed.
Launcher, stream, and artifact paths inside an execution receipt are
relative to that receipt and must resolve inside the campaign tree; the
launcher must resolve to `authority/launcher.py`.  The four execution
identities are reconstructed exactly from the object, subdivision count,
piece number, and endpoint node numbers, so a receipt from another leaf
cannot be substituted.

The same receipt binds
`affine_piola_polynomial_identity_v1.json`.  The checker verifies the
nodes \(j/6\), the degree vector `[3,4,4,6,4,4,6]`, both exact matrix
identities for the rational inverse Vandermonde matrix, the
affine/Piola degree table, the polynomial and Bernstein source hashes,
and the outward-rounding flag.

The v5 two-dimensional collector requires the matching leaf-log and
attempt-history directories explicitly:

```sh
python3 collect_adaptive_simplicity_atlas.py \
  /RAW/adaptive_simplicity_atlas_v3 /RAW/atlas_replay_v5 \
  --runner /PINNED/run_enlarged_simplicity_pilot_v3.m \
  --scientific-manifest /PINNED/scientific.sha256 \
  --runtime-manifest /PINNED/runtime.sha256 \
  --prefix-source /PINNED/prefix5.m \
  --rank-validator-source /PINNED/rank_validator.m \
  --conforming-source /PINNED/conforming.m \
  --veigs-source /PINNED/veigs.m \
  --fixed-mesh /PINNED/fixed.mat \
  --execution-log-root /RAW/logs/adaptive_simplicity_atlas_v3 \
  --attempt-root /RAW/diagnostics/adaptive_simplicity_atlas_v3_attempts
```

Every active adaptive leaf must have exactly one nonempty
`<leaf-id>.log`.  The collector re-hashes every log, rejects the raw
token `Warning:`, and writes the complete log inventory to
`execution_logs.json`.

The attempt root must contain exactly the preserved license-service
failure and successful leaf retry for `r4x4_4_3_f8_1_1`, together with
the master-orchestrator permission-mode failure and its successful
explicit-`bash` retry.  Each chain has an exact sorted SHA-256
inventory.  The collector reopens every status, receipt, log, and
raw leaf. The finalizer reconstructs the accepted adaptive frontier
from the mandatory 16 × 16 cells and their children, then recomputes its
SHA-256 binding using tab-separated lines of the form
`leaf_id\trecord_txt=<sha256>\trecord_mat=<sha256>\tscience_log=<sha256>`.
Rejected parents are retained in the refinement history and excluded
from this frontier binding.
Transient `running_*` files are diagnostic only and are rejected if
they remain in the final authority tree.

Finally, `finalize_relative_reeb_global_authority.py` independently
replays both the one-dimensional batch and the two-dimensional atlas,
reconstructs all six exact segment covers and distinguished-point
inequalities, and reopens every bound execution log before emitting a
`relative-reeb-global-authority-v5` certificate.  It emits no global
authority if any replay, exact cover, strict inequality, source pin,
log hash, or warning scan fails.


The final sources used for the saved certificate are distributed with
their original hashes. Restoring those sources is distinct from a new
campaign run: no saved acceptance flags or numerical margins have been
rewritten. Full replay still needs the raw MAT files, caches, execution
records, INTLAB runtime, and external finite-element dependencies listed
by the receipts.

The optional TeX exporter uses `cert:thm2` and the current corollary label:

```sh
python3 verification/emit_relative_reeb_certified_result_tex.py \
  /RAW/global /RAW/batch/summary.json /RAW/final_inventory.json \
  --output /NEW/certified_result_audit.tex
```

It emits an extended audit fragment, including source hashes and coarser
dyadic lower bounds. It does not automatically replace the manuscript or
regenerate its rounded Table 1 from the published summaries alone.

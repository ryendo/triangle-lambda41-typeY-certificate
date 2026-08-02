#!/usr/bin/env bash
# Recover the single f8 leaf that failed before MATLAB started because the
# license service returned error 5001.  The failed attempt is preserved
# outside the standard successful-log directory, and every attempt is bound
# by a SHA-256 inventory.  After the retry succeeds, the frozen adaptive
# launcher is restarted; it reuses every valid f4/f8 leaf and launches only
# the required f16 children.

set -euo pipefail

readonly job_root=/home/rendo/jobs/triangle-relative-reeb-interval-20260730
readonly leaf_id=r4x4_4_3_f8_1_1
readonly runner="${job_root}/hpc/run_enlarged_simplicity_pilot_v3.m"
readonly adaptive_launcher="${job_root}/hpc/launch_adaptive_simplicity_atlas_v3.sh"
readonly atlas_root="${job_root}/results/adaptive_simplicity_atlas_v3"
readonly log_root="${job_root}/logs/adaptive_simplicity_atlas_v3"
readonly failed_log="${log_root}/${leaf_id}.log"
readonly failed_status="${log_root}/${leaf_id}.status"
readonly outdir="${atlas_root}/${leaf_id}"
readonly diagnostics_root="${job_root}/diagnostics/adaptive_simplicity_atlas_v3_attempts"
readonly failed_dir="${diagnostics_root}/${leaf_id}/attempt_01_license5001"
readonly retry_dir="${diagnostics_root}/${leaf_id}/attempt_02_retry"
readonly retry_receipt="${retry_dir}/attempt_receipt.txt"
readonly attempts_inventory="${diagnostics_root}/${leaf_id}/attempts.sha256"
readonly master_retry_log="${job_root}/logs/adaptive_simplicity_atlas_v3_master_retry_after_license5001.log"

readonly expected_runner_sha=6b4d3c811a9cdf0a66e0495733a21f0f285e29e33bddabab99e85c4584409bb9
readonly expected_launcher_sha=0cf1a6fff3bcf5c3916f33ca93536259a43c93673fde95c965f718489cd6150e
readonly expected_scientific_manifest_sha=21d16c3513f4cc4032d3611211de2123f1271aba732bc72f8833f7d3792e1183
readonly expected_runtime_manifest_sha=3ca83d02deb8af5c5c9b31569180441494f5660916b1a21e7067da8965396b31

die() {
    printf 'FATAL %s\n' "$*" >&2
    exit 1
}

sha256_file() {
    sha256sum "$1" | awk '{print tolower($1)}'
}

warning_count() {
    { grep -aoF 'Warning:' "$1" || true; } | wc -l | tr -d ' '
}

require_hash() {
    local path="$1"
    local expected="$2"
    [[ -f "${path}" ]] || die "missing file: ${path}"
    [[ "$(sha256_file "${path}")" == "${expected}" ]] ||
        die "hash mismatch: ${path}"
}

require_hash "${runner}" "${expected_runner_sha}"
require_hash "${adaptive_launcher}" "${expected_launcher_sha}"
require_hash "${job_root}/hpc/simplicity_scientific_frozen_v2.sha256" \
    "${expected_scientific_manifest_sha}"
require_hash "${job_root}/hpc/intlab_v12_frozen_v3.sha256" \
    "${expected_runtime_manifest_sha}"

[[ ! -e "${outdir}" ]] ||
    die "unexpected output artifact already exists: ${outdir}"
[[ -s "${failed_log}" && -s "${failed_status}" ]] ||
    die "missing failed attempt log/status"
grep -Fq 'Unable to communicate with required MathWorks services (error 5001).' \
    "${failed_log}" ||
    die "failed log does not contain the expected license error"
grep -Fxq 'FAILED exit=1' "${failed_status}" ||
    die "failed status is not the expected exit code"
[[ ! -e "${failed_dir}" && ! -e "${retry_dir}" ]] ||
    die "retry diagnostics already exist"
[[ ! -e "${master_retry_log}" ]] ||
    die "retry master log already exists"

mkdir -p "${failed_dir}" "${retry_dir}"
mv "${failed_log}" "${failed_dir}/matlab.log"
mv "${failed_status}" "${failed_dir}/status.txt"

{
    printf 'ATLAS_LEAF_ATTEMPT_V1\n'
    printf 'leaf_id=%s\n' "${leaf_id}"
    printf 'attempt=1\n'
    printf 'classification=MATLAB_LICENSE_SERVICE_ERROR_5001\n'
    printf 'scientific_computation_started=0\n'
    printf 'exit_code=1\n'
    printf 'runner_sha256=%s\n' "${expected_runner_sha}"
    printf 'adaptive_launcher_sha256=%s\n' "${expected_launcher_sha}"
    printf 'scientific_manifest_sha256=%s\n' \
        "${expected_scientific_manifest_sha}"
    printf 'runtime_manifest_sha256=%s\n' \
        "${expected_runtime_manifest_sha}"
    printf 'matlab_log_sha256=%s\n' \
        "$(sha256_file "${failed_dir}/matlab.log")"
    printf 'status_sha256=%s\n' \
        "$(sha256_file "${failed_dir}/status.txt")"
    printf 'warning_token_count=%s\n' \
        "$(warning_count "${failed_dir}/matlab.log")"
} > "${failed_dir}/attempt_receipt.txt"

printf 'RUNNING retry_after_license5001=1\n' > "${failed_status}"
set +e
OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 \
NUMEXPR_NUM_THREADS=1 \
SIM_ROOT_NX=4 SIM_ROOT_NY=4 \
SIM_ROOT_IX=4 SIM_ROOT_IY=3 \
SIM_REFINEMENT=8 \
SIM_LOCAL_IX=1 SIM_LOCAL_IY=1 \
matlab -singleCompThread -batch \
    "maxNumCompThreads(1); run('${runner}')" > "${failed_log}" 2>&1
retry_code="$?"
set -e
printf 'exit_code=%s\n' "${retry_code}" > "${failed_status}"

{
    printf 'ATLAS_LEAF_ATTEMPT_V1\n'
    printf 'leaf_id=%s\n' "${leaf_id}"
    printf 'attempt=2\n'
    printf 'classification=RETRY_AFTER_MATLAB_LICENSE_SERVICE_ERROR_5001\n'
    printf 'exit_code=%s\n' "${retry_code}"
    printf 'runner_sha256=%s\n' "${expected_runner_sha}"
    printf 'adaptive_launcher_sha256=%s\n' "${expected_launcher_sha}"
    printf 'scientific_manifest_sha256=%s\n' \
        "${expected_scientific_manifest_sha}"
    printf 'runtime_manifest_sha256=%s\n' \
        "${expected_runtime_manifest_sha}"
    printf 'matlab_log_sha256=%s\n' "$(sha256_file "${failed_log}")"
    printf 'matlab_log_bytes=%s\n' "$(wc -c < "${failed_log}" | tr -d ' ')"
    printf 'warning_token_count=%s\n' \
        "$(warning_count "${failed_log}")"
    if [[ -s "${outdir}/record.txt" ]]; then
        printf 'record_text_sha256=%s\n' \
            "$(sha256_file "${outdir}/record.txt")"
    fi
    if [[ -s "${outdir}/record.mat" ]]; then
        printf 'record_mat_sha256=%s\n' \
            "$(sha256_file "${outdir}/record.mat")"
    fi
} > "${retry_receipt}"

[[ "${retry_code}" == 0 ]] || die "retry MATLAB process failed"
[[ "$(warning_count "${failed_log}")" == 0 ]] ||
    die "retry log contains Warning:"
[[ -s "${outdir}/record.txt" && -s "${outdir}/record.mat" ]] ||
    die "retry did not produce both leaf records"
grep -Fxq 'INTERVAL_COMPUTATION_COMPLETED=1' "${outdir}/record.txt" ||
    die "retry record is incomplete"
grep -Fxq "runner_sha256=${expected_runner_sha}" "${outdir}/record.txt" ||
    die "retry record has the wrong runner hash"
grep -Fxq \
    "scientific_manifest_sha256=${expected_scientific_manifest_sha}" \
    "${outdir}/record.txt" ||
    die "retry record has the wrong scientific manifest hash"
grep -Fxq "runtime_manifest_sha256=${expected_runtime_manifest_sha}" \
    "${outdir}/record.txt" ||
    die "retry record has the wrong runtime manifest hash"
printf 'COMPLETED\n' > "${failed_status}"
cp -p "${failed_status}" "${retry_dir}/status.txt"
{
    printf 'final_status_sha256=%s\n' \
        "$(sha256_file "${retry_dir}/status.txt")"
    printf 'final_status=COMPLETED\n'
} >> "${retry_receipt}"

(
    cd "${diagnostics_root}/${leaf_id}"
    find . -type f ! -name 'attempts.sha256' -print0 |
        sort -z |
        xargs -0 sha256sum
) > "${attempts_inventory}"
chmod a-w \
    "${failed_dir}/matlab.log" \
    "${failed_dir}/status.txt" \
    "${failed_dir}/attempt_receipt.txt" \
    "${retry_dir}/status.txt" \
    "${retry_receipt}" \
    "${attempts_inventory}"

SIM_MAX_PARALLEL=24 "${adaptive_launcher}" > "${master_retry_log}" 2>&1

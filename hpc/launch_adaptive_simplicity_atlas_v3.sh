#!/usr/bin/env bash
# Build the v3 lambda_4-simplicity atlas from one hash-pinned authority stack.
#
# The script is deliberately fail-closed.  A leaf is reused only when both
# raw artifacts exist and record.txt contains every expected provenance and
# completion field exactly once.  Any partial or mismatched prior artifact
# stops the run and is left untouched for audit.

set -uo pipefail

readonly job_root=/home/rendo/jobs/triangle-relative-reeb-interval-20260730
readonly runner="${job_root}/hpc/run_enlarged_simplicity_pilot_v3.m"
readonly scientific_manifest="${job_root}/hpc/simplicity_scientific_frozen_v2.sha256"
readonly runtime_manifest="${job_root}/hpc/intlab_v12_frozen_v3.sha256"
readonly prefix_source="${job_root}/hpc/simplicity_scientific_frozen_v2/merged_prefix5_v3/calc_eigen_bounds_fixed_mesh_cr_prefix5_hardened.m"
readonly validator_source="${job_root}/hpc/simplicity_scientific_frozen_v2/merged_prefix5_v3/typeY_validate_cr_rank_receipt.m"
readonly atlas_root="${job_root}/results/adaptive_simplicity_atlas_v3"
readonly log_root="${job_root}/logs/adaptive_simplicity_atlas_v3"

readonly expected_runner_sha=6b4d3c811a9cdf0a66e0495733a21f0f285e29e33bddabab99e85c4584409bb9
readonly expected_scientific_manifest_sha=21d16c3513f4cc4032d3611211de2123f1271aba732bc72f8833f7d3792e1183
readonly expected_runtime_manifest_sha=3ca83d02deb8af5c5c9b31569180441494f5660916b1a21e7067da8965396b31
readonly expected_prefix_sha=d345d928bf6bbbfdcbedec61b1421e57cca8054b07627084099d465ad3e456f9
readonly expected_validator_sha=2e924e8aacc797d76003e15f45f26fe8a451ca452720715a15871eb3310a3c17

readonly max_parallel="${SIM_MAX_PARALLEL:-24}"

die() {
    printf 'FATAL %s\n' "$*" >&2
    exit 1
}

sha256_file() {
    sha256sum "$1" | awk '{print tolower($1)}'
}

require_hash() {
    local path="$1"
    local expected="$2"
    [[ -f "${path}" ]] || die "missing authority file: ${path}"
    local actual
    actual="$(sha256_file "${path}")" ||
        die "could not hash authority file: ${path}"
    [[ "${actual}" == "${expected}" ]] ||
        die "authority hash mismatch: ${path}; expected=${expected}; actual=${actual}"
}

require_exact_line_once() {
    local path="$1"
    local line="$2"
    local count
    count="$(grep -Fxc -- "${line}" "${path}" 2>/dev/null || true)"
    [[ "${count}" == 1 ]]
}

record_value() {
    local path="$1"
    local key="$2"
    local count
    count="$(grep -Ec "^${key}=" "${path}" 2>/dev/null || true)"
    [[ "${count}" == 1 ]] || return 1
    sed -n "s/^${key}=//p" "${path}"
}

valid_finite_number() {
    [[ "$1" =~ ^[-+]?[0-9]+([.][0-9]+)?([eE][-+]?[0-9]+)?$ ]]
}

validate_leaf() {
    local root_ix="$1"
    local root_iy="$2"
    local refinement="$3"
    local local_ix="$4"
    local local_iy="$5"
    local id="r4x4_${root_ix}_${root_iy}_f${refinement}_${local_ix}_${local_iy}"
    local outdir="${atlas_root}/${id}"
    local txt="${outdir}/record.txt"
    local mat="${outdir}/record.mat"
    local accepted gap34 gap45

    [[ -s "${txt}" && -s "${mat}" ]] || return 1
    require_exact_line_once "${txt}" \
        'RELATIVE_BOUNDARY_SIMPLICITY_LEAF_V1' || return 1
    require_exact_line_once "${txt}" \
        'INTERVAL_COMPUTATION_COMPLETED=1' || return 1
    require_exact_line_once "${txt}" 'root_grid=4,4' || return 1
    require_exact_line_once "${txt}" \
        "root_cell=${root_ix},${root_iy}" || return 1
    require_exact_line_once "${txt}" \
        "refinement=${refinement}" || return 1
    require_exact_line_once "${txt}" \
        "local_cell=${local_ix},${local_iy}" || return 1
    require_exact_line_once "${txt}" \
        "runner_sha256=${expected_runner_sha}" || return 1
    require_exact_line_once "${txt}" \
        "scientific_manifest_sha256=${expected_scientific_manifest_sha}" ||
        return 1
    require_exact_line_once "${txt}" \
        "runtime_manifest_sha256=${expected_runtime_manifest_sha}" ||
        return 1
    require_exact_line_once "${txt}" \
        "prefix5_sha256=${expected_prefix_sha}" || return 1
    require_exact_line_once "${txt}" \
        "rank_validator_sha256=${expected_validator_sha}" || return 1
    require_exact_line_once "${txt}" \
        'scientific_manifest_entries_verified=1' || return 1
    require_exact_line_once "${txt}" \
        'runtime_manifest_entries_verified=1' || return 1
    require_exact_line_once "${txt}" \
        'required_gaps=gap34,gap45' || return 1
    require_exact_line_once "${txt}" \
        'lambda1_simplicity_premise=connected_domain' || return 1

    accepted="$(record_value "${txt}" accepted)" || return 1
    [[ "${accepted}" == 0 || "${accepted}" == 1 ]] || return 1
    gap34="$(record_value "${txt}" gap34)" || return 1
    gap45="$(record_value "${txt}" gap45)" || return 1
    valid_finite_number "${gap34}" || return 1
    valid_finite_number "${gap45}" || return 1
    if awk -v g34="${gap34}" -v g45="${gap45}" \
        'BEGIN { exit !((g34 + 0.0 > 0.0) && (g45 + 0.0 > 0.0)) }'
    then
        [[ "${accepted}" == 1 ]] || return 1
    else
        [[ "${accepted}" == 0 ]] || return 1
    fi
    return 0
}

leaf_acceptance() {
    local id="r4x4_${1}_${2}_f${3}_${4}_${5}"
    record_value "${atlas_root}/${id}/record.txt" accepted
}

leaf_has_any_artifact() {
    local root_ix="$1"
    local root_iy="$2"
    local refinement="$3"
    local local_ix="$4"
    local local_iy="$5"
    local id="r4x4_${root_ix}_${root_iy}_f${refinement}_${local_ix}_${local_iy}"
    local outdir="${atlas_root}/${id}"
    local log="${log_root}/${id}.log"
    local status="${log_root}/${id}.status"
    [[ -e "${outdir}" || -e "${log}" || -e "${status}" ]]
}

run_leaf() {
    local root_ix="$1"
    local root_iy="$2"
    local refinement="$3"
    local local_ix="$4"
    local local_iy="$5"
    local id="r4x4_${root_ix}_${root_iy}_f${refinement}_${local_ix}_${local_iy}"
    local log="${log_root}/${id}.log"
    local status="${log_root}/${id}.status"

    if validate_leaf "$@"; then
        printf 'REUSED id=%s\n' "${id}"
        return 0
    fi
    if leaf_has_any_artifact "$@"; then
        printf 'REFUSE_INVALID_EXISTING id=%s\n' "${id}" >&2
        return 97
    fi

    printf 'RUNNING runner_sha256=%s\n' "${expected_runner_sha}" > "${status}"
    OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 \
    NUMEXPR_NUM_THREADS=1 \
    SIM_ROOT_NX=4 SIM_ROOT_NY=4 \
    SIM_ROOT_IX="${root_ix}" SIM_ROOT_IY="${root_iy}" \
    SIM_REFINEMENT="${refinement}" \
    SIM_LOCAL_IX="${local_ix}" SIM_LOCAL_IY="${local_iy}" \
    matlab -singleCompThread -batch \
        "maxNumCompThreads(1); run('${runner}')" > "${log}" 2>&1
    local code="$?"
    if [[ "${code}" -ne 0 ]]; then
        printf 'FAILED exit=%d\n' "${code}" > "${status}"
        return "${code}"
    fi
    if ! validate_leaf "$@"; then
        printf 'FAILED postflight_validation=1\n' > "${status}"
        return 98
    fi
    printf 'COMPLETED\n' > "${status}"
    return 0
}

wait_for_slot() {
    while [[ "$(jobs -rp | wc -l | tr -d ' ')" -ge "${max_parallel}" ]]; do
        wait -n || phase_failure=1
    done
}

wait_for_all() {
    while [[ "$(jobs -rp | wc -l | tr -d ' ')" -gt 0 ]]; do
        wait -n || phase_failure=1
    done
}

launch_leaf() {
    wait_for_slot
    run_leaf "$@" &
    printf 'LAUNCHED root=%s,%s refinement=%s local=%s,%s pid=%d\n' \
        "$1" "$2" "$3" "$4" "$5" "$!"
}

validate_phase_leaf() {
    if ! validate_leaf "$@"; then
        printf 'INVALID_PHASE_LEAF root=%s,%s refinement=%s local=%s,%s\n' \
            "$1" "$2" "$3" "$4" "$5" >&2
        phase_failure=1
    fi
}

launch_all_f4() {
    local root_ix root_iy local_ix local_iy
    for root_iy in 1 2 3 4; do
        for root_ix in 1 2 3 4; do
            for local_iy in 1 2 3 4; do
                for local_ix in 1 2 3 4; do
                    launch_leaf "${root_ix}" "${root_iy}" 4 \
                        "${local_ix}" "${local_iy}"
                done
            done
        done
    done
    wait_for_all
    for root_iy in 1 2 3 4; do
        for root_ix in 1 2 3 4; do
            for local_iy in 1 2 3 4; do
                for local_ix in 1 2 3 4; do
                    validate_phase_leaf "${root_ix}" "${root_iy}" 4 \
                        "${local_ix}" "${local_iy}"
                done
            done
        done
    done
}

refine_rejected_level() {
    local refinement="$1"
    local child_refinement=$((2 * refinement))
    local root_ix root_iy parent_ix parent_iy accepted
    local child_ix child_iy x0 x1 y0 y1
    local rejected=0

    for root_iy in 1 2 3 4; do
        for root_ix in 1 2 3 4; do
            for parent_iy in $(seq 1 "${refinement}"); do
                for parent_ix in $(seq 1 "${refinement}"); do
                    if ! validate_leaf "${root_ix}" "${root_iy}" \
                        "${refinement}" "${parent_ix}" "${parent_iy}"
                    then
                        continue
                    fi
                    accepted="$(leaf_acceptance "${root_ix}" "${root_iy}" \
                        "${refinement}" "${parent_ix}" "${parent_iy}")" ||
                        die "could not read accepted flag from validated leaf"
                    [[ "${accepted}" == 0 ]] || continue
                    rejected=$((rejected + 1))
                    x0=$((2 * parent_ix - 1))
                    x1=$((2 * parent_ix))
                    y0=$((2 * parent_iy - 1))
                    y1=$((2 * parent_iy))
                    for child_iy in "${y0}" "${y1}"; do
                        for child_ix in "${x0}" "${x1}"; do
                            launch_leaf "${root_ix}" "${root_iy}" \
                                "${child_refinement}" \
                                "${child_ix}" "${child_iy}"
                        done
                    done
                done
            done
        done
    done
    printf 'REJECTED_PARENTS_F%d=%d\n' "${refinement}" "${rejected}"
    wait_for_all

    for root_iy in 1 2 3 4; do
        for root_ix in 1 2 3 4; do
            for parent_iy in $(seq 1 "${refinement}"); do
                for parent_ix in $(seq 1 "${refinement}"); do
                    validate_leaf "${root_ix}" "${root_iy}" \
                        "${refinement}" "${parent_ix}" "${parent_iy}" ||
                        continue
                    accepted="$(leaf_acceptance "${root_ix}" "${root_iy}" \
                        "${refinement}" "${parent_ix}" "${parent_iy}")" ||
                        die "could not read accepted flag from validated leaf"
                    [[ "${accepted}" == 0 ]] || continue
                    x0=$((2 * parent_ix - 1))
                    x1=$((2 * parent_ix))
                    y0=$((2 * parent_iy - 1))
                    y1=$((2 * parent_iy))
                    for child_iy in "${y0}" "${y1}"; do
                        for child_ix in "${x0}" "${x1}"; do
                            validate_phase_leaf "${root_ix}" "${root_iy}" \
                                "${child_refinement}" \
                                "${child_ix}" "${child_iy}"
                        done
                    done
                done
            done
        done
    done
}

count_rejected_level() {
    local refinement="$1"
    local root_ix root_iy local_ix local_iy accepted count=0
    for root_iy in 1 2 3 4; do
        for root_ix in 1 2 3 4; do
            for local_iy in $(seq 1 "${refinement}"); do
                for local_ix in $(seq 1 "${refinement}"); do
                    validate_leaf "${root_ix}" "${root_iy}" \
                        "${refinement}" "${local_ix}" "${local_iy}" ||
                        continue
                    accepted="$(leaf_acceptance "${root_ix}" "${root_iy}" \
                        "${refinement}" "${local_ix}" "${local_iy}")" ||
                        die "could not read accepted flag from validated leaf"
                    if [[ "${accepted}" == 0 ]]; then
                        count=$((count + 1))
                    fi
                done
            done
        done
    done
    printf '%d\n' "${count}"
}

[[ "${max_parallel}" =~ ^[0-9]+$ ]] ||
    die "SIM_MAX_PARALLEL must be an integer"
((max_parallel >= 1 && max_parallel <= 24)) ||
    die "SIM_MAX_PARALLEL must lie in [1,24]"
cd "${job_root}" || die "cannot enter ${job_root}"
mkdir -p "${atlas_root}" "${log_root}" ||
    die "cannot create atlas/log roots"
require_hash "${runner}" "${expected_runner_sha}"
require_hash "${scientific_manifest}" \
    "${expected_scientific_manifest_sha}"
require_hash "${runtime_manifest}" "${expected_runtime_manifest_sha}"
require_hash "${prefix_source}" "${expected_prefix_sha}"
require_hash "${validator_source}" "${expected_validator_sha}"

printf 'ADAPTIVE_SIMPLICITY_ATLAS_V3\n'
printf 'START_UTC=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
printf 'MAX_PARALLEL=%s\n' "${max_parallel}"
printf 'RUNNER_SHA256=%s\n' "${expected_runner_sha}"
printf 'SCIENTIFIC_MANIFEST_SHA256=%s\n' \
    "${expected_scientific_manifest_sha}"
printf 'RUNTIME_MANIFEST_SHA256=%s\n' \
    "${expected_runtime_manifest_sha}"
printf 'PREFIX5_SHA256=%s\n' "${expected_prefix_sha}"
printf 'RANK_VALIDATOR_SHA256=%s\n' "${expected_validator_sha}"

phase_failure=0
launch_all_f4
if [[ "${phase_failure}" -ne 0 ]]; then
    die "the mandatory 256-leaf f4 phase failed"
fi

refine_rejected_level 4
if [[ "${phase_failure}" -ne 0 ]]; then
    die "the f8 refinement phase failed"
fi

refine_rejected_level 8
if [[ "${phase_failure}" -ne 0 ]]; then
    die "the f16 refinement phase failed"
fi

rejected_f16="$(count_rejected_level 16)"
printf 'REJECTED_F16=%s\n' "${rejected_f16}"
printf 'END_UTC=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
[[ "${rejected_f16}" == 0 ]] ||
    die "the f16 level still contains rejected leaves"
printf 'ADAPTIVE_SIMPLICITY_ATLAS_V3_COMPLETED\n'

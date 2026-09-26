#!/usr/bin/env python3
"""Check published source pins and, optionally, current manuscript references.

This checks the distributed files. It neither repeats finite-element assembly
nor substitutes for replay of the full, externally stored campaign data.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

import verify_relative_v11_authority_receipt as verifier


class ContractError(ValueError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ContractError(message)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_digest(path: Path, expected: str) -> None:
    require(path.is_file() and digest(path) == expected, f"SHA-256 mismatch: {path}")


def check_repository(repo: Path) -> dict:
    artifacts = repo / 'artifacts/final_authority_20260802'
    global_path = artifacts / 'global/summary.json'
    manifest_line = (global_path.parent / 'SHA256SUMS').read_text().strip()
    expected, name = manifest_line.split('  ', 1)
    require(name == 'summary.json', 'Unexpected global manifest entry')
    check_digest(global_path, expected)
    summary = json.loads(global_path.read_text())
    require(summary['schema'] == 'relative-reeb-global-authority-v5'
            and summary['completed'] is True and summary['accepted'] is True,
            'Global summary is not accepted')
    require(summary['conclusion'] == {
        'type_O_or_type_Y_configuration_exists_in_rectangle': True,
        'type_Y_alone_certified': False,
    }, 'The recorded conclusion must be Type O or Type Y')
    source_files = {
        'atlas_collector_sha256': 'collect_adaptive_simplicity_atlas.py',
        'global_finalizer_sha256': 'verification/finalize_relative_reeb_global_authority.py',
        'batch_verifier_sha256': 'verification/batch_verify_relative_v11_authority_receipts.py',
        'leaf_verifier_sha256': 'verification/verify_relative_v11_authority_receipt.py',
        'proof_kernel_sha256': 'verification/replay_v11_segment.py',
    }
    for key, relative in source_files.items():
        check_digest(repo / relative, summary['source_files'][key])
    batch_path = artifacts / 'batch/summary.json'
    check_digest(batch_path, summary['one_dimensional_batch']['summary_sha256'])
    batch = json.loads(batch_path.read_text())
    check_digest(artifacts / 'final_inventory/final_inventory.json', batch['inventory_sha256'])
    require(batch['inventory_sha256'] == summary['point_inventory']['source_inventory_sha256'],
            'Global and batch inventory bindings differ')
    for key in ('batch_verifier_sha256', 'leaf_verifier_sha256', 'proof_kernel_sha256'):
        require(batch[key] == summary['source_files'][key], f'Batch source pin differs: {key}')
    manifests = (
        ('v11_frozen_value_v4', verifier.V11_SOURCE_MANIFEST_SHA256, 26),
        ('relative_value_producer_frozen_v5', verifier.PRODUCER_SOURCE_MANIFEST_SHA256, 4),
        ('relative_value_audit_wrapper_frozen_v7', verifier.AUDIT_WRAPPER_MANIFEST_SHA256, 2),
        ('relative_boundary_derivative_overlay_frozen_v9', verifier.DERIVATIVE_OVERLAY_MANIFEST_SHA256, 3),
    )
    for directory, expected, count in manifests:
        manifest = repo / 'computation' / (directory + '.sha256')
        check_digest(manifest, expected)
        lines = manifest.read_text().splitlines()
        require(len(lines) == count, f'Manifest entry count differs: {directory}')
        seen = set()
        for line in lines:
            expected, recorded = line.split('  ', 1)
            parts = Path(recorded).parts
            require(directory in parts and '..' not in parts, f'Unexpected manifest path: {recorded}')
            name = Path(recorded).name
            require(name not in seen, f'Duplicate manifest file: {name}')
            seen.add(name)
            check_digest(repo / 'computation' / directory / name, expected)
    check_digest(repo / 'verification/export_relative_v11_authority_receipt.m', verifier.EXPORTER_SHA256)
    check_digest(repo / 'verification/affine_piola_polynomial_identity_v1.json', verifier.POLYNOMIAL_IDENTITY_SHA256)
    return {
        'published_contract_matches': True,
        'hash_bound_python_sources': len(source_files),
        'hash_bound_matlab_sources': sum(item[2] for item in manifests),
        'full_campaign_replayed': False,
    }


def check_manuscript(reference: dict, source: Path, aux: Path) -> int:
    check_digest(source, reference['source_sha256'])
    labels = dict(re.findall(r'\\newlabel\{([^{}]+)\}\{\{([^{}]*)\}', aux.read_text()))
    for label, number in reference['references'].items():
        require(labels.get(label) == number,
                f'Manuscript reference differs: {label}: expected {number}, found {labels.get(label)}')
    return len(reference['references'])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tex', type=Path, help='Read-only path to ver10a_3.tex')
    parser.add_argument('--aux', type=Path, help='Corresponding compiled .aux file')
    args = parser.parse_args()
    if (args.tex is None) != (args.aux is None):
        parser.error('--tex and --aux must be supplied together')
    repo = Path(__file__).resolve().parents[1]
    try:
        result = check_repository(repo)
        if args.tex:
            reference = json.loads((repo / 'verification/manuscript_reference.json').read_text())
            result['manuscript_references_checked'] = check_manuscript(reference, args.tex, args.aux)
        print(json.dumps(result, indent=2))
    except (OSError, ValueError, KeyError) as error:
        print(f'REJECTED: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

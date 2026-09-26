"""Regressions for publishing sources from the wrong certificate revision."""
from pathlib import Path
import hashlib
import shutil
import tempfile
import unittest

import check_published_contract as contract
import finalize_relative_reeb_global_authority as finalizer


class PublishedContractTests(unittest.TestCase):
    def setUp(self):
        self.repo = Path(__file__).resolve().parents[1]

    def test_distributed_sources_match_saved_certificate(self):
        result = contract.check_repository(self.repo)
        self.assertEqual(result['hash_bound_python_sources'], 5)
        self.assertEqual(result['hash_bound_matlab_sources'], 35)
        self.assertFalse(result['full_campaign_replayed'])

    def test_changed_source_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'repo'
            shutil.copytree(self.repo, root, ignore=shutil.ignore_patterns('.git', 'manuscript', '__pycache__'))
            source = root / 'verification/verify_relative_v11_authority_receipt.py'
            source.write_bytes(source.read_bytes() + b'\n# a different source revision\n')
            with self.assertRaisesRegex(contract.ContractError, 'SHA-256 mismatch'):
                contract.check_repository(root)

    def test_changed_matlab_source_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'repo'
            shutil.copytree(self.repo, root, ignore=shutil.ignore_patterns('.git', 'manuscript', '__pycache__'))
            source = root / 'computation/relative_value_producer_frozen_v5/run_relative_value_segment.m'
            source.write_bytes(source.read_bytes() + b'\n% a different producer revision\n')
            with self.assertRaisesRegex(contract.ContractError, 'SHA-256 mismatch'):
                contract.check_repository(root)

    def test_manuscript_number_or_source_change_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            source, aux = Path(directory) / 'paper.tex', Path(directory) / 'paper.aux'
            source.write_text('synthetic source')
            reference = {'source_sha256': hashlib.sha256(source.read_bytes()).hexdigest(),
                         'references': {'eq:segment-interpolants': '25'}}
            aux.write_text(r'\newlabel{eq:segment-interpolants}{{25}{22}{}{equation.84}{}}')
            self.assertEqual(contract.check_manuscript(reference, source, aux), 1)
            aux.write_text(r'\newlabel{eq:segment-interpolants}{{26}{22}{}{equation.84}{}}')
            with self.assertRaisesRegex(contract.ContractError, 'reference differs'):
                contract.check_manuscript(reference, source, aux)
            source.write_text('new source revision')
            with self.assertRaisesRegex(contract.ContractError, 'SHA-256 mismatch'):
                contract.check_manuscript(reference, source, aux)

    def test_adaptive_frontier_requires_all_children(self):
        cells = [
            {'leaf_id': f'r4x4_{rx}_{ry}_f4_{ix}_{iy}', 'accepted': True}
            for rx in range(1, 5) for ry in range(1, 5)
            for ix in range(1, 5) for iy in range(1, 5)
        ]
        cells[0]['accepted'] = False
        children = [{'leaf_id': f'r4x4_1_1_f8_{ix}_{iy}', 'accepted': True}
                    for ix in (1, 2) for iy in (1, 2)]
        with self.assertRaisesRegex(finalizer.Reject, 'leaf is absent'):
            finalizer.atlas_final_raw_leaves(cells + children[:3])
        frontier = finalizer.atlas_final_raw_leaves(cells + children)
        self.assertEqual(len(frontier), 259)
        self.assertNotIn(cells[0], frontier)
        with self.assertRaisesRegex(finalizer.Reject, 'orphan refinement'):
            finalizer.atlas_final_raw_leaves(cells + children + [
                {'leaf_id': 'r4x4_1_1_f16_1_1', 'accepted': True},
            ])


if __name__ == '__main__':
    unittest.main()

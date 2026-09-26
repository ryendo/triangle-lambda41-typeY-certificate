#!/usr/bin/env python3
"""Mutation tests for the global relative-Reeb authority binder."""

from __future__ import annotations

import copy
import hashlib
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import batch_verify_relative_v11_authority_receipts as batch
import finalize_relative_reeb_global_authority as finalizer
import test_batch_verify_relative_v11_authority_receipts as batch_tests


class GlobalAuthorityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.atlas_root = self.root / "raw-atlas"
        self.atlas_root.mkdir()
        self.atlas_output = self.root / "atlas-output"
        self.make_atlas_output()

        self.batch_fixture = batch_tests.TestBatchAuthorityInventory(
            methodName="test_complete_inventory_is_hash_bound_and_canonical"
        )
        self.batch_fixture.setUp()
        self.batch_fixture.run_batch_case("global-one-dimensional")
        self.one_d_output = (
            self.batch_fixture.root / "global-one-dimensional"
        )

    def tearDown(self) -> None:
        self.batch_fixture.tearDown()
        self.temporary.cleanup()

    def write_json(self, path: Path, value: object) -> None:
        path.write_text(
            json.dumps(value, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    def rebuild_atlas_manifest(self) -> None:
        files = sorted(
            path
            for path in self.atlas_output.rglob("*")
            if path.is_file() and path.name != "SHA256SUMS"
        )
        (self.atlas_output / "SHA256SUMS").write_text(
            "".join(
                f"{finalizer.sha256(path)}  "
                f"{path.relative_to(self.atlas_output)}\n"
                for path in files
            ),
            encoding="ascii",
        )

    def make_attempt_history(
        self,
        leaf_id: str,
        execution_log: Path,
        raw_text: Path,
        raw_mat: Path,
    ) -> tuple[Path, dict]:
        attempt_root = self.root / "atlas-attempts"
        leaf_root = attempt_root / leaf_id
        attempt1 = leaf_root / "attempt_01_license5001"
        attempt2 = leaf_root / "attempt_02_retry"
        attempt1.mkdir(parents=True)
        attempt2.mkdir()
        failed_log = attempt1 / "matlab.log"
        failed_status = attempt1 / "status.txt"
        retry_status = attempt2 / "status.txt"
        failed_log.write_bytes(
            b"MATLAB startup\n"
            + finalizer.LICENSE_ERROR_SIGNATURE
            + b"\n"
        )
        failed_status.write_bytes(b"FAILED exit=1\n")
        retry_status.write_bytes(b"COMPLETED\n")
        source = finalizer.ATLAS_ATTEMPT_SOURCE_SHA256
        receipt1 = attempt1 / "attempt_receipt.txt"
        receipt1.write_text(
            "\n".join(
                (
                    finalizer.ATLAS_ATTEMPT_RECEIPT_HEADER,
                    f"leaf_id={leaf_id}",
                    "attempt=1",
                    "classification=MATLAB_LICENSE_SERVICE_ERROR_5001",
                    "scientific_computation_started=0",
                    "exit_code=1",
                    *(f"{key}={value}" for key, value in source.items()),
                    f"matlab_log_sha256={finalizer.sha256(failed_log)}",
                    f"status_sha256={finalizer.sha256(failed_status)}",
                    "warning_token_count=0",
                )
            )
            + "\n",
            encoding="utf-8",
        )
        receipt2 = attempt2 / "attempt_receipt.txt"
        receipt2.write_text(
            "\n".join(
                (
                    finalizer.ATLAS_ATTEMPT_RECEIPT_HEADER,
                    f"leaf_id={leaf_id}",
                    "attempt=2",
                    (
                        "classification="
                        "RETRY_AFTER_MATLAB_LICENSE_SERVICE_ERROR_5001"
                    ),
                    "exit_code=0",
                    *(f"{key}={value}" for key, value in source.items()),
                    (
                        "matlab_log_sha256="
                        f"{finalizer.sha256(execution_log)}"
                    ),
                    f"matlab_log_bytes={execution_log.stat().st_size}",
                    "warning_token_count=0",
                    f"record_text_sha256={finalizer.sha256(raw_text)}",
                    f"record_mat_sha256={finalizer.sha256(raw_mat)}",
                    (
                        "final_status_sha256="
                        f"{finalizer.sha256(retry_status)}"
                    ),
                    "final_status=COMPLETED",
                )
            )
            + "\n",
            encoding="utf-8",
        )
        relatives = (
            "attempt_01_license5001/attempt_receipt.txt",
            "attempt_01_license5001/matlab.log",
            "attempt_01_license5001/status.txt",
            "attempt_02_retry/attempt_receipt.txt",
            "attempt_02_retry/status.txt",
        )
        manifest = leaf_root / "attempts.sha256"
        manifest.write_text(
            "".join(
                f"{finalizer.sha256(leaf_root / relative)}  ./{relative}\n"
                for relative in relatives
            ),
            encoding="ascii",
        )
        master_history = self.make_master_attempt_history(
            attempt_root,
            leaf_id,
            execution_log,
            raw_text,
            raw_mat,
        )
        failed_bytes = failed_log.read_bytes()
        retry_bytes = execution_log.read_bytes()
        history = {
            "schema": finalizer.ATLAS_ATTEMPT_HISTORY_SCHEMA,
            "completed": True,
            "attempt_root": str(attempt_root.resolve()),
            "leaf_id": leaf_id,
            "failed_attempt_count": 1,
            "retry_attempt_count": 1,
            "retry_is_active": True,
            "retry_raw_leaf_present": True,
            "retry_record_accepted": True,
            "failed_attempts_produced_no_accepted_record": True,
            "attempts_manifest": {
                "path": str(manifest.resolve()),
                "sha256": finalizer.sha256(manifest),
                "entry_count": 5,
            },
            "source_sha256": source,
            "attempt_01_license5001": {
                "attempt": 1,
                "classification": "MATLAB_LICENSE_SERVICE_ERROR_5001",
                "scientific_computation_started": False,
                "exit_code": 1,
                "receipt": {
                    "path": str(receipt1.resolve()),
                    "sha256": finalizer.sha256(receipt1),
                },
                "matlab_log": {
                    "path": str(failed_log.resolve()),
                    "sha256": finalizer.sha256(failed_log),
                    "byte_count": len(failed_bytes),
                    "license_error_signature": (
                        finalizer.LICENSE_ERROR_SIGNATURE.decode("ascii")
                    ),
                    "license_error_signature_count": 1,
                    "warning_token_count": 0,
                },
                "status": {
                    "path": str(failed_status.resolve()),
                    "sha256": finalizer.sha256(failed_status),
                    "exact_text": "FAILED exit=1\n",
                },
            },
            "attempt_02_retry": {
                "attempt": 2,
                "classification": (
                    "RETRY_AFTER_MATLAB_LICENSE_SERVICE_ERROR_5001"
                ),
                "exit_code": 0,
                "receipt": {
                    "path": str(receipt2.resolve()),
                    "sha256": finalizer.sha256(receipt2),
                },
                "status": {
                    "path": str(retry_status.resolve()),
                    "sha256": finalizer.sha256(retry_status),
                    "exact_text": "COMPLETED\n",
                },
                "active_execution_log": {
                    "path": str(execution_log.resolve()),
                    "sha256": finalizer.sha256(execution_log),
                    "byte_count": len(retry_bytes),
                    "warning_token_count": 0,
                    "warning_free": True,
                },
                "active_record_text": {
                    "path": str(raw_text.resolve()),
                    "sha256": finalizer.sha256(raw_text),
                },
                "active_record_mat": {
                    "path": str(raw_mat.resolve()),
                    "sha256": finalizer.sha256(raw_mat),
                },
            },
            "master_orchestrator": master_history,
        }
        return attempt_root, history

    def make_master_attempt_history(
        self,
        attempt_root: Path,
        leaf_id: str,
        execution_log: Path,
        raw_text: Path,
        raw_mat: Path,
    ) -> dict:
        master_root = (
            attempt_root / finalizer.ATLAS_MASTER_ATTEMPT_DIRECTORY
        )
        attempt1 = master_root / "attempt_01_permission_mode"
        attempt2 = master_root / "attempt_02_bash_retry"
        attempt1.mkdir(parents=True)
        attempt2.mkdir()
        log1 = attempt1 / "orchestrator.log"
        status1 = attempt1 / "status.txt"
        log2_copy = attempt2 / "master.log"
        status2 = attempt2 / "status.txt"
        log1.write_bytes(finalizer.ATLAS_MASTER_PERMISSION_LOG)
        status1.write_bytes(b"FAILED exit=126\n")
        log2_bytes = b"adaptive master completed without warnings\n"
        log2_copy.write_bytes(log2_bytes)
        status2.write_bytes(b"COMPLETED\n")
        launcher = (
            Path(finalizer.__file__).resolve().parent.parent
            / "hpc"
            / "launch_adaptive_simplicity_atlas_v3.sh"
        ).resolve()
        retry_driver = (
            Path(finalizer.__file__).resolve().parent.parent
            / "hpc"
            / "retry_atlas_v3_license5001_leaf.sh"
        ).resolve()
        binding = hashlib.sha256(
            (
                f"{leaf_id} {finalizer.sha256(raw_text)} "
                f"{finalizer.sha256(raw_mat)} "
                f"{finalizer.sha256(execution_log)}\n"
            ).encode("ascii")
        ).hexdigest()
        atlas_root = str(raw_text.parent.parent.resolve())
        log_root = str(execution_log.parent.resolve())
        receipt1 = attempt1 / "attempt_receipt.txt"
        receipt1.write_text(
            "\n".join(
                (
                    finalizer.ATLAS_MASTER_RECEIPT_HEADER,
                    (
                        "orchestrator_id="
                        f"{finalizer.ATLAS_MASTER_ORCHESTRATOR}"
                    ),
                    "attempt=1",
                    (
                        "classification="
                        f"{finalizer.ATLAS_MASTER_PERMISSION_CLASSIFICATION}"
                    ),
                    "scientific_computation_started=0",
                    "exit_code=126",
                    f"command={launcher}",
                    (
                        "failure_signature="
                        f"{finalizer.ATLAS_MASTER_PERMISSION_LOG.decode('ascii').rstrip()}"
                    ),
                    f"launcher_path={launcher}",
                    (
                        "launcher_sha256="
                        f"{finalizer.ADAPTIVE_LAUNCHER_SHA256}"
                    ),
                    (
                        "launcher_mode_octal="
                        f"{finalizer.ATLAS_MASTER_PERMISSION_MODE}"
                    ),
                    f"retry_driver_path={retry_driver}",
                    (
                        "retry_driver_sha256="
                        f"{finalizer.ATLAS_RETRY_DRIVER_SHA256}"
                    ),
                    "master_log_path=orchestrator.log",
                    (
                        "master_log_sha256="
                        f"{finalizer.ATLAS_MASTER_PERMISSION_LOG_SHA256}"
                    ),
                    (
                        "master_log_bytes="
                        f"{len(finalizer.ATLAS_MASTER_PERMISSION_LOG)}"
                    ),
                    "warning_token_count=0",
                    f"active_atlas_root={atlas_root}",
                    f"active_log_root={log_root}",
                    "f16_required_parents=0",
                    "f16_expected_children=0",
                )
            )
            + "\n",
            encoding="utf-8",
        )
        receipt2 = attempt2 / "attempt_receipt.txt"
        receipt2.write_text(
            "\n".join(
                (
                    finalizer.ATLAS_MASTER_RECEIPT_HEADER,
                    (
                        "orchestrator_id="
                        f"{finalizer.ATLAS_MASTER_ORCHESTRATOR}"
                    ),
                    "attempt=2",
                    (
                        "classification="
                        f"{finalizer.ATLAS_MASTER_RETRY_CLASSIFICATION}"
                    ),
                    "scientific_computation_started=1",
                    "exit_code=0",
                    f"command=bash {launcher}",
                    "failure_signature=NONE",
                    f"launcher_path={launcher}",
                    (
                        "launcher_sha256="
                        f"{finalizer.ADAPTIVE_LAUNCHER_SHA256}"
                    ),
                    (
                        "launcher_mode_octal="
                        f"{finalizer.ATLAS_MASTER_PERMISSION_MODE}"
                    ),
                    f"retry_driver_path={retry_driver}",
                    (
                        "retry_driver_sha256="
                        f"{finalizer.ATLAS_RETRY_DRIVER_SHA256}"
                    ),
                    "master_log_path=master.log",
                    f"master_log_sha256={finalizer.sha256(log2_copy)}",
                    f"master_log_bytes={len(log2_bytes)}",
                    "warning_token_count=0",
                    f"active_atlas_root={atlas_root}",
                    f"active_log_root={log_root}",
                    "f16_required_parents=0",
                    "f16_expected_children=0",
                    "active_raw_leaf_count=1",
                    "active_f16_leaf_count=0",
                    f"active_raw_binding_sha256={binding}",
                    f"final_status_sha256={finalizer.sha256(status2)}",
                    "final_status=COMPLETED",
                )
            )
            + "\n",
            encoding="utf-8",
        )
        relatives = (
            "attempt_01_permission_mode/attempt_receipt.txt",
            "attempt_01_permission_mode/orchestrator.log",
            "attempt_01_permission_mode/status.txt",
            "attempt_02_bash_retry/attempt_receipt.txt",
            "attempt_02_bash_retry/master.log",
            "attempt_02_bash_retry/status.txt",
        )
        attempts_manifest = master_root / "attempts.sha256"
        attempts_manifest.write_text(
            "".join(
                f"{finalizer.sha256(master_root / relative)}  ./{relative}\n"
                for relative in relatives
            ),
            encoding="ascii",
        )
        return {
            "orchestrator_id": finalizer.ATLAS_MASTER_ORCHESTRATOR,
            "failed_attempt_count": 1,
            "retry_attempt_count": 1,
            "failed_before_scientific_computation": True,
            "retry_completed": True,
            "attempts_manifest": {
                "path": str(attempts_manifest.resolve()),
                "sha256": finalizer.sha256(attempts_manifest),
                "entry_count": 6,
            },
            "attempt_01_permission_mode": {
                "classification": (
                    finalizer.ATLAS_MASTER_PERMISSION_CLASSIFICATION
                ),
                "scientific_computation_started": False,
                "exit_code": 126,
                "launcher_mode_octal": (
                    finalizer.ATLAS_MASTER_PERMISSION_MODE
                ),
                "receipt": {
                    "path": str(receipt1.resolve()),
                    "sha256": finalizer.sha256(receipt1),
                },
                "orchestrator_log": {
                    "path": str(log1.resolve()),
                    "sha256": finalizer.sha256(log1),
                    "byte_count": len(
                        finalizer.ATLAS_MASTER_PERMISSION_LOG
                    ),
                    "permission_signature": (
                        finalizer.ATLAS_MASTER_PERMISSION_LOG.decode(
                            "ascii"
                        )
                    ),
                    "permission_signature_count": 1,
                    "warning_token_count": 0,
                },
                "status": {
                    "path": str(status1.resolve()),
                    "sha256": finalizer.sha256(status1),
                    "exact_text": "FAILED exit=126\n",
                },
            },
            "attempt_02_bash_retry": {
                "classification": finalizer.ATLAS_MASTER_RETRY_CLASSIFICATION,
                "scientific_computation_started": True,
                "exit_code": 0,
                "receipt": {
                    "path": str(receipt2.resolve()),
                    "sha256": finalizer.sha256(receipt2),
                },
                "master_log": {
                    "path": str(log2_copy.resolve()),
                    "sha256": finalizer.sha256(log2_copy),
                    "byte_count": len(log2_bytes),
                    "warning_token_count": 0,
                    "warning_free": True,
                },
                "status": {
                    "path": str(status2.resolve()),
                    "sha256": finalizer.sha256(status2),
                    "exact_text": "COMPLETED\n",
                },
                "active_raw_leaf_count": 1,
                "active_f16_leaf_count": 0,
                "f16_required_parents": 0,
                "f16_expected_children": 0,
                "active_raw_binding_sha256": binding,
            },
            "source_sha256": {
                "adaptive_launcher_sha256": (
                    finalizer.ADAPTIVE_LAUNCHER_SHA256
                ),
                "retry_driver_sha256": (
                    finalizer.ATLAS_RETRY_DRIVER_SHA256
                ),
            },
        }

    def make_atlas_output(self) -> None:
        records = self.atlas_output / "records"
        records.mkdir(parents=True)
        leaf_id = finalizer.ATLAS_ATTEMPT_LEAF_ID
        self.atlas_log_root = self.root / "atlas-logs"
        self.atlas_log_root.mkdir()
        execution_log = self.atlas_log_root / f"{leaf_id}.log"
        execution_log.write_bytes(b"synthetic warning-free MATLAB execution\n")
        raw_leaf_directory = self.atlas_root / leaf_id
        raw_leaf_directory.mkdir()
        raw_text = raw_leaf_directory / "record.txt"
        raw_mat = raw_leaf_directory / "record.mat"
        raw_text.write_bytes(b"synthetic raw text\n")
        raw_mat.write_bytes(b"synthetic raw MAT\n")
        self.atlas_attempt_root, attempt_history = self.make_attempt_history(
            leaf_id,
            execution_log,
            raw_text,
            raw_mat,
        )
        raw_text_record = {
            "path": str(raw_text.resolve()),
            "sha256": finalizer.sha256(raw_text),
        }
        raw_mat_record = {
            "path": str(raw_mat.resolve()),
            "sha256": finalizer.sha256(raw_mat),
        }
        log_record = {
            "path": str(execution_log.resolve()),
            "sha256": finalizer.sha256(execution_log),
            "byte_count": execution_log.stat().st_size,
            "warning_token_count": 0,
            "warning_free": True,
        }
        record = records / f"simplicity-{leaf_id}.json"
        self.write_json(
            record,
            {
                "schema": "relative-boundary-interval-record-v2",
                "record_id": f"simplicity-{leaf_id}",
                "accepted": True,
                "raw_artifacts": {
                    "record_text": raw_text_record,
                    "record_mat": raw_mat_record,
                    "execution_log": {
                        **log_record,
                        "warning_scan_token": "Warning:",
                    }
                },
            },
        )
        execution_logs = self.atlas_output / "execution_logs.json"
        self.write_json(
            execution_logs,
            {
                "schema": finalizer.ATLAS_EXECUTION_LOG_SCHEMA,
                "completed": True,
                "warning_scan_token": "Warning:",
                "log_count": 1,
                "logs": [{"leaf_id": leaf_id, **log_record}],
            },
        )
        raw_leaf_inventory = (
            self.atlas_output / "raw_leaf_inventory.json"
        )
        self.write_json(
            raw_leaf_inventory,
            {
                "schema": finalizer.ATLAS_RAW_LEAF_SCHEMA,
                "completed": True,
                "active_leaf_count": 1,
                "leaves": [
                    {
                        "leaf_id": leaf_id,
                        "lineage": [4, 3, 8, 1, 1],
                        "accepted": True,
                        "record_text": raw_text_record,
                        "record_mat": raw_mat_record,
                        "execution_log": log_record,
                    }
                ],
            },
        )
        screening = self.atlas_output / "ratio_screening.json"
        self.write_json(
            screening,
            {
                "schema": "adaptive-atlas-ratio-screening-v1",
                "requested_point_source": None,
            },
        )
        attempt_history_path = self.atlas_output / "attempt_history.json"
        self.write_json(attempt_history_path, attempt_history)
        collector = (
            Path(finalizer.__file__).resolve().parent.parent
            / "collect_adaptive_simplicity_atlas.py"
        ).resolve()
        summary = {
            "schema": finalizer.ATLAS_SCHEMA,
            "completed": True,
            "accepted": True,
            "raw_text_mat_crosscheck": "passed",
            "collector": {
                "path": str(collector),
                "sha256": finalizer.sha256(collector),
            },
            "authority": {},
            "root_grid": [4, 4],
            "mandatory_f4_leaf_count": 256,
            "rectangle": {
                "xi": ["-3/25", "3/25"],
                "eta": ["-9/100", "9/100"],
            },
            "leaf_count": 1,
            "leaf_count_by_refinement": {"4": 1, "8": 0, "16": 0},
            "minimum_gap34": "0.5",
            "minimum_gap45": "0.25",
            "minimum_gap34_exact_dyadic": "1/2",
            "minimum_gap45_exact_dyadic": "1/4",
            "gap_authority": (
                "exact_differences_of_MAT_HDF5_binary64_endpoints"
            ),
            "execution_log_audit": {
                "path": "execution_logs.json",
                "sha256": finalizer.sha256(execution_logs),
                "root": str(self.atlas_log_root.resolve()),
                "warning_scan_token": "Warning:",
                "active_leaf_count": 1,
                "all_logs_nonempty": True,
                "all_logs_hash_verified": True,
                "all_logs_warning_free": True,
            },
            "raw_leaf_inventory": {
                "path": "raw_leaf_inventory.json",
                "sha256": finalizer.sha256(raw_leaf_inventory),
                "root": str(self.atlas_root.resolve()),
                "active_leaf_count": 1,
            },
            "attempt_history": {
                "path": "attempt_history.json",
                "sha256": finalizer.sha256(attempt_history_path),
                "root": str(self.atlas_attempt_root.resolve()),
                "leaf_id": leaf_id,
                "failed_attempt_count": 1,
                "retry_is_active": True,
                "retry_raw_leaf_present": True,
                "retry_record_accepted": True,
                "failed_attempts_produced_no_accepted_record": True,
                "orchestrator_failed_attempt_count": 1,
                "orchestrator_retry_completed": True,
                "orchestrator_failed_before_scientific_computation": True,
            },
            "ratio_screening": {
                "path": "ratio_screening.json",
                "sha256": finalizer.sha256(screening),
            },
            "record_files": [
                {
                    "path": f"records/simplicity-{leaf_id}.json",
                    "sha256": finalizer.sha256(record),
                }
            ],
        }
        self.write_json(self.atlas_output / "summary.json", summary)
        self.complete_adaptive_atlas_fixture()
        self.rebuild_atlas_manifest()

    def complete_adaptive_atlas_fixture(self) -> None:
        """Add the mandatory 16 x 16 cover and one refined parent.

        The saved retry leaf is one of four children of a rejected f4
        parent. Thus the fixture has 260 raw cells and 259 final cells,
        exercising the final campaign's distinction between those sets.
        """
        raw_path = self.atlas_output / "raw_leaf_inventory.json"
        log_path = self.atlas_output / "execution_logs.json"
        summary_path = self.atlas_output / "summary.json"
        raw = json.loads(raw_path.read_text())
        logs = json.loads(log_path.read_text())
        summary = json.loads(summary_path.read_text())
        retry = raw["leaves"][0]
        parent = (4, 3, 4, 1, 1)
        lineages = [
            (rx, ry, 4, ix, iy)
            for rx in range(1, 5) for ry in range(1, 5)
            for ix in range(1, 5) for iy in range(1, 5)
        ] + [(4, 3, 8, ix, iy) for ix in (1, 2) for iy in (1, 2)]
        for lineage in lineages:
            rx, ry, refinement, ix, iy = lineage
            leaf_id = f"r4x4_{rx}_{ry}_f{refinement}_{ix}_{iy}"
            if leaf_id == retry["leaf_id"]:
                continue
            directory = self.atlas_root / leaf_id
            directory.mkdir()
            text_path, mat_path = directory / "record.txt", directory / "record.mat"
            text_path.write_bytes(b"synthetic raw text\n")
            mat_path.write_bytes(b"synthetic raw MAT\n")
            science_log = self.atlas_log_root / f"{leaf_id}.log"
            science_log.write_bytes(b"synthetic warning-free MATLAB execution\n")
            log = {
                "path": str(science_log.resolve()),
                "sha256": finalizer.sha256(science_log),
                "byte_count": science_log.stat().st_size,
                "warning_token_count": 0, "warning_free": True,
            }
            item = {
                "leaf_id": leaf_id, "lineage": list(lineage),
                "accepted": lineage != parent,
                "record_text": {"path": str(text_path.resolve()), "sha256": finalizer.sha256(text_path)},
                "record_mat": {"path": str(mat_path.resolve()), "sha256": finalizer.sha256(mat_path)},
                "execution_log": log,
            }
            raw["leaves"].append(item)
            logs["logs"].append({"leaf_id": leaf_id, **log})
            if item["accepted"]:
                record = self.atlas_output / "records" / f"simplicity-{leaf_id}.json"
                self.write_json(record, {
                    "schema": "relative-boundary-interval-record-v2",
                    "record_id": f"simplicity-{leaf_id}", "accepted": True,
                    "raw_artifacts": {
                        "record_text": item["record_text"], "record_mat": item["record_mat"],
                        "execution_log": {**log, "warning_scan_token": "Warning:"},
                    },
                })
                summary["record_files"].append({
                    "path": str(record.relative_to(self.atlas_output)),
                    "sha256": finalizer.sha256(record),
                })
        raw["leaves"].sort(key=lambda item: item["leaf_id"])
        logs["logs"].sort(key=lambda item: item["leaf_id"])
        raw["active_leaf_count"] = logs["log_count"] = 260
        self.write_json(raw_path, raw)
        self.write_json(log_path, logs)
        summary["leaf_count"] = 259
        summary["leaf_count_by_refinement"] = {"4": 255, "8": 4, "16": 0}
        summary["record_files"].sort(key=lambda item: item["path"])
        for name, path in (("raw_leaf_inventory", raw_path), ("execution_log_audit", log_path)):
            summary[name].update(sha256=finalizer.sha256(path), active_leaf_count=260)

        # The master receipt binds the accepted frontier, excluding its
        # rejected parent, using the final campaign's tab-delimited format.
        lines = [
            f"{item['leaf_id']}\trecord_txt={item['record_text']['sha256']}"
            f"\trecord_mat={item['record_mat']['sha256']}"
            f"\tscience_log={item['execution_log']['sha256']}\n"
            for item in raw["leaves"] if item["accepted"]
        ]
        binding = hashlib.sha256("".join(lines).encode("ascii")).hexdigest()
        history_path = self.atlas_output / "attempt_history.json"
        history = json.loads(history_path.read_text())
        master = history["master_orchestrator"]
        attempt = master["attempt_02_bash_retry"]
        receipt = Path(attempt["receipt"]["path"])
        text = receipt.read_text().splitlines()
        receipt.write_text("\n".join(
            "active_raw_leaf_count=259" if line.startswith("active_raw_leaf_count=")
            else f"active_raw_binding_sha256={binding}" if line.startswith("active_raw_binding_sha256=")
            else line for line in text
        ) + "\n")
        attempt.update(active_raw_leaf_count=259, active_raw_binding_sha256=binding)
        attempt["receipt"]["sha256"] = finalizer.sha256(receipt)
        manifest = Path(master["attempts_manifest"]["path"])
        manifest.write_text("".join(
            f"{finalizer.sha256(manifest.parent / line.split('  ', 1)[1])}  {line.split('  ', 1)[1]}\n"
            for line in manifest.read_text().splitlines()
        ))
        master["attempts_manifest"]["sha256"] = finalizer.sha256(manifest)
        self.write_json(history_path, history)
        summary["attempt_history"]["sha256"] = finalizer.sha256(history_path)
        self.write_json(summary_path, summary)

    def copy_one_d(self, _inventory: Path, output: Path) -> None:
        shutil.copytree(self.one_d_output, output)

    def copy_atlas(
        self, _raw: Path, certified: Path, output: Path
    ) -> None:
        shutil.copytree(certified, output)

    def run_case(self, name: str = "global-output") -> dict:
        return finalizer.finalize(
            self.atlas_root,
            self.atlas_output,
            self.one_d_output,
            self.root / name,
            one_d_replayer=self.copy_one_d,
            atlas_replayer=self.copy_atlas,
        )

    def assert_rejected(self, name: str) -> None:
        with self.assertRaises(
            (finalizer.Reject, batch.BatchReject)
        ):
            self.run_case(name)
        self.assertFalse((self.root / name).exists())

    def mutate_atlas_summary(self, mutate) -> None:
        path = self.atlas_output / "summary.json"
        summary = json.loads(path.read_text(encoding="utf-8"))
        mutate(summary)
        self.write_json(path, summary)
        self.rebuild_atlas_manifest()

    def rewrite_one_d_result(self, leaf_id: str, mutate) -> None:
        summary_path = self.one_d_output / "summary.json"
        summary = json.loads(summary_path.read_text(encoding="ascii"))
        output_record = next(
            item
            for item in summary["output_results"]
            if item["leaf_id"] == leaf_id
        )
        result_path = self.one_d_output / output_record["path"]
        wrapper = json.loads(result_path.read_text(encoding="ascii"))
        mutate(wrapper["verifier_result"])
        result_path.write_bytes(batch.canonical_json_bytes(wrapper))
        output_record["sha256"] = finalizer.sha256(result_path)
        summary_path.write_bytes(batch.canonical_json_bytes(summary))
        lines = [
            f"{item['sha256']}  {item['path']}"
            for item in summary["output_results"]
        ]
        lines.append(
            f"{finalizer.sha256(summary_path)}  summary.json"
        )
        lines.sort(key=lambda line: line.split("  ", 1)[1])
        (self.one_d_output / "SHA256SUMS").write_text(
            "\n".join(lines) + "\n",
            encoding="ascii",
        )

    def test_global_authority_binds_all_three_components(self) -> None:
        result = self.run_case()
        self.assertTrue(result["accepted"])
        self.assertTrue(
            result["verified_numerical_conditions"][
                "boundary_regular_on_closed_level_band"
            ]
        )
        self.assertTrue(
            result["theorem_consequences"][
                "boundary_alternative_excluded_at_minimax_level"
            ]
        )
        self.assertEqual(
            result["point_inventory"]["point_count"], 6
        )
        self.assertTrue(
            result["conclusion"][
                "type_O_or_type_Y_configuration_exists_in_rectangle"
            ]
        )
        self.assertFalse(
            result["conclusion"]["type_Y_alone_certified"]
        )
        self.assertEqual(
            result["two_dimensional_attempt_history"]["leaf_id"],
            finalizer.ATLAS_ATTEMPT_LEAF_ID,
        )
        self.assertTrue(
            result["two_dimensional_attempt_history"][
                "replacement_bound_to_active_leaf_and_log"
            ]
        )
        self.assertEqual(
            result["warning_log_audit"],
            {
                "warning_scan_token": "Warning:",
                "two_dimensional_log_count": 260,
                "one_dimensional_execution_receipt_count": 24,
                "one_dimensional_stream_count": 48,
                "one_dimensional_execution_artifact_count": 102,
                "one_dimensional_raw_auditor_log_count": 4,
                "total_log_count": 312,
                "all_required_stdout_and_2d_logs_nonempty": True,
                "all_stderr_captures_exist": True,
                "all_nonstderr_execution_artifacts_nonempty": True,
                "all_raw_auditor_stderr_captures_empty": True,
                "all_logs_hash_verified": True,
                "all_logs_warning_free": True,
            },
        )
        output = self.root / "global-output"
        summary = output / "summary.json"
        self.assertEqual(
            summary.read_bytes(),
            finalizer.canonical_json(
                json.loads(summary.read_text(encoding="ascii"))
            ),
        )
        self.assertEqual(
            (output / "SHA256SUMS").read_text(encoding="ascii"),
            f"{finalizer.sha256(summary)}  summary.json\n",
        )

    def test_atlas_gap_and_collector_mutations_fail_closed(self) -> None:
        baseline = (
            self.atlas_output / "summary.json"
        ).read_text(encoding="utf-8")
        mutations = {
            "v4-schema": lambda summary: summary.__setitem__(
                "schema", "adaptive-lambda4-simplicity-atlas-summary-v4"
            ),
            "nonpositive_gap": lambda summary: (
                summary.__setitem__(
                    "minimum_gap34_exact_dyadic", "-1"
                ),
                summary.__setitem__("minimum_gap34", "-1"),
            ),
            "wrong_rectangle": lambda summary: summary[
                "rectangle"
            ]["xi"].__setitem__(1, "1/10"),
            "false_acceptance": lambda summary: summary.__setitem__(
                "accepted", False
            ),
            "collector_hash": lambda summary: summary[
                "collector"
            ].__setitem__("sha256", "0" * 64),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                (self.atlas_output / "summary.json").write_text(
                    baseline, encoding="utf-8"
                )
                self.mutate_atlas_summary(mutate)
                self.assert_rejected(f"rejected-atlas-{name}")
        (self.atlas_output / "summary.json").write_text(
            baseline, encoding="utf-8"
        )
        self.rebuild_atlas_manifest()

    def test_rehashed_attempt_history_mutation_fails_closed(self) -> None:
        leaf_root = (
            self.atlas_attempt_root / finalizer.ATLAS_ATTEMPT_LEAF_ID
        )
        failed_log = (
            leaf_root / "attempt_01_license5001" / "matlab.log"
        )
        failed_receipt = (
            leaf_root
            / "attempt_01_license5001"
            / "attempt_receipt.txt"
        )
        failed_log.write_bytes(b"unrelated infrastructure failure\n")
        receipt_lines = failed_receipt.read_text(
            encoding="utf-8"
        ).splitlines()
        receipt_lines = [
            (
                f"matlab_log_sha256={finalizer.sha256(failed_log)}"
                if line.startswith("matlab_log_sha256=")
                else line
            )
            for line in receipt_lines
        ]
        failed_receipt.write_text(
            "\n".join(receipt_lines) + "\n", encoding="utf-8"
        )
        relatives = (
            "attempt_01_license5001/attempt_receipt.txt",
            "attempt_01_license5001/matlab.log",
            "attempt_01_license5001/status.txt",
            "attempt_02_retry/attempt_receipt.txt",
            "attempt_02_retry/status.txt",
        )
        manifest = leaf_root / "attempts.sha256"
        manifest.write_text(
            "".join(
                f"{finalizer.sha256(leaf_root / relative)}  ./{relative}\n"
                for relative in relatives
            ),
            encoding="ascii",
        )
        history_path = self.atlas_output / "attempt_history.json"
        history = json.loads(history_path.read_text(encoding="utf-8"))
        history["attempts_manifest"]["sha256"] = finalizer.sha256(
            manifest
        )
        failed = history["attempt_01_license5001"]
        failed["receipt"]["sha256"] = finalizer.sha256(failed_receipt)
        failed["matlab_log"].update(
            {
                "sha256": finalizer.sha256(failed_log),
                "byte_count": failed_log.stat().st_size,
                "license_error_signature_count": 1,
            }
        )
        self.write_json(history_path, history)
        summary_path = self.atlas_output / "summary.json"
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        summary["attempt_history"]["sha256"] = finalizer.sha256(
            history_path
        )
        self.write_json(summary_path, summary)
        self.rebuild_atlas_manifest()
        with self.assertRaisesRegex(
            finalizer.Reject, "failed leaf attempt"
        ):
            self.run_case("rejected-rehashed-attempt-history")

    def test_rehashed_master_binding_mutation_fails_closed(self) -> None:
        master_root = (
            self.atlas_attempt_root
            / finalizer.ATLAS_MASTER_ATTEMPT_DIRECTORY
        )
        receipt2 = (
            master_root
            / "attempt_02_bash_retry"
            / "attempt_receipt.txt"
        )
        lines = receipt2.read_text(encoding="utf-8").splitlines()
        lines = [
            (
                f"active_raw_binding_sha256={'0' * 64}"
                if line.startswith("active_raw_binding_sha256=")
                else line
            )
            for line in lines
        ]
        receipt2.write_text(
            "\n".join(lines) + "\n", encoding="utf-8"
        )
        relatives = (
            "attempt_01_permission_mode/attempt_receipt.txt",
            "attempt_01_permission_mode/orchestrator.log",
            "attempt_01_permission_mode/status.txt",
            "attempt_02_bash_retry/attempt_receipt.txt",
            "attempt_02_bash_retry/master.log",
            "attempt_02_bash_retry/status.txt",
        )
        manifest = master_root / "attempts.sha256"
        manifest.write_text(
            "".join(
                f"{finalizer.sha256(master_root / relative)}  ./{relative}\n"
                for relative in relatives
            ),
            encoding="ascii",
        )
        history_path = self.atlas_output / "attempt_history.json"
        history = json.loads(history_path.read_text(encoding="utf-8"))
        master = history["master_orchestrator"]
        master["attempts_manifest"]["sha256"] = finalizer.sha256(
            manifest
        )
        master["attempt_02_bash_retry"]["receipt"][
            "sha256"
        ] = finalizer.sha256(receipt2)
        master["attempt_02_bash_retry"][
            "active_raw_binding_sha256"
        ] = "0" * 64
        self.write_json(history_path, history)
        summary_path = self.atlas_output / "summary.json"
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        summary["attempt_history"]["sha256"] = finalizer.sha256(
            history_path
        )
        self.write_json(summary_path, summary)
        self.rebuild_atlas_manifest()
        with self.assertRaisesRegex(
            finalizer.Reject, "bash-retry receipt fields"
        ):
            self.run_case("rejected-rehashed-master-binding")

    def test_one_dimensional_cover_and_point_mutations_fail_closed(
        self,
    ) -> None:
        original = {
            str(path.relative_to(self.one_d_output)): path.read_bytes()
            for path in self.one_d_output.rglob("*")
            if path.is_file()
        }
        mutations = {
            "cover_lineage": (
                "boundary_bottom",
                lambda result: result["segment_geometry"][
                    "lineage"
                ].__setitem__("piece", 2),
            ),
            "point_clearance": (
                "seed_path",
                lambda result: result["endpoint_points"][0].__setitem__(
                    "ratio_enclosure_exact",
                    ["29/10", "297/100"],
                ),
            ),
        }
        for name, (leaf_id, mutate) in mutations.items():
            with self.subTest(name=name):
                for relative, payload in original.items():
                    path = self.one_d_output / relative
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(payload)
                self.rewrite_one_d_result(leaf_id, mutate)
                self.assert_rejected(f"rejected-one-d-{name}")
        for relative, payload in original.items():
            path = self.one_d_output / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)

    def test_rehashed_warning_logs_fail_closed(self) -> None:
        one_d_summary = json.loads(
            (self.one_d_output / "summary.json").read_text(
                encoding="ascii"
            )
        )
        one_d_item = one_d_summary["output_results"][0]
        one_d_wrapper = json.loads(
            (
                self.one_d_output / one_d_item["path"]
            ).read_text(encoding="ascii")
        )
        execution_audit = one_d_wrapper["verifier_result"][
            "execution_receipts"
        ][-1]
        execution_path = Path(execution_audit["receipt_path"])
        execution = json.loads(
            execution_path.read_text(encoding="utf-8")
        )
        one_d_log = (
            execution_path.parent
            / execution["execution_streams"][0]["path"]
        ).resolve()
        one_d_log.write_bytes(
            b"\x08Warning: synthetic one-dimensional\n"
        )
        execution["execution_streams"][0].update(
            {
                "sha256": finalizer.sha256(one_d_log),
                "byte_count": one_d_log.stat().st_size,
            }
        )
        execution_path.write_text(
            json.dumps(execution, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        self.rewrite_one_d_result(
            one_d_item["leaf_id"],
            lambda result: (
                result["execution_receipts"][-1].__setitem__(
                    "receipt_sha256",
                    finalizer.sha256(execution_path),
                ),
                result["execution_receipts"][-1][
                    "execution_streams"
                ][0].update(
                    {
                        "sha256": finalizer.sha256(one_d_log),
                        "byte_count": one_d_log.stat().st_size,
                        "warning_token_count": 0,
                    }
                ),
            ),
        )
        with self.assertRaisesRegex(finalizer.Reject, "Warning:"):
            self.run_case("rejected-one-dimensional-warning")

    def test_rehashed_raw_auditor_warning_fails_closed(self) -> None:
        summary = json.loads(
            (self.one_d_output / "summary.json").read_text(
                encoding="ascii"
            )
        )
        output_record = next(
            item
            for item in summary["output_results"]
            if item["kind"] == "value"
        )
        wrapper = json.loads(
            (
                self.one_d_output / output_record["path"]
            ).read_text(encoding="ascii")
        )
        audit = wrapper["verifier_result"]["execution_receipts"][-1]
        receipt_path = Path(audit["receipt_path"])
        source = json.loads(receipt_path.read_text(encoding="utf-8"))
        source_record = next(
            item
            for item in source["execution_artifacts"]
            if item["role"] == "raw_mat_auditor_stdout"
        )
        raw_stdout = (
            receipt_path.parent / source_record["path"]
        ).resolve()
        raw_stdout.write_bytes(
            raw_stdout.read_bytes()
            + b"\nWarning: synthetic raw auditor warning\n"
        )
        digest = finalizer.sha256(raw_stdout)
        source_record.update(
            {
                "sha256": digest,
                "byte_count": raw_stdout.stat().st_size,
            }
        )
        receipt_path.write_text(
            json.dumps(source, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

        def mutate(result: dict) -> None:
            segment_audit = result["execution_receipts"][-1]
            segment_audit["receipt_sha256"] = finalizer.sha256(
                receipt_path
            )
            result_record = next(
                item
                for item in segment_audit["execution_artifacts"]
                if item["role"] == "raw_mat_auditor_stdout"
            )
            result_record.update(
                {
                    "sha256": digest,
                    "byte_count": raw_stdout.stat().st_size,
                }
            )
            segment_audit["raw_value_mat_audit"][
                "stdout_sha256"
            ] = digest

        self.rewrite_one_d_result(output_record["leaf_id"], mutate)
        with self.assertRaisesRegex(finalizer.Reject, "Warning:"):
            self.run_case("rejected-raw-auditor-warning")

    def test_empty_stderr_is_accepted_but_missing_stderr_is_rejected(
        self,
    ) -> None:
        result = self.run_case("accepted-empty-stderr")
        self.assertTrue(
            result["warning_log_audit"]["all_stderr_captures_exist"]
        )
        self.assertTrue(
            result["warning_log_audit"][
                "all_required_stdout_and_2d_logs_nonempty"
            ]
        )
        one_d_summary = json.loads(
            (self.one_d_output / "summary.json").read_text(
                encoding="ascii"
            )
        )
        wrapper_record = one_d_summary["output_results"][0]
        wrapper = json.loads(
            (
                self.one_d_output / wrapper_record["path"]
            ).read_text(encoding="ascii")
        )
        receipt_path = Path(
            wrapper["verifier_result"]["execution_receipts"][0][
                "receipt_path"
            ]
        )
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        stderr = (
            receipt_path.parent
            / receipt["execution_streams"][1]["path"]
        ).resolve()
        self.assertTrue(stderr.is_file())
        self.assertEqual(stderr.stat().st_size, 0)
        stderr.unlink()
        self.assert_rejected("rejected-missing-stderr")

    def test_rehashed_execution_artifact_mutations_fail_closed(
        self,
    ) -> None:
        original = {
            path: path.read_bytes()
            for path in self.batch_fixture.root.rglob("*")
            if path.is_file()
        }

        def wrong_role(source):
            source["execution_artifacts"][0]["role"] = "wrong"

        def wrong_order(source):
            source["execution_artifacts"][0:2] = reversed(
                source["execution_artifacts"][0:2]
            )

        def missing(source):
            source["execution_artifacts"].pop()

        def empty(source, receipt_path):
            artifact = source["execution_artifacts"][0]
            path = (receipt_path.parent / artifact["path"]).resolve()
            path.write_bytes(b"")
            artifact.update(
                {
                    "sha256": finalizer.sha256(path),
                    "byte_count": 0,
                }
            )

        for name, mutate in {
            "wrong-role": wrong_role,
            "wrong-order": wrong_order,
            "missing": missing,
            "empty": empty,
        }.items():
            with self.subTest(name=name):
                for path, payload in original.items():
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(payload)
                summary = json.loads(
                    (
                        self.one_d_output / "summary.json"
                    ).read_text(encoding="ascii")
                )
                output_record = summary["output_results"][0]
                wrapper = json.loads(
                    (
                        self.one_d_output
                        / output_record["path"]
                    ).read_text(encoding="ascii")
                )
                audit = wrapper["verifier_result"][
                    "execution_receipts"
                ][2]
                receipt_path = Path(audit["receipt_path"])
                source = json.loads(
                    receipt_path.read_text(encoding="utf-8")
                )
                if name == "empty":
                    mutate(source, receipt_path)
                else:
                    mutate(source)
                receipt_path.write_text(
                    json.dumps(
                        source, indent=2, sort_keys=True
                    )
                    + "\n",
                    encoding="utf-8",
                )
                source_artifacts = copy.deepcopy(
                    source["execution_artifacts"]
                )
                self.rewrite_one_d_result(
                    output_record["leaf_id"],
                    lambda result: result[
                        "execution_receipts"
                    ][2].update(
                        {
                            "receipt_sha256": finalizer.sha256(
                                receipt_path
                            ),
                            "execution_artifacts": source_artifacts,
                        }
                    ),
                )
                self.assert_rejected(
                    f"rejected-execution-artifact-{name}"
                )
        for path, payload in original.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)

    def test_rehashed_two_dimensional_warning_log_fails_closed(
        self,
    ) -> None:
        leaf_id = finalizer.ATLAS_ATTEMPT_LEAF_ID
        log_path = self.atlas_log_root / f"{leaf_id}.log"
        log_path.write_bytes(b"\x08Warning: synthetic two-dimensional\n")
        digest = finalizer.sha256(log_path)

        logs_path = self.atlas_output / "execution_logs.json"
        logs = json.loads(logs_path.read_text(encoding="utf-8"))
        next(item for item in logs["logs"] if item["leaf_id"] == leaf_id).update(
            {
                "sha256": digest,
                "byte_count": log_path.stat().st_size,
                "warning_token_count": 0,
                "warning_free": True,
            }
        )
        self.write_json(logs_path, logs)
        raw_inventory_path = (
            self.atlas_output / "raw_leaf_inventory.json"
        )
        raw_inventory = json.loads(
            raw_inventory_path.read_text(encoding="utf-8")
        )
        next(item for item in raw_inventory["leaves"] if item["leaf_id"] == leaf_id)["execution_log"].update(
            {
                "sha256": digest,
                "byte_count": log_path.stat().st_size,
                "warning_token_count": 0,
                "warning_free": True,
            }
        )
        self.write_json(raw_inventory_path, raw_inventory)

        record_path = (
            self.atlas_output
            / "records"
            / f"simplicity-{leaf_id}.json"
        )
        record = json.loads(record_path.read_text(encoding="utf-8"))
        record["raw_artifacts"]["execution_log"].update(
            {
                "sha256": digest,
                "byte_count": log_path.stat().st_size,
                "warning_token_count": 0,
                "warning_free": True,
            }
        )
        self.write_json(record_path, record)

        summary_path = self.atlas_output / "summary.json"
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        summary["execution_log_audit"]["sha256"] = finalizer.sha256(
            logs_path
        )
        summary["raw_leaf_inventory"]["sha256"] = finalizer.sha256(
            raw_inventory_path
        )
        next(item for item in summary["record_files"] if item["path"] == f"records/simplicity-{leaf_id}.json")["sha256"] = finalizer.sha256(
            record_path
        )
        self.write_json(summary_path, summary)
        self.rebuild_atlas_manifest()
        with self.assertRaisesRegex(finalizer.Reject, "Warning:"):
            self.run_case("rejected-two-dimensional-warning")

    def test_replay_mismatch_and_existing_output_fail_closed(self) -> None:
        def mismatching_one_d(_inventory: Path, output: Path) -> None:
            shutil.copytree(self.one_d_output, output)
            (output / "summary.json").write_bytes(b"{}\n")

        with self.assertRaises(finalizer.Reject):
            finalizer.finalize(
                self.atlas_root,
                self.atlas_output,
                self.one_d_output,
                self.root / "replay-mismatch",
                one_d_replayer=mismatching_one_d,
                atlas_replayer=self.copy_atlas,
            )
        self.assertFalse((self.root / "replay-mismatch").exists())

        existing = self.root / "existing"
        existing.mkdir()
        with self.assertRaises(finalizer.Reject):
            finalizer.finalize(
                self.atlas_root,
                self.atlas_output,
                self.one_d_output,
                existing,
                one_d_replayer=self.copy_one_d,
                atlas_replayer=self.copy_atlas,
            )


if __name__ == "__main__":
    unittest.main()

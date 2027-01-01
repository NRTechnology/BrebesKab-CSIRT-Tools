#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Checklist 20-001 Evidence Validation CLI.

Validator read-only untuk memverifikasi integritas berkas bukti, encoding
UTF-8 tanpa BOM, validitas YAML/JSON, kesesuaian project_id, guardrail
metodologi, checksum SHA-256, serta deteksi pola rahasia/kredensial mentah
pada proyek aktif (dengan toleransi fase 16-19 yang di-skip).
Artifacts disimpan di `<project_root>/20-evidence-validation/validate`.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any, Dict, List

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

try:
    from evidencevalidation.core import (
        PHASE_NAME,
        ValidationCoreError,
        active_project,
        artifact_path,
        evidence_path,
        inspect_file_record,
        list_evidence_files,
        resolve_session_path,
        skipped_empty_phases,
    )
    from evidencevalidation.store import (
        build_artifact_payload,
        build_evidence_payload,
        load_module_artifact,
        remove_module_outputs,
        save_module_outputs,
        summarize_records,
        verify_module_outputs,
    )
except ImportError:
    from core import (  # type: ignore[no-redef]
        PHASE_NAME,
        ValidationCoreError,
        active_project,
        artifact_path,
        evidence_path,
        inspect_file_record,
        list_evidence_files,
        resolve_session_path,
        skipped_empty_phases,
    )
    from store import (  # type: ignore[no-redef]
        build_artifact_payload,
        build_evidence_payload,
        load_module_artifact,
        remove_module_outputs,
        save_module_outputs,
        summarize_records,
        verify_module_outputs,
    )

SCRIPT_NAME = "validate.py"
SCRIPT_VERSION = "1.0.0"
CHECKLIST_ID = "20-001"
MODULE_SLUG = "validate"


def cmd_version(_: argparse.Namespace) -> int:
    print(
        f"BrebesKab-CSIRT-Tools {SCRIPT_NAME}\n"
        f"Version   : {SCRIPT_VERSION}\n"
        f"Checklist : {CHECKLIST_ID}\n"
        f"Phase     : {PHASE_NAME}"
    )
    return 0


def cmd_init(args: argparse.Namespace) -> int:
    _, root, pid = active_project()
    spath = resolve_session_path(root)
    skipped_phases = skipped_empty_phases(root)

    summary = {
        "targets_checked": 0,
        "completed": 0,
        "passed": 0,
        "failed": 0,
        "skipped": len(skipped_phases),
        "request_errors": 0,
        "requires_review": 0,
        "secret_leak_files": 0,
        "encoding_issues": 0,
        "findings": 0,
        "automatic_findings": 0,
        "executed_payloads": 0,
        "automatic_execution": 0,
        "human_interaction_not_completed": 0,
    }

    artifact = build_artifact_payload(
        project_id=pid,
        project_root=root,
        checklist_id=CHECKLIST_ID,
        script_name=SCRIPT_NAME,
        script_version=SCRIPT_VERSION,
        status="initialized",
        records=[],
        summary=summary,
        extra={
            "session_id": args.session_id or "",
            "skipped_empty_phases": skipped_phases,
        },
        session_path_used=spath,
    )
    ap, _ = save_module_outputs(project_root=root, slug=MODULE_SLUG, artifact=artifact)
    print(f"[PASS] 20-001 init selesai: {ap}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    _, root, pid = active_project()
    spath = resolve_session_path(root)

    files = list_evidence_files(root)
    if args.limit is not None and args.limit > 0:
        files = files[: args.limit]

    records: List[Dict[str, Any]] = [inspect_file_record(path, root, pid) for path in files]
    skipped_phases = skipped_empty_phases(root)
    summary = summarize_records(records)
    summary["skipped"] = len(skipped_phases)

    status = "completed" if summary["failed"] == 0 else "failed"
    extra = {
        "method": "read-only-validation",
        "skipped_empty_phases": skipped_phases,
        "failed_paths": [r["path"] for r in records if r.get("status") == "fail"],
    }

    artifact = build_artifact_payload(
        project_id=pid,
        project_root=root,
        checklist_id=CHECKLIST_ID,
        script_name=SCRIPT_NAME,
        script_version=SCRIPT_VERSION,
        status=status,
        records=records,
        summary=summary,
        extra=extra,
        session_path_used=spath,
    )
    evidence = build_evidence_payload(
        project_id=pid,
        checklist_id=CHECKLIST_ID,
        method="read-only-validation",
        records=records,
        summary=summary,
        extra=extra,
    )
    ap, ep = save_module_outputs(project_root=root, slug=MODULE_SLUG, artifact=artifact, evidence=evidence)
    print(
        f"[PASS] 20-001 selesai (checked={summary['targets_checked']}, "
        f"pass={summary['passed']}, fail={summary['failed']}, review={summary['requires_review']}) "
        f"-> {ap} | {ep}"
    )
    return 0 if summary["failed"] == 0 else 1


def cmd_show(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    try:
        ap, data = load_module_artifact(root, MODULE_SLUG)
    except FileNotFoundError:
        print("[INFO] Artifact 20-001 belum ada.")
        return 0

    res = data.get("results") or {}
    print(
        f"Checklist : {CHECKLIST_ID}\n"
        f"Status    : {res.get('status', '-')}\n"
        f"Checked   : {res.get('targets_checked', 0)}\n"
        f"Passed    : {res.get('passed', 0)}\n"
        f"Failed    : {res.get('failed', 0)}\n"
        f"Review    : {res.get('requires_review', 0)}\n"
        f"Artifact  : {ap}"
    )
    return 0


def cmd_verify(_: argparse.Namespace) -> int:
    _, root, pid = active_project()
    ap = artifact_path(root, MODULE_SLUG)
    ep = evidence_path(root, MODULE_SLUG)
    require_ev = False

    if ap.exists():
        try:
            _, data = load_module_artifact(root, MODULE_SLUG)
            status = str((data.get("results") or {}).get("status") or "")
            require_ev = status in {"completed", "failed"}
        except Exception:
            require_ev = True

    ok, errors = verify_module_outputs(
        project_root=root,
        project_id=pid,
        checklist_id=CHECKLIST_ID,
        slug=MODULE_SLUG,
        require_evidence=require_ev,
    )
    if require_ev and not ep.exists():
        errors.append(f"Evidence JSON wajib ada: {ep}")
        ok = False

    if not ok:
        for err in errors:
            print(f"[FAIL] {err}")
        return 1
    print(f"[PASS] 20-001 verify OK -> {ap}")
    return 0


def cmd_remove(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    removed, mdir = remove_module_outputs(root, MODULE_SLUG)
    print(f"[PASS] Dihapus: {mdir}" if removed else "[INFO] Direktori 20-001 belum ada.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="BrebesKab-CSIRT-Tools 20-001 Evidence Validation")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("version").set_defaults(func=cmd_version)

    p_init = sub.add_parser("init")
    p_init.add_argument("--session-id", default=None)
    p_init.set_defaults(func=cmd_init)

    p_run = sub.add_parser("run")
    p_run.add_argument("--limit", type=int, default=0)
    p_run.set_defaults(func=cmd_run)

    sub.add_parser("show").set_defaults(func=cmd_show)
    sub.add_parser("status").set_defaults(func=cmd_show)
    sub.add_parser("verify").set_defaults(func=cmd_verify)
    sub.add_parser("remove").set_defaults(func=cmd_remove)
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        return 130
    except (ValidationCoreError, FileNotFoundError, ValueError) as exc:
        print(f"[FAIL] {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
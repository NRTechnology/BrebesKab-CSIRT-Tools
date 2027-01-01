#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Checklist 21-001 Finding Review CLI.

CLI read-only/terkontrol untuk mengumpulkan kandidat review dari artefak
fase sebelumnya (dengan toleransi fase 16-19 yang di-skip), melakukan
triase manual (`set-status`) tanpa menaikkan sinyal otomatis menjadi
finding terkonfirmasi secara sepihak, serta menyimpan `review.yaml` dan
`evidence/review-evidence.json` di `<project_root>/21-finding-review/review`.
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
    from findingreview.core import (
        ALLOWED_PRIORITIES,
        ALLOWED_REVIEW_STATUSES,
        DEFAULT_MAX_ITEMS,
        PHASE_NAME,
        ReviewCoreError,
        active_project,
        artifact_path,
        collect_review_candidates,
        evidence_path,
        resolve_session_path,
        skipped_empty_phases,
    )
    from findingreview.store import (
        build_artifact_payload,
        build_evidence_payload,
        load_module_artifact,
        normalize_review_item,
        remove_module_outputs,
        save_module_outputs,
        summarize_records,
        verify_module_outputs,
    )
except ImportError:
    from core import (  # type: ignore[no-redef]
        ALLOWED_PRIORITIES,
        ALLOWED_REVIEW_STATUSES,
        DEFAULT_MAX_ITEMS,
        PHASE_NAME,
        ReviewCoreError,
        active_project,
        artifact_path,
        collect_review_candidates,
        evidence_path,
        resolve_session_path,
        skipped_empty_phases,
    )
    from store import (  # type: ignore[no-redef]
        build_artifact_payload,
        build_evidence_payload,
        load_module_artifact,
        normalize_review_item,
        remove_module_outputs,
        save_module_outputs,
        summarize_records,
        verify_module_outputs,
    )

SCRIPT_NAME = "review.py"
SCRIPT_VERSION = "1.0.0"
CHECKLIST_ID = "21-001"
MODULE_SLUG = "review"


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
        "pending_review": 0,
        "requires_validation": 0,
        "confirmed_findings": 0,
        "false_positives": 0,
        "informational": 0,
        "skipped": len(skipped_phases),
        "request_errors": 0,
        "requires_review": 0,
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
    print(f"[PASS] 21-001 init selesai: {ap}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    _, root, pid = active_project()
    spath = resolve_session_path(root)

    limit = args.limit if args.limit and args.limit > 0 else DEFAULT_MAX_ITEMS
    candidates = collect_review_candidates(root, limit=limit)

    existing_by_key: Dict[tuple[str, int], Dict[str, Any]] = {}
    if args.preserve_existing:
        try:
            _, old_data = load_module_artifact(root, MODULE_SLUG)
            for old_rec in old_data.get("records") or []:
                if isinstance(old_rec, dict):
                    key = (str(old_rec.get("source_file") or ""), int(old_rec.get("record_index") or -1))
                    existing_by_key[key] = old_rec
        except FileNotFoundError:
            pass

    merged: List[Dict[str, Any]] = []
    for idx, item in enumerate(candidates, start=1):
        key = (str(item.get("source_file") or ""), int(item.get("record_index") or -1))
        prev = existing_by_key.get(key)
        if prev and str(prev.get("review_status") or "pending_review") != "pending_review":
            merged_item = dict(item)
            merged_item["review_status"] = prev.get("review_status")
            merged_item["priority"] = prev.get("priority")
            merged_item["confirmed_finding"] = prev.get("confirmed_finding")
            merged_item["requires_manual_validation"] = prev.get("requires_manual_validation")
            merged_item["reviewer_notes"] = prev.get("reviewer_notes", "")
            merged_item["id"] = f"REV-{idx:04d}"
            merged.append(normalize_review_item(merged_item))
        else:
            item["id"] = f"REV-{idx:04d}"
            merged.append(normalize_review_item(item))

    skipped_phases = skipped_empty_phases(root)
    summary = summarize_records(merged)
    summary["skipped"] = len(skipped_phases)

    extra = {
        "method": "read-only-triage",
        "skipped_empty_phases": skipped_phases,
        "reviewer": args.reviewer or "",
    }

    artifact = build_artifact_payload(
        project_id=pid,
        project_root=root,
        checklist_id=CHECKLIST_ID,
        script_name=SCRIPT_NAME,
        script_version=SCRIPT_VERSION,
        status="completed",
        records=merged,
        summary=summary,
        extra=extra,
        session_path_used=spath,
    )
    evidence = build_evidence_payload(
        project_id=pid,
        checklist_id=CHECKLIST_ID,
        method="read-only-triage",
        records=merged,
        summary=summary,
        extra=extra,
    )
    ap, ep = save_module_outputs(project_root=root, slug=MODULE_SLUG, artifact=artifact, evidence=evidence)
    print(
        f"[PASS] 21-001 selesai (candidates={summary['targets_checked']}, "
        f"pending={summary['pending_review']}, confirmed={summary['confirmed_findings']}) "
        f"-> {ap} | {ep}"
    )
    return 0


def cmd_set_status(args: argparse.Namespace) -> int:
    _, root, pid = active_project()
    ap, data = load_module_artifact(root, MODULE_SLUG)
    records = [dict(r) for r in (data.get("records") or []) if isinstance(r, dict)]
    if not records:
        raise ValueError("Tidak ada record review untuk diperbarui.")

    target_id = str(args.id).strip().upper()
    matched = False
    for rec in records:
        if str(rec.get("id") or "").strip().upper() == target_id:
            rec["review_status"] = args.status
            rec["priority"] = args.priority
            rec["confirmed_finding"] = args.status == "confirmed"
            if args.requires_validation is not None:
                rec["requires_manual_validation"] = args.requires_validation.lower() == "true"
            else:
                rec["requires_manual_validation"] = args.status in {"pending_review", "requires_validation"}
            if args.notes is not None:
                rec["reviewer_notes"] = args.notes
            matched = True
            break

    if not matched:
        raise ValueError(f"Item review tidak ditemukan: {args.id}")

    normalized = [normalize_review_item(r) for r in records]
    skipped_phases = skipped_empty_phases(root)
    summary = summarize_records(normalized)
    summary["skipped"] = len(skipped_phases)

    created_at = str(data.get("created_at") or "") or None
    extra = {
        "method": "manual-triage",
        "skipped_empty_phases": skipped_phases,
        "last_reviewer": args.reviewer or data.get("last_reviewer") or "",
    }

    artifact = build_artifact_payload(
        project_id=pid,
        project_root=root,
        checklist_id=CHECKLIST_ID,
        script_name=SCRIPT_NAME,
        script_version=SCRIPT_VERSION,
        status="completed",
        records=normalized,
        summary=summary,
        extra=extra,
        created_at=created_at,
    )
    evidence = build_evidence_payload(
        project_id=pid,
        checklist_id=CHECKLIST_ID,
        method="manual-triage",
        records=normalized,
        summary=summary,
        extra=extra,
    )
    ap, ep = save_module_outputs(project_root=root, slug=MODULE_SLUG, artifact=artifact, evidence=evidence)
    print(f"[PASS] Status {target_id} diperbarui -> {args.status} ({args.priority}) | {ap} | {ep}")
    return 0


def cmd_show(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    try:
        ap, data = load_module_artifact(root, MODULE_SLUG)
    except FileNotFoundError:
        print("[INFO] Artifact 21-001 belum ada.")
        return 0

    res = data.get("results") or {}
    print(
        f"Checklist : {CHECKLIST_ID}\n"
        f"Status    : {res.get('status', '-')}\n"
        f"Total     : {res.get('targets_checked', 0)}\n"
        f"Pending   : {res.get('pending_review', 0)}\n"
        f"Validation: {res.get('requires_validation', 0)}\n"
        f"Confirmed : {res.get('confirmed_findings', 0)}\n"
        f"FalsePos  : {res.get('false_positives', 0)}\n"
        f"Info      : {res.get('informational', 0)}\n"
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
            require_ev = status == "completed"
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
    print(f"[PASS] 21-001 verify OK -> {ap}")
    return 0


def cmd_remove(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    removed, mdir = remove_module_outputs(root, MODULE_SLUG)
    print(f"[PASS] Dihapus: {mdir}" if removed else "[INFO] Direktori 21-001 belum ada.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="BrebesKab-CSIRT-Tools 21-001 Finding Review")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("version").set_defaults(func=cmd_version)

    p_init = sub.add_parser("init")
    p_init.add_argument("--session-id", default=None)
    p_init.set_defaults(func=cmd_init)

    p_run = sub.add_parser("run")
    p_run.add_argument("--limit", type=int, default=DEFAULT_MAX_ITEMS)
    p_run.add_argument("--reviewer", default=None)
    p_run.add_argument("--preserve-existing", action="store_true")
    p_run.set_defaults(func=cmd_run)

    p_set = sub.add_parser("set-status")
    p_set.add_argument("--id", required=True, help="ID kandidat review, misal REV-0001")
    p_set.add_argument("--status", required=True, choices=ALLOWED_REVIEW_STATUSES)
    p_set.add_argument("--priority", default="Informational", choices=ALLOWED_PRIORITIES)
    p_set.add_argument("--requires-validation", default=None, choices=("true", "false"))
    p_set.add_argument("--notes", default=None)
    p_set.add_argument("--reviewer", default=None)
    p_set.set_defaults(func=cmd_set_status)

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
    except (ReviewCoreError, FileNotFoundError, ValueError) as exc:
        print(f"[FAIL] {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
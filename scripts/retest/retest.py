#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Checklist 22-001 Retest CLI.

CLI terkontrol untuk mengumpulkan kandidat retest dari Fase 21
(`21-finding-review/review/review.yaml`), mencatat hasil verifikasi ulang
remediasi (`set-status`) tanpa mengubah artefak fase sebelumnya, serta
menyimpan `retest.yaml` dan `evidence/retest-evidence.json` di
`<project_root>/22-retest/retest`.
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
    from retest.core import (
        ALLOWED_PRIORITIES,
        ALLOWED_RETEST_STATUSES,
        DEFAULT_MAX_ITEMS,
        PHASE_NAME,
        RetestCoreError,
        active_project,
        artifact_path,
        collect_retest_candidates,
        evidence_path,
        resolve_review_artifact_path,
        resolve_session_path,
        skipped_empty_phases,
        utc_now,
    )
    from retest.store import (
        build_artifact_payload,
        build_evidence_payload,
        load_module_artifact,
        normalize_retest_item,
        remove_module_outputs,
        save_module_outputs,
        summarize_records,
        verify_module_outputs,
    )
except ImportError:
    from core import (  # type: ignore[no-redef]
        ALLOWED_PRIORITIES,
        ALLOWED_RETEST_STATUSES,
        DEFAULT_MAX_ITEMS,
        PHASE_NAME,
        RetestCoreError,
        active_project,
        artifact_path,
        collect_retest_candidates,
        evidence_path,
        resolve_review_artifact_path,
        resolve_session_path,
        skipped_empty_phases,
        utc_now,
    )
    from store import (  # type: ignore[no-redef]
        build_artifact_payload,
        build_evidence_payload,
        load_module_artifact,
        normalize_retest_item,
        remove_module_outputs,
        save_module_outputs,
        summarize_records,
        verify_module_outputs,
    )

SCRIPT_NAME = "retest.py"
SCRIPT_VERSION = "1.0.0"
CHECKLIST_ID = "22-001"
MODULE_SLUG = "retest"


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
    rpath = resolve_review_artifact_path(root)
    skipped_phases = skipped_empty_phases(root)

    summary = {
        "targets_checked": 0,
        "completed": 0,
        "pending_retest": 0,
        "still_open": 0,
        "remediated": 0,
        "partially_remediated": 0,
        "accepted_risk": 0,
        "cannot_verify": 0,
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
        review_path_used=rpath,
    )
    ap, _ = save_module_outputs(project_root=root, slug=MODULE_SLUG, artifact=artifact)
    print(f"[PASS] 22-001 init selesai: {ap}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    _, root, pid = active_project()
    spath = resolve_session_path(root)
    rpath = resolve_review_artifact_path(root)

    limit = args.limit if args.limit and args.limit > 0 else DEFAULT_MAX_ITEMS
    include_validation = not args.confirmed_only
    candidates = collect_retest_candidates(root, include_validation=include_validation, limit=limit)

    existing_by_ref: Dict[tuple[str, str], Dict[str, Any]] = {}
    if args.preserve_existing:
        try:
            _, old_data = load_module_artifact(root, MODULE_SLUG)
            for old_rec in old_data.get("records") or []:
                if isinstance(old_rec, dict):
                    key = (
                        str(old_rec.get("review_id") or ""),
                        str(old_rec.get("source_file") or ""),
                    )
                    existing_by_ref[key] = old_rec
        except FileNotFoundError:
            pass

    merged: List[Dict[str, Any]] = []
    for idx, item in enumerate(candidates, start=1):
        key = (
            str(item.get("review_id") or ""),
            str(item.get("source_file") or ""),
        )
        prev = existing_by_ref.get(key)
        merged_item = dict(item)
        if prev and str(prev.get("retest_status") or "pending_retest") != "pending_retest":
            for field in ("retest_status", "verified_by", "retest_date", "evidence_ref", "retest_notes", "requires_review"):
                if field in prev:
                    merged_item[field] = prev[field]
        merged_item["id"] = f"RT-{idx:04d}"
        merged.append(normalize_retest_item(merged_item))

    skipped_phases = skipped_empty_phases(root)
    summary = summarize_records(merged)
    summary["skipped"] = len(skipped_phases)

    extra = {
        "method": "read-only-retest-queue",
        "include_validation": include_validation,
        "skipped_empty_phases": skipped_phases,
        "verifier": args.verifier or "",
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
        review_path_used=rpath,
    )
    evidence = build_evidence_payload(
        project_id=pid,
        checklist_id=CHECKLIST_ID,
        method="read-only-retest-queue",
        records=merged,
        summary=summary,
        extra=extra,
    )
    ap, ep = save_module_outputs(project_root=root, slug=MODULE_SLUG, artifact=artifact, evidence=evidence)
    print(
        f"[PASS] 22-001 selesai (candidates={summary['targets_checked']}, "
        f"pending={summary['pending_retest']}, remediated={summary['remediated']}, "
        f"still_open={summary['still_open']}) -> {ap} | {ep}"
    )
    return 0


def cmd_set_status(args: argparse.Namespace) -> int:
    _, root, pid = active_project()
    ap, data = load_module_artifact(root, MODULE_SLUG)
    records = [dict(r) for r in (data.get("records") or []) if isinstance(r, dict)]
    if not records:
        raise ValueError("Tidak ada record retest untuk diperbarui.")

    target_id = str(args.id).strip().upper()
    matched = False
    for rec in records:
        if str(rec.get("id") or "").strip().upper() == target_id:
            rec["retest_status"] = args.status
            if args.priority is not None:
                rec["priority"] = args.priority
            if args.verified_by is not None:
                rec["verified_by"] = args.verified_by
            rec["retest_date"] = args.retest_date or utc_now()
            if args.evidence_ref is not None:
                rec["evidence_ref"] = args.evidence_ref
            if args.notes is not None:
                rec["retest_notes"] = args.notes
            if args.requires_review is not None:
                rec["requires_review"] = args.requires_review.lower() == "true"
            else:
                rec["requires_review"] = args.status in {
                    "pending_retest",
                    "still_open",
                    "partially_remediated",
                    "cannot_verify",
                }
            matched = True
            break

    if not matched:
        raise ValueError(f"Item retest tidak ditemukan: {args.id}")

    normalized = [normalize_retest_item(r) for r in records]
    skipped_phases = skipped_empty_phases(root)
    summary = summarize_records(normalized)
    summary["skipped"] = len(skipped_phases)

    created_at = str(data.get("created_at") or "") or None
    extra = {
        "method": "manual-retest",
        "skipped_empty_phases": skipped_phases,
        "last_verifier": args.verified_by or data.get("last_verifier") or "",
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
        method="manual-retest",
        records=normalized,
        summary=summary,
        extra=extra,
    )
    ap, ep = save_module_outputs(project_root=root, slug=MODULE_SLUG, artifact=artifact, evidence=evidence)
    print(f"[PASS] Status {target_id} diperbarui -> {args.status} | {ap} | {ep}")
    return 0


def cmd_show(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    try:
        ap, data = load_module_artifact(root, MODULE_SLUG)
    except FileNotFoundError:
        print("[INFO] Artifact 22-001 belum ada.")
        return 0

    res = data.get("results") or {}
    print(
        f"Checklist   : {CHECKLIST_ID}\n"
        f"Status      : {res.get('status', '-')}\n"
        f"Total       : {res.get('targets_checked', 0)}\n"
        f"Pending     : {res.get('pending_retest', 0)}\n"
        f"Remediated  : {res.get('remediated', 0)}\n"
        f"Partial     : {res.get('partially_remediated', 0)}\n"
        f"Still Open  : {res.get('still_open', 0)}\n"
        f"AcceptedRisk: {res.get('accepted_risk', 0)}\n"
        f"CannotVerify: {res.get('cannot_verify', 0)}\n"
        f"Artifact    : {ap}"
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
    print(f"[PASS] 22-001 verify OK -> {ap}")
    return 0


def cmd_remove(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    removed, mdir = remove_module_outputs(root, MODULE_SLUG)
    print(f"[PASS] Dihapus: {mdir}" if removed else "[INFO] Direktori 22-001 belum ada.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="BrebesKab-CSIRT-Tools 22-001 Retest")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("version").set_defaults(func=cmd_version)

    p_init = sub.add_parser("init")
    p_init.add_argument("--session-id", default=None)
    p_init.set_defaults(func=cmd_init)

    p_run = sub.add_parser("run")
    p_run.add_argument("--limit", type=int, default=DEFAULT_MAX_ITEMS)
    p_run.add_argument("--verifier", default=None)
    p_run.add_argument("--confirmed-only", action="store_true")
    p_run.add_argument("--preserve-existing", action="store_true")
    p_run.set_defaults(func=cmd_run)

    p_set = sub.add_parser("set-status")
    p_set.add_argument("--id", required=True, help="ID kandidat retest, misal RT-0001")
    p_set.add_argument("--status", required=True, choices=ALLOWED_RETEST_STATUSES)
    p_set.add_argument("--priority", default=None, choices=ALLOWED_PRIORITIES)
    p_set.add_argument("--verified-by", default=None)
    p_set.add_argument("--retest-date", default=None)
    p_set.add_argument("--evidence-ref", default=None)
    p_set.add_argument("--notes", default=None)
    p_set.add_argument("--requires-review", default=None, choices=("true", "false"))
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
    except (RetestCoreError, FileNotFoundError, ValueError) as exc:
        print(f"[FAIL] {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
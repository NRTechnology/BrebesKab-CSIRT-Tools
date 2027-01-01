#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Checklist 15-008 Sensitive Data Security Summary.

Read-only aggregator for 15-001 through 15-007 artifacts and evidence under
`<project_root>/15-sensitive-data`. Computes aggregate metrics, flags
incomplete or review-required checks, and writes `summary.yaml` plus
`evidence/summary-evidence.json` using `sensitivedata.core` and
`sensitivedata.store`.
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
    from sensitivedata.core import (
        CHECKLIST_SPECS,
        CoreError,
        active_project,
        artifact_path,
        evidence_path,
        resolve_session_path,
        resolve_target_url,
    )
    from sensitivedata.store import (
        build_artifact_payload,
        build_evidence_payload,
        load_module_artifact,
        remove_module_outputs,
        save_module_outputs,
        verify_module_outputs,
    )
except ImportError:
    from core import (  # type: ignore[no-redef]
        CHECKLIST_SPECS,
        CoreError,
        active_project,
        artifact_path,
        evidence_path,
        resolve_session_path,
        resolve_target_url,
    )
    from store import (  # type: ignore[no-redef]
        build_artifact_payload,
        build_evidence_payload,
        load_module_artifact,
        remove_module_outputs,
        save_module_outputs,
        verify_module_outputs,
    )

SCRIPT_NAME = "summary.py"
SCRIPT_VERSION = "1.0.0"
CHECKLIST_ID = "15-008"
MODULE_SLUG = "summary"

MEMBER_CHECKLISTS: List[str] = [
    "15-001",
    "15-002",
    "15-003",
    "15-004",
    "15-005",
    "15-006",
    "15-007",
]


def _collect_member_rows(project_root: Path, project_id: str) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for chk_id in MEMBER_CHECKLISTS:
        slug, title = CHECKLIST_SPECS[chk_id]
        ap = artifact_path(project_root, slug)
        ep = evidence_path(project_root, slug)
        ok, errs = verify_module_outputs(
            project_root=project_root,
            project_id=project_id,
            checklist_id=chk_id,
            slug=slug,
            require_evidence=False,
        )

        if not ap.exists():
            rows.append(
                {
                    "checklist_id": chk_id,
                    "module": slug,
                    "name": title,
                    "status": "missing",
                    "verified": False,
                    "evidence_exists": ep.exists(),
                    "targets_checked": 0,
                    "completed": 0,
                    "skipped": 0,
                    "request_errors": 0,
                    "requires_review": 0,
                    "errors": errs,
                }
            )
            continue

        _, data = load_module_artifact(project_root, slug)
        res = data.get("results") if isinstance(data.get("results"), dict) else {}
        status = str(res.get("status") or (data.get("checklist") or {}).get("status") or "unknown")
        ev_ok = ep.exists() if status == "completed" else True
        verified = bool(ok and ev_ok)
        row_errs = list(errs)
        if status == "completed" and not ep.exists():
            row_errs.append(f"Evidence JSON wajib ada: {ep}")

        rows.append(
            {
                "checklist_id": chk_id,
                "module": slug,
                "name": title,
                "status": status,
                "verified": verified,
                "evidence_exists": ep.exists(),
                "targets_checked": int(res.get("targets_checked") or 0),
                "completed": int(res.get("completed") or 0),
                "skipped": int(res.get("skipped") or 0),
                "request_errors": int(res.get("request_errors") or 0),
                "requires_review": int(res.get("requires_review") or 0),
                "errors": row_errs,
            }
        )
    return rows


def _aggregate_metrics(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    completed_modules = sum(1 for r in rows if r.get("status") == "completed")
    initialized_modules = sum(1 for r in rows if r.get("status") == "initialized")
    missing_modules = sum(1 for r in rows if r.get("status") == "missing")
    verified_modules = sum(1 for r in rows if r.get("verified") is True)
    incomplete_modules = [
        r["checklist_id"] for r in rows if r.get("status") != "completed" or not r.get("verified")
    ]

    return {
        "modules_total": len(rows),
        "modules_completed": completed_modules,
        "modules_initialized": initialized_modules,
        "modules_missing": missing_modules,
        "modules_verified": verified_modules,
        "incomplete_checklists": incomplete_modules,
        "targets_checked": sum(int(r.get("targets_checked") or 0) for r in rows),
        "completed": sum(int(r.get("completed") or 0) for r in rows),
        "skipped": sum(int(r.get("skipped") or 0) for r in rows),
        "request_errors": sum(int(r.get("request_errors") or 0) for r in rows),
        "requires_review": sum(int(r.get("requires_review") or 0) for r in rows),
        "findings": 0,
        "automatic_findings": 0,
        "executed_payloads": 0,
        "automatic_execution": 0,
        "human_interaction_not_completed": 0,
    }


def cmd_version(_: argparse.Namespace) -> int:
    print(f"BrebesKab-CSIRT-Tools {SCRIPT_NAME}\nVersion   : {SCRIPT_VERSION}\nChecklist : {CHECKLIST_ID}")
    return 0


def cmd_generate(args: argparse.Namespace) -> int:
    _, root, pid = active_project()
    target = resolve_target_url(root, args.target)
    spath = resolve_session_path(root)
    rows = _collect_member_rows(root, pid)
    agg = _aggregate_metrics(rows)

    status = "completed" if not agg["incomplete_checklists"] else "partial"
    artifact = build_artifact_payload(
        project_id=pid,
        project_root=root,
        checklist_id=CHECKLIST_ID,
        script_name=SCRIPT_NAME,
        script_version=SCRIPT_VERSION,
        target_url=target,
        status=status,
        records=rows,
        summary=agg,
        extra={
            "method": "read-only-aggregation",
            "modules": rows,
            "incomplete_checklists": agg["incomplete_checklists"],
        },
        browser_simulator=False,
        session_path_used=spath,
    )
    evidence = build_evidence_payload(
        project_id=pid,
        checklist_id=CHECKLIST_ID,
        target_url=target,
        method="read-only-aggregation",
        records=rows,
        summary=agg,
        extra={"incomplete_checklists": agg["incomplete_checklists"]},
    )
    ap, ep = save_module_outputs(project_root=root, slug=MODULE_SLUG, artifact=artifact, evidence=evidence)
    print(f"[PASS] 15-008 summary ({status}) -> {ap} | {ep}")
    if agg["incomplete_checklists"]:
        print(f"[WARN] Belum lengkap/terverifikasi: {', '.join(agg['incomplete_checklists'])}")
    return 0


def cmd_show(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    try:
        ap, data = load_module_artifact(root, MODULE_SLUG)
    except FileNotFoundError:
        print("[INFO] Artifact 15-008 belum ada.")
        return 0
    res = data.get("results") or {}
    print(
        f"Checklist : {CHECKLIST_ID}\n"
        f"Status    : {res.get('status', '-')}\n"
        f"Modules   : {res.get('modules_completed', 0)}/{res.get('modules_total', 7)} completed\n"
        f"Review    : {res.get('requires_review', 0)}\n"
        f"Artifact  : {ap}"
    )
    return 0


def cmd_verify(_: argparse.Namespace) -> int:
    _, root, pid = active_project()
    ok, errors = verify_module_outputs(
        project_root=root,
        project_id=pid,
        checklist_id=CHECKLIST_ID,
        slug=MODULE_SLUG,
        require_evidence=True,
    )
    if not ok:
        for e in errors:
            print(f"[FAIL] {e}")
        return 1
    print(f"[PASS] 15-008 verify OK -> {artifact_path(root, MODULE_SLUG)}")
    return 0


def cmd_remove(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    removed, mdir = remove_module_outputs(root, MODULE_SLUG)
    print(f"[PASS] Dihapus: {mdir}" if removed else "[INFO] Direktori 15-008 belum ada.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="BrebesKab-CSIRT-Tools 15-008 Sensitive Data Summary")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("version").set_defaults(func=cmd_version)

    p_gen = sub.add_parser("generate")
    p_gen.add_argument("--target", default=None)
    p_gen.set_defaults(func=cmd_generate)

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
    except (CoreError, FileNotFoundError, ValueError) as exc:
        print(f"[FAIL] {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
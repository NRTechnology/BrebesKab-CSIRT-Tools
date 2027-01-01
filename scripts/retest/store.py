#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Fase 22 Retest store helpers.

Menyimpan, menormalisasi, merangkum, memuat, memverifikasi, dan menghapus
artefak YAML serta evidence JSON untuk checklist 22-001 di bawah
`<project_root>/22-retest`.
"""
from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

try:
    from retest.core import (
        ALLOWED_PRIORITIES,
        ALLOWED_RETEST_STATUSES,
        CHECKLIST_SPECS,
        PHASE_NAME,
        SCHEMA_VERSION,
        artifact_path,
        base_methodology,
        evidence_path,
        is_utf8_no_bom,
        load_json,
        load_yaml,
        module_dir,
        resolve_review_artifact_path,
        resolve_session_path,
        save_json,
        save_yaml,
        sha256_text,
        utc_now,
    )
except ImportError:
    from core import (  # type: ignore[no-redef]
        ALLOWED_PRIORITIES,
        ALLOWED_RETEST_STATUSES,
        CHECKLIST_SPECS,
        PHASE_NAME,
        SCHEMA_VERSION,
        artifact_path,
        base_methodology,
        evidence_path,
        is_utf8_no_bom,
        load_json,
        load_yaml,
        module_dir,
        resolve_review_artifact_path,
        resolve_session_path,
        save_json,
        save_yaml,
        sha256_text,
        utc_now,
    )

STORE_SCRIPT_NAME = "store.py"
STORE_VERSION = "1.0.0"


def summarize_records(records: Iterable[Dict[str, Any]]) -> Dict[str, int]:
    """Hitung metrik standar untuk artefak dan evidence Fase 22."""
    items = [x for x in records if isinstance(x, dict)]
    pending = sum(1 for x in items if str(x.get("retest_status") or "pending_retest") == "pending_retest")
    still_open = sum(1 for x in items if str(x.get("retest_status") or "") == "still_open")
    remediated = sum(1 for x in items if str(x.get("retest_status") or "") == "remediated")
    partial = sum(1 for x in items if str(x.get("retest_status") or "") == "partially_remediated")
    accepted_risk = sum(1 for x in items if str(x.get("retest_status") or "") == "accepted_risk")
    cannot_verify = sum(1 for x in items if str(x.get("retest_status") or "") == "cannot_verify")
    requires_review = sum(1 for x in items if x.get("requires_review") is not False)

    return {
        "targets_checked": len(items),
        "completed": len(items),
        "pending_retest": pending,
        "still_open": still_open,
        "remediated": remediated,
        "partially_remediated": partial,
        "accepted_risk": accepted_risk,
        "cannot_verify": cannot_verify,
        "skipped": 0,
        "request_errors": 0,
        "requires_review": requires_review,
        "findings": still_open + partial,
        "automatic_findings": 0,
        "executed_payloads": 0,
        "automatic_execution": 0,
        "human_interaction_not_completed": 0,
    }


def normalize_retest_item(item: Dict[str, Any]) -> Dict[str, Any]:
    """Pastikan field retest mengikuti kontrak nilai yang diizinkan."""
    out = dict(item)
    status = str(out.get("retest_status") or "pending_retest").strip().lower()
    if status not in ALLOWED_RETEST_STATUSES:
        status = "pending_retest"
    out["retest_status"] = status

    priority = str(out.get("priority") or "Informational").strip().title()
    if priority not in ALLOWED_PRIORITIES:
        priority = "Informational"
    out["priority"] = priority

    out["review_id"] = str(out.get("review_id") or "")
    out["review_artifact"] = str(out.get("review_artifact") or "")
    out["source_file"] = str(out.get("source_file") or "")
    out["checklist_id"] = str(out.get("checklist_id") or "unknown")
    out["target"] = str(out.get("target") or "")
    out["verified_by"] = str(out.get("verified_by") or "")
    out["retest_date"] = str(out.get("retest_date") or "")
    out["evidence_ref"] = str(out.get("evidence_ref") or "")
    out["retest_notes"] = str(out.get("retest_notes") or "")
    out["confirmed_finding"] = bool(out.get("confirmed_finding") is True)
    out["automatic_finding"] = False

    if "requires_review" not in out:
        out["requires_review"] = status in {"pending_retest", "still_open", "partially_remediated", "cannot_verify"}
    else:
        out["requires_review"] = bool(out["requires_review"])

    return out


def build_artifact_payload(
    *,
    project_id: str,
    project_root: Path,
    checklist_id: str,
    script_name: str,
    script_version: str,
    status: str,
    records: List[Dict[str, Any]],
    summary: Optional[Dict[str, Any]] = None,
    extra: Optional[Dict[str, Any]] = None,
    session_path_used: Optional[Path] = None,
    review_path_used: Optional[Path] = None,
    notes: Optional[List[str]] = None,
    created_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Susun struktur artefak YAML konsisten untuk Fase 22."""
    slug, default_name = CHECKLIST_SPECS.get(checklist_id, ("retest", "Finding Remediation Retest & Verification"))
    normalized = [normalize_retest_item(r) for r in records if isinstance(r, dict)]
    computed_summary: Dict[str, Any] = dict(summary) if summary is not None else summarize_records(normalized)
    spath = session_path_used or resolve_session_path(project_root)
    rpath = review_path_used or resolve_review_artifact_path(project_root)
    now_ts = utc_now()

    payload: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "project_id": project_id,
        "tool": {
            "name": "BrebesKab-CSIRT-Tools",
            "script": script_name,
            "version": script_version,
            "store": STORE_SCRIPT_NAME,
            "store_version": STORE_VERSION,
        },
        "checklist": {
            "id": checklist_id,
            "name": default_name,
            "module": slug,
            "phase": PHASE_NAME,
            "status": status,
        },
        "target": {
            "application": project_id,
            "root": str(project_root),
        },
        "sources": {
            "session": str(spath),
            "session_exists": spath.exists(),
            "review_artifact": str(rpath),
            "review_artifact_exists": rpath.exists(),
        },
        "methodology": base_methodology(),
        "results": {
            **computed_summary,
            "status": status,
        },
        "records": normalized,
        "notes": notes
        or [
            "Retest mencatat hasil verifikasi ulang remediasi secara terkontrol dan terdokumentasi.",
            "Status remediated atau accepted_risk wajib merujuk bukti verifikasi tanpa mengubah artefak fase sebelumnya.",
            "Fase 16-19 yang kosong/di-skip tidak menghambat proses retest.",
        ],
        "created_at": created_at or now_ts,
        "updated_at": now_ts,
    }

    if extra:
        for k, v in extra.items():
            if k not in payload:
                payload[k] = v

    return payload


def build_evidence_payload(
    *,
    project_id: str,
    checklist_id: str,
    method: str,
    records: List[Dict[str, Any]],
    summary: Optional[Dict[str, Any]] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Susun evidence JSON terstandar untuk Fase 22."""
    slug, name = CHECKLIST_SPECS.get(checklist_id, ("retest", "Finding Remediation Retest & Verification"))
    normalized = [normalize_retest_item(r) for r in records if isinstance(r, dict)]
    computed_summary: Dict[str, Any] = dict(summary) if summary is not None else summarize_records(normalized)

    evidence: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "project_id": project_id,
        "checklist_id": checklist_id,
        "checklist_name": name,
        "module": slug,
        "phase": PHASE_NAME,
        "method": method,
        "results": computed_summary,
        "records": normalized,
        "records_sha256": sha256_text(
            json.dumps(normalized, ensure_ascii=False, sort_keys=True)
        ),
        "generated_at": utc_now(),
    }

    if extra:
        for k, v in extra.items():
            if k not in evidence:
                evidence[k] = v

    return evidence


def save_module_outputs(
    *,
    project_root: Path,
    slug: str,
    artifact: Dict[str, Any],
    evidence: Optional[Dict[str, Any]] = None,
) -> Tuple[Path, Optional[Path]]:
    """Simpan artefak YAML dan (opsional) evidence JSON."""
    ap = artifact_path(project_root, slug)
    save_yaml(ap, artifact)

    ep: Optional[Path] = None
    if evidence is not None:
        ep = evidence_path(project_root, slug)
        save_json(ep, evidence)

    return ap, ep


def load_module_artifact(project_root: Path, slug: str) -> Tuple[Path, Dict[str, Any]]:
    ap = artifact_path(project_root, slug)
    if not ap.exists():
        raise FileNotFoundError(f"Artifact tidak ditemukan: {ap}")
    data = load_yaml(ap)
    if not isinstance(data, dict):
        raise ValueError(f"Artifact bukan mapping YAML valid: {ap}")
    return ap, data


def verify_module_outputs(
    *,
    project_root: Path,
    project_id: str,
    checklist_id: str,
    slug: str,
    require_evidence: bool = True,
) -> Tuple[bool, List[str]]:
    """Verifikasi integritas artefak YAML, evidence JSON, metodologi, dan encoding."""
    errors: List[str] = []
    ap = artifact_path(project_root, slug)
    ep = evidence_path(project_root, slug)

    if not ap.exists():
        errors.append(f"Artifact tidak ditemukan: {ap}")
        return False, errors

    if not is_utf8_no_bom(ap):
        errors.append(f"Artifact bukan UTF-8 tanpa BOM: {ap}")

    try:
        data = load_yaml(ap)
    except Exception as exc:
        errors.append(f"Artifact gagal dibaca: {exc}")
        return False, errors

    if not isinstance(data, dict):
        errors.append("Artifact bukan mapping YAML valid.")
        return False, errors

    if str(data.get("project_id") or "").strip() != project_id:
        errors.append("project_id tidak sesuai dengan project aktif.")

    chk = data.get("checklist") or {}
    if not isinstance(chk, dict) or str(chk.get("id") or "").strip() != checklist_id:
        errors.append(f"checklist.id harus {checklist_id}.")

    methodology = data.get("methodology") or {}
    if not isinstance(methodology, dict):
        errors.append("methodology harus berupa mapping.")
    else:
        for flag in ("read_only", "forensic_evidence_preserved"):
            if methodology.get(flag) is not True:
                errors.append(f"methodology.{flag} harus true.")
        for flag in ("exploit_payload_execution", "external_callbacks", "automatic_finding"):
            if methodology.get(flag) is not False:
                errors.append(f"methodology.{flag} harus false.")

    results = data.get("results") or {}
    if not isinstance(results, dict):
        errors.append("results harus berupa mapping.")
    else:
        for key in ("automatic_findings", "executed_payloads", "automatic_execution"):
            if key in results and results.get(key) != 0:
                errors.append(f"results.{key} harus 0.")

    if require_evidence:
        if not ep.exists():
            errors.append(f"Evidence tidak ditemukan: {ep}")
        else:
            if not is_utf8_no_bom(ep):
                errors.append(f"Evidence bukan UTF-8 tanpa BOM: {ep}")
            try:
                ev = load_json(ep)
                if not isinstance(ev, dict):
                    errors.append("Evidence JSON bukan object valid.")
                else:
                    if str(ev.get("project_id") or "").strip() != project_id:
                        errors.append("Evidence project_id tidak sesuai.")
                    if str(ev.get("checklist_id") or "").strip() != checklist_id:
                        errors.append("Evidence checklist_id tidak sesuai.")
            except Exception as exc:
                errors.append(f"Evidence JSON gagal dibaca: {exc}")

    return len(errors) == 0, errors


def remove_module_outputs(project_root: Path, slug: str) -> Tuple[bool, Path]:
    """Hapus direktori modul di bawah 22-retest."""
    mdir = module_dir(project_root, slug)
    if not mdir.exists():
        return False, mdir
    shutil.rmtree(mdir)
    return True, mdir
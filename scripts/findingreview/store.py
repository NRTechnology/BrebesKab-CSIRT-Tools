#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Fase 21 Finding Review store helpers.

Menyimpan, merangkum, memuat, memverifikasi, dan menghapus artefak YAML
serta evidence JSON untuk checklist 21-001 di bawah
`<project_root>/21-finding-review`.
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
    from findingreview.core import (
        ALLOWED_PRIORITIES,
        ALLOWED_REVIEW_STATUSES,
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
        resolve_session_path,
        save_json,
        save_yaml,
        sha256_text,
        utc_now,
    )
except ImportError:
    from core import (  # type: ignore[no-redef]
        ALLOWED_PRIORITIES,
        ALLOWED_REVIEW_STATUSES,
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
        resolve_session_path,
        save_json,
        save_yaml,
        sha256_text,
        utc_now,
    )

STORE_SCRIPT_NAME = "store.py"
STORE_VERSION = "1.0.0"


def summarize_records(records: Iterable[Dict[str, Any]]) -> Dict[str, int]:
    """Hitung metrik standar untuk artefak dan evidence Fase 21."""
    items = [x for x in records if isinstance(x, dict)]
    pending = sum(1 for x in items if str(x.get("review_status") or "pending_review") == "pending_review")
    needs_val = sum(1 for x in items if str(x.get("review_status") or "") == "requires_validation")
    confirmed = sum(1 for x in items if x.get("confirmed_finding") is True or str(x.get("review_status") or "") == "confirmed")
    false_pos = sum(1 for x in items if str(x.get("review_status") or "") == "false_positive")
    info_only = sum(1 for x in items if str(x.get("review_status") or "") == "informational")
    requires_review = sum(1 for x in items if x.get("requires_manual_validation") is not False)

    return {
        "targets_checked": len(items),
        "completed": len(items),
        "pending_review": pending,
        "requires_validation": needs_val,
        "confirmed_findings": confirmed,
        "false_positives": false_pos,
        "informational": info_only,
        "skipped": 0,
        "request_errors": 0,
        "requires_review": requires_review,
        "findings": confirmed,
        "automatic_findings": 0,
        "executed_payloads": 0,
        "automatic_execution": 0,
        "human_interaction_not_completed": 0,
    }


def normalize_review_item(item: Dict[str, Any]) -> Dict[str, Any]:
    """Pastikan field triase mengikuti kontrak nilai yang diizinkan."""
    out = dict(item)
    status = str(out.get("review_status") or "pending_review").strip().lower()
    if status not in ALLOWED_REVIEW_STATUSES:
        status = "pending_review"
    out["review_status"] = status

    priority = str(out.get("priority") or "Informational").strip().title()
    if priority not in ALLOWED_PRIORITIES:
        priority = "Informational"
    out["priority"] = priority

    confirmed = bool(out.get("confirmed_finding") is True and status == "confirmed")
    out["confirmed_finding"] = confirmed
    if status != "confirmed":
        out["confirmed_finding"] = False

    if "requires_manual_validation" not in out:
        out["requires_manual_validation"] = status in {"pending_review", "requires_validation"}
    else:
        out["requires_manual_validation"] = bool(out["requires_manual_validation"])

    out["reviewer_notes"] = str(out.get("reviewer_notes") or "")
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
    notes: Optional[List[str]] = None,
    created_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Susun struktur artefak YAML konsisten untuk Fase 21."""
    slug, default_name = CHECKLIST_SPECS.get(checklist_id, ("review", "Manual Finding & Review Signal Triage"))
    normalized = [normalize_review_item(r) for r in records if isinstance(r, dict)]
    computed_summary: Dict[str, Any] = dict(summary) if summary is not None else summarize_records(normalized)
    spath = session_path_used or resolve_session_path(project_root)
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
        },
        "methodology": base_methodology(),
        "results": {
            **computed_summary,
            "status": status,
        },
        "records": normalized,
        "notes": notes
        or [
            "Peninjauan temuan bersifat read-only terhadap artefak fase sebelumnya.",
            "Sinyal otomatis (requires_review) tidak otomatis menjadi finding terkonfirmasi.",
            "Fase 16-19 yang kosong/di-skip tidak menghambat proses triase.",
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
    """Susun evidence JSON terstandar untuk Fase 21."""
    slug, name = CHECKLIST_SPECS.get(checklist_id, ("review", "Manual Finding & Review Signal Triage"))
    normalized = [normalize_review_item(r) for r in records if isinstance(r, dict)]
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
    """Hapus direktori modul di bawah 21-finding-review."""
    mdir = module_dir(project_root, slug)
    if not mdir.exists():
        return False, mdir
    shutil.rmtree(mdir)
    return True, mdir
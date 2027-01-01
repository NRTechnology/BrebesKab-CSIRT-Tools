#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Fase 20 Evidence Validation store helpers.

Menyimpan, merangkum, memuat, memverifikasi, dan menghapus artefak YAML
serta evidence JSON untuk checklist 20-001 di bawah
`<project_root>/20-evidence-validation`.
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
    from evidencevalidation.core import (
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
    """Hitung metrik standar untuk artefak dan evidence Fase 20."""
    items = [x for x in records if isinstance(x, dict)]
    passed = sum(1 for x in items if str(x.get("status") or "").lower() == "pass")
    failed = sum(1 for x in items if str(x.get("status") or "").lower() == "fail")
    reviewed = sum(1 for x in items if x.get("requires_review") is True)
    secret_leaks = sum(1 for x in items if x.get("secret_hits"))
    encoding_issues = sum(1 for x in items if x.get("utf8_no_bom") is False)

    return {
        "targets_checked": len(items),
        "completed": len(items),
        "passed": passed,
        "failed": failed,
        "skipped": 0,
        "request_errors": 0,
        "requires_review": reviewed,
        "secret_leak_files": secret_leaks,
        "encoding_issues": encoding_issues,
        "findings": 0,
        "automatic_findings": 0,
        "executed_payloads": 0,
        "automatic_execution": 0,
        "human_interaction_not_completed": 0,
    }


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
    """Susun struktur artefak YAML konsisten untuk Fase 20."""
    slug, default_name = CHECKLIST_SPECS.get(checklist_id, ("validate", "Evidence Validation"))
    computed_summary: Dict[str, Any] = dict(summary) if summary is not None else summarize_records(records)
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
        "records": records,
        "notes": notes
        or [
            "Validasi evidence bersifat read-only dan tidak mengubah berkas sumber.",
            "Fase 16-19 yang kosong/di-skip dicatat tanpa menggagalkan validasi artefak fase lain.",
            "Encoding wajib UTF-8 tanpa BOM, project_id harus sesuai, dan automatic_finding wajib false.",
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
    """Susun evidence JSON terstandar untuk Fase 20."""
    slug, name = CHECKLIST_SPECS.get(checklist_id, ("validate", "Evidence Validation"))
    computed_summary: Dict[str, Any] = dict(summary) if summary is not None else summarize_records(records)

    evidence: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "project_id": project_id,
        "checklist_id": checklist_id,
        "checklist_name": name,
        "module": slug,
        "phase": PHASE_NAME,
        "method": method,
        "results": computed_summary,
        "records": records,
        "records_sha256": sha256_text(
            json.dumps(records, ensure_ascii=False, sort_keys=True)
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
        for key in ("findings", "automatic_findings", "executed_payloads", "automatic_execution"):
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
    """Hapus direktori modul di bawah 20-evidence-validation."""
    mdir = module_dir(project_root, slug)
    if not mdir.exists():
        return False, mdir
    shutil.rmtree(mdir)
    return True, mdir
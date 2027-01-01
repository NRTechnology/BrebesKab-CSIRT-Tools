#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Fase 15 Sensitive Data evidence store.

Menyimpan, meredaksi, merangkum, dan memverifikasi artefak YAML serta
evidence JSON untuk checklist 15-001 s.d. 15-008 di bawah
`<project_root>/15-sensitive-data`.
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
    from sensitivedata.core import (
        CHECKLIST_SPECS,
        PHASE_NAME,
        SCHEMA_VERSION,
        artifact_path,
        base_methodology,
        evidence_path,
        load_json,
        load_yaml,
        module_dir,
        redact_headers,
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
        load_json,
        load_yaml,
        module_dir,
        redact_headers,
        resolve_session_path,
        save_json,
        save_yaml,
        sha256_text,
        utc_now,
    )

STORE_SCRIPT_NAME = "store.py"
STORE_VERSION = "1.0.0"

SENSITIVE_KEYS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "csrf_token",
    "xsrf_token",
    "api_key",
    "apikey",
    "secret",
    "password",
    "passwd",
    "value_encrypted",
    "raw_secret",
    "matched_value",
    "pii_value",
}


def redact_value(value: Any, key_hint: str = "") -> Any:
    """Redaksi nilai sensitif secara rekursif sebelum disimpan ke artefak/evidence."""
    key_lower = str(key_hint or "").lower()
    if key_lower in SENSITIVE_KEYS:
        return "[REDACTED]"

    if isinstance(value, dict):
        if key_lower == "headers":
            return redact_headers(value)
        return {str(k): redact_value(v, str(k)) for k, v in value.items()}

    if isinstance(value, list):
        return [redact_value(item, key_hint) for item in value]

    if isinstance(value, tuple):
        return [redact_value(item, key_hint) for item in value]

    return value


def summarize_records(records: Iterable[Dict[str, Any]]) -> Dict[str, int]:
    """Hitung metrik standar untuk artefak dan evidence Fase 15."""
    items = [x for x in records if isinstance(x, dict)]
    completed = [x for x in items if str(x.get("status") or "").lower() == "completed"]
    errors = [
        x
        for x in items
        if str(x.get("status") or "").lower() in {"request_error", "browser_error", "error"}
    ]
    skipped = [x for x in items if str(x.get("status") or "").lower() == "skipped"]
    review_items = [
        x
        for x in items
        if x.get("requires_review") is True
        or (isinstance(x.get("interpretation"), dict) and x["interpretation"].get("requires_review") is True)
    ]
    human_pending = sum(
        1 for x in items if str(x.get("status") or "").lower() == "human_interaction_not_completed"
    )

    return {
        "targets_checked": len(items),
        "completed": len(completed),
        "skipped": len(skipped),
        "request_errors": len(errors),
        "requires_review": len(review_items),
        "findings": 0,
        "automatic_findings": 0,
        "executed_payloads": 0,
        "automatic_execution": 0,
        "human_interaction_not_completed": human_pending,
    }


def build_artifact_payload(
    *,
    project_id: str,
    project_root: Path,
    checklist_id: str,
    script_name: str,
    script_version: str,
    target_url: str,
    status: str,
    records: List[Dict[str, Any]],
    summary: Optional[Dict[str, int]] = None,
    extra: Optional[Dict[str, Any]] = None,
    browser_simulator: bool = False,
    session_path_used: Optional[Path] = None,
    notes: Optional[List[str]] = None,
    created_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Susun struktur artefak YAML konsisten untuk checklist Fase 15."""
    slug, default_name = CHECKLIST_SPECS.get(checklist_id, ("unknown", "Sensitive Data Check"))
    computed_summary = summary if summary is not None else summarize_records(records)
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
            "url": target_url,
        },
        "sources": {
            "session": str(spath),
            "session_exists": spath.exists(),
        },
        "methodology": base_methodology(browser_simulator=browser_simulator),
        "results": {
            **computed_summary,
            "status": status,
        },
        "records": redact_value(records),
        "notes": notes
        or [
            "Audit data sensitif bersifat pasif/terkontrol dan menargetkan endpoint same-origin.",
            "Sesi aktif diutamakan dari Fase 06 (dengan fallback Fase 07).",
            "Nilai PII, kredensial, token, dan header sensitif diredaksi sebelum penyimpanan.",
            "Eksekusi payload exploit dan callback eksternal dinonaktifkan.",
        ],
        "created_at": created_at or now_ts,
        "updated_at": now_ts,
    }

    if extra:
        for k, v in extra.items():
            if k not in payload:
                payload[k] = redact_value(v, k)

    return payload


def build_evidence_payload(
    *,
    project_id: str,
    checklist_id: str,
    target_url: str,
    method: str,
    records: List[Dict[str, Any]],
    summary: Optional[Dict[str, int]] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Susun evidence JSON terstandar untuk checklist Fase 15."""
    slug, name = CHECKLIST_SPECS.get(checklist_id, ("unknown", "Sensitive Data Check"))
    computed_summary = summary if summary is not None else summarize_records(records)
    redacted_records = redact_value(records)

    evidence: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "project_id": project_id,
        "checklist_id": checklist_id,
        "checklist_name": name,
        "module": slug,
        "phase": PHASE_NAME,
        "target": target_url,
        "method": method,
        "results": computed_summary,
        "records": redacted_records,
        "records_sha256": sha256_text(
            json.dumps(redacted_records, ensure_ascii=False, sort_keys=True)
        ),
        "generated_at": utc_now(),
    }

    if extra:
        for k, v in extra.items():
            if k not in evidence:
                evidence[k] = redact_value(v, k)

    return evidence


def save_module_outputs(
    *,
    project_root: Path,
    slug: str,
    artifact: Dict[str, Any],
    evidence: Optional[Dict[str, Any]] = None,
) -> Tuple[Path, Optional[Path]]:
    """Simpan YAML artefak dan (opsional) JSON evidence."""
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


def is_utf8_no_bom(path: Path) -> bool:
    if not path.exists():
        return False
    raw = path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        return False
    try:
        raw.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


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
        for flag in ("same_origin_only", "forensic_evidence_preserved"):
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
    """Hapus direktori modul di bawah 15-sensitive-data."""
    mdir = module_dir(project_root, slug)
    if not mdir.exists():
        return False, mdir
    shutil.rmtree(mdir)
    return True, mdir
#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Fase 22 Retest core helpers.

Konteks proyek aktif, path evidence `22-retest`, pembacaan kandidat
retest dari hasil Fase 21 (`21-finding-review/review/review.yaml`),
normalisasi status verifikasi ulang tanpa menaikkan atau menurunkan status
secara otomatis tanpa bukti, serta utilitas YAML/JSON UTF-8 tanpa BOM.
"""
from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

try:
    from context import get_active_project_path, load_active_context
except ImportError as exc:
    raise SystemExit(f"[ERROR] Modul context tidak dapat dimuat: {exc}")

PHASE_NAME = "22 Retest"
EVIDENCE_ROOT_DIR = "22-retest"
SCHEMA_VERSION = "1.0"
DEFAULT_MAX_ITEMS = 500

SKIPPED_PHASES = (
    "16-business-logic",
    "17-api",
    "18-dependency-component",
    "19-logging-monitoring",
)

ALLOWED_PRIORITIES = ("Critical", "High", "Medium", "Low", "Informational")
ALLOWED_RETEST_STATUSES = (
    "pending_retest",
    "still_open",
    "remediated",
    "partially_remediated",
    "accepted_risk",
    "cannot_verify",
)

CHECKLIST_SPECS: Dict[str, Tuple[str, str]] = {
    "22-001": ("retest", "Finding Remediation Retest & Verification"),
}


class RetestCoreError(RuntimeError):
    """Kesalahan eksekusi terkontrol pada modul inti Fase 22."""


def utc_now() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str, encoding: str = "utf-8") -> str:
    return sha256_bytes(text.encode(encoding, errors="replace"))


def is_utf8_no_bom(path: Path) -> bool:
    if not path.is_file():
        return False
    raw = path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        return False
    try:
        raw.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def active_project() -> Tuple[Any, Path, str]:
    """Ambil konteks, root path, dan project_id aktif."""
    ctx = load_active_context()
    root = Path(get_active_project_path()).resolve()
    project_id = str(getattr(ctx, "project_id", "") or "").strip()
    if not project_id:
        raise RetestCoreError("Project ID aktif tidak ditemukan.")
    return ctx, root, project_id


def phase_dir(project_root: Path) -> Path:
    return project_root / EVIDENCE_ROOT_DIR


def module_dir(project_root: Path, slug: str) -> Path:
    clean_slug = slug.strip().strip("/\\").replace("_", "-")
    return phase_dir(project_root) / clean_slug


def artifact_path(project_root: Path, slug: str, filename: Optional[str] = None) -> Path:
    base = module_dir(project_root, slug)
    name = filename or f"{base.name.replace('-', '_')}.yaml"
    return base / name


def evidence_dir(project_root: Path, slug: str) -> Path:
    return module_dir(project_root, slug) / "evidence"


def evidence_path(project_root: Path, slug: str, filename: Optional[str] = None) -> Path:
    base = module_dir(project_root, slug)
    name = filename or f"{base.name.replace('-', '_')}-evidence.json"
    return evidence_dir(project_root, slug) / name


def resolve_session_path(project_root: Path) -> Path:
    candidates = [
        project_root / "06-session" / "session" / "session.yaml",
        project_root / "06-session" / "session.yaml",
        project_root / "07-authentication" / "session" / "session.yaml",
    ]
    for path in candidates:
        if path.exists():
            return path
    return candidates[0]


def resolve_review_artifact_path(project_root: Path) -> Path:
    candidates = [
        project_root / "21-finding-review" / "review" / "review.yaml",
        project_root / "21-finding-review" / "review.yaml",
    ]
    for path in candidates:
        if path.exists():
            return path
    return candidates[0]


def load_yaml(path: Path) -> Any:
    with path.open("r", encoding="utf-8-sig") as fh:
        return yaml.safe_load(fh)


def save_yaml(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    rendered = yaml.safe_dump(
        data,
        allow_unicode=True,
        sort_keys=False,
        default_flow_style=False,
        width=120,
    )
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(rendered)


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8-sig") as fh:
        return json.load(fh)


def save_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(rendered)


def skipped_empty_phases(project_root: Path) -> List[str]:
    skipped: List[str] = []
    for phase in SKIPPED_PHASES:
        pdir = project_root / phase
        if not pdir.exists() or not any(p.is_file() for p in pdir.rglob("*")):
            skipped.append(phase)
    return skipped


def collect_retest_candidates(
    project_root: Path,
    include_validation: bool = True,
    limit: int = DEFAULT_MAX_ITEMS,
) -> List[Dict[str, Any]]:
    """Ambil kandidat retest dari artefak Fase 21 secara read-only."""
    rpath = resolve_review_artifact_path(project_root)
    if not rpath.exists():
        return []

    try:
        data = load_yaml(rpath)
    except Exception:
        return []
    if not isinstance(data, dict):
        return []

    rel_source = rpath.relative_to(project_root).as_posix()
    candidates: List[Dict[str, Any]] = []
    eligible_statuses = {"confirmed"}
    if include_validation:
        eligible_statuses.add("requires_validation")

    for rec in data.get("records") or []:
        if not isinstance(rec, dict):
            continue
        rev_status = str(rec.get("review_status") or "").strip().lower()
        confirmed = rec.get("confirmed_finding") is True
        if not (confirmed or rev_status in eligible_statuses):
            continue

        item_id = f"RT-{len(candidates) + 1:04d}"
        candidates.append(
            {
                "id": item_id,
                "review_id": str(rec.get("id") or ""),
                "source_file": str(rec.get("source_file") or rel_source),
                "review_artifact": rel_source,
                "checklist_id": str(rec.get("checklist_id") or "unknown"),
                "phase": str(rec.get("phase") or ""),
                "target": str(rec.get("target") or ""),
                "priority": str(rec.get("priority") or "Informational"),
                "review_status": rev_status or "pending_review",
                "confirmed_finding": confirmed,
                "retest_status": "pending_retest",
                "verified_by": "",
                "retest_date": "",
                "evidence_ref": "",
                "retest_notes": "",
                "automatic_finding": False,
                "requires_review": True,
            }
        )
        if limit > 0 and len(candidates) >= limit:
            break

    return candidates


def base_methodology() -> Dict[str, Any]:
    return {
        "read_only": True,
        "same_origin_only": True,
        "exploit_payload_execution": False,
        "external_callbacks": False,
        "automatic_finding": False,
        "forensic_evidence_preserved": True,
    }
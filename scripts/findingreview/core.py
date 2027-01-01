#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Fase 21 Finding Review core helpers.

Konteks proyek aktif, path evidence `21-finding-review`, pengumpulan sinyal
`requires_review` / temuan kandidat secara read-only dari artefak fase
sebelumnya (dengan toleransi fase 16-19 yang di-skip), normalisasi status
review manual tanpa menaikkan sinyal otomatis menjadi finding terkonfirmasi,
serta utilitas YAML/JSON UTF-8 tanpa BOM.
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

PHASE_NAME = "21 Finding Review"
EVIDENCE_ROOT_DIR = "21-finding-review"
SCHEMA_VERSION = "1.0"
DEFAULT_MAX_ITEMS = 500

SKIP_DIR_NAMES = {
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    ".venv",
    "venv",
    "node_modules",
    ".pytest_cache",
    EVIDENCE_ROOT_DIR,
    "23-final-sign-off",
}

SKIPPED_PHASES = (
    "16-business-logic",
    "17-api",
    "18-dependency-component",
    "19-logging-monitoring",
)

ALLOWED_PRIORITIES = ("Critical", "High", "Medium", "Low", "Informational")
ALLOWED_REVIEW_STATUSES = ("pending_review", "requires_validation", "confirmed", "false_positive", "informational")

CHECKLIST_SPECS: Dict[str, Tuple[str, str]] = {
    "21-001": ("review", "Manual Finding & Review Signal Triage"),
}


class ReviewCoreError(RuntimeError):
    """Kesalahan eksekusi terkontrol pada modul inti Fase 21."""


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
        raise ReviewCoreError("Project ID aktif tidak ditemukan.")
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


def should_skip_path(rel_path: Path) -> bool:
    return bool(set(rel_path.parts) & SKIP_DIR_NAMES)


def skipped_empty_phases(project_root: Path) -> List[str]:
    skipped: List[str] = []
    for phase in SKIPPED_PHASES:
        pdir = project_root / phase
        if not pdir.exists() or not any(p.is_file() for p in pdir.rglob("*")):
            skipped.append(phase)
    return skipped


def _iter_artifact_files(project_root: Path) -> List[Path]:
    files: List[Path] = []
    for path in sorted(project_root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(project_root)
        if should_skip_path(rel):
            continue
        if path.suffix.lower() in {".yaml", ".yml"}:
            files.append(path)
    return files


def _normalize_signals(raw: Any) -> List[str]:
    if isinstance(raw, list):
        return sorted({str(x).strip() for x in raw if str(x).strip()})
    if isinstance(raw, str) and raw.strip():
        return [raw.strip()]
    return []


def collect_review_candidates(project_root: Path, limit: int = DEFAULT_MAX_ITEMS) -> List[Dict[str, Any]]:
    """Kumpulkan item yang memiliki sinyal review/temuan secara read-only."""
    candidates: List[Dict[str, Any]] = []
    files = _iter_artifact_files(project_root)

    for path in files:
        rel = path.relative_to(project_root).as_posix()
        try:
            data = load_yaml(path)
        except Exception:
            continue
        if not isinstance(data, dict):
            continue

        chk = data.get("checklist") if isinstance(data.get("checklist"), dict) else {}
        checklist_id = str(chk.get("id") or data.get("checklist_id") or "").strip()
        phase = str(chk.get("phase") or rel.split("/", 1)[0]).strip()

        records = data.get("records")
        if not isinstance(records, list):
            continue

        for idx, rec in enumerate(records):
            if not isinstance(rec, dict):
                continue
            signals = _normalize_signals(rec.get("signals"))
            req_review = rec.get("requires_review") is True
            status = str(rec.get("status") or "").strip().lower()
            has_error_signal = status in {"fail", "error", "request_error", "browser_error"}

            if not (req_review or signals or has_error_signal):
                continue

            url = str(rec.get("url") or rec.get("final_url") or rec.get("path") or "").strip()
            item_id = f"REV-{len(candidates) + 1:04d}"
            candidates.append(
                {
                    "id": item_id,
                    "source_file": rel,
                    "record_index": idx,
                    "checklist_id": checklist_id or "unknown",
                    "phase": phase,
                    "target": url,
                    "record_status": status or "unknown",
                    "signals": signals,
                    "automatic_finding_observed": rec.get("automatic_finding") is True,
                    "confirmed_finding": False,
                    "requires_manual_validation": True,
                    "review_status": "pending_review",
                    "priority": "Informational",
                    "reviewer_notes": "",
                }
            )
            if limit > 0 and len(candidates) >= limit:
                return candidates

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
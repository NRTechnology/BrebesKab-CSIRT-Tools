#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Fase 20 Evidence Validation core helpers.

Konteks proyek aktif, path evidence `20-evidence-validation`, pemindaian
berkas bukti secara read-only (dengan toleransi fase 16-19 yang di-skip),
verifikasi encoding UTF-8 tanpa BOM, checksum SHA-256, deteksi kebocoran
rahasia mentah (dengan penyaringan false positive pada log/placeholder),
serta utilitas YAML/JSON.
"""
from __future__ import annotations

import hashlib
import json
import re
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

PHASE_NAME = "20 Evidence Validation"
EVIDENCE_ROOT_DIR = "20-evidence-validation"
SCHEMA_VERSION = "1.0"
DEFAULT_MAX_TEXT_BYTES = 250_000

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

TEXT_EXTENSIONS = {
    ".yaml",
    ".yml",
    ".json",
    ".txt",
    ".md",
    ".log",
    ".csv",
    ".xml",
    ".html",
    ".htm",
    ".ini",
    ".cfg",
    ".conf",
}

STRUCTURED_EXTENSIONS = {".json", ".yaml", ".yml", ".csv"}

RAW_SECRET_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("pem_private_key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("jwt_literal", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
]

# Deteksi kredensial/token inline yang lebih ketat: mengabaikan nilai placeholder,
# status metadata (mis. session: completed/pre-login), referensi, dan token yang
# sudah di-redact/di-masking.
INLINE_SECRET_RE = re.compile(
    r"(?im)\b(?:"
    r"authorization\s*[:=]\s*['\"]?(?:bearer|basic)\s+(?![\[<]*(?:redact|mask|token|example|placeholder))[^\s'\",;]{12,}"
    r"|(?:x-api-key|api-key|access-token|refresh-token|csrf-token)\s*[:=]\s*['\"]?(?![\[<]*(?:redact|mask|none|null|empty|placeholder|\*))[^\s'\",;]{16,}"
    r"|(?:cookie|set-cookie)\s*[:=]\s*['\"]?(?![\[<]*(?:redact|mask|present|none|null|empty|placeholder|\*))[^'\r\n]{0,160}(?:eyJ[A-Za-z0-9_-]{10,}|[A-Za-z0-9+/=_-]{28,})"
    r")"
)

SAFE_INLINE_VALUE_RE = re.compile(
    r"(?i)^(?:['\"]?(?:\[?REDACTED\]?|\[?present\]?|completed|pre-login|none|null|empty|reference|n/a|\*+|true|false)['\"]?|session\s*[:=]\s*(?:completed|pre-login|active|expired))$"
)

CHECKLIST_SPECS: Dict[str, Tuple[str, str]] = {
    "20-001": ("validate", "Evidence Integrity, Schema & Redaction Validation"),
}


class ValidationCoreError(RuntimeError):
    """Kesalahan eksekusi terkontrol pada modul inti Fase 20."""


def utc_now() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str, encoding: str = "utf-8") -> str:
    return sha256_bytes(text.encode(encoding, errors="replace"))


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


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
        raise ValidationCoreError("Project ID aktif tidak ditemukan.")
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


def list_evidence_files(project_root: Path) -> List[Path]:
    found: List[Path] = []
    for path in sorted(project_root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(project_root)
        if should_skip_path(rel):
            continue
        if path.suffix.lower() in TEXT_EXTENSIONS:
            found.append(path)
    return found


def skipped_empty_phases(project_root: Path) -> List[str]:
    skipped: List[str] = []
    for phase in SKIPPED_PHASES:
        pdir = project_root / phase
        if not pdir.exists() or not any(p.is_file() for p in pdir.rglob("*")):
            skipped.append(phase)
    return skipped


def _has_real_inline_secret(text: str) -> bool:
    for match in INLINE_SECRET_RE.finditer(text):
        snippet = match.group(0).strip()
        if SAFE_INLINE_VALUE_RE.match(snippet):
            continue
        # Abaikan baris Session-ID TLS handshake yang bukan header HTTP/credential
        if re.match(r"(?i)^session-id\s*[:=]\s*[0-9A-Fa-f]{16,}$", snippet):
            continue
        if "[REDACTED]" in snippet or "[redacted]" in snippet:
            continue
        return True
    return False


def scan_secret_patterns(text: str) -> List[str]:
    hits: List[str] = []
    content = text or ""
    for label, pat in RAW_SECRET_PATTERNS:
        if pat.search(content):
            hits.append(label)
    if _has_real_inline_secret(content):
        hits.append("inline_credential_assignment")
    return sorted(set(hits))


def inspect_file_record(path: Path, project_root: Path, project_id: str) -> Dict[str, Any]:
    rel = path.relative_to(project_root).as_posix()
    raw = path.read_bytes()
    digest = sha256_bytes(raw)
    utf8_ok = is_utf8_no_bom(path)
    suffix = path.suffix.lower()
    text = raw.decode("utf-8", errors="replace")

    errors: List[str] = []
    warnings: List[str] = []
    parsed_obj: Any = None

    if not utf8_ok:
        errors.append("encoding_not_utf8_no_bom")

    secret_hits = scan_secret_patterns(text[:DEFAULT_MAX_TEXT_BYTES])
    if secret_hits:
        errors.append("potential_raw_secret_detected")

    if suffix in {".yaml", ".yml"}:
        try:
            parsed_obj = yaml.safe_load(text)
        except Exception as exc:
            errors.append(f"yaml_parse_error:{type(exc).__name__}")
    elif suffix == ".json":
        try:
            parsed_obj = json.loads(text)
        except Exception as exc:
            errors.append(f"json_parse_error:{type(exc).__name__}")

    if isinstance(parsed_obj, dict):
        rec_pid = str(parsed_obj.get("project_id") or "").strip()
        if rec_pid and rec_pid != project_id:
            errors.append("project_id_mismatch")

        methodology = parsed_obj.get("methodology")
        if isinstance(methodology, dict):
            if methodology.get("automatic_finding") is True:
                errors.append("automatic_finding_must_be_false")
            if methodology.get("exploit_payload_execution") is True:
                errors.append("exploit_payload_execution_must_be_false")
            if methodology.get("external_callbacks") is True:
                errors.append("external_callbacks_must_be_false")

        results = parsed_obj.get("results")
        if isinstance(results, dict):
            for key in ("findings", "automatic_findings", "executed_payloads", "automatic_execution"):
                if key in results and results.get(key) not in (0, None):
                    warnings.append(f"nonzero_{key}")

    status = "pass" if not errors else "fail"
    return {
        "path": rel,
        "extension": suffix,
        "structured": suffix in STRUCTURED_EXTENSIONS,
        "size_bytes": len(raw),
        "sha256": digest,
        "utf8_no_bom": utf8_ok,
        "secret_hits": secret_hits,
        "warnings": warnings,
        "errors": errors,
        "status": status,
        "requires_review": bool(errors or warnings),
        "automatic_finding": False,
    }


def base_methodology() -> Dict[str, Any]:
    return {
        "read_only": True,
        "same_origin_only": True,
        "exploit_payload_execution": False,
        "external_callbacks": False,
        "automatic_finding": False,
        "forensic_evidence_preserved": True,
    }
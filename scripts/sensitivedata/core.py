#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Fase 15 Sensitive Data core helpers.

Konteks proyek aktif, path evidence `15-sensitive-data`, validasi origin & URL,
pemuatan/dekripsi sesi (Fase 06 diutamakan dengan fallback Fase 07),
utilitas HTTP/YAML/JSON (UTF-8 tanpa BOM), dan redaksi nilai sensitif.
"""
from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import requests
import yaml

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

try:
    from context import get_active_project_path, load_active_context
    from secrets import decrypt
except ImportError as exc:
    raise SystemExit(f"[ERROR] Modul context/secrets tidak dapat dimuat: {exc}")

PHASE_NAME = "15 Sensitive Data"
EVIDENCE_ROOT_DIR = "15-sensitive-data"
SCHEMA_VERSION = "1.0"
DEFAULT_TIMEOUT = 20
DEFAULT_MAX_BODY = 32000
USER_AGENT = "BrebesKab-CSIRT-Tools/15-sensitive-data"

SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-csrf-token",
    "x-xsrf-token",
}

CHECKLIST_SPECS: Dict[str, Tuple[str, str]] = {
    "15-001": ("discovery", "Sensitive Data Surface Discovery"),
    "15-002": ("pii", "PII & Identity Exposure Audit"),
    "15-003": ("secrets", "Secrets, Keys & Token Exposure Audit"),
    "15-004": ("storage", "Client Storage & Cache Exposure Audit"),
    "15-005": ("headers", "Cache-Control & Transport Header Audit"),
    "15-006": ("logs", "Debug, Stacktrace & Log Leakage Audit"),
    "15-007": ("exports", "Backup, Export & Archive Exposure Audit"),
    "15-008": ("summary", "Sensitive Data Security Summary"),
}


class CoreError(RuntimeError):
    """Kesalahan eksekusi terkontrol pada modul inti Fase 15."""


def utc_now() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str, encoding: str = "utf-8") -> str:
    return sha256_bytes(text.encode(encoding, errors="replace"))


def mask_snippet(value: str, keep: int = 4) -> str:
    """Samarkan potongan nilai sensitif agar tidak membocorkan rahasia penuh di artefak."""
    s = str(value or "")
    if not s:
        return ""
    if len(s) <= keep * 2:
        return "[REDACTED]"
    return f"{s[:keep]}***{s[-keep:]} (len={len(s)})"


def active_project() -> Tuple[Any, Path, str]:
    """Ambil konteks, root path, dan project_id aktif."""
    ctx = load_active_context()
    root = Path(get_active_project_path()).resolve()
    project_id = str(getattr(ctx, "project_id", "") or "").strip()
    if not project_id:
        raise CoreError("Project ID aktif tidak ditemukan.")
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


def session_candidates(project_root: Path) -> List[Path]:
    """Prioritas sesi: Fase 06 diutamakan, Fase 07 sebagai fallback."""
    return [
        project_root / "06-session" / "session" / "session.yaml",
        project_root / "06-session" / "session.yaml",
        project_root / "06-authentication" / "session" / "session.yaml",
        project_root / "06-authentication" / "session.yaml",
        project_root / "07-authentication" / "session" / "session.yaml",
    ]


def resolve_session_path(project_root: Path) -> Path:
    for candidate in session_candidates(project_root):
        if candidate.exists():
            return candidate
    return session_candidates(project_root)[0]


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


def default_port(scheme: str) -> int:
    return 443 if str(scheme or "").lower() == "https" else 80


def normalize_url(base_url: str, href: str) -> str:
    return urljoin(base_url, str(href or "").strip())


def origin_of(url: str) -> str:
    parsed = urlparse(str(url or "").strip())
    if not parsed.scheme or not parsed.hostname:
        return ""
    default_p = default_port(parsed.scheme)
    port = parsed.port
    if port and port != default_p:
        return f"{parsed.scheme.lower()}://{parsed.hostname.lower()}:{port}"
    return f"{parsed.scheme.lower()}://{parsed.hostname.lower()}"


def same_origin(url: str, target_url: str) -> bool:
    a = urlparse(str(url or "").strip())
    b = urlparse(str(target_url or "").strip())
    if not a.hostname or not b.hostname:
        return False
    return (
        (a.scheme or "").lower() == (b.scheme or "").lower()
        and a.hostname.lower() == b.hostname.lower()
        and (a.port or default_port(a.scheme)) == (b.port or default_port(b.scheme))
    )


def redact_headers(headers: Dict[str, Any]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for k, v in (headers or {}).items():
        key = str(k)
        out[key] = "[REDACTED]" if key.lower() in SENSITIVE_HEADERS else str(v)
    return out


def header_lookup(headers: Dict[str, Any], name: str) -> str:
    want = name.lower()
    for k, v in (headers or {}).items():
        if str(k).lower() == want:
            return str(v or "")
    return ""


def resolve_target_url(project_root: Path, explicit_url: Optional[str] = None) -> str:
    if explicit_url and explicit_url.strip():
        return explicit_url.strip()

    fallback_files = [
        project_root / "15-sensitive-data" / "discovery" / "discovery.yaml",
        project_root / "14-ssrf" / "discovery" / "discovery.yaml",
        project_root / "13-cors" / "discovery" / "discovery.yaml",
        project_root / "12-csrf" / "discovery" / "discovery.yaml",
        resolve_session_path(project_root),
    ]
    for path in fallback_files:
        if not path.exists():
            continue
        try:
            data = load_yaml(path)
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        target = data.get("target")
        if isinstance(target, dict) and str(target.get("url") or "").strip():
            return str(target["url"]).strip()
        sessions = data.get("sessions")
        if isinstance(sessions, list):
            for rec in sessions:
                if isinstance(rec, dict):
                    t = rec.get("target")
                    if isinstance(t, dict) and str(t.get("url") or "").strip():
                        return str(t["url"]).strip()
    raise CoreError("Target URL tidak ditemukan; berikan --target atau siapkan discovery/session.")


def load_session_records(
    project_root: Path,
    project_id: str,
    target_url: str,
    session_id: Optional[str] = None,
) -> Tuple[Path, List[Dict[str, str]]]:
    """Muat dan dekripsi sesi aktif (prioritas Fase 06)."""
    spath = resolve_session_path(project_root)
    if not spath.exists():
        raise CoreError(f"Session artifact tidak ditemukan: {spath}")

    data = load_yaml(spath)
    if not isinstance(data, dict):
        raise CoreError("session.yaml bukan mapping YAML yang valid.")

    sessions = data.get("sessions")
    if not isinstance(sessions, list):
        raise CoreError("Field sessions pada session.yaml tidak valid.")

    target_host = (urlparse(target_url).hostname or "").lower()
    records: List[Dict[str, str]] = []
    errors: List[str] = []

    for rec in sessions:
        if not isinstance(rec, dict):
            continue
        rec_id = str(rec.get("session_id") or rec.get("id") or "").strip()
        if session_id and rec_id != session_id:
            continue

        outcome = str(rec.get("authentication_outcome") or rec.get("outcome") or "").upper()
        status = str(rec.get("status") or "").lower()
        if outcome and outcome != "SUCCESS":
            continue
        if status and status not in {"completed", "active", "valid", "success"}:
            continue

        t = rec.get("target") or {}
        rec_url = str(t.get("url") or "").strip()
        if rec_url:
            rec_host = (urlparse(rec_url).hostname or "").lower()
            if rec_host and target_host and rec_host != target_host:
                continue

        auth = rec.get("authentication") or {}
        if not isinstance(auth, dict):
            continue

        name = str(auth.get("name") or "").strip()
        encrypted = str(auth.get("value_encrypted") or "").strip()
        auth_type = str(auth.get("type") or "cookie").lower()
        header_name = str(auth.get("header_name") or "Authorization")
        if not name or not encrypted:
            continue

        try:
            value = decrypt(encrypted, project_id=project_id)
        except Exception as exc:
            errors.append(f"{rec_id or name}: {type(exc).__name__}: {exc}")
            continue

        records.append(
            {
                "session_id": rec_id,
                "name": name,
                "value": value,
                "type": auth_type,
                "header_name": header_name,
                "path": str(auth.get("path") or "/"),
            }
        )

    if not records:
        detail = f" Error dekripsi: {'; '.join(errors[:3])}" if errors else ""
        raise CoreError(f"Tidak ada sesi SUCCESS yang dapat dipakai dari {spath}.{detail}")

    return spath, records


def build_http_session(records: List[Dict[str, str]], target_url: str) -> requests.Session:
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT})
    host = (urlparse(target_url).hostname or "").lower()

    for rec in records:
        rtype = rec.get("type")
        if rtype == "cookie":
            session.cookies.set(
                rec["name"],
                rec["value"],
                domain=host or None,
                path=rec.get("path") or "/",
            )
        elif rtype in {"header", "authorization", "bearer"}:
            header_key = rec.get("header_name") or "Authorization"
            session.headers[header_key] = rec["value"]

    return session


def fetch_same_origin_text(
    session: requests.Session,
    url: str,
    target_url: str,
    timeout: int = DEFAULT_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_BODY,
    allow_redirects: bool = False,
) -> Dict[str, Any]:
    """GET terkontrol khusus same-origin untuk observasi pasif/non-eksploit."""
    if not same_origin(url, target_url):
        return {"status": "skipped", "reason": "cross_origin_blocked", "url": url}

    try:
        resp = session.get(url, timeout=timeout, allow_redirects=allow_redirects)
    except requests.RequestException as exc:
        return {"status": "request_error", "url": url, "error": f"{type(exc).__name__}: {exc}"}

    raw = resp.content[:max_bytes]
    try:
        text = raw.decode(resp.encoding or "utf-8", errors="replace")
    except Exception:
        text = raw.decode("utf-8", errors="replace")

    return {
        "status": "completed",
        "http_status": resp.status_code,
        "url": resp.url,
        "location": header_lookup(dict(resp.headers), "Location"),
        "content_type": resp.headers.get("Content-Type", ""),
        "bytes_read": len(raw),
        "truncated": len(resp.content) > max_bytes,
        "sha256": sha256_bytes(raw),
        "headers": redact_headers(dict(resp.headers)),
        "text": text,
    }


def base_methodology(browser_simulator: bool = False) -> Dict[str, Any]:
    return {
        "same_origin_only": True,
        "authenticated_session_required": True,
        "passive_or_controlled_observation": True,
        "browser_simulator": browser_simulator,
        "playwright_chromium": browser_simulator,
        "exploit_payload_execution": False,
        "external_callbacks": False,
        "automatic_finding": False,
        "forensic_evidence_preserved": True,
    }
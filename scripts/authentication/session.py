#!/usr/bin/env python3
"""
BrebesKab-CSIRT-Tools - Authentication Session Management

Checklist: 06-003 Session Management
Schema: 1.0
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qsl, urljoin, urlparse

try:
    import requests
except ImportError:
    print("[ERROR] requests belum terinstall.")
    sys.exit(1)

try:
    import yaml
except ImportError:
    print("[ERROR] PyYAML belum terinstall.")
    sys.exit(1)


SCRIPT_VERSION = "1.1.9"
SCHEMA_VERSION = "1.0"
CHECKLIST_ID = "06-003"
CHECKLIST_NAME = "Session Management"
PHASE_NAME = "06 Authentication"
PHASE_DIR = "06-authentication"
SESSION_DIR = "session"
SESSION_FILE = "session.yaml"
EVIDENCE_DIR = "evidence"
EVIDENCE_FILE = "session-probes.json"
INIT_HINT = "Jalankan terlebih dahulu: python scripts/authentication/session.py init"

DEFAULT_TIMEOUT = 15
DEFAULT_MAX_BODY_BYTES = 262144
BODY_SAMPLE_CHARS = 4000

SESSION_ID_RE = re.compile(r"^S-[0-9]{3,}$", re.IGNORECASE)

try:
    SCRIPTS_DIR = Path(__file__).resolve().parents[1]
    if str(SCRIPTS_DIR) not in sys.path:
        sys.path.insert(0, str(SCRIPTS_DIR))

    from context import (
        ProjectContext,
        get_active_project_path,
        load_active_context,
    )
    from secrets import (
        SecretsError,
        decrypt,
        encrypt,
        verify_key,
    )
except ImportError as exc:
    print(f"[ERROR] Modul preparation tidak dapat dimuat: {exc}")
    sys.exit(1)


class SessionError(RuntimeError):
    """Raised for session management errors."""


# ---------------------------------------------------------------------------
# Context and paths
# ---------------------------------------------------------------------------

def active_context() -> ProjectContext:
    try:
        return load_active_context()
    except Exception as exc:
        raise SessionError(f"Active project context tidak valid: {exc}") from exc


def project_root() -> Path:
    try:
        return Path(get_active_project_path())
    except Exception as exc:
        raise SessionError(f"Gagal menentukan active project path: {exc}") from exc


def session_dir() -> Path:
    return project_root() / PHASE_DIR / SESSION_DIR


def session_file() -> Path:
    return session_dir() / SESSION_FILE


def evidence_dir() -> Path:
    return session_dir() / EVIDENCE_DIR


def evidence_file() -> Path:
    return evidence_dir() / EVIDENCE_FILE


# ---------------------------------------------------------------------------
# Time / serialization helpers
# ---------------------------------------------------------------------------

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def save_yaml(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with path.open("w", encoding="utf-8", newline="\n") as handle:
            yaml.safe_dump(
                data,
                handle,
                allow_unicode=True,
                sort_keys=False,
                default_flow_style=False,
                explicit_start=False,
            )
    except OSError as exc:
        raise SessionError(f"Gagal menulis YAML: {path}\n{exc}") from exc


def load_yaml(path: Path, label: str = "YAML") -> dict[str, Any]:
    if not path.exists():
        raise SessionError(f"{label} tidak ditemukan: {path}")

    try:
        raw = path.read_bytes()
        if raw.startswith(b"\xef\xbb\xbf"):
            raise SessionError(
                f"{label} menggunakan UTF-8 BOM, sedangkan canonical artifact "
                "wajib UTF-8 tanpa BOM."
            )
        text = raw.decode("utf-8")
        data = yaml.safe_load(text) or {}
    except UnicodeDecodeError as exc:
        raise SessionError(f"{label} bukan UTF-8 valid: {path}") from exc
    except yaml.YAMLError as exc:
        raise SessionError(f"YAML {label} tidak valid: {path}\n{exc}") from exc
    except OSError as exc:
        raise SessionError(f"Gagal membaca {label}: {path}\n{exc}") from exc

    if not isinstance(data, dict):
        raise SessionError(f"Root {label} harus berupa mapping/object.")

    return data


def save_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with path.open("w", encoding="utf-8", newline="\n") as handle:
            json.dump(data, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
    except OSError as exc:
        raise SessionError(f"Gagal menulis evidence JSON: {path}") from exc


# ---------------------------------------------------------------------------
# Canonical artifact
# ---------------------------------------------------------------------------

def canonical_empty_artifact(context: ProjectContext) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "project_id": context.project_id,
        "tool": {
            "name": "BrebesKab-CSIRT-Tools",
            "script": "session.py",
            "version": SCRIPT_VERSION,
        },
        "checklist": {
            "id": CHECKLIST_ID,
            "name": CHECKLIST_NAME,
            "phase": PHASE_NAME,
            "focus": (
                "Authenticated session lifecycle, cookie security attributes, "
                "session reuse, rotation, and invalidation assessment."
            ),
            "status": "initialized",
        },
        "target": {
            "application": context.project_id,
            "hostname": "",
            "url": "",
            "environment": "",
            "assessment_type": "",
            "scope_id": "",
            "scope_reference": "01-preparation/scope/scope.yaml",
            "authorized_ports": [80, 443],
        },
        "methodology": {
            "description": (
                "Controlled session assessment using explicitly authorized "
                "test-account sessions."
            ),
            "authorized_test_account_only": True,
            "session_secret_encryption": "project Fernet key via preparation.secrets",
            "session_value_plaintext_in_artifact": False,
            "session_bruteforce": False,
            "session_hijacking_third_party": False,
            "captcha_turnstile_bypass": False,
            "mass_session_testing": False,
            "redirect_following": False,
            "controlled_session_replay": True,
            "authentication_outcome_engine": True,
            "authentication_outcomes": ["SUCCESS", "FAILED", "UNCONFIRMED"],
            "automatic_finding": False,
            "debug_login_persist_session": False,
        },
        "baseline": {
            "account_source": "01-preparation/account/accounts.yaml",
            "scope_source": "01-preparation/scope/scope.yaml",
            "encryption_key_source": ".runtime/secrets/<PROJECT-ID>/encryption.key",
        },
        "toolchain": {
            "mandatory": [
                "Python",
                "requests",
                "PyYAML",
                "BeautifulSoup",
                "accounts.yaml",
                "preparation.secrets",
                "preparation.context",
            ],
            "optional": ["Playwright", "curl.exe"],
            "not_required": ["Nmap", "ffuf", "Gobuster", "Nuclei", "Hydra", "ZAP"],
        },
        "probe": {
            "timeout_seconds": DEFAULT_TIMEOUT,
            "allow_redirects": False,
            "max_body_bytes": DEFAULT_MAX_BODY_BYTES,
            "body_sample_chars": BODY_SAMPLE_CHARS,
        },
        "source_status": {
            "scope": "not-tested",
            "account": "not-tested",
            "encryption_key": "not-tested",
            "authentication": "not-tested",
        },
        "results": {
            "sessions_selected": 0,
            "sessions": [],
            "cookie_security": [],
            "rotation": [],
            "reuse": [],
            "invalidation": [],
            "replay": [],
        },
        "summary": {
            "sessions_selected": 0,
            "cookie_attributes_observed": 0,
            "rotation_tested": 0,
            "reuse_tested": 0,
            "invalidation_tested": 0,
            "replay_tested": 0,
            "authenticated_access_observed": 0,
            "authentication_attempted": False,
            "authentication_mode": "not-tested",
            "human_interaction_required": False,
            "valid_credentials_available": None,
            "requires_review": False,
            "finding": False,
        },
        "cve_correlation": {
            "source": "04-web-server-configuration/version/version.yaml",
            "source_checklist": "04-001",
            "status": "not-tested",
            "candidate_count": 0,
            "candidates": [],
            "assessment_note": (
                "CVE correlation is secondary triage evidence; version match "
                "does not establish exploitability or a vulnerability."
            ),
        },
        "assessment": {
            "result": "not-tested",
            "finding": False,
            "requires_review": False,
            "note": "",
        },
        "evidence": {
            "session_probes": f"{PHASE_DIR}/{SESSION_DIR}/{EVIDENCE_DIR}/{EVIDENCE_FILE}",
        },
        "errors": [],
        "notes": [
            "Only explicitly authorized test accounts/sessions are used.",
            "Session values are encrypted at rest using the project Fernet key.",
            "Session plaintext is never written to YAML, JSON evidence, stdout, or logs.",
            "Cloudflare Turnstile/CAPTCHA is not bypassed.",
            "HTTP authentication is attempted once with the authorized test account; "
            "human interaction falls back to a visible Playwright browser.",
            "Explicit --debug-login is interactive-only and does not persist debug "
            "cookie/session values to artifact or evidence.",
            "Missing/invalid test credentials do not make canonical verify fail; "
            "the authentication assessment remains not-tested.",
            "Session brute force and third-party session hijacking are not performed.",
            "Session replay is limited to an explicitly authorized SUCCESS session and a bounded GET request.",
            "Raw evidence is retained; report-layer redaction remains separate.",
        ],
        "generated_at": utc_now(),
        "updated_at": utc_now(),
    }


def load_artifact() -> dict[str, Any]:
    path = session_file()
    if not path.exists():
        raise SessionError(f"session.yaml tidak ditemukan: {path}. {INIT_HINT}")
    return load_yaml(path, "session.yaml")


def save_artifact(data: dict[str, Any]) -> None:
    data["updated_at"] = utc_now()
    save_yaml(session_file(), data)


def ensure_project_match(data: dict[str, Any]) -> ProjectContext:
    context = active_context()
    actual = str(data.get("project_id", "")).strip()
    if actual != context.project_id:
        raise SessionError(
            "project_id pada session.yaml tidak sesuai active project. "
            f"Expected: {context.project_id}; Found: {actual or '-'}"
        )
    return context


# ---------------------------------------------------------------------------
# Scope / account validation
# ---------------------------------------------------------------------------

def load_scope_baseline() -> dict[str, Any]:
    path = project_root() / "01-preparation" / "scope" / "scope.yaml"
    data = load_yaml(path, "scope.yaml")

    if str(data.get("project_id", "")).strip() != active_context().project_id:
        raise SessionError("project_id scope.yaml tidak sesuai active project.")

    return data


def scope_target(scope_data: dict[str, Any]) -> dict[str, Any]:
    scope = scope_data.get("scope")
    if not isinstance(scope, dict):
        raise SessionError("scope.yaml: field 'scope' tidak valid.")

    in_scope = scope.get("in_scope")
    if not isinstance(in_scope, list) or not in_scope:
        raise SessionError("scope.yaml: scope.in_scope tidak tersedia.")

    for item in in_scope:
        if not isinstance(item, dict):
            continue

        scope_type = str(item.get("type", "")).strip().lower()
        value = str(item.get("value", "")).strip()
        if scope_type in {"domain", "hostname", "url"} and value:
            return item

        for key in ("hostname", "domain", "host", "url", "target"):
            if str(item.get(key, "")).strip():
                return item

    return in_scope[0] if isinstance(in_scope[0], dict) else {}


def normalize_url(url: str, base: str = "") -> str:
    value = str(url or "").strip()
    if not value:
        raise SessionError("URL tidak boleh kosong.")

    if base:
        value = urljoin(base.rstrip("/") + "/", value)

    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise SessionError(f"URL tidak valid atau bukan HTTP/HTTPS: {value}")

    return value


def target_from_context() -> tuple[str, str]:
    data = load_scope_baseline()
    item = scope_target(data)

    scope_type = str(item.get("type", "")).strip().lower()
    value = str(item.get("value") or item.get("hostname") or "").strip()

    hostname = ""
    url = ""

    if value.startswith(("http://", "https://")):
        url = value.rstrip("/")
        hostname = urlparse(url).hostname or value
    elif scope_type in {"domain", "hostname"} and value:
        hostname = value

    if not hostname:
        for key in ("hostname", "domain", "host"):
            candidate = str(item.get(key, "")).strip()
            if candidate:
                hostname = candidate
                break

    if not url:
        for key in ("url", "target"):
            candidate = str(item.get(key, "")).strip()
            if candidate:
                url = candidate.rstrip("/")
                break

    if not hostname and url:
        hostname = urlparse(url).hostname or ""

    if not hostname:
        raise SessionError("Hostname/domain pada scope.yaml tidak dapat ditentukan.")

    ports = item.get("ports") if isinstance(item.get("ports"), list) else []
    normalized_ports: list[int] = []
    for port in ports:
        try:
            normalized_ports.append(int(port))
        except (TypeError, ValueError):
            continue

    if not url:
        if 443 in normalized_ports:
            url = f"https://{hostname}"
        elif 80 in normalized_ports:
            url = f"http://{hostname}"
        else:
            url = f"https://{hostname}"

    return hostname, normalize_url(url)


def validate_target_url(url: str) -> str:
    hostname, base_url = target_from_context()
    normalized = normalize_url(url, base_url)
    target_host = (urlparse(normalized).hostname or "").lower()
    if target_host != hostname.lower():
        raise SessionError(
            "URL berada di luar hostname scope aktif. "
            f"Expected: {hostname}; Found: {target_host or '-'}"
        )
    return normalized


def account_file() -> Path:
    return project_root() / "01-preparation" / "account" / "accounts.yaml"


def load_account_baseline() -> dict[str, Any]:
    path = account_file()
    data = load_yaml(path, "accounts.yaml")

    if str(data.get("project_id", "")).strip() != active_context().project_id:
        raise SessionError("project_id accounts.yaml tidak sesuai active project.")

    schema_version = str(data.get("schema_version", "")).strip()
    if schema_version != "2.0":
        raise SessionError(
            f"schema_version accounts.yaml tidak didukung: {schema_version or '-'}"
        )

    if not isinstance(data.get("accounts"), list):
        raise SessionError("Field 'accounts' pada accounts.yaml harus berupa list.")

    return data


def validate_account(account_id: str) -> dict[str, Any]:
    account_id = str(account_id or "").strip()
    if not account_id:
        raise SessionError("account_id wajib diisi.")

    data = load_account_baseline()
    for item in data["accounts"]:
        if not isinstance(item, dict):
            continue
        if str(item.get("account_id", "")).strip().lower() != account_id.lower():
            continue
        if str(item.get("status", "")).strip().lower() != "active":
            raise SessionError(f"Test account {account_id} tidak active.")
        credentials = item.get("credentials")
        if not isinstance(credentials, dict):
            raise SessionError(f"Test account {account_id} tidak memiliki blok credentials.")
        if not str(credentials.get("username", "")).strip():
            raise SessionError(f"Test account {account_id} tidak memiliki encrypted username.")
        if not str(credentials.get("password", "")).strip():
            raise SessionError(f"Test account {account_id} tidak memiliki encrypted password.")
        return item

    raise SessionError(f"Test account {account_id} tidak ditemukan pada {account_file()}.")


# ---------------------------------------------------------------------------
# Session secret helpers
# ---------------------------------------------------------------------------

def encrypt_session_value(value: str) -> str:
    value = str(value or "")
    if not value:
        raise SessionError("Session value tidak boleh kosong.")
    try:
        return encrypt(value, project_id=active_context().project_id)
    except SecretsError as exc:
        raise SessionError(f"Gagal mengenkripsi session value: {exc}") from exc


def decrypt_session_value(ciphertext: str) -> str:
    if not ciphertext:
        raise SessionError("Encrypted session value kosong.")
    try:
        return decrypt(ciphertext, project_id=active_context().project_id)
    except SecretsError as exc:
        raise SessionError(f"Gagal mendekripsi session value: {exc}") from exc


def verify_encryption_key() -> None:
    try:
        verify_key(active_context().project_id)
    except SecretsError as exc:
        raise SessionError(f"Project encryption key tidak valid: {exc}") from exc


# ---------------------------------------------------------------------------
# Session records
# ---------------------------------------------------------------------------

def session_records(data: dict[str, Any]) -> list[dict[str, Any]]:
    value = data.get("sessions")
    if value is None:
        data["sessions"] = []
        return data["sessions"]
    if not isinstance(value, list):
        raise SessionError("Field 'sessions' pada session.yaml harus berupa list.")
    return [item for item in value if isinstance(item, dict)]


def next_session_id(records: list[dict[str, Any]]) -> str:
    highest = 0
    for item in records:
        match = SESSION_ID_RE.match(str(item.get("session_id", "")))
        if match:
            try:
                highest = max(highest, int(str(item["session_id"])[2:]))
            except ValueError:
                pass
    return f"S-{highest + 1:03d}"


def find_session(data: dict[str, Any], session_id: str) -> dict[str, Any]:
    wanted = str(session_id or "").strip().upper()
    for item in session_records(data):
        if str(item.get("session_id", "")).upper() == wanted:
            return item
    raise SessionError(f"Session {session_id} tidak ditemukan.")


def public_session_record(record: dict[str, Any]) -> dict[str, Any]:
    result = dict(record)
    auth = dict(result.get("authentication") or {})
    if "value_encrypted" in auth:
        auth["value_encrypted"] = "[ENCRYPTED]"
    result["authentication"] = auth
    return result


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------

def response_body_info(response: requests.Response) -> dict[str, Any]:
    raw = response.content[:DEFAULT_MAX_BODY_BYTES]
    try:
        text = raw.decode(response.encoding or "utf-8", errors="replace")
    except Exception:
        text = raw.decode("utf-8", errors="replace")

    return {
        "body_length_bytes": len(response.content),
        "body_truncated": len(response.content) > DEFAULT_MAX_BODY_BYTES,
        "body_sha256": hashlib.sha256(response.content).hexdigest(),
        "body_sample": text[:BODY_SAMPLE_CHARS],
    }


def safe_headers(response: requests.Response) -> dict[str, str]:
    result: dict[str, str] = {}
    for key, value in response.headers.items():
        if key.lower() in {"authorization", "proxy-authorization", "cookie", "set-cookie"}:
            result[key] = "[REDACTED]"
        else:
            result[key] = str(value)
    return result


def cookie_attributes_from_response(response: requests.Response) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    raw_values: list[str] = []
    try:
        raw_values = response.raw.headers.get_all("Set-Cookie") or []
    except Exception:
        raw = response.headers.get("Set-Cookie")
        if raw:
            raw_values = [raw]

    for raw_value in raw_values:
        cookie = SimpleCookie()
        try:
            cookie.load(raw_value)
        except Exception:
            records.append({"parse_error": True, "raw": "[REDACTED]"})
            continue

        for name, morsel in cookie.items():
            records.append({
                "name": name,
                "secure": bool(morsel["secure"]),
                "httponly": bool(morsel["httponly"]),
                "samesite": morsel["samesite"] or None,
                "path": morsel["path"] or None,
                "domain": morsel["domain"] or None,
                "max_age_present": bool(morsel["max-age"]),
                "expires_present": bool(morsel["expires"]),
                "value": "[REDACTED]",
            })

    return records


def build_cookie_session(record: dict[str, Any]) -> requests.Session:
    auth = record.get("authentication")
    if not isinstance(auth, dict):
        raise SessionError("Authentication metadata session tidak valid.")

    name = str(auth.get("name", "")).strip()
    encrypted = str(auth.get("value_encrypted", "")).strip()
    if not name or not encrypted:
        raise SessionError("Session cookie/token belum memiliki name dan encrypted value.")

    value = decrypt_session_value(encrypted)
    session = requests.Session()
    cookie_type = str(auth.get("type", "cookie")).lower()

    if cookie_type == "cookie":
        session.cookies.set(
            name,
            value,
            domain=urlparse(str(record.get("target", {}).get("url", ""))).hostname or None,
            path=str(auth.get("path") or "/"),
        )
    else:
        header_name = str(auth.get("header_name") or "Authorization")
        session.headers.update({header_name: value})

    value = ""
    return session


# ---------------------------------------------------------------------------
# Browser launcher & authentication helpers
# ---------------------------------------------------------------------------

KNOWN_SESSION_COOKIE_NAMES = {
    "phpsessid",
    "laravel_session",
    "ci_session",
    "session",
    "sid",
    "jsessionid",
}
HUMAN_CHALLENGE_MARKERS = (
    "cloudflare turnstile",
    "cf-turnstile",
    "challenges.cloudflare.com",
    "g-recaptcha",
    "recaptcha",
    "hcaptcha",
    "captcha",
    "human verification",
    "human verification required",
    "verify you are human",
    "checking your browser",
    "challenge-platform",
)
USERNAME_FIELD_NAMES = ("username", "user", "userid", "user_id", "email", "login")
PASSWORD_FIELD_NAMES = ("password", "pass", "passwd")
DEFAULT_LOGIN_PATHS = ("/login", "/loginuser")


def _launch_browser(playwright: Any, headless: bool = False) -> Any:
    """Launch a normal maximized browser window for manual human interaction."""
    args = ["--disable-blink-features=AutomationControlled"]
    if not headless:
        args.append("--start-maximized")

    launch_kwargs: dict[str, Any] = {
        "headless": headless,
        "args": args,
        "ignore_default_args": ["--enable-automation"],
    }
    if not headless:
        try:
            return playwright.chromium.launch(channel="chrome", **launch_kwargs)
        except Exception:
            pass
    return playwright.chromium.launch(**launch_kwargs)


def html_human_interaction_info(html: str) -> dict[str, Any]:
    lower = str(html or "").lower()
    matches: list[str] = []
    for marker in HUMAN_CHALLENGE_MARKERS:
        if marker in lower and marker not in matches:
            matches.append(marker)
    return {
        "detected": bool(matches),
        "classification": (
            "human-interaction-required" if matches else "no-human-interaction-detected"
        ),
        "markers": matches,
    }


def login_url_from_target(base_url: str) -> str:
    parsed = urlparse(base_url)
    root = f"{parsed.scheme}://{parsed.netloc}"
    return urljoin(root.rstrip("/") + "/", "login")


def parse_login_form(html: str, page_url: str) -> dict[str, Any]:
    try:
        from bs4 import BeautifulSoup
    except ImportError as exc:
        raise SessionError(
            "BeautifulSoup belum terinstall; diperlukan untuk parsing login form."
        ) from exc

    soup = BeautifulSoup(html, "html.parser")
    password_input = soup.find("input", attrs={"type": re.compile("^password$", re.I)})
    if password_input is None:
        raise SessionError("Form login tidak memiliki input password.")

    form = password_input.find_parent("form")
    if form is None:
        forms = soup.find_all("form")
        form = forms[0] if forms else None
    if form is None:
        raise SessionError("Form login tidak ditemukan.")

    def attr_name(element: Any) -> str:
        return str(element.get("name") or element.get("id") or "").strip()

    password_name = attr_name(password_input)
    if not password_name:
        raise SessionError("Input password tidak memiliki name/id yang dapat digunakan.")

    username_input = None
    inputs = form.find_all("input")
    for item in inputs:
        input_type = str(item.get("type") or "text").lower()
        name = attr_name(item).lower()
        autocomplete = str(item.get("autocomplete") or "").lower()
        if input_type in {"hidden", "password", "submit", "button", "checkbox", "radio", "file"}:
            continue
        if name in USERNAME_FIELD_NAMES or "username" in name or "email" in name:
            username_input = item
            break
        if autocomplete in {"username", "email"}:
            username_input = item
            break

    if username_input is None:
        for item in inputs:
            input_type = str(item.get("type") or "text").lower()
            if input_type in {"text", "email"} and attr_name(item):
                username_input = item
                break

    if username_input is None:
        raise SessionError("Input username/email pada form login tidak ditemukan.")

    username_name = attr_name(username_input)
    action = urljoin(page_url, str(form.get("action") or page_url))
    method = str(form.get("method") or "post").lower()

    fields: dict[str, str] = {}
    for item in inputs:
        input_type = str(item.get("type") or "text").lower()
        name = attr_name(item)
        if not name or input_type in {"submit", "button", "file", "image"}:
            continue
        if input_type in {"checkbox", "radio"} and not item.has_attr("checked"):
            continue
        fields[name] = str(item.get("value") or "")

    return {
        "action": action,
        "method": method,
        "username_name": username_name,
        "password_name": password_name,
        "fields": fields,
        "human_interaction": html_human_interaction_info(html),
    }


def session_cookie_from_cookies(
    cookies: list[dict[str, Any]],
    preferred_name: str = "",
) -> Optional[dict[str, Any]]:
    preferred = str(preferred_name or "").strip().lower()
    ranked: list[tuple[int, dict[str, Any]]] = []
    for item in cookies:
        name = str(item.get("name") or "").strip()
        lower = name.lower()
        if not name:
            continue

        score = 0
        if preferred and lower == preferred:
            score += 1000
        if lower in KNOWN_SESSION_COOKIE_NAMES:
            score += 500
        if "session" in lower:
            score += 250
        if lower.endswith("_session") or lower.endswith("-session"):
            score += 100
        if item.get("httpOnly") or item.get("httponly"):
            score += 25
        if item.get("secure"):
            score += 10

        if score > 0:
            ranked.append((score, item))

    if not ranked:
        return None

    ranked.sort(key=lambda pair: pair[0], reverse=True)
    return ranked[0][1]


def normalized_cookie_metadata(cookies: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "name": item.get("name"),
            "domain": item.get("domain"),
            "path": item.get("path"),
            "secure": bool(item.get("secure")),
            "httponly": bool(item.get("httpOnly", item.get("httponly", False))),
            "samesite": item.get("sameSite", item.get("samesite")),
            "expires_present": item.get("expires") not in (None, -1, 0),
            "value": "[REDACTED]",
        }
        for item in cookies
    ]


def get_authorized_credentials(account_id: str) -> tuple[str, str]:
    account = validate_account(account_id)
    credentials = account.get("credentials") or {}
    encrypted_username = str(credentials.get("username") or "").strip()
    encrypted_password = str(credentials.get("password") or "").strip()
    if not encrypted_username or not encrypted_password:
        raise SessionError(f"Credential test account {account_id} tidak lengkap.")

    try:
        username = decrypt(encrypted_username, project_id=active_context().project_id)
        password = decrypt(encrypted_password, project_id=active_context().project_id)
    except SecretsError as exc:
        raise SessionError(f"Gagal mendekripsi credential test account {account_id}: {exc}") from exc

    if not username or not password:
        raise SessionError(f"Credential test account {account_id} hasil decrypt kosong.")

    return username, password


def find_login_form_with_requests(
    login_url: str,
    timeout: int,
) -> tuple[requests.Session, requests.Response, dict[str, Any]]:
    session = requests.Session()
    response = session.get(login_url, timeout=timeout, allow_redirects=False)
    if response.status_code >= 500:
        raise SessionError(
            f"GET login mengembalikan HTTP {response.status_code}; "
            "automatic authentication tidak dilanjutkan."
        )
    form = parse_login_form(response.text, response.url or login_url)
    return session, response, form


AUTH_OUTCOME_SUCCESS = "SUCCESS"
AUTH_OUTCOME_FAILED = "FAILED"
AUTH_OUTCOME_UNCONFIRMED = "UNCONFIRMED"

AUTH_REJECTION_STATUSES = {400, 401, 403, 422, 429}
AUTH_FAILURE_MARKERS = (
    "invalid username",
    "invalid password",
    "invalid credentials",
    "incorrect password",
    "incorrect username",
    "wrong password",
    "wrong username",
    "authentication failed",
    "login failed",
    "login gagal",
    "username atau password",
    "username or password",
    "password salah",
    "akun tidak ditemukan",
    "account not found",
    "credentials are incorrect",
    "credential is incorrect",
    "unauthorized",
)
AUTHENTICATED_STATE_MARKERS = (
    "logout",
    "log out",
    "sign out",
    "signout",
    "dashboard",
    "my account",
    "profile",
    "welcome",
)


def _normalized_path(value: str) -> str:
    parsed = urlparse(str(value or ""))
    path = parsed.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    return path.rstrip("/").lower() or "/"


def _auth_url(value: str, base: str = "") -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    try:
        return urljoin(base, raw) if base else raw
    except Exception:
        return raw


def _auth_login_paths(login_url: str, login_action_url: str = "") -> set[str]:
    return {
        item
        for item in (_normalized_path(login_url), _normalized_path(login_action_url), "/login")
        if item
    }


def _body_has_login_form(html: str) -> bool:
    try:
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(str(html or ""), "html.parser")
        return soup.find("input", attrs={"type": re.compile("^password$", re.I)}) is not None
    except Exception:
        return False


def _authentication_failure_reasons(html: str) -> list[str]:
    lower = re.sub(r"\s+", " ", str(html or "").lower())
    return [marker for marker in AUTH_FAILURE_MARKERS if marker in lower]


def _authenticated_state_signals(html: str) -> list[str]:
    lower = re.sub(r"\s+", " ", str(html or "").lower())
    return [marker for marker in AUTHENTICATED_STATE_MARKERS if marker in lower]


def authentication_outcome_engine(
    *,
    login_url: str,
    login_action_url: str = "",
    post_captured: bool,
    post_status: Optional[int],
    location: str = "",
    current_url: str = "",
    session_cookie_present: bool,
    response_body: str = "",
) -> dict[str, Any]:
    reasons: list[str] = []
    normalized_login_paths = _auth_login_paths(login_url, login_action_url)
    resolved_location = _auth_url(location, login_url)
    resolved_current = _auth_url(current_url, login_url)

    destination = resolved_location or resolved_current
    destination_path = _normalized_path(destination)
    failure_markers = _authentication_failure_reasons(response_body)
    login_form_present = _body_has_login_form(response_body)
    state_signals = _authenticated_state_signals(response_body)

    if post_status in AUTH_REJECTION_STATUSES:
        reasons.append(f"authentication response HTTP {post_status} indicates rejection")
    if failure_markers:
        reasons.append("explicit login failure indicator: " + ", ".join(failure_markers[:5]))

    destination_is_login = destination_path in normalized_login_paths or destination_path == "/login"
    if destination_is_login:
        reasons.append("redirect/navigation kembali ke login endpoint")
    if not post_captured:
        reasons.append("authentication POST tidak tertangkap")
    if not session_cookie_present:
        reasons.append("usable session cookie tidak tersedia")
    if login_form_present:
        reasons.append("halaman hasil masih memiliki login form")

    if (
        post_captured
        and post_status not in AUTH_REJECTION_STATUSES
        and not destination_is_login
        and session_cookie_present
        and not failure_markers
        and not login_form_present
        and destination_path not in {"", "/"}
    ):
        outcome = AUTH_OUTCOME_SUCCESS
        reasons.append("post-login page reached without login form/failure indicators")
    elif post_captured and (
        destination_is_login
        or post_status in AUTH_REJECTION_STATUSES
        or failure_markers
        or login_form_present
    ):
        outcome = AUTH_OUTCOME_FAILED
    else:
        outcome = AUTH_OUTCOME_UNCONFIRMED

    return {
        "outcome": outcome,
        "success": outcome == AUTH_OUTCOME_SUCCESS,
        "authentication_outcome": outcome,
        "destination_url": destination,
        "destination_path": destination_path,
        "redirect_away_from_login": bool(
            destination_path and destination_path not in normalized_login_paths
        ),
        "login_form_present": login_form_present,
        "failure_markers": failure_markers,
        "authenticated_state_signals": state_signals,
        "session_cookie_present": session_cookie_present,
        "post_captured": post_captured,
        "post_status": post_status,
        "location": location,
        "reasons": reasons,
        "requires_review": outcome == AUTH_OUTCOME_UNCONFIRMED,
    }


def _post_login_http_verification(
    session: requests.Session,
    destination_url: str,
    login_url: str,
    timeout: int,
) -> dict[str, Any]:
    if not destination_url:
        return {
            "verified": False,
            "status": None,
            "url": "",
            "body": "",
            "reason": "Tidak ada destination URL untuk post-login verification.",
        }

    try:
        response = session.get(destination_url, timeout=timeout, allow_redirects=False)
    except requests.RequestException as exc:
        return {
            "verified": False,
            "status": None,
            "url": destination_url,
            "body": "",
            "reason": f"Post-login verification request gagal: {exc}",
        }

    body = response.text[:DEFAULT_MAX_BODY_BYTES]
    final_path = _normalized_path(response.url or destination_url)
    login_path = _normalized_path(login_url)

    verified = (
        response.status_code < 400
        and final_path != login_path
        and not _body_has_login_form(body)
        and not _authentication_failure_reasons(body)
    )

    return {
        "verified": verified,
        "status": response.status_code,
        "url": response.url or destination_url,
        "body": body,
        "body_info": response_body_info(response),
        "headers": safe_headers(response),
        "login_form_present": _body_has_login_form(body),
        "failure_markers": _authentication_failure_reasons(body),
        "authenticated_state_signals": _authenticated_state_signals(body),
        "reason": (
            "Post-login page tidak kembali ke login dan tidak menunjukkan "
            "login form/failure indicator."
            if verified
            else "Post-login page belum memberikan bukti authenticated state yang cukup."
        ),
    }


def automatic_http_authentication(
    login_url: str,
    username: str,
    password: str,
    preferred_cookie_name: str,
    timeout: int,
) -> dict[str, Any]:
    session, response, form = find_login_form_with_requests(login_url, timeout)

    challenge = form.get("human_interaction") or {}
    if challenge.get("detected"):
        return {
            "success": False,
            "authentication_outcome": AUTH_OUTCOME_UNCONFIRMED,
            "mode": "browser-required",
            "human_interaction_required": True,
            "human_interaction": challenge,
            "reason": "Human interaction challenge detected on login page.",
        }

    fields = dict(form.get("fields") or {})
    fields[str(form["username_name"])] = username
    fields[str(form["password_name"])] = password

    method = str(form.get("method") or "post").upper()
    if method != "POST":
        return {
            "success": False,
            "authentication_outcome": AUTH_OUTCOME_UNCONFIRMED,
            "mode": "http",
            "human_interaction_required": False,
            "reason": f"Login form method {method} tidak didukung untuk automatic POST.",
            "login_get_status": response.status_code,
        }

    try:
        login_response = session.post(
            str(form["action"]),
            data=fields,
            timeout=timeout,
            allow_redirects=False,
        )
    except requests.RequestException as exc:
        return {
            "success": False,
            "authentication_outcome": AUTH_OUTCOME_UNCONFIRMED,
            "mode": "http",
            "human_interaction_required": False,
            "reason": f"HTTP authentication request gagal: {exc}",
        }

    post_challenge = html_human_interaction_info(login_response.text)
    if post_challenge.get("detected"):
        return {
            "success": False,
            "authentication_outcome": AUTH_OUTCOME_UNCONFIRMED,
            "mode": "browser-required",
            "human_interaction_required": True,
            "human_interaction": post_challenge,
            "reason": "Human interaction challenge detected after login submission.",
            "login_status": login_response.status_code,
        }

    cookies = [
        {
            "name": cookie.name,
            "domain": cookie.domain,
            "path": cookie.path,
            "secure": bool(cookie.secure),
            "httponly": False,
            "samesite": None,
            "value": cookie.value,
        }
        for cookie in session.cookies
    ]

    selected = session_cookie_from_cookies(cookies, preferred_cookie_name)
    location = str(login_response.headers.get("Location") or "")
    destination = urljoin(str(response.url or login_url), location) if location else ""

    verification = (
        _post_login_http_verification(session, destination, login_url, timeout)
        if destination
        and _normalized_path(destination) not in _auth_login_paths(
            login_url, str(form.get("action") or "")
        )
        else {
            "verified": False,
            "status": None,
            "url": destination,
            "body": "",
            "reason": "Authentication redirect kembali ke login; post-login verification tidak dilakukan.",
        }
    )

    body = str(verification.get("body") or "")
    engine = authentication_outcome_engine(
        login_url=login_url,
        login_action_url=str(form.get("action") or ""),
        post_captured=True,
        post_status=login_response.status_code,
        location=location,
        current_url=str(verification.get("url") or destination),
        session_cookie_present=bool(selected),
        response_body=body,
    )

    if engine["outcome"] == AUTH_OUTCOME_SUCCESS and not verification.get("verified"):
        engine["outcome"] = AUTH_OUTCOME_UNCONFIRMED
        engine["success"] = False
        engine["authentication_outcome"] = AUTH_OUTCOME_UNCONFIRMED
        engine["requires_review"] = True
        engine["reasons"].append(
            "post-login verification tidak mengonfirmasi authenticated state"
        )

    return {
        "success": bool(engine["success"]),
        "authentication_outcome": engine["outcome"],
        "mode": "http",
        "human_interaction_required": False,
        "login_get_status": response.status_code,
        "login_status": login_response.status_code,
        "location": location,
        "post_login_url": str(verification.get("url") or destination or ""),
        "cookies": normalized_cookie_metadata(cookies),
        "selected_cookie": {**selected, "value": "[REDACTED]"} if selected else None,
        "session_value": selected.get("value") if selected else "",
        "post_login_verification": {k: v for k, v in verification.items() if k != "body"},
        "authentication_engine": engine,
        "requires_review": bool(engine["requires_review"]),
        "reason": (
            "Authorized HTTP login berhasil dan post-login authenticated state terverifikasi."
            if engine["success"]
            else f"Authentication outcome {engine['outcome']}: " + "; ".join(engine["reasons"])
        ),
    }


def _debug_cookie_key(cookie: dict[str, Any]) -> tuple[str, str, str]:
    return (
        str(cookie.get("name") or ""),
        str(cookie.get("domain") or ""),
        str(cookie.get("path") or "/"),
    )


def _debug_cookie_map(cookies: list[dict[str, Any]]) -> dict[tuple[str, str, str], dict[str, Any]]:
    return {_debug_cookie_key(item): item for item in cookies}


def _debug_safe_post_fields(post_data: str) -> list[dict[str, str]]:
    if not post_data:
        return []
    sensitive_tokens = (
        "password", "passwd", "pass", "pwd", "csrf", "xsrf",
        "token", "secret", "authorization", "cookie", "session",
    )
    fields: list[dict[str, str]] = []
    try:
        parsed = parse_qsl(post_data, keep_blank_values=True)
    except Exception:
        return [{"name": "[UNPARSED_BODY]", "value": "[REDACTED]"}]

    for name, value in parsed:
        lower = str(name).strip().lower()
        sensitive = any(token in lower for token in sensitive_tokens)
        fields.append({"name": str(name), "value": "[REDACTED]" if sensitive else str(value)})
    return fields


def _debug_print_cookies(title: str, cookies: list[dict[str, Any]]) -> None:
    print()
    print("=" * 72)
    print(title)
    print("=" * 72)
    if not cookies:
        print("(tidak ada cookie)")
        return
    for cookie in cookies:
        print(f"Name       : {cookie.get('name', '-')}")
        print(f"Value      : {cookie.get('value', '')}")
        print(f"Domain     : {cookie.get('domain', '-')}")
        print(f"Path       : {cookie.get('path', '-')}")
        print(f"HttpOnly   : {bool(cookie.get('httpOnly', cookie.get('httponly', False)))}")
        print(f"Secure     : {bool(cookie.get('secure', False))}")
        print(f"SameSite   : {cookie.get('sameSite', cookie.get('samesite')) or '-'}")
        print(f"Expires    : {cookie.get('expires', '-')}")
        print("-" * 72)


def _debug_print_cookie_comparison(
    before: list[dict[str, Any]],
    after: list[dict[str, Any]],
    preferred_name: str = "",
) -> dict[str, Any]:
    before_map = _debug_cookie_map(before)
    after_map = _debug_cookie_map(after)

    before_names = {str(item.get("name") or "") for item in before}
    after_names = {str(item.get("name") or "") for item in after}

    added = sorted(after_names - before_names)
    removed = sorted(before_names - after_names)
    changed: list[str] = []
    unchanged: list[str] = []

    for key in sorted(set(before_map) & set(after_map)):
        if str(before_map[key].get("value") or "") != str(after_map[key].get("value") or ""):
            changed.append(str(key[0]))
        else:
            unchanged.append(str(key[0]))

    preferred_changed = False
    preferred_before = None
    preferred_after = None
    if preferred_name:
        wanted = preferred_name.lower()
        for key, item in before_map.items():
            if str(key[0]).lower() == wanted:
                preferred_before = item
                break
        for key, item in after_map.items():
            if str(key[0]).lower() == wanted:
                preferred_after = item
                break

        if (preferred_before is None) != (preferred_after is None):
            preferred_changed = True
        elif preferred_before is not None and preferred_after is not None:
            preferred_changed = (
                str(preferred_before.get("value") or "")
                != str(preferred_after.get("value") or "")
            )

    print()
    print("=" * 72)
    print(" COOKIE / SESSION COMPARISON")
    print("=" * 72)
    print(f"Cookies sebelum : {len(before)}")
    print(f"Cookies sesudah : {len(after)}")
    print(f"Cookie baru     : {', '.join(added) if added else '-'}")
    print(f"Cookie hilang   : {', '.join(removed) if removed else '-'}")
    print(f"Cookie berubah  : {', '.join(sorted(set(changed))) if changed else '-'}")
    print(f"Cookie tetap    : {', '.join(sorted(set(unchanged))) if unchanged else '-'}")

    if preferred_name:
        print()
        print(f"Preferred cookie: {preferred_name}")
        print(
            "Status          : "
            + ("BERUBAH/DITERBITKAN ULANG" if preferred_changed else "TIDAK BERUBAH")
        )

    return {
        "added": added,
        "removed": removed,
        "changed": sorted(set(changed)),
        "unchanged": sorted(set(unchanged)),
        "preferred_name": preferred_name,
        "preferred_changed": preferred_changed,
        "preferred_before": preferred_before,
        "preferred_after": preferred_after,
    }


def browser_authentication(
    login_url: str,
    username: str,
    password: str,
    preferred_cookie_name: str,
    timeout: int,
    browser_wait: int,
) -> dict[str, Any]:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise SessionError(
            "Playwright belum terinstall; browser emulator diperlukan karena "
            "login membutuhkan human interaction."
        ) from exc

    timeout_ms = max(5, int(timeout)) * 1000
    wait_seconds = max(30, int(browser_wait))

    with sync_playwright() as playwright:
        browser = _launch_browser(playwright, headless=False)
        context = browser.new_context(no_viewport=True)
        page = context.new_page()
        page.set_default_timeout(timeout_ms)

        login_post_request: Optional[Any] = None
        login_post_response: Optional[Any] = None
        post_data: str = ""
        navigation_urls: list[str] = []
        login_action_url = ""
        login_method = ""

        def on_request(request: Any) -> None:
            nonlocal login_post_request, post_data
            try:
                if request.method.upper() != "POST" or login_post_request is not None:
                    return
                if login_action_url and str(request.url).rstrip("/") == login_action_url.rstrip("/"):
                    login_post_request = request
                    try:
                        post_data = request.post_data or ""
                    except Exception:
                        post_data = ""
            except Exception:
                return

        def on_response(response: Any) -> None:
            nonlocal login_post_response
            try:
                if login_post_request is not None and response.request is login_post_request:
                    login_post_response = response
            except Exception:
                return

        def on_navigation(frame: Any) -> None:
            try:
                if frame == page.main_frame:
                    current = str(frame.url)
                    if current and (not navigation_urls or navigation_urls[-1] != current):
                        navigation_urls.append(current)
            except Exception:
                return

        page.on("request", on_request)
        page.on("response", on_response)
        page.on("framenavigated", on_navigation)

        try:
            page.goto(login_url, wait_until="domcontentloaded", timeout=timeout_ms)
            navigation_urls.append(page.url)

            page_html = page.content()
            before_cookies = context.cookies()
            challenge = html_human_interaction_info(page_html)

            try:
                browser_form = parse_login_form(page_html, page.url)
                login_action_url = str(browser_form.get("action") or "").strip()
                login_method = str(browser_form.get("method") or "post").upper()
            except SessionError as exc:
                raise SessionError(f"Browser: form login tidak dapat dianalisis: {exc}") from exc

            password_locator = page.locator('input[type="password"]').first
            if password_locator.count() == 0:
                raise SessionError("Browser: input password tidak ditemukan.")

            username_locator = None
            for selector in (
                'input[name="username"]',
                'input[name="email"]',
                'input[name="user"]',
                'input[autocomplete="username"]',
                'input[type="email"]',
                'input[type="text"]',
            ):
                candidate = page.locator(selector).first
                if candidate.count() > 0:
                    username_locator = candidate
                    break

            if username_locator is None:
                raise SessionError("Browser: input username/email tidak ditemukan.")

            username_locator.fill(username)
            password_locator.fill(password)

            print(f"[STEP] Login page      : {page.url}")
            print(f"[STEP] Login method    : {login_method}")
            print(f"[STEP] Login POST URL  : {login_action_url or '-'}")
            print(f"[STEP] HTTP challenge  : {challenge.get('classification')}")
            if challenge.get("markers"):
                print("[INFO] Challenge markers: " + ", ".join(str(x) for x in challenge["markers"]))

            if challenge.get("detected"):
                print(
                    "[INFO] Human interaction diperlukan. "
                    "Selesaikan challenge/login pada browser yang dibuka."
                )
                print(f"[INFO] Browser akan menunggu maksimal {wait_seconds} detik.")
            else:
                submit = page.locator('button[type="submit"], input[type="submit"]').first
                if submit.count() > 0:
                    submit.click()
                else:
                    password_locator.press("Enter")

            deadline = time.monotonic() + wait_seconds
            while time.monotonic() < deadline and login_post_request is None:
                page.wait_for_timeout(250)

            if login_post_request is None:
                after_timeout = context.cookies()
                selected = session_cookie_from_cookies(after_timeout, preferred_cookie_name)
                engine = authentication_outcome_engine(
                    login_url=login_url,
                    login_action_url=login_action_url,
                    post_captured=False,
                    post_status=None,
                    location="",
                    current_url=page.url,
                    session_cookie_present=bool(selected),
                    response_body=page.content(),
                )
                return {
                    "success": False,
                    "authentication_outcome": engine["outcome"],
                    "mode": "browser",
                    "human_interaction_required": bool(challenge.get("detected")),
                    "human_interaction": challenge,
                    "post_captured": False,
                    "login_method": login_method,
                    "login_action_url": login_action_url,
                    "login_status": None,
                    "location": "",
                    "post_login_url": page.url,
                    "navigation_urls": navigation_urls,
                    "url_after_login": page.url,
                    "cookie_before": normalized_cookie_metadata(before_cookies),
                    "cookie_after": normalized_cookie_metadata(after_timeout),
                    "cookie_comparison": _debug_print_cookie_comparison(
                        before_cookies, after_timeout, preferred_cookie_name
                    ),
                    "reason": (
                        "Browser login selesai/timeout tetapi POST login "
                        "yang sesuai dengan form action tidak tertangkap."
                    ),
                    "cookies": normalized_cookie_metadata(after_timeout),
                    "selected_cookie": {**selected, "value": "[REDACTED]"} if selected else None,
                    "session_value": str(selected.get("value") or "") if selected else "",
                }

            response_deadline = time.monotonic() + min(10, max(2, int(browser_wait)))
            while time.monotonic() < response_deadline and login_post_response is None:
                page.wait_for_timeout(100)

            after_cookies = context.cookies()
            selected = session_cookie_from_cookies(after_cookies, preferred_cookie_name)

            login_status: Optional[int] = None
            location = ""
            if login_post_response is not None:
                try:
                    login_status = int(login_post_response.status)
                except Exception:
                    login_status = None
                try:
                    location = str(login_post_response.headers.get("location") or "")
                except Exception:
                    location = ""

            try:
                response_body = page.content()
            except Exception:
                response_body = ""

            engine = authentication_outcome_engine(
                login_url=login_url,
                login_action_url=login_action_url,
                post_captured=True,
                post_status=login_status,
                location=location,
                current_url=page.url,
                session_cookie_present=bool(selected),
                response_body=response_body,
            )

            print()
            print("=" * 72)
            print(" LOGIN POST REQUEST")
            print("=" * 72)
            print(f"Method       : {login_post_request.method}")
            print(f"URL          : {login_post_request.url}")
            print("POST fields:")
            safe_fields = _debug_safe_post_fields(post_data)
            if safe_fields:
                for field in safe_fields:
                    print(f"  {field['name']} = {field['value']}")
            else:
                print("  [body tidak dapat diparse sebagai form-urlencoded]")

            print()
            print("=" * 72)
            print(" LOGIN POST RESPONSE")
            print("=" * 72)
            if login_post_response is not None:
                print(f"Status       : {login_status}")
                print(f"Location     : {location or '-'}")
            else:
                print("Status       : [NOT CAPTURED]")
                print("Location     : -")

            print()
            print("=" * 72)
            print(" NAVIGATION")
            print("=" * 72)
            for item in navigation_urls or ["[none]"]:
                print(f"  {item}")

            comparison = _debug_print_cookie_comparison(
                before_cookies, after_cookies, preferred_cookie_name
            )
            authenticated_indication = bool(engine["success"])
            preferred_changed = bool(comparison.get("preferred_changed"))
            potential_session_hijacking = bool(
                authenticated_indication
                and preferred_cookie_name
                and not preferred_changed
                and comparison.get("preferred_before") is not None
                and comparison.get("preferred_after") is not None
            )

            print()
            print("BROWSER LOGIN ASSESSMENT")
            print("POST captured          : YES")
            print(f"POST response          : {login_status if login_status is not None else '-'}")
            print(f"Redirect/navigation    : {'YES' if len(navigation_urls) > 1 else 'NO'}")
            print(f"Preferred cookie change: {'YES' if preferred_changed else 'NO'}")
            print(f"Authentication outcome : {engine['outcome']}")
            print(f"Post-login verification: {'PASS' if engine['success'] else 'REVIEW/FAIL'}")
            if engine.get("authenticated_state_signals"):
                print("Authenticated signals : " + ", ".join(engine["authenticated_state_signals"]))
            if engine.get("failure_markers"):
                print("Failure indicators    : " + ", ".join(engine["failure_markers"]))
            if potential_session_hijacking:
                print(
                    "Potential session hijacking: "
                    "REVIEW - session identifier tidak berubah setelah login"
                )

            return {
                "success": authenticated_indication,
                "authentication_outcome": engine["outcome"],
                "mode": "browser",
                "human_interaction_required": bool(challenge.get("detected")),
                "human_interaction": challenge,
                "post_captured": True,
                "login_method": login_method,
                "login_action_url": login_action_url,
                "login_status": login_status,
                "location": location,
                "post_login_url": (
                    urljoin(login_action_url or login_url, location)
                    if location
                    else str(page.url or "")
                ),
                "navigation_urls": navigation_urls,
                "url_after_login": page.url,
                "cookie_before": normalized_cookie_metadata(before_cookies),
                "cookie_after": normalized_cookie_metadata(after_cookies),
                "cookie_comparison": comparison,
                "preferred_cookie_changed": preferred_changed,
                "potential_session_hijacking": potential_session_hijacking,
                "authentication_engine": engine,
                "requires_review": bool(engine.get("requires_review")),
                "reason": (
                    "Authorized browser login completed and authenticated state verified."
                    if authenticated_indication
                    else f"Authentication outcome {engine.get('outcome')}: "
                    + "; ".join(engine.get("reasons") or [])
                ),
                "cookies": normalized_cookie_metadata(after_cookies),
                "selected_cookie": {**selected, "value": "[REDACTED]"} if selected else None,
                "session_value": str(selected.get("value") or "") if selected else "",
            }
        finally:
            browser.close()


def debug_login_browser(
    login_url: str,
    username: str,
    password: str,
    preferred_cookie_name: str,
    timeout: int,
    browser_wait: int,
) -> dict[str, Any]:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise SessionError(
            "Playwright belum terinstall; --debug-login membutuhkan browser."
        ) from exc

    timeout_ms = max(5, int(timeout)) * 1000
    wait_seconds = max(30, int(browser_wait))

    with sync_playwright() as playwright:
        browser = _launch_browser(playwright, headless=False)
        context = browser.new_context(no_viewport=True)
        page = context.new_page()
        page.set_default_timeout(timeout_ms)

        login_post_request: Optional[Any] = None
        login_post_response: Optional[Any] = None
        post_data: str = ""
        navigation_urls: list[str] = []
        login_action_url = ""

        def on_request(request: Any) -> None:
            nonlocal login_post_request, post_data
            try:
                if request.method.upper() != "POST" or login_post_request is not None:
                    return
                if login_action_url and str(request.url).rstrip("/") == login_action_url.rstrip("/"):
                    login_post_request = request
                    try:
                        post_data = request.post_data or ""
                    except Exception:
                        post_data = ""
            except Exception:
                return

        def on_response(response: Any) -> None:
            nonlocal login_post_response
            try:
                if login_post_request is not None and response.request is login_post_request:
                    login_post_response = response
            except Exception:
                return

        def on_navigation(frame: Any) -> None:
            try:
                if frame == page.main_frame:
                    current = str(frame.url)
                    if current and (not navigation_urls or navigation_urls[-1] != current):
                        navigation_urls.append(current)
            except Exception:
                return

        page.on("request", on_request)
        page.on("response", on_response)
        page.on("framenavigated", on_navigation)

        try:
            print()
            print("=" * 72)
            print(" DEBUG LOGIN - INTERACTIVE SESSION TRACE")
            print("=" * 72)
            print("[INFO] Browser dibuka dalam mode visible.")
            print("[INFO] Tidak ada bypass Turnstile/CAPTCHA.")
            print("[INFO] Login button TIDAK akan diklik otomatis.")
            print("[INFO] Username/password hanya diisi otomatis.")
            print()

            page.goto(login_url, wait_until="domcontentloaded", timeout=timeout_ms)
            navigation_urls.append(page.url)

            page_html = page.content()
            before_cookies = context.cookies()
            challenge = html_human_interaction_info(page_html)

            try:
                debug_form = parse_login_form(page_html, page.url)
                login_action_url = str(debug_form.get("action") or "").strip()
                login_method = str(debug_form.get("method") or "post").upper()
            except SessionError as exc:
                raise SessionError(
                    f"Browser debug: form login tidak dapat dianalisis: {exc}"
                ) from exc

            print(f"[STEP] Login page      : {page.url}")
            print(f"[STEP] Login method    : {login_method}")
            print(f"[STEP] Login POST URL  : {login_action_url or '-'}")
            print(f"[STEP] HTTP challenge  : {challenge.get('classification')}")
            if challenge.get("markers"):
                print("[INFO] Challenge markers: " + ", ".join(str(x) for x in challenge["markers"]))

            _debug_print_cookies(" COOKIE / SESSION BEFORE LOGIN", before_cookies)

            password_locator = page.locator('input[type="password"]').first
            if password_locator.count() == 0:
                raise SessionError("Browser debug: input password tidak ditemukan.")

            username_locator = None
            for selector in (
                'input[name="username"]',
                'input[name="email"]',
                'input[name="user"]',
                'input[autocomplete="username"]',
                'input[type="email"]',
                'input[type="text"]',
            ):
                candidate = page.locator(selector).first
                if candidate.count() > 0:
                    username_locator = candidate
                    break

            if username_locator is None:
                raise SessionError("Browser debug: input username/email tidak ditemukan.")

            username_locator.fill(username)
            password_locator.fill(password)

            print()
            print("[PASS] Username otomatis diisi.")
            print("[PASS] Password otomatis diisi.")
            print()
            print("[ACTION] Silakan lakukan langkah berikut pada browser:")
            print("         1. Selesaikan Turnstile/human interaction jika ada.")
            print("         2. Klik tombol Login.")
            print("         3. Jangan tutup browser sebelum hasil POST tampil.")
            print()
            print(f"[INFO] Menunggu POST login maksimal {wait_seconds} detik...")

            deadline = time.monotonic() + wait_seconds
            while time.monotonic() < deadline and login_post_request is None:
                page.wait_for_timeout(250)

            if login_post_request is None:
                after_timeout = context.cookies()
                print()
                print("[WARN] POST login belum tertangkap.")
                _debug_print_cookies(" COOKIE / SESSION AT TIMEOUT", after_timeout)
                comparison = _debug_print_cookie_comparison(
                    before_cookies, after_timeout, preferred_cookie_name
                )
                return {
                    "success": False,
                    "mode": "debug-browser",
                    "debug_only": True,
                    "post_captured": False,
                    "human_interaction_required": bool(challenge.get("detected")),
                    "cookie_before": before_cookies,
                    "cookie_after": after_timeout,
                    "cookie_comparison": comparison,
                    "reason": "POST login belum tertangkap dalam waktu tunggu.",
                }

            print()
            print("=" * 72)
            print(" LOGIN POST REQUEST")
            print("=" * 72)
            print(f"Method       : {login_post_request.method}")
            print(f"URL          : {login_post_request.url}")
            print(f"Resource type: {getattr(login_post_request, 'resource_type', 'unknown')}")

            safe_fields = _debug_safe_post_fields(post_data)
            print("POST fields:")
            if safe_fields:
                for field in safe_fields:
                    print(f"  {field['name']} = {field['value']}")
            else:
                print("  [body tidak dapat diparse sebagai form-urlencoded]")

            response_deadline = time.monotonic() + max(10, min(wait_seconds, 30))
            while login_post_response is None and time.monotonic() < response_deadline:
                page.wait_for_timeout(100)

            if login_post_response is not None:
                print()
                print("=" * 72)
                print(" LOGIN POST RESPONSE")
                print("=" * 72)
                print(f"Status       : {login_post_response.status}")
                print(f"Status text  : {login_post_response.status_text}")
                print(f"Response URL : {login_post_response.url}")
                print(f"Location     : {login_post_response.headers.get('location', '') or '-'}")
            else:
                print("\n[WARN] Response untuk POST login belum tertangkap.")

            page.wait_for_timeout(1500)
            after_cookies = context.cookies()

            print()
            print("=" * 72)
            print(" NAVIGATION AFTER LOGIN POST")
            print("=" * 72)
            print(f"Current URL   : {page.url}")
            for index, url in enumerate(navigation_urls, start=1):
                print(f"{index:02d}. {url}")

            _debug_print_cookies(" COOKIE / SESSION AFTER LOGIN", after_cookies)
            comparison = _debug_print_cookie_comparison(
                before_cookies, after_cookies, preferred_cookie_name
            )

            post_status = login_post_response.status if login_post_response is not None else None
            location = (
                login_post_response.headers.get("location", "")
                if login_post_response is not None
                else ""
            )

            try:
                debug_body = page.content()
            except Exception:
                debug_body = ""

            debug_engine = authentication_outcome_engine(
                login_url=login_url,
                login_action_url=login_action_url,
                post_captured=login_post_response is not None,
                post_status=post_status,
                location=location,
                current_url=page.url,
                session_cookie_present=bool(
                    session_cookie_from_cookies(after_cookies, preferred_cookie_name)
                ),
                response_body=debug_body,
            )
            apparent_success = bool(debug_engine["success"])
            potential_session_hijacking = bool(
                apparent_success
                and comparison["preferred_name"]
                and not comparison["preferred_changed"]
                and comparison["preferred_before"]
                and comparison["preferred_after"]
            )

            print()
            print("=" * 72)
            print(" DEBUG LOGIN ASSESSMENT")
            print("=" * 72)
            print("POST captured          : YES")
            print(f"POST response          : {post_status or 'unknown'}")
            print(
                "Redirect/navigation    : "
                + ("YES" if debug_engine["redirect_away_from_login"] or location else "NO")
            )
            print(
                "Preferred cookie change: "
                + ("YES" if comparison["preferred_changed"] else "NO")
            )
            print(f"Authentication outcome : {debug_engine['outcome']}")
            print(f"Post-login verification: {'PASS' if debug_engine['success'] else 'FAIL/REVIEW'}")
            if debug_engine.get("failure_markers"):
                print("Failure indicators      : " + ", ".join(debug_engine["failure_markers"]))
            print(
                "Potential session hijacking: "
                + (
                    "REVIEW - session identifier tidak berubah setelah login"
                    if potential_session_hijacking
                    else "NOT OBSERVED"
                )
            )

            return {
                "success": apparent_success,
                "authentication_outcome": debug_engine["outcome"],
                "mode": "debug-browser",
                "debug_only": True,
                "post_captured": True,
                "potential_session_hijacking": potential_session_hijacking,
                "requires_review": bool(
                    potential_session_hijacking or debug_engine.get("requires_review")
                ),
                "authentication_engine": debug_engine,
                "human_interaction_required": bool(challenge.get("detected")),
                "human_interaction": challenge,
                "login_post": {
                    "method": login_post_request.method,
                    "url": login_post_request.url,
                    "post_fields": safe_fields,
                    "status": post_status,
                    "location": location,
                    "response_url": login_post_response.url if login_post_response is not None else "",
                },
                "navigation": navigation_urls,
                "current_url": page.url,
                "cookie_before": before_cookies,
                "cookie_after": after_cookies,
                "cookie_comparison": comparison,
                "reason": (
                    "Authentication outcome SUCCESS dan post-login state terverifikasi."
                    if apparent_success
                    else f"Authentication outcome {debug_engine.get('outcome')}: "
                    + "; ".join(debug_engine.get("reasons") or [])
                ),
            }
        finally:
            browser.close()


def capture_authorized_session(
    base_url: str,
    username: str,
    password: str,
    preferred_cookie_name: str,
    timeout: int,
    browser_wait: int,
) -> dict[str, Any]:
    login_url = login_url_from_target(base_url)
    print(f"[STEP] Login URL        : {login_url}")
    print("[STEP] Authentication  : HTTP automatic-first")

    result = automatic_http_authentication(
        login_url=login_url,
        username=username,
        password=password,
        preferred_cookie_name=preferred_cookie_name,
        timeout=timeout,
    )

    if result.get("success"):
        print("[PASS] Login otomatis berhasil; authentication outcome = SUCCESS.")
        return result

    if result.get("human_interaction_required"):
        print("[INFO] Human interaction terdeteksi; berpindah ke Playwright browser.")
        return browser_authentication(
            login_url=login_url,
            username=username,
            password=password,
            preferred_cookie_name=preferred_cookie_name,
            timeout=timeout,
            browser_wait=browser_wait,
        )

    return result


def record_authentication_state(
    data: dict[str, Any],
    *,
    attempted: bool,
    mode: str,
    human_required: bool,
    credentials_available: Optional[bool],
    reason: str,
) -> None:
    summary = data.setdefault("summary", {})
    source_status = data.setdefault("source_status", {})

    summary["authentication_attempted"] = bool(attempted)
    summary["authentication_mode"] = mode
    summary["human_interaction_required"] = bool(human_required)
    summary["valid_credentials_available"] = credentials_available
    source_status["authentication"] = "completed" if attempted else "not-tested"

    if reason:
        assessment = data.setdefault("assessment", {})
        existing = str(assessment.get("note") or "").strip()
        assessment["note"] = f"{existing} {reason}".strip() if existing else reason


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def cmd_version(_: argparse.Namespace) -> int:
    print(f"BrebesKab-CSIRT-Tools session.py v{SCRIPT_VERSION}")
    print(f"Checklist: {CHECKLIST_ID} {CHECKLIST_NAME}")
    print(f"Schema   : {SCHEMA_VERSION}")
    print(
        "Method   : authentication outcome engine + authorized session + "
        "cookie/security attribute + bounded reuse/invalidation/replay assessment"
    )
    print("Storage  : encrypted session value using project Fernet key")
    print("Mode     : HTTP automatic-first; Playwright browser when human interaction is required")
    print("Debug    : --debug-login traces POST/redirect/cookie before-after without saving")
    print("CVE      : secondary correlation only; version match != vulnerability")
    return 0


def cmd_init(_: argparse.Namespace) -> int:
    context = active_context()
    verify_encryption_key()
    hostname, base_url = target_from_context()

    path = session_file()
    if path.exists():
        data = load_artifact()
        ensure_project_match(data)

        data.setdefault("tool", {})["version"] = SCRIPT_VERSION
        toolchain = data.setdefault("toolchain", {})
        mandatory = toolchain.setdefault("mandatory", [])
        if "preparation.account" in mandatory:
            mandatory.remove("preparation.account")
        if "BeautifulSoup" not in mandatory:
            mandatory.append("BeautifulSoup")
        if "accounts.yaml" not in mandatory:
            mandatory.append("accounts.yaml")

        data.setdefault("source_status", {}).setdefault("authentication", "not-tested")
        summary = data.setdefault("summary", {})
        summary.setdefault("authentication_attempted", False)
        summary.setdefault("authentication_mode", "not-tested")
        summary.setdefault("human_interaction_required", False)
        summary.setdefault("valid_credentials_available", None)
        summary.setdefault("replay_tested", 0)
        data.setdefault("results", {}).setdefault("replay", [])
        data.setdefault("methodology", {}).setdefault("controlled_session_replay", True)

        save_artifact(data)
        print("[PASS] Authentication Session Management sudah diinisialisasi.")
        print(f"PROJECT : {context.project_id}")
        print(f"TARGET  : {hostname}")
        print(f"FILE    : {path}")
        return 0

    scope_data = load_scope_baseline()
    scope = scope_data.get("scope") or {}
    first_in_scope = (scope.get("in_scope") or [{}])[0]

    data = canonical_empty_artifact(context)
    data["target"].update({
        "hostname": hostname,
        "url": base_url,
        "environment": str(scope.get("environment", "")),
        "assessment_type": str(scope.get("assessment_type", "")),
        "scope_id": str(first_in_scope.get("scope_id", "")) if isinstance(first_in_scope, dict) else "",
    })
    data["source_status"] = {
        "scope": "completed",
        "account": "not-tested",
        "encryption_key": "completed",
        "authentication": "not-tested",
    }
    save_artifact(data)

    print("[PASS] Authentication Session Management berhasil diinisialisasi.")
    print(f"PROJECT : {context.project_id}")
    print(f"TARGET  : {hostname}")
    print(f"FILE    : {path}")
    return 0


def discover_session_cookie_names(
    base_url: str,
    timeout: int = DEFAULT_TIMEOUT,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    response_meta: dict[str, Any] = {
        "url": base_url,
        "method": "GET",
        "status_code": None,
        "human_interaction_required": False,
        "cookies": [],
    }
    try:
        response = requests.get(base_url, timeout=timeout, allow_redirects=False)
    except requests.RequestException as exc:
        raise SessionError(f"Auto discovery session cookie gagal: {exc}") from exc

    response_meta["status_code"] = response.status_code
    response_meta["headers"] = safe_headers(response)
    response_meta["body"] = response_body_info(response)
    cookies = cookie_attributes_from_response(response)
    response_meta["cookies"] = cookies

    csrf_tokens = ("csrf", "xsrf", "csrf_token", "csrf-cookie", "token")
    non_session_names = (
        "remember", "tracking", "analytics", "cookieconsent",
        "consent", "locale", "language", "theme",
    )

    candidates: list[dict[str, Any]] = []
    for item in cookies:
        name = str(item.get("name", "")).strip()
        lower = name.lower()
        if not name:
            continue

        score = 0
        reasons: list[str] = []
        if any(token in lower for token in csrf_tokens):
            score -= 100
            reasons.append("csrf-or-token-like")
        if any(token in lower for token in non_session_names):
            score -= 50
            reasons.append("non-session-like")
        if lower in KNOWN_SESSION_COOKIE_NAMES:
            score += 100
            reasons.append("known-session-name")
        if "session" in lower:
            score += 40
            reasons.append("contains-session")
        if lower.endswith("_session") or lower.endswith("-session"):
            score += 30
            reasons.append("session-suffix")
        if item.get("httponly"):
            score += 10
            reasons.append("httponly")
        if item.get("secure"):
            score += 5
            reasons.append("secure")

        candidate = dict(item)
        candidate["score"] = score
        candidate["reasons"] = reasons
        candidate["classification"] = "session-candidate" if score > 0 else "non-session-cookie"
        candidates.append(candidate)

    candidates.sort(key=lambda x: (x.get("score", -999), x.get("name", "")), reverse=True)
    return candidates, response_meta


def cmd_add(args: argparse.Namespace) -> int:
    context = active_context()
    verify_encryption_key()

    account = validate_account(args.account_id)
    account_id = str(account.get("account_id", args.account_id))

    data = load_artifact()
    ensure_project_match(data)
    records = session_records(data)

    session_type = args.type.lower()
    if session_type not in {"cookie", "header"}:
        raise SessionError("Session type harus 'cookie' atau 'header'.")

    hostname, base_url = target_from_context()
    name = str(args.name or "").strip()

    print("=" * 72)
    print(" Add Authorized Session")
    print("=" * 72)
    print(f"Project ID : {context.project_id}")
    print(f"Account ID : {account_id}")
    print(f"Target     : {base_url}")
    print(f"Type       : {session_type}")
    print()

    try:
        username, password = get_authorized_credentials(account_id)
        credentials_available = True
    except SessionError as exc:
        record_authentication_state(
            data,
            attempted=False,
            mode="not-tested",
            human_required=False,
            credentials_available=False,
            reason=(
                "Valid username/password tidak tersedia untuk test account. "
                "Authenticated session acquisition tidak dilakukan; assessment tetap not-tested."
            ),
        )
        data["source_status"]["account"] = "not-available"
        data["checklist"]["status"] = "completed"
        save_artifact(data)

        print("[WARN] Credential valid tidak tersedia.")
        print(f"[WARN] {exc}")
        print(
            "[PASS] Session Management artifact tetap valid; "
            "authenticated session assessment berstatus not-tested."
        )
        print(f"FILE     : {session_file()}")
        return 0

    preferred_name = name
    if not preferred_name and session_type == "cookie":
        candidates, _ = discover_session_cookie_names(base_url, args.timeout)
        session_candidates = [
            item for item in candidates if item.get("classification") == "session-candidate"
        ]
        if session_candidates:
            preferred_name = str(session_candidates[0].get("name") or "")
            print(f"[PASS] Auto discovery menemukan kandidat session cookie: {preferred_name}")
        elif not args.debug_login:
            print(
                "[INFO] Belum ada session cookie pada GET awal; "
                "nama cookie akan dideteksi setelah authentication."
            )

    if args.debug_login:
        try:
            debug_login_browser(
                login_url=login_url_from_target(base_url),
                username=username,
                password=password,
                preferred_cookie_name=preferred_name,
                timeout=args.timeout,
                browser_wait=args.browser_wait,
            )
        finally:
            username = ""
            password = ""

        print()
        print("[PASS] Debug login trace selesai.")
        print("[INFO] Tidak ada session S-xxx yang dibuat.")
        print("[INFO] session.yaml tidak diubah oleh mode --debug-login.")
        return 0

    result = capture_authorized_session(
        base_url=base_url,
        username=username,
        password=password,
        preferred_cookie_name=preferred_name,
        timeout=args.timeout,
        browser_wait=args.browser_wait,
    )
    username = ""
    password = ""

    record_authentication_state(
        data,
        attempted=True,
        mode=str(result.get("mode") or "unknown"),
        human_required=bool(result.get("human_interaction_required")),
        credentials_available=credentials_available,
        reason=str(result.get("reason") or ""),
    )

    if not result.get("success"):
        data["source_status"]["account"] = "completed"
        data["checklist"]["status"] = "completed"
        outcome = str(
            result.get("authentication_outcome")
            or (result.get("authentication_engine") or {}).get("outcome")
            or AUTH_OUTCOME_UNCONFIRMED
        )
        requires_review = outcome == AUTH_OUTCOME_UNCONFIRMED
        data["assessment"] = {
            "result": "review" if requires_review else "not-tested",
            "finding": False,
            "requires_review": requires_review,
            "note": (
                f"Authentication outcome: {outcome}. Authenticated session tidak disimpan. "
                "Ini bukan bukti authentication/session vulnerability."
            ),
        }
        data["summary"]["requires_review"] = requires_review
        data["summary"]["finding"] = False
        save_artifact(data)

        print("[WARN] Authenticated session belum berhasil diperoleh.")
        print(f"Authentication outcome : {outcome}")
        print(f"[INFO] Reason   : {result.get('reason', '-')}")
        print("[INFO] Session record tidak dibuat.")
        print(f"FILE       : {session_file()}")
        return 0

    selected = result.get("selected_cookie") or {}
    session_value = str(result.get("session_value") or "")
    if session_type == "cookie":
        if not session_value:
            raise SessionError(
                "Authentication berhasil tetapi nilai session cookie tidak tersedia."
            )
        detected_name = str(selected.get("name") or preferred_name).strip()
        if not detected_name:
            raise SessionError(
                "Authentication berhasil tetapi nama session cookie tidak dapat ditentukan."
            )
        name = detected_name
    else:
        raise SessionError(
            "Automatic/browser session capture saat ini menghasilkan cookie. "
            "Gunakan --type cookie untuk authenticated web session."
        )

    encrypted = encrypt_session_value(session_value)
    session_value = ""

    session_id = next_session_id(records)
    record = {
        "session_id": session_id,
        "account_id": account_id,
        "status": "active",
        "target": {"hostname": hostname, "url": base_url},
        "authentication": {
            "type": "cookie",
            "name": name,
            "value_encrypted": encrypted,
            "path": str(selected.get("path") or args.path or "/"),
            "domain": str(selected.get("domain") or args.domain or hostname),
            "secure": bool(selected.get("secure")),
            "httponly": bool(selected.get("httpOnly", selected.get("httponly", False))),
            "samesite": selected.get("sameSite", selected.get("samesite")),
            "outcome": str(
                result.get("authentication_outcome")
                or (result.get("authentication_engine") or {}).get("outcome")
                or AUTH_OUTCOME_SUCCESS
            ),
            "post_login_url": str(result.get("post_login_url") or result.get("url_after_login") or ""),
        },
        "source": {
            "method": "authorized-browser" if result.get("mode") == "browser" else "authorized-automation",
            "human_interaction": bool(result.get("human_interaction_required")),
            "discovery": {
                "mode": str(result.get("mode") or "unknown"),
                "selected_name": name,
                "url": login_url_from_target(base_url),
                "human_interaction": result.get("human_interaction") or {},
            },
        },
        "created_at": utc_now(),
        "updated_at": utc_now(),
    }

    records.append(record)
    data["sessions"] = records
    data["source_status"]["account"] = "completed"
    data["source_status"]["encryption_key"] = "completed"
    data["checklist"]["status"] = "completed"
    potential_session_hijacking = bool(result.get("potential_session_hijacking"))
    requires_review = bool(result.get("requires_review") or potential_session_hijacking)

    data["assessment"] = {
        "result": "review" if requires_review else "pass",
        "finding": False,
        "requires_review": requires_review,
        "note": (
            "Authorized authenticated session captured successfully. "
            "Session value is encrypted at rest."
            + (
                " Session identifier tidak berubah setelah authentication; "
                "controlled session-replay diperlukan untuk konfirmasi."
                if potential_session_hijacking
                else ""
            )
        ),
    }
    data["summary"]["requires_review"] = requires_review
    data["summary"]["finding"] = False
    data["summary"]["sessions_selected"] = len(records)
    save_artifact(data)

    print()
    print(f"[PASS] Session {session_id} berhasil ditangkap dan disimpan.")
    print("TYPE     : cookie")
    print(f"NAME     : {name}")
    print("VALUE    : [ENCRYPTED]")
    print(f"MODE     : {result.get('mode', '-')}")
    print(f"HUMAN    : {bool(result.get('human_interaction_required'))}")
    print(f"FILE     : {session_file()}")
    return 0


def cmd_list(_: argparse.Namespace) -> int:
    data = load_artifact()
    ensure_project_match(data)
    records = session_records(data)

    print("=" * 72)
    print(" Authentication Sessions")
    print("=" * 72)
    print(f"Project ID : {active_context().project_id}")
    print(f"Total      : {len(records)}")
    print()

    if not records:
        print("[INFO] Belum ada session.")
        return 0

    for record in records:
        auth = record.get("authentication") or {}
        print(
            f"{record.get('session_id', '-'):8} "
            f"{record.get('account_id', '-'):10} "
            f"{auth.get('type', '-'):8} "
            f"{auth.get('name', '-'):20} "
            f"{record.get('status', '-')}"
        )
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    data = load_artifact()
    ensure_project_match(data)
    public = public_session_record(find_session(data, args.session_id))

    print("=" * 72)
    print(" Authentication Session")
    print("=" * 72)
    print(f"Session ID : {public.get('session_id', '-')}")
    print(f"Account ID : {public.get('account_id', '-')}")
    print(f"Status     : {public.get('status', '-')}")
    print()
    print("Authentication:")
    for key, value in (public.get("authentication") or {}).items():
        print(f"  {key:16}: {'[ENCRYPTED]' if key == 'value_encrypted' else value}")
    print()
    print(f"Created    : {public.get('created_at', '-')}")
    print(f"Updated    : {public.get('updated_at', '-')}")
    return 0


def cmd_analyze(args: argparse.Namespace) -> int:
    data = load_artifact()
    ensure_project_match(data)
    record = find_session(data, args.session_id)
    target_url = validate_target_url(args.url)
    hostname = str((record.get("target") or {}).get("hostname") or urlparse(target_url).hostname or "")

    print("[STEP] Session Management analysis...")
    print(f"PROJECT : {active_context().project_id}")
    print(f"SESSION : {record.get('session_id')}")
    print(f"ACCOUNT : {record.get('account_id')}")
    print(f"TARGET  : {target_url}")
    print()

    if not (record.get("authentication") or {}).get("value_encrypted"):
        raise SessionError("Session value terenkripsi belum tersedia.")

    session = build_cookie_session(record)
    try:
        response = session.get(target_url, timeout=args.timeout, allow_redirects=False)
    except requests.RequestException as exc:
        raise SessionError(f"Authenticated session request gagal: {exc}") from exc

    body = response_body_info(response)
    reuse_result = {
        "session_id": record.get("session_id"),
        "account_id": record.get("account_id"),
        "url": target_url,
        "status_code": response.status_code,
        "location": response.headers.get("Location", ""),
        "authenticated_indication": response.status_code not in {401, 403},
        "headers": safe_headers(response),
        **body,
        "session_value_logged": False,
        "timestamp": utc_now(),
    }
    cookie_results = cookie_attributes_from_response(response)

    data["results"]["sessions_selected"] = 1
    data["results"]["reuse"] = [reuse_result]
    data["results"]["cookie_security"] = cookie_results
    data["summary"]["sessions_selected"] = 1
    data["summary"]["reuse_tested"] = 1
    data["summary"]["authenticated_access_observed"] = 1 if reuse_result["authenticated_indication"] else 0
    data["summary"]["requires_review"] = False
    data["summary"]["finding"] = False
    data["assessment"] = {
        "result": "pass" if reuse_result["authenticated_indication"] else "not-authenticated",
        "finding": False,
        "requires_review": False,
        "note": (
            "Session reuse tested against an authorized target URL. "
            "A non-401/403 response is evidence of access, not proof that "
            "authorization controls are correct."
        ),
    }
    data["target"]["hostname"] = hostname
    data["target"]["url"] = target_url
    data["checklist"]["status"] = "completed"

    save_json(
        evidence_file(),
        {
            "schema_version": SCHEMA_VERSION,
            "project_id": active_context().project_id,
            "checklist": CHECKLIST_ID,
            "generated_at": utc_now(),
            "session_reuse": reuse_result,
            "cookie_security": cookie_results,
            "errors": [],
        },
    )
    save_artifact(data)

    print("[PASS] Session Management analysis completed.")
    print(f"STATUS          : {response.status_code}")
    print(f"AUTHENTICATED   : {reuse_result['authenticated_indication']}")
    print("SESSION LOGGED  : False")
    print(f"FILE            : {session_file()}")
    print(f"EVIDENCE        : {evidence_file()}")
    return 0


# ---------------------------------------------------------------------------
# Controlled session replay verification
# ---------------------------------------------------------------------------

REPLAY_RESULT_CONFIRMED = "CONFIRMED"
REPLAY_RESULT_REJECTED = "REJECTED"
REPLAY_RESULT_REVIEW = "REVIEW"
REPLAY_RESULT_ERROR = "ERROR"

REPLAY_LOGIN_PATHS = {"/login", "/loginuser", "/signin", "/sign-in"}
REPLAY_AUTHENTICATED_MARKERS = (
    "logout", "log out", "sign out", "signout",
    "dashboard", "my account", "profile", "welcome",
)
REPLAY_FAILURE_MARKERS = (
    "invalid username", "invalid password", "invalid credentials",
    "login failed", "login gagal", "unauthorized", "please login", "please log in",
)


def replay_authenticated_state(
    *,
    response: requests.Response,
    target_url: str,
) -> dict[str, Any]:
    body = response.text[:DEFAULT_MAX_BODY_BYTES]
    normalized_body = re.sub(r"\s+", " ", body.lower())

    final_url = str(response.url or target_url)
    location = str(response.headers.get("Location") or "")
    destination = urljoin(final_url, location) if location else final_url
    destination_path = _normalized_path(destination)

    login_redirect = destination_path in REPLAY_LOGIN_PATHS or any(
        destination_path.startswith(path.rstrip("/") + "/") for path in REPLAY_LOGIN_PATHS
    )
    login_form_present = _body_has_login_form(body)
    failure_markers = [m for m in REPLAY_FAILURE_MARKERS if m in normalized_body]
    authenticated_markers = [m for m in REPLAY_AUTHENTICATED_MARKERS if m in normalized_body]

    if login_redirect or login_form_present or failure_markers:
        result = REPLAY_RESULT_REJECTED
        reason = (
            "Replay ditolak: response kembali ke login endpoint, "
            "menampilkan login form, atau memiliki failure indicator."
        )
    elif response.status_code in {401, 403}:
        result = REPLAY_RESULT_REJECTED
        reason = f"Replay ditolak oleh HTTP {response.status_code}; authenticated access tidak diberikan."
    elif response.status_code >= 500:
        result = REPLAY_RESULT_ERROR
        reason = f"Replay menghasilkan HTTP {response.status_code}; hasil security assessment tidak dapat ditentukan."
    elif response.status_code < 400 and authenticated_markers:
        result = REPLAY_RESULT_CONFIRMED
        reason = "Replay response tidak kembali ke login dan mengandung authenticated-state marker."
    else:
        result = REPLAY_RESULT_REVIEW
        reason = (
            "Replay response tidak menunjukkan login rejection, tetapi "
            "belum memberikan authenticated-state evidence yang cukup."
        )

    return {
        "result": result,
        "reason": reason,
        "status_code": response.status_code,
        "url": final_url,
        "location": location,
        "destination_url": destination,
        "destination_path": destination_path,
        "login_redirect": login_redirect,
        "login_form_present": login_form_present,
        "failure_markers": failure_markers,
        "authenticated_state_markers": authenticated_markers,
        "body_info": response_body_info(response),
        "headers": safe_headers(response),
    }


def replay_target_from_session(record: dict[str, Any], explicit_url: str) -> str:
    if explicit_url:
        return validate_target_url(explicit_url)
    post_login_url = str((record.get("authentication") or {}).get("post_login_url") or "").strip()
    if not post_login_url:
        raise SessionError(
            "Session tidak memiliki authentication.post_login_url. "
            "Gunakan --url untuk menentukan protected endpoint."
        )
    return validate_target_url(post_login_url)


def load_replay_evidence() -> dict[str, Any]:
    path = evidence_file()
    if not path.exists():
        return {
            "schema_version": SCHEMA_VERSION,
            "project_id": active_context().project_id,
            "checklist": CHECKLIST_ID,
            "generated_at": utc_now(),
            "session_replay": [],
            "errors": [],
        }

    try:
        raw = path.read_bytes()
        if raw.startswith(b"\xef\xbb\xbf"):
            raise SessionError("session-probes.json menggunakan UTF-8 BOM.")
        data = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SessionError(f"Evidence JSON tidak dapat dibaca: {path}") from exc

    if not isinstance(data, dict):
        raise SessionError("Root session-probes.json harus berupa object.")
    if str(data.get("project_id", "")).strip() not in {"", active_context().project_id}:
        raise SessionError("project_id pada session-probes.json tidak sesuai active project.")

    data.setdefault("schema_version", SCHEMA_VERSION)
    data.setdefault("project_id", active_context().project_id)
    data.setdefault("checklist", CHECKLIST_ID)
    data.setdefault("session_replay", [])
    data.setdefault("errors", [])
    if not isinstance(data["session_replay"], list):
        raise SessionError("Field session_replay pada session-probes.json harus berupa list.")
    return data


def cmd_replay(args: argparse.Namespace) -> int:
    data = load_artifact()
    ensure_project_match(data)

    record = find_session(data, args.session_id)
    auth = record.get("authentication") or {}

    session_id = str(record.get("session_id") or "").upper()
    account_id = str(record.get("account_id") or "")
    status = str(record.get("status") or "").lower()
    outcome = str(auth.get("outcome") or "").upper()

    if outcome != AUTH_OUTCOME_SUCCESS:
        raise SessionError(
            f"Session {session_id} tidak dapat direplay: "
            f"authentication.outcome harus SUCCESS, found {outcome or '-'}."
        )
    if status != "active":
        raise SessionError(f"Session {session_id} tidak active; controlled replay dibatalkan.")
    if not auth.get("value_encrypted"):
        raise SessionError(f"Session {session_id} tidak memiliki encrypted session value.")
    if str(auth.get("type", "cookie")).lower() != "cookie":
        raise SessionError(
            f"Controlled session replay v{SCRIPT_VERSION} saat ini hanya mendukung session type cookie."
        )

    target_url = replay_target_from_session(record, args.url)
    timeout = max(1, int(args.timeout))
    verify_encryption_key()

    print("=" * 72)
    print(" Controlled Session Replay Verification")
    print("=" * 72)
    print(f"Project ID : {active_context().project_id}")
    print(f"Session ID : {session_id}")
    print(f"Account ID : {account_id}")
    print(f"Target     : {target_url}")
    print("Method     : GET")
    print("Client     : independent requests.Session")
    print()

    session = build_cookie_session(record)
    replay_started = utc_now()
    try:
        response = session.get(target_url, timeout=timeout, allow_redirects=False)
        replay_assessment = replay_authenticated_state(response=response, target_url=target_url)
    except requests.RequestException as exc:
        replay_assessment = {
            "result": REPLAY_RESULT_ERROR,
            "reason": f"Replay request gagal: {exc}",
            "status_code": None,
            "url": target_url,
            "location": "",
            "destination_url": target_url,
            "destination_path": _normalized_path(target_url),
            "login_redirect": False,
            "login_form_present": False,
            "failure_markers": [],
            "authenticated_state_markers": [],
        }

    print(f"Result               : {replay_assessment['result']}")
    print(
        f"Session replay       : "
        f"{'YES' if replay_assessment['result'] == REPLAY_RESULT_CONFIRMED else 'NO/UNCONFIRMED'}"
    )
    print(f"Reason               : {replay_assessment['reason']}")

    replay_record = {
        "session_id": session_id,
        "account_id": account_id,
        "target_url": target_url,
        "method": "GET",
        "client": "independent-requests-session",
        "result": replay_assessment["result"],
        "reason": replay_assessment["reason"],
        "request": {"cookie_name": str(auth.get("name") or ""), "cookie_value": "[REDACTED]"},
        "response": {
            "status_code": replay_assessment.get("status_code"),
            "url": replay_assessment.get("url"),
            "location": replay_assessment.get("location"),
            "destination_url": replay_assessment.get("destination_url"),
            "destination_path": replay_assessment.get("destination_path"),
            "login_redirect": replay_assessment.get("login_redirect"),
            "login_form_present": replay_assessment.get("login_form_present"),
            "failure_markers": replay_assessment.get("failure_markers", []),
            "authenticated_state_markers": replay_assessment.get("authenticated_state_markers", []),
            "headers": replay_assessment.get("headers", {}),
            "body_info": replay_assessment.get("body_info", {}),
        },
        "session_value_logged": False,
        "plaintext_session_persisted": False,
        "timestamp": replay_started,
    }

    replay_results = data.setdefault("results", {}).setdefault("replay", [])
    if not isinstance(replay_results, list):
        replay_results = []
        data["results"]["replay"] = replay_results
    replay_results.append(replay_record)

    summary = data.setdefault("summary", {})
    summary["sessions_selected"] = 1
    summary["replay_tested"] = int(summary.get("replay_tested", 0) or 0) + 1
    if replay_assessment["result"] == REPLAY_RESULT_CONFIRMED:
        summary["authenticated_access_observed"] = max(
            int(summary.get("authenticated_access_observed", 0) or 0), 1
        )
        assessment_result, requires_review, note = (
            "review",
            True,
            "Controlled replay menggunakan authorized SUCCESS session berhasil mencapai "
            "authenticated-state evidence. Session replay confirmed; ini bukan finding otomatis.",
        )
    elif replay_assessment["result"] == REPLAY_RESULT_REJECTED:
        assessment_result, requires_review, note = (
            "pass",
            False,
            "Controlled replay ditolak oleh target atau kembali ke login.",
        )
    elif replay_assessment["result"] == REPLAY_RESULT_REVIEW:
        assessment_result, requires_review, note = (
            "review",
            True,
            "Controlled replay menghasilkan response yang ambigu.",
        )
    else:
        assessment_result, requires_review, note = (
            "error",
            True,
            "Controlled replay gagal dijalankan.",
        )

    data["summary"]["requires_review"] = requires_review
    data["summary"]["finding"] = False
    data["assessment"] = {
        "result": assessment_result,
        "finding": False,
        "requires_review": requires_review,
        "note": note,
    }
    data["checklist"]["status"] = "completed"
    data["target"]["hostname"] = urlparse(target_url).hostname or (data.get("target") or {}).get("hostname", "")
    data["target"]["url"] = target_url

    evidence = load_replay_evidence()
    evidence["generated_at"] = utc_now()
    evidence["session_replay"].append(replay_record)
    save_json(evidence_file(), evidence)
    save_artifact(data)

    print(f"FILE     : {session_file()}")
    print(f"EVIDENCE : {evidence_file()}")
    return 0


def cmd_status(_: argparse.Namespace) -> int:
    path = session_file()
    if not path.exists():
        print("=" * 72)
        print(" Authentication Session Status")
        print("=" * 72)
        print(f"Project ID : {active_context().project_id}")
        print(f"Checklist  : {CHECKLIST_ID}")
        print("Status     : -")
        print("Total      : 0")
        print("Active     : 0")
        print("Revoked    : 0")
        print(f"[INFO] {INIT_HINT}")
        return 0

    data = load_artifact()
    ensure_project_match(data)
    records = session_records(data)

    active = sum(1 for item in records if str(item.get("status", "")).lower() == "active")
    revoked = sum(1 for item in records if str(item.get("status", "")).lower() == "revoked")

    print("=" * 72)
    print(" Authentication Session Status")
    print("=" * 72)
    print(f"Project ID : {active_context().project_id}")
    print(f"Checklist  : {CHECKLIST_ID}")
    print(f"Status     : {(data.get('checklist') or {}).get('status', '-')}")
    print(f"Total      : {len(records)}")
    print(f"Active     : {active}")
    print(f"Revoked    : {revoked}")
    print("[PASS] Authorized session tersedia." if active else "[WARN] Belum ada authorized session aktif.")
    return 0


def cmd_verify(_: argparse.Namespace) -> int:
    path = session_file()
    data = load_artifact()
    context = ensure_project_match(data)

    if str(data.get("schema_version")) != SCHEMA_VERSION:
        raise SessionError(
            f"schema_version harus {SCHEMA_VERSION}; found {data.get('schema_version')}"
        )

    tool = data.get("tool") or {}
    if tool.get("script") != "session.py":
        raise SessionError("tool.script harus session.py.")
    if tool.get("version") != SCRIPT_VERSION:
        raise SessionError(
            f"tool.version tidak sesuai script. Expected {SCRIPT_VERSION}; Found {tool.get('version')}"
        )

    checklist = data.get("checklist") or {}
    if checklist.get("id") != CHECKLIST_ID:
        raise SessionError("checklist.id tidak sesuai.")
    if checklist.get("name") != CHECKLIST_NAME:
        raise SessionError("checklist.name tidak sesuai.")
    if checklist.get("phase") != PHASE_NAME:
        raise SessionError("checklist.phase tidak sesuai.")

    target = data.get("target") or {}
    if target.get("scope_reference") != "01-preparation/scope/scope.yaml":
        raise SessionError("target.scope_reference tidak canonical.")
    if target.get("authorized_ports") != [80, 443]:
        raise SessionError("target.authorized_ports harus [80, 443].")

    methodology = data.get("methodology") or {}
    if methodology.get("session_value_plaintext_in_artifact") is not False:
        raise SessionError("methodology.session_value_plaintext_in_artifact harus false.")
    if methodology.get("session_secret_encryption") != "project Fernet key via preparation.secrets":
        raise SessionError("Metode enkripsi session tidak canonical.")
    if methodology.get("controlled_session_replay", True) is not True:
        raise SessionError("methodology.controlled_session_replay harus true.")

    baseline = data.get("baseline") or {}
    if not baseline.get("account_source"):
        raise SessionError("baseline.account_source wajib ada.")
    if not baseline.get("encryption_key_source"):
        raise SessionError("baseline.encryption_key_source wajib ada.")

    mandatory = (data.get("toolchain") or {}).get("mandatory") or []
    for required in (
        "Python", "requests", "PyYAML", "accounts.yaml",
        "preparation.secrets", "preparation.context", "BeautifulSoup",
    ):
        if required not in mandatory:
            raise SessionError(f"toolchain.mandatory tidak memuat {required}.")

    authentication_status = str((data.get("source_status") or {}).get("authentication", "not-tested"))
    if authentication_status not in {"not-tested", "completed"}:
        raise SessionError("source_status.authentication harus not-tested atau completed.")

    replay_results = (data.get("results") or {}).get("replay", [])
    if replay_results is not None and not isinstance(replay_results, list):
        raise SessionError("results.replay harus berupa list jika tersedia.")
    for replay in replay_results:
        if not isinstance(replay, dict):
            raise SessionError("Setiap results.replay item harus berupa mapping.")
        if not SESSION_ID_RE.match(str(replay.get("session_id", ""))):
            raise SessionError(f"Replay session_id tidak valid: {replay.get('session_id', '-')}")
        if (replay.get("request") or {}).get("cookie_value") != "[REDACTED]":
            raise SessionError("Replay request cookie_value wajib [REDACTED].")
        if replay.get("plaintext_session_persisted") is not False:
            raise SessionError("Replay plaintext_session_persisted harus false.")

    records = session_records(data)
    for record in records:
        sid = str(record.get("session_id", ""))
        if not SESSION_ID_RE.match(sid):
            raise SessionError(f"session_id tidak valid: {sid}")
        if not record.get("account_id"):
            raise SessionError(f"{sid}: account_id wajib ada.")
        auth = record.get("authentication")
        if not isinstance(auth, dict):
            raise SessionError(f"{sid}: authentication wajib mapping.")
        if not auth.get("name"):
            raise SessionError(f"{sid}: authentication.name wajib ada.")
        outcome = str(auth.get("outcome") or "").upper()
        if outcome and outcome not in {AUTH_OUTCOME_SUCCESS, AUTH_OUTCOME_FAILED, AUTH_OUTCOME_UNCONFIRMED}:
            raise SessionError(f"{sid}: authentication.outcome tidak valid: {outcome}")
        encrypted = auth.get("value_encrypted")
        if not isinstance(encrypted, str) or not encrypted or encrypted == "[REDACTED]":
            raise SessionError(f"{sid}: value_encrypted wajib berisi ciphertext valid.")
        plaintext = decrypt_session_value(encrypted)
        if not plaintext:
            raise SessionError(f"{sid}: ciphertext mendekripsi ke nilai kosong.")
        plaintext = ""

    expected_evidence_path = f"{PHASE_DIR}/{SESSION_DIR}/{EVIDENCE_DIR}/{EVIDENCE_FILE}"
    if (data.get("evidence") or {}).get("session_probes") != expected_evidence_path:
        raise SessionError("evidence.session_probes tidak canonical.")
    if not isinstance(data.get("errors"), list):
        raise SessionError("errors harus berupa list.")
    if not isinstance(data.get("notes"), list):
        raise SessionError("notes harus berupa list.")

    raw = path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        raise SessionError("session.yaml menggunakan UTF-8 BOM.")
    raw.decode("utf-8")

    verify_encryption_key()

    print("[PASS] Session Management memenuhi validasi.")
    print(f"[PASS] Checklist : {CHECKLIST_ID} {CHECKLIST_NAME}")
    print(f"[PASS] Project   : {context.project_id}")
    print(f"[PASS] File      : {path}")
    print(f"[PASS] Sessions  : {len(records)}")
    print(
        "[PASS] Session values: encrypted and decryptable."
        if records
        else "[PASS] Authenticated session: belum tersedia; status assessment = not-tested."
    )
    print("[PASS] Encoding  : UTF-8 tanpa BOM")
    return 0


def cmd_remove(args: argparse.Namespace) -> int:
    data = load_artifact()
    ensure_project_match(data)
    records = session_records(data)

    wanted = args.session_id.upper()
    new_records = [r for r in records if str(r.get("session_id", "")).upper() != wanted]
    if len(new_records) == len(records):
        raise SessionError(f"Session {args.session_id} tidak ditemukan.")

    data["sessions"] = new_records
    save_artifact(data)
    print(f"[PASS] Session {wanted} dihapus dari artifact.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    epilog = (
        "Examples / Typical Workflow:\n"
        "  python scripts/authentication/session.py version\n"
        "  python scripts/authentication/session.py init\n"
        "  python scripts/authentication/session.py add --account-id TA-001\n"
        "  python scripts/authentication/session.py add --account-id TA-001 --debug-login\n"
        "  python scripts/authentication/session.py list\n"
        "  python scripts/authentication/session.py show S-001\n"
        "  python scripts/authentication/session.py analyze --session-id S-001 --url /home\n"
        "  python scripts/authentication/session.py replay --session-id S-001\n"
        "  python scripts/authentication/session.py replay --session-id S-001 --url /home\n"
        "  python scripts/authentication/session.py status\n"
        "  python scripts/authentication/session.py verify\n"
        "  python scripts/authentication/session.py remove S-001\n"
        "\n"
        "Notes:\n"
        f"  - {INIT_HINT}\n"
        "  - Session values are encrypted at rest with the project Fernet key.\n"
        "  - Plaintext session values are never persisted to YAML/JSON artifacts.\n"
        "  - --debug-login traces POST/redirect/cookies interactively without saving.\n"
    )
    parser = argparse.ArgumentParser(
        prog="session.py",
        description=(
            f"BrebesKab-CSIRT-Tools - {CHECKLIST_NAME} ({CHECKLIST_ID})\n"
            f"Phase: {PHASE_NAME} ({PHASE_DIR})"
        ),
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    sub = parser.add_subparsers(dest="command", title="Commands", metavar="<command>")
    sub.add_parser("version", help="Tampilkan versi dan metodologi.")
    sub.add_parser("init", help="Inisialisasi canonical session.yaml.")

    add = sub.add_parser("add", help="Tangkap dan simpan authorized session secara terenkripsi.")
    add.add_argument("--account-id", required=True, help="ID test account aktif (mis. TA-001).")
    add.add_argument("--type", choices=("cookie", "header"), default="cookie", help="Jenis session (default: cookie).")
    add.add_argument("--name", default="", help="Nama session cookie/header (auto-discovery jika kosong).")
    add.add_argument("--path", default="/", help="Path cookie (default: /).")
    add.add_argument("--domain", default="", help="Domain cookie (opsional).")
    add.add_argument("--header-name", default="Authorization", help="Nama header jika --type header.")
    add.add_argument("--source-method", choices=("manual-login", "authorized-automation"), default="manual-login", help="Label sumber akuisisi session.")
    add.add_argument("--human-interaction", action="store_true", help="Tandai session diperoleh setelah human interaction.")
    add.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help=f"Timeout request/login HTTP (default: {DEFAULT_TIMEOUT}s).")
    add.add_argument("--browser-wait", type=int, default=300, help="Maksimum waktu browser menunggu login (default: 300s).")
    add.add_argument("--debug-login", action="store_true", help="Mode debug interaktif tanpa menyimpan session ke artifact.")

    sub.add_parser("list", help="Daftar session tanpa menampilkan secret.")

    show = sub.add_parser("show", help="Tampilkan metadata satu session.")
    show.add_argument("session_id", help="Session ID (mis. S-001).")

    analyze = sub.add_parser("analyze", help="Uji bounded reuse authenticated session.")
    analyze.add_argument("--session-id", required=True, help="Session ID aktif (mis. S-001).")
    analyze.add_argument("--url", required=True, help="Protected URL dalam scope (mis. /home).")
    analyze.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help=f"Timeout HTTP request (default: {DEFAULT_TIMEOUT}s).")

    replay = sub.add_parser("replay", help="Lakukan controlled session-replay verification.")
    replay.add_argument("--session-id", required=True, help="Session ID dengan outcome SUCCESS.")
    replay.add_argument("--url", default="", help="Protected URL dalam scope (default: authentication.post_login_url).")
    replay.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help=f"Timeout request replay (default: {DEFAULT_TIMEOUT}s).")

    sub.add_parser("status", help="Tampilkan ringkasan status session.")
    sub.add_parser("verify", help="Validasi canonical artifact dan decryptability ciphertext.")

    remove = sub.add_parser("remove", help="Hapus satu session record dari artifact.")
    remove.add_argument("session_id", help="Session ID yang akan dihapus (mis. S-001).")

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        return 1

    try:
        handlers = {
            "version": cmd_version,
            "init": cmd_init,
            "add": cmd_add,
            "list": cmd_list,
            "show": cmd_show,
            "analyze": cmd_analyze,
            "replay": cmd_replay,
            "status": cmd_status,
            "verify": cmd_verify,
            "remove": cmd_remove,
        }
        return handlers[args.command](args)
    except KeyboardInterrupt:
        print("\n[WARN] Dibatalkan oleh pengguna.")
        return 130
    except SessionError as exc:
        print(f"[FAIL] {exc}")
        return 1
    except Exception as exc:
        print(f"[FAIL] SESSION ERROR: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
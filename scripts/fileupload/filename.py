#!/usr/bin/env python3
"""
BrebesKab-CSIRT-Tools
Checklist 10-003 - File Upload Filename Validation

Purpose
-------
Validate the discovered file-upload surfaces from 10-001 by uploading
BENIGN artifacts using controlled filename variants and observing whether the
application accepts, rejects, renames, normalizes, stores, or exposes them.

This script does NOT execute uploaded files.

Safety boundary
---------------
- Same-origin only.
- Uses candidates produced by discovery.py; it does not crawl for new
  candidates.
- Reuses the existing authenticated session artifact (Phase 06 preferred,
  with Phase 07 fallback).
- Multipart POST is limited to discovered upload candidates.
- Test artifacts are generated locally and are benign.
- PHP test content is marker-only and is never requested for execution.
- Executable formats are never executed.
- No webshell, reverse shell, persistence, command execution, callback,
  credential collection, overwrite, or deletion is performed.
- Automatic findings are conservative. Acceptance of an extension is
  recorded as evidence and normally requires review.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import mimetypes
import re
import struct
import sys
import tempfile
import zlib
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qs, urljoin, urlparse

import requests
import yaml

try:
    SCRIPTS_DIR = Path(__file__).resolve().parents[1]
    if str(SCRIPTS_DIR) not in sys.path:
        sys.path.insert(0, str(SCRIPTS_DIR))
    from context import get_active_project_path, load_active_context
    from secrets import decrypt
except ImportError as exc:
    raise SystemExit(f"[ERROR] Modul context/secrets tidak dapat dimuat: {exc}")

try:
    from form_data_generator import FormPolicy, generate_form_values, to_payload_dict

    HAS_FORM_DATA_GENERATOR = True
except ImportError:
    HAS_FORM_DATA_GENERATOR = False

try:
    from js_validation_extractor import extract_validation_from_sources

    HAS_JS_EXTRACTOR = True
except ImportError:
    HAS_JS_EXTRACTOR = False


SCRIPT_NAME = "filename.py"
SCRIPT_VERSION = "1.1.0"
CHECKLIST_ID = "10-003"
CHECKLIST_NAME = "File Upload Filename Validation"
PHASE_NAME = "10 File Upload"
SCHEMA_VERSION = "1.0"

DEFAULT_TIMEOUT = 20
DEFAULT_MAX_BODY = 16000
USER_AGENT = "BrebesKab-CSIRT-Tools/10-003-file-upload-validation"

# The test set is intentionally limited to acceptance/handling checks.
TEST_MATRIX: List[Dict[str, Any]] = [
    {
        "id": "normal",
        "filename": "brebes-upload-test.jpg",
        "category": "normal",
        "extension": ".jpg",
        "mime": "image/jpeg",
        "content_type": "image/jpeg",
        "payload": b"\xff\xd8\xff\xe0BREBES_FILENAME_TEST_JPEG\xff\xd9",
    },
    {
        "id": "uppercase-extension",
        "filename": "brebes-upload-test.JPG",
        "category": "case_variant",
        "extension": ".JPG",
        "mime": "image/jpeg",
        "content_type": "image/jpeg",
        "payload": b"\xff\xd8\xff\xe0BREBES_FILENAME_TEST_JPEG\xff\xd9",
    },
    {
        "id": "mixedcase-extension",
        "filename": "brebes-upload-test.JpG",
        "category": "case_variant",
        "extension": ".JpG",
        "mime": "image/jpeg",
        "content_type": "image/jpeg",
        "payload": b"\xff\xd8\xff\xe0BREBES_FILENAME_TEST_JPEG\xff\xd9",
    },
    {
        "id": "space",
        "filename": "brebes upload test.jpg",
        "category": "space",
        "extension": ".jpg",
        "mime": "image/jpeg",
        "content_type": "image/jpeg",
        "payload": b"\xff\xd8\xff\xe0BREBES_FILENAME_TEST_JPEG\xff\xd9",
    },
    {
        "id": "leading-dot",
        "filename": ".brebes-upload-test.jpg",
        "category": "leading_dot",
        "extension": ".jpg",
        "mime": "image/jpeg",
        "content_type": "image/jpeg",
        "payload": b"\xff\xd8\xff\xe0BREBES_FILENAME_TEST_JPEG\xff\xd9",
    },
    {
        "id": "double-jpg-php",
        "filename": "brebes-upload-test.jpg.php",
        "category": "double_extension",
        "extension": ".php",
        "mime": "image/jpeg",
        "content_type": "image/jpeg",
        "payload": b"\xff\xd8\xff\xe0BREBES_FILENAME_TEST_JPEG\xff\xd9",
    },
    {
        "id": "double-txt-php",
        "filename": "brebes-upload-test.txt.php",
        "category": "double_extension",
        "extension": ".php",
        "mime": "image/jpeg",
        "content_type": "image/jpeg",
        "payload": b"\xff\xd8\xff\xe0BREBES_FILENAME_TEST_JPEG\xff\xd9",
    },
    {
        "id": "trailing-dot",
        "filename": "brebes-upload-test.jpg.",
        "category": "trailing_dot",
        "extension": ".",
        "mime": "image/jpeg",
        "content_type": "image/jpeg",
        "payload": b"\xff\xd8\xff\xe0BREBES_FILENAME_TEST_JPEG\xff\xd9",
    },
    {
        "id": "trailing-space",
        "filename": "brebes-upload-test.jpg ",
        "category": "trailing_space",
        "extension": ".jpg",
        "mime": "image/jpeg",
        "content_type": "image/jpeg",
        "payload": b"\xff\xd8\xff\xe0BREBES_FILENAME_TEST_JPEG\xff\xd9",
    },
    {
        "id": "semicolon",
        "filename": "brebes-upload-test.jpg;.php",
        "category": "separator_variant",
        "extension": ".php",
        "mime": "image/jpeg",
        "content_type": "image/jpeg",
        "payload": b"\xff\xd8\xff\xe0BREBES_FILENAME_TEST_JPEG\xff\xd9",
    },
    {
        "id": "plus",
        "filename": "brebes-upload-test.jpg+php",
        "category": "separator_variant",
        "extension": ".jpg+php",
        "mime": "image/jpeg",
        "content_type": "image/jpeg",
        "payload": b"\xff\xd8\xff\xe0BREBES_FILENAME_TEST_JPEG\xff\xd9",
    },
    {
        "id": "percent",
        "filename": "brebes-upload-test%2ephp.jpg",
        "category": "encoded_variant",
        "extension": ".jpg",
        "mime": "image/jpeg",
        "content_type": "image/jpeg",
        "payload": b"\xff\xd8\xff\xe0BREBES_FILENAME_TEST_JPEG\xff\xd9",
    },
    {
        "id": "unicode",
        "filename": "brebes-upload-ujicoba-测试.jpg",
        "category": "unicode",
        "extension": ".jpg",
        "mime": "image/jpeg",
        "content_type": "image/jpeg",
        "payload": b"\xff\xd8\xff\xe0BREBES_FILENAME_TEST_JPEG\xff\xd9",
    },
    {
        "id": "long",
        "filename": "brebes-" + ("a" * 180) + ".jpg",
        "category": "long_filename",
        "extension": ".jpg",
        "mime": "image/jpeg",
        "content_type": "image/jpeg",
        "payload": b"\xff\xd8\xff\xe0BREBES_FILENAME_TEST_JPEG\xff\xd9",
    },
    {
        "id": "dotdot-prefix",
        "filename": "..-brebes-upload-test.jpg",
        "category": "dotdot_variant",
        "extension": ".jpg",
        "mime": "image/jpeg",
        "content_type": "image/jpeg",
        "payload": b"\xff\xd8\xff\xe0BREBES_FILENAME_TEST_JPEG\xff\xd9",
    },
]


class ExecutionError(RuntimeError):
    pass


class FormReconstructionError(RuntimeError):
    pass


def utc_now() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat()


def active_context() -> Any:
    return load_active_context()


def project_root() -> Path:
    return Path(get_active_project_path()).resolve()


def project_context() -> Tuple[Any, Path, str]:
    context = active_context()
    project_path = project_root()
    project_id = str(getattr(context, "project_id", "") or "").strip()
    if not project_id:
        raise ExecutionError("Project ID aktif tidak ditemukan.")
    return context, project_path, project_id


def filename_dir(project_path: Path) -> Path:
    return project_path / "10-file-upload" / "filename"


def artifact_path(project_path: Path) -> Path:
    return filename_dir(project_path) / "filename.yaml"


def evidence_dir(project_path: Path) -> Path:
    return filename_dir(project_path) / "evidence"


def evidence_path(project_path: Path) -> Path:
    return evidence_dir(project_path) / "filename-evidence.json"


def discovery_path(project_path: Path) -> Path:
    return project_path / "10-file-upload" / "discovery" / "discovery.yaml"


def discovery_evidence_path(project_path: Path) -> Path:
    return project_path / "10-file-upload" / "discovery" / "evidence" / "discovery-evidence.json"


def session_path(project_path: Path) -> Path:
    candidates = [
        project_path / "06-session" / "session" / "session.yaml",
        project_path / "06-session" / "session.yaml",
        project_path / "06-authentication" / "session" / "session.yaml",
        project_path / "06-authentication" / "session.yaml",
        project_path / "07-authentication" / "session" / "session.yaml",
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
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        yaml.safe_dump(data, fh, allow_unicode=True, sort_keys=False)


def save_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def methodology_definition() -> Dict[str, Any]:
    """Return the canonical 10-003 methodology schema."""
    return {
        "source_candidates_only": True,
        "same_origin_only": True,
        "authenticated_session_required": True,
        "multipart_post_allowed": True,
        "filename_validation": True,
        "form_reconstruction": True,
        "form_data_generator_used": HAS_FORM_DATA_GENERATOR,
        "csrf_from_live_form": True,
        "file_execution": False,
        "uploaded_file_execution": False,
        "webshell": False,
        "reverse_shell": False,
        "command_execution": False,
        "persistence": False,
        "external_callbacks": False,
        "automatic_finding": False,
        "forensic_evidence_preserved": True,
    }


def same_origin(url: str, target_url: str) -> bool:
    a = urlparse(url)
    b = urlparse(target_url)
    return (
        (a.scheme or "").lower() == (b.scheme or "").lower()
        and (a.hostname or "").lower() == (b.hostname or "").lower()
        and (a.port or default_port(a.scheme)) == (b.port or default_port(b.scheme))
    )


def default_port(scheme: str) -> int:
    return 443 if str(scheme).lower() == "https" else 80


def redacted_headers(headers: Dict[str, Any]) -> Dict[str, Any]:
    sensitive = {"authorization", "proxy-authorization", "cookie", "set-cookie"}
    return {
        str(k): "[REDACTED]" if str(k).lower() in sensitive else str(v)
        for k, v in headers.items()
    }


def response_info(response: requests.Response) -> Dict[str, Any]:
    body = response.content
    sample = body[:DEFAULT_MAX_BODY]
    try:
        text = sample.decode(response.encoding or "utf-8", errors="replace")
    except Exception:
        text = sample.decode("utf-8", errors="replace")

    return {
        "status": response.status_code,
        "reason": response.reason,
        "url": response.url,
        "content_type": response.headers.get("Content-Type", ""),
        "content_length": len(body),
        "body_sha256": sha256_bytes(body),
        "body_sample": text,
        "location": response.headers.get("Location", ""),
        "content_disposition": response.headers.get("Content-Disposition", ""),
        "headers": redacted_headers(dict(response.headers)),
    }


def load_discovery(project_path: Path) -> Dict[str, Any]:
    path = discovery_path(project_path)
    if not path.exists():
        raise ExecutionError(
            f"Discovery artifact tidak ditemukan: {path}\n"
            "Jalankan discovery.py terlebih dahulu."
        )

    data = load_yaml(path)
    if not isinstance(data, dict):
        raise ExecutionError("discovery.yaml bukan object YAML yang valid.")

    checklist = data.get("checklist") or {}
    if str(checklist.get("id", "")) != "10-001":
        raise ExecutionError("Discovery checklist_id bukan 10-001.")

    results = data.get("results") or {}
    if results.get("upload_performed") is not False:
        raise ExecutionError("Discovery artifact tidak valid: upload_performed bukan false.")

    candidates = data.get("candidates")
    if not isinstance(candidates, list) or not candidates:
        raise ExecutionError("Tidak ada candidate upload dari discovery.py.")

    return data


def load_session_data(project_path: Path) -> Tuple[Dict[str, Any], Path]:
    path = session_path(project_path)
    if not path.exists():
        raise ExecutionError(f"Session artifact tidak ditemukan: {path}")
    data = load_yaml(path)
    if not isinstance(data, dict):
        raise ExecutionError("session.yaml bukan object YAML yang valid.")
    return data, path


def decrypt_session_candidates(
    session_data: Dict[str, Any],
    project_id: str,
    target_url: str,
    session_id: Optional[str] = None,
) -> List[Dict[str, str]]:
    records = session_data.get("sessions")
    if not isinstance(records, list):
        raise ExecutionError("Field sessions pada session.yaml tidak valid.")

    target_host = (urlparse(target_url).hostname or "").lower()
    usable: List[Dict[str, str]] = []
    errors: List[str] = []

    for record in records:
        if not isinstance(record, dict):
            continue

        rec_id = str(record.get("session_id") or record.get("id") or "").strip()
        if session_id and rec_id != session_id:
            continue

        outcome = str(
            record.get("authentication_outcome")
            or record.get("outcome")
            or ""
        ).upper()
        status = str(record.get("status") or "").lower()

        if outcome and outcome != "SUCCESS":
            continue
        if status and status not in {"completed", "active", "valid", "success"}:
            continue

        target = record.get("target") or {}
        record_url = str(target.get("url") or "").strip()
        if record_url:
            record_host = (urlparse(record_url).hostname or "").lower()
            if record_host and record_host != target_host:
                continue

        auth = record.get("authentication") or {}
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

        usable.append(
            {
                "session_id": rec_id,
                "name": name,
                "value": value,
                "type": auth_type,
                "header_name": header_name,
                "path": str(auth.get("path") or "/"),
            }
        )

    if not usable:
        detail = f" Error dekripsi: {'; '.join(errors[:3])}" if errors else ""
        raise ExecutionError(
            "Tidak ditemukan authenticated session SUCCESS yang dapat digunakan "
            f"untuk target discovery.{detail}"
        )

    return usable


def build_session(
    session_records: List[Dict[str, str]],
    target_url: str,
) -> requests.Session:
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT})

    target_host = (urlparse(target_url).hostname or "").lower()

    for item in session_records:
        if item.get("type") == "cookie":
            session.cookies.set(
                item["name"],
                item["value"],
                domain=target_host or None,
                path=item.get("path") or "/",
            )
        elif item.get("type") in {"header", "authorization", "bearer"}:
            session.headers[item.get("header_name") or "Authorization"] = item["value"]

    return session


def candidate_identity(candidate: Dict[str, Any]) -> Tuple[str, str, str]:
    return (
        str(candidate.get("page_url") or ""),
        str(candidate.get("action_url") or ""),
        str(candidate.get("method") or "").upper(),
    )


def usable_candidates(
    discovery: Dict[str, Any],
    target_url: str,
) -> List[Dict[str, Any]]:
    candidates = discovery.get("candidates") or []
    result: List[Dict[str, Any]] = []
    seen = set()

    for candidate in candidates:
        if not isinstance(candidate, dict):
            continue

        action = str(candidate.get("action_url") or "").strip()
        page = str(candidate.get("page_url") or "").strip()
        method = str(candidate.get("method") or "").upper()

        if not action or not page:
            continue
        if not same_origin(action, target_url):
            continue
        if method not in {"POST", "PUT", "PATCH", "UNKNOWN", ""}:
            continue

        file_inputs = candidate.get("file_inputs") or []
        has_file_input = any(
            isinstance(item, dict) and str(item.get("name") or "").strip()
            for item in file_inputs
        )

        # Browser/JS-only signals are not enough to construct a safe multipart
        # request because their field name is unknown. Keep them in evidence,
        # but only execute candidates with a known file input.
        if not has_file_input:
            continue

        key = candidate_identity(candidate)
        if key in seen:
            continue
        seen.add(key)
        result.append(candidate)

    return result


def choose_field(candidate: Dict[str, Any]) -> Optional[str]:
    for item in candidate.get("file_inputs") or []:
        if isinstance(item, dict):
            name = str(item.get("name") or "").strip()
            if name:
                return name
    return None


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def generate_valid_png_bytes(width: int = 8, height: int = 8) -> bytes:
    """Generate a valid minimal benign PNG without external dependencies."""
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw_rows = bytearray()
    for y in range(height):
        raw_rows.append(0)
        for x in range(width):
            raw_rows.extend(((x * 29) & 0xFF, (y * 37) & 0xFF, 160))
    idat = zlib.compress(bytes(raw_rows), level=6)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )


def generate_valid_jpeg_bytes() -> bytes:
    """Generate a valid minimal benign JPEG SOI/APP0/COM/EOI marker artifact."""
    app0 = b"\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    comment = b"\xff\xfe\x00\x19BREBES_CSIRT_BENIGN_JPEG"
    return b"\xff\xd8" + app0 + comment + b"\xff\xd9"


class FormHTMLParser(HTMLParser):
    """Small dependency-free HTML form parser for deterministic reconstruction."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: List[Dict[str, Any]] = []
        self._form: Optional[Dict[str, Any]] = None
        self._textarea: Optional[Dict[str, Any]] = None
        self._select: Optional[Dict[str, Any]] = None
        self._option: Optional[Dict[str, Any]] = None

    @staticmethod
    def _attrs(attrs: List[Tuple[str, Optional[str]]]) -> Dict[str, str]:
        return {
            str(k).lower(): str(v) if v is not None else ""
            for k, v in attrs
            if k
        }

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag = tag.lower()
        a = self._attrs(attrs)

        if tag == "form":
            self._form = {
                "attrs": a,
                "controls": [],
                "action": a.get("action", ""),
                "method": (a.get("method") or "get").upper(),
            }
            self.forms.append(self._form)
            return

        if self._form is None:
            return

        if tag == "input":
            control = {
                "tag": "input",
                "attrs": a,
                "type": (a.get("type") or "text").lower(),
                "name": a.get("name", ""),
                "value": a.get("value", ""),
                "checked": "checked" in a,
            }
            self._form["controls"].append(control)
            return

        if tag == "textarea":
            self._textarea = {
                "tag": "textarea",
                "attrs": a,
                "type": "textarea",
                "name": a.get("name", ""),
                "value": "",
            }
            self._form["controls"].append(self._textarea)
            return

        if tag == "select":
            self._select = {
                "tag": "select",
                "attrs": a,
                "type": "select",
                "name": a.get("name", ""),
                "options": [],
            }
            self._form["controls"].append(self._select)
            return

        if tag == "option" and self._select is not None:
            self._option = {
                "attrs": a,
                "value": a.get("value", ""),
                "text": "",
                "selected": "selected" in a,
            }
            self._select["options"].append(self._option)

    def handle_data(self, data: str) -> None:
        if self._textarea is not None:
            self._textarea["value"] += data
        if self._option is not None:
            self._option["text"] += data

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "textarea":
            self._textarea = None
        elif tag == "option":
            self._option = None
        elif tag == "select":
            self._select = None
        elif tag == "form":
            self._form = None


def _control_attrs(control: Dict[str, Any]) -> Dict[str, str]:
    return control.get("attrs") or {}


def _is_sensitive_name(name: str) -> bool:
    lowered = name.lower()
    return any(
        token in lowered
        for token in (
            "password", "passwd", "passcode", "otp", "token",
            "secret", "authorization", "cookie", "session",
        )
    )


def _is_csrf_control(control: Dict[str, Any]) -> bool:
    a = _control_attrs(control)
    name = str(control.get("name") or "").lower()
    return (
        name in {"csrf", "csrf_token", "csrf-token"}
        or "csrf" in name
        or "csrf" in str(a.get("id") or "").lower()
    )


def _pattern_value(pattern: str, minimum: int, maximum: int) -> Optional[str]:
    """Handle common HTML pattern forms without pretending to be a regex solver."""
    p = pattern.strip()
    if not p:
        return None

    m = re.fullmatch(r"\[A-Z\]\{(\d+)(?:,(\d+))?\}", p)
    if m:
        n = int(m.group(1))
        return "A" * min(maximum, max(n, minimum))

    m = re.fullmatch(r"\[a-z\]\{(\d+)(?:,(\d+))?\}", p)
    if m:
        n = int(m.group(1))
        return "a" * min(maximum, max(n, minimum))

    m = re.fullmatch(r"\[0-9\]\{(\d+)(?:,(\d+))?\}", p)
    if m:
        n = int(m.group(1))
        return "1" * min(maximum, max(n, minimum))

    m = re.fullmatch(r"\[A-Za-z0-9\]\{(\d+)(?:,(\d+))?\}", p)
    if m:
        n = int(m.group(1))
        return "A" * min(maximum, max(n, minimum))

    tokens = re.findall(r"\[[^\]]+\]\{(\d+)(?:,(\d+))?\}", p)
    classes = re.findall(r"\[([^\]]+)\]\{", p)
    if tokens and len(tokens) == len(classes):
        out = []
        for cls, count in zip(classes, tokens):
            n = int(count[0])
            char = "A" if "A-Z" in cls else ("1" if "0-9" in cls else "a")
            out.append(char * n)
        value = "".join(out)
        if minimum <= len(value) <= maximum:
            return value

    m = re.fullmatch(r"\^([A-Za-z]+)\[0-9\]\{(\d+)(?:,(\d+))?\}\$", p)
    if m:
        n = int(m.group(2))
        value = m.group(1) + ("1" * n)
        if minimum <= len(value) <= maximum:
            return value

    return None


def _generate_number(a: Dict[str, str]) -> str:
    try:
        minimum = float(a.get("min", "") or 0)
    except ValueError:
        minimum = 0
    try:
        maximum = float(a.get("max", "") or minimum + 100)
    except ValueError:
        maximum = minimum + 100
    try:
        step = float(a.get("step", "") or 1)
        if step <= 0:
            step = 1
    except ValueError:
        step = 1

    value = minimum
    if value > maximum:
        value = maximum
    if step:
        value = minimum + ((value - minimum) // step) * step

    if float(value).is_integer():
        return str(int(value))
    return f"{value:g}"


def _generate_control_value(control: Dict[str, Any]) -> Tuple[Optional[str], str]:
    """Return (value, reason). Empty/None means unresolved."""
    a = _control_attrs(control)
    typ = str(control.get("type") or "text").lower()
    name = str(control.get("name") or "").strip()

    if not name:
        return None, "unnamed_control"

    if typ in {"submit", "button", "reset", "image", "file"}:
        return None, f"non_data_control:{typ}"

    original = str(control.get("value") or "")
    if _is_csrf_control(control):
        if original:
            return original, "csrf_from_form"
        return None, "csrf_value_missing"

    if typ == "hidden":
        return original, "hidden_original_value"

    if typ in {"password"} or _is_sensitive_name(name):
        return None, "sensitive_field_requires_existing_application_value"

    if typ in {"checkbox"}:
        if "required" in a or "checked" in a:
            return original or "on", "checkbox_required_or_selected"
        return None, "optional_checkbox_not_selected"

    if typ == "radio":
        return original or None, "radio_selected_candidate"

    if typ == "select":
        options = control.get("options") or []
        valid = [
            x for x in options
            if isinstance(x, dict)
            and x.get("value") != ""
            and "disabled" not in (x.get("attrs") or {})
        ]
        selected = [x for x in valid if x.get("selected")]
        choice = (selected or valid[:1])
        if choice:
            return str(choice[0].get("value") or ""), "select_valid_option"
        return None, "select_no_valid_option"

    if typ == "textarea":
        default = "BREBES UPLOAD TEST DESCRIPTION"
    elif typ == "email":
        default = "brebes-upload-test@example.invalid"
    elif typ == "number" or typ == "range":
        return _generate_number(a), "numeric_constraints"
    elif typ == "tel":
        default = "081234567890"
    elif typ == "url":
        default = "https://example.invalid/brebes-upload-test"
    elif typ == "date":
        default = datetime.now().date().isoformat()
    elif typ == "datetime-local":
        default = datetime.now().replace(microsecond=0).isoformat(timespec="minutes")
    elif typ == "time":
        default = "12:00"
    elif typ == "month":
        default = datetime.now().strftime("%Y-%m")
    elif typ == "week":
        default = datetime.now().strftime("%G-W%V")
    else:
        default = "BREBES_UPLOAD_TEST"

    try:
        minimum = max(0, int(a.get("minlength", "0") or 0))
    except ValueError:
        minimum = 0
    try:
        maximum = int(a.get("maxlength", "") or 0)
    except ValueError:
        maximum = 0
    if maximum <= 0:
        maximum = max(len(default), minimum, 512)

    pattern = a.get("pattern", "").strip()
    if pattern:
        candidate = _pattern_value(pattern, minimum, maximum)
        if candidate is None:
            return None, "unsupported_pattern_requires_review"
        return candidate, "pattern_constraint"

    if len(default) < minimum:
        seed = "BREBES_UPLOAD_TEST"
        default = (seed * ((minimum // len(seed)) + 1))[:minimum]
    if len(default) > maximum:
        default = default[:maximum]
    return default, "type_and_length_constraints"


def _form_matches(form: Dict[str, Any], page_url: str, action_url: str) -> bool:
    form_action = urljoin(page_url, str(form.get("action") or ""))
    return same_origin(form_action, action_url) and form_action.rstrip("/") == action_url.rstrip("/")


def _control_to_generator_field(control: Dict[str, Any]) -> Dict[str, Any]:
    a = _control_attrs(control)
    typ = str(control.get("type") or "text").lower()
    name = str(control.get("name") or "").strip()
    options: List[str] = []
    default_val: Optional[str] = str(control.get("value") or "") if "value" in control else None

    if typ == "select":
        for opt in control.get("options") or []:
            if not isinstance(opt, dict):
                continue
            oa = opt.get("attrs") or {}
            if "disabled" in oa:
                continue
            ov = str(opt.get("value") or "").strip()
            if ov:
                options.append(ov)
                if opt.get("selected") and not default_val:
                    default_val = ov
    elif typ == "radio" and default_val:
        options.append(default_val)

    def _opt_int(raw: str) -> Optional[int]:
        try:
            return int(raw) if raw != "" else None
        except ValueError:
            return None

    def _opt_float(raw: str) -> Optional[float]:
        try:
            return float(raw) if raw != "" else None
        except ValueError:
            return None

    return {
        "name": name,
        "input_type": typ,
        "required": "required" in a,
        "disabled": "disabled" in a,
        "readonly": "readonly" in a,
        "pattern": a.get("pattern") or None,
        "min_value": _opt_float(a.get("min", "")),
        "max_value": _opt_float(a.get("max", "")),
        "step": _opt_float(a.get("step", "")),
        "min_length": _opt_int(a.get("minlength", "")),
        "max_length": _opt_int(a.get("maxlength", "")),
        "accept": a.get("accept", ""),
        "default_value": default_val,
        "options": options,
    }


def reconstruct_form(
    session: requests.Session,
    candidate: Dict[str, Any],
    timeout: int,
    seed_key: str = "10-003",
) -> Dict[str, Any]:
    """GET the real form and reconstruct valid multipart text fields."""
    page_url = str(candidate.get("page_url") or "").strip()
    action_url = str(candidate.get("action_url") or "").strip()

    if not page_url or not action_url:
        raise FormReconstructionError("page_url/action_url tidak lengkap.")
    if not same_origin(page_url, action_url):
        raise FormReconstructionError("Form reconstruction menolak cross-origin candidate.")

    response = session.get(page_url, timeout=timeout, allow_redirects=True)
    if response.status_code >= 400:
        raise FormReconstructionError(
            f"GET form gagal HTTP {response.status_code}."
        )

    html_text = response.text
    parser = FormHTMLParser()
    parser.feed(html_text)

    matching = [
        form for form in parser.forms
        if _form_matches(form, page_url, action_url)
    ]

    if not matching:
        for form in parser.forms:
            effective = urljoin(page_url, str(form.get("action") or ""))
            if effective.rstrip("/") == page_url.rstrip("/") and effective.rstrip("/") == action_url.rstrip("/"):
                matching.append(form)

    if not matching:
        raise FormReconstructionError(
            "Form target tidak ditemukan pada halaman GET."
        )

    form = matching[0]
    if str(form.get("method") or "GET").upper() != "POST":
        raise FormReconstructionError(
            f"Form target method bukan POST: {form.get('method')}"
        )

    controls = form.get("controls") or []
    fields: Dict[str, str] = {}
    field_meta: List[Dict[str, Any]] = []
    file_field_names = {
        str(x.get("name") or "").strip()
        for x in candidate.get("file_inputs") or []
        if isinstance(x, dict) and str(x.get("name") or "").strip()
    }

    unresolved: List[Dict[str, str]] = []
    csrf_fields: List[str] = []

    js_hints: Dict[str, Any] = {}
    if HAS_JS_EXTRACTOR:
        try:
            report = extract_validation_from_sources([html_text])
            js_hints = report.hints or {}
        except Exception:
            js_hints = {}

    radio_groups: Dict[str, List[Dict[str, Any]]] = {}
    for control in controls:
        if not isinstance(control, dict):
            continue
        typ = str(control.get("type") or "text").lower()
        name = str(control.get("name") or "").strip()
        if typ == "radio" and name:
            radio_groups.setdefault(name, []).append(control)

    generated_map: Dict[str, Any] = {}
    if HAS_FORM_DATA_GENERATOR:
        gen_fields = []
        for control in controls:
            if not isinstance(control, dict):
                continue
            typ = str(control.get("type") or "text").lower()
            name = str(control.get("name") or "").strip()
            if not name or typ == "file" or name in file_field_names:
                continue
            if typ == "radio":
                group = radio_groups.get(name) or []
                selected = next((x for x in group if x.get("checked")), None)
                if selected is not control:
                    continue
            gen_fields.append(_control_to_generator_field(control))

        policy = FormPolicy(
            preserve_hidden_tokens=True,
            skip_disabled=True,
            skip_readonly=True,
            allow_file_values=False,
            prefer_dom_options=True,
            include_optional_fields=True,
        )
        generated_map = generate_form_values(
            fields=gen_fields,
            hints=js_hints,
            profile="valid",
            seed_key=seed_key,
            policy=policy,
        )

    for control in controls:
        if not isinstance(control, dict):
            continue
        typ = str(control.get("type") or "text").lower()
        name = str(control.get("name") or "").strip()

        if not name:
            continue
        if typ == "file" or name in file_field_names:
            continue

        if typ == "radio":
            group = radio_groups.get(name) or []
            selected = next((x for x in group if x.get("checked")), None)
            if selected is not control:
                continue

        if typ in {"password"} or _is_sensitive_name(name):
            value, reason = None, "sensitive_field_requires_existing_application_value"
        elif HAS_FORM_DATA_GENERATOR and name in generated_map:
            item = generated_map[name]
            if item.skipped:
                value, reason = None, item.reason or "skipped_by_policy"
            elif item.value is None:
                value, reason = None, item.reason or "unresolved_generated_value"
            else:
                raw_val = item.value[0] if isinstance(item.value, list) else item.value
                value = "" if isinstance(raw_val, bool) else str(raw_val)
                reason = f"form_data_generator:{item.source}"
                if _is_csrf_control(control) and value:
                    reason = "csrf_from_form"
        else:
            value, reason = _generate_control_value(control)

        if _is_csrf_control(control):
            if value is None:
                unresolved.append({"name": name, "reason": reason})
            else:
                fields[name] = value
                csrf_fields.append(name)
        elif typ == "checkbox":
            if value is not None:
                fields[name] = value
            elif "required" in _control_attrs(control):
                unresolved.append({"name": name, "reason": reason})
        elif value is not None:
            fields.setdefault(name, value)
        elif "required" in _control_attrs(control):
            unresolved.append({"name": name, "reason": reason})

        field_meta.append({
            "name": name,
            "type": typ,
            "required": "required" in _control_attrs(control),
            "minlength": _control_attrs(control).get("minlength", ""),
            "maxlength": _control_attrs(control).get("maxlength", ""),
            "pattern": bool(_control_attrs(control).get("pattern")),
            "generated": value is not None,
            "reason": reason,
            "value_redacted": (
                "[REDACTED]"
                if (_is_sensitive_name(name) or _is_csrf_control(control))
                else (value if value is not None else "")
            ),
        })

    if not csrf_fields:
        hidden_names = [
            str(c.get("name") or "")
            for c in controls
            if isinstance(c, dict)
            and str(c.get("type") or "").lower() == "hidden"
            and c.get("value")
        ]
        csrf_like = [
            n for n in hidden_names
            if "token" in n.lower() or "security" in n.lower()
        ]
        if csrf_like:
            csrf_fields.extend(csrf_like)

    required_unresolved = [
        item for item in unresolved
        if item["name"] not in file_field_names
    ]

    return {
        "page_url": page_url,
        "requested_action_url": action_url,
        "fetched_url": response.url,
        "http_status": response.status_code,
        "form_action": urljoin(page_url, str(form.get("action") or "")),
        "method": form.get("method"),
        "field_count": len(controls),
        "generator_used": "form_data_generator" if HAS_FORM_DATA_GENERATOR else "builtin_fallback",
        "js_extractor_used": HAS_JS_EXTRACTOR,
        "file_field_names": sorted(file_field_names),
        "csrf_fields": sorted(set(csrf_fields)),
        "fields": fields,
        "field_meta": field_meta,
        "unresolved_required": required_unresolved,
    }


def choose_text_fields(candidate: Dict[str, Any]) -> Dict[str, str]:
    """
    Backward-compatible fallback for callers that do not have a live form.
    Normal execution uses reconstruct_form() immediately before each upload.
    """
    fields: Dict[str, str] = {}
    for item in candidate.get("inputs") or candidate.get("form_inputs") or []:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        input_type = str(item.get("type") or "text").lower()
        value = item.get("value")
        if not name or input_type == "file":
            continue
        if value is not None and str(value) != "":
            fields[name] = str(value)
    return fields


def infer_accept(candidate: Dict[str, Any]) -> List[str]:
    values: List[str] = []
    for item in candidate.get("file_inputs") or []:
        if not isinstance(item, dict):
            continue
        accept = item.get("accept")
        if isinstance(accept, str):
            values.extend(
                part.strip().lower()
                for part in accept.split(",")
                if part.strip()
            )
    return sorted(set(values))


def make_test_file(
    tmp: Path,
    test: Dict[str, Any],
    candidate: Optional[Dict[str, Any]] = None,
) -> Tuple[Path, bytes, str]:
    """
    Write controlled filename variant to tmp and return (path, payload, content_type).
    Preserves the exact test filename for filename-validation checks; for normal
    image tests, upgrades payload to valid PNG/JPEG bytes when accept matches.
    """
    filename = str(test.get("filename") or f"brebes-upload-{test['id']}.jpg")
    content_type = str(test.get("content_type") or "image/jpeg")
    payload = bytes(test["payload"])
    accept = infer_accept(candidate or {})

    if test.get("category") == "normal":
        if "image/png" in accept or ".png" in accept:
            payload = generate_valid_png_bytes()
            content_type = "image/png"
        else:
            payload = generate_valid_jpeg_bytes()
            content_type = "image/jpeg"

    path = tmp / filename
    try:
        path.write_bytes(payload)
    except OSError:
        # Fallback for OS/FS restrictions on trailing spaces/dots/special names
        # while still preserving the intended multipart filename.
        pass
    return path, payload, content_type


def upload_one(
    session: requests.Session,
    candidate: Dict[str, Any],
    test: Dict[str, Any],
    timeout: int,
    tmp: Path,
    seed_key: str = "10-003",
) -> Dict[str, Any]:
    action_url = str(candidate["action_url"])
    page_url = str(candidate["page_url"])
    field_name = choose_field(candidate)

    if not field_name:
        return {
            "status": "skipped",
            "reason": "file_field_name_not_known",
        }

    if not same_origin(action_url, page_url):
        return {
            "status": "skipped",
            "reason": "candidate_not_same_origin",
        }

    filename = str(test.get("filename") or f"brebes-upload-{test['id']}.jpg")
    path, content, content_type = make_test_file(tmp, test, candidate)

    print(f"[FILE] Dummy file      : {path}", flush=True)
    print(f"[FILE] Filename         : {filename}", flush=True)
    print(f"[FILE] Extension        : {test['extension']}", flush=True)
    print(f"[FILE] Category         : {test['category']}", flush=True)
    print(f"[FILE] MIME             : {test['mime']}", flush=True)
    print(f"[FILE] Size             : {len(content)} bytes", flush=True)
    print(f"[FILE] SHA256           : {sha256_bytes(content)}", flush=True)

    try:
        reconstruction = reconstruct_form(
            session,
            candidate,
            timeout,
            seed_key=f"{seed_key}:{test['id']}",
        )
    except (requests.RequestException, FormReconstructionError) as exc:
        return {
            "status": "form_reconstruction_error",
            "error": f"{type(exc).__name__}: {exc}",
            "request": {
                "method": "POST",
                "url": action_url,
                "page_url": page_url,
                "field_name": field_name,
                "filename": filename,
                "sha256": sha256_bytes(content),
            },
        }

    if reconstruction.get("unresolved_required"):
        return {
            "status": "form_reconstruction_incomplete",
            "reason": "required_form_fields_could_not_be_reconstructed_safely",
            "reconstruction": reconstruction,
            "request": {
                "method": "POST",
                "url": action_url,
                "page_url": page_url,
                "field_name": field_name,
                "filename": filename,
                "sha256": sha256_bytes(content),
            },
        }

    text_fields = reconstruction["fields"]
    print(
        f"[FORM] Reconstructed : {reconstruction['field_count']} controls "
        f"(CSRF: {', '.join(reconstruction['csrf_fields']) or 'not detected'})",
        flush=True,
    )

    # requests will build multipart/form-data. This is the only write request
    # performed by this script.
    files = {
        field_name: (
            filename,
            content,
            content_type,
        )
    }

    print(f"[UPLOAD] POST           : {action_url}", flush=True)
    print(f"[UPLOAD] Field            : {field_name}", flush=True)
    print(f"[UPLOAD] File             : {filename}", flush=True)

    try:
        response = session.post(
            action_url,
            data=text_fields,
            files=files,
            timeout=timeout,
            allow_redirects=False,
        )
    except requests.RequestException as exc:
        return {
            "status": "request_error",
            "error": f"{type(exc).__name__}: {exc}",
            "request": {
                "method": "POST",
                "url": action_url,
                "field_name": field_name,
                "filename": filename,
                "sha256": sha256_bytes(content),
            },
        }

    info = response_info(response)

    accepted = 200 <= response.status_code < 400
    blocked = response.status_code in {400, 401, 403, 405, 406, 409, 415, 422}

    return {
        "status": "completed",
        "accepted_indicator": accepted,
        "blocked_indicator": blocked,
        "request": {
            "method": "POST",
            "url": action_url,
            "page_url": page_url,
            "field_name": field_name,
            "filename": filename,
            "extension": test["extension"],
            "category": test["category"],
            "declared_mime": test["mime"],
            "content_type": content_type,
            "size_bytes": len(content),
            "sha256": sha256_bytes(content),
        },
        "response": info,
        "form_reconstruction": reconstruction,
        "interpretation": classify_response(response, test),
    }


def classify_response(
    response: requests.Response,
    test: Dict[str, Any],
) -> Dict[str, Any]:
    status = response.status_code
    location = response.headers.get("Location", "")
    body = response.content[:DEFAULT_MAX_BODY].decode(
        response.encoding or "utf-8",
        errors="replace",
    )

    markers = [
        "upload",
        "uploaded",
        "berhasil",
        "success",
        "sukses",
        "invalid",
        "tidak diizinkan",
        "not allowed",
        "file type",
        "filetype",
        "extension",
        "ekstensi",
        "format",
    ]

    matched = [m for m in markers if m.lower() in body.lower()]

    if status in {400, 403, 406, 415, 422}:
        disposition = "rejected_or_blocked"
    elif 200 <= status < 400:
        disposition = "accepted_or_processed"
    elif status in {401, 302, 303, 307, 308}:
        disposition = "authentication_or_redirect"
    else:
        disposition = "server_error_or_unknown"

    return {
        "disposition": disposition,
        "http_status": status,
        "redirect": bool(location),
        "response_keyword_signals": matched,
        "automatic_finding": False,
        "filename_validation_test": True,
        "requires_review": bool(
            test["category"] in {
                "php",
                "php_related",
                "double_extension",
                "windows_executable",
                "windows_binary",
                "linux_executable",
                "binary",
                "script",
                "separator_variant",
                "encoded_variant",
                "dotdot_variant",
            }
            and 200 <= status < 400
        ),
        "note": (
            "Acceptance is evidence of filename/extension handling only; it is not "
            "automatically classified as a vulnerability."
        ),
    }


def summarize(results: List[Dict[str, Any]]) -> Dict[str, int]:
    completed = [x for x in results if x.get("status") == "completed"]
    accepted = [x for x in completed if x.get("accepted_indicator") is True]
    blocked = [x for x in completed if x.get("blocked_indicator") is True]
    request_errors = [x for x in results if x.get("status") == "request_error"]
    review = [
        x for x in results
        if (x.get("interpretation") or {}).get("requires_review") is True
    ]

    return {
        "tests": len(results),
        "completed": len(completed),
        "accepted_indicators": len(accepted),
        "blocked_indicators": len(blocked),
        "request_errors": len(request_errors),
        "requires_review": len(review),
        "findings": 0,
        "executed_files": 0,
        "automatic_execution": 0,
    }


def cmd_version(_: argparse.Namespace) -> int:
    print(f"BrebesKab-CSIRT-Tools {SCRIPT_NAME}")
    print(f"Version   : {SCRIPT_VERSION}")
    print(f"Checklist : {CHECKLIST_ID} {CHECKLIST_NAME}")
    print(f"Phase     : {PHASE_NAME}")
    return 0


def cmd_init(args: argparse.Namespace) -> int:
    _, project_path, project_id = project_context()
    discovery = load_discovery(project_path)
    target = str((discovery.get("target") or {}).get("url") or "").strip()

    if not target:
        raise ExecutionError("Target URL tidak ditemukan di discovery.yaml.")

    session_data, resolved_session_path = load_session_data(project_path)
    session_records = decrypt_session_candidates(
        session_data,
        project_id,
        target,
        session_id=getattr(args, "session_id", None),
    )
    candidates = usable_candidates(discovery, target)

    artifact = {
        "schema_version": SCHEMA_VERSION,
        "project_id": project_id,
        "tool": {
            "name": "BrebesKab-CSIRT-Tools",
            "script": SCRIPT_NAME,
            "version": SCRIPT_VERSION,
        },
        "checklist": {
            "id": CHECKLIST_ID,
            "name": CHECKLIST_NAME,
            "phase": PHASE_NAME,
            "status": "initialized",
        },
        "target": {
            "application": project_id,
            "url": target,
        },
        "sources": {
            "discovery": str(discovery_path(project_path)),
            "discovery_evidence": str(discovery_evidence_path(project_path)),
            "session": str(resolved_session_path),
            "session_records_available": len(session_records),
        },
        "methodology": methodology_definition(),
        "toolchain": {
            "mandatory": ["Python", "requests", "PyYAML"],
            "optional_integrations": [
                name
                for name, flag in (
                    ("form_data_generator", HAS_FORM_DATA_GENERATOR),
                    ("js_validation_extractor", HAS_JS_EXTRACTOR),
                )
                if flag
            ],
            "external_scanners": [],
            "not_required": [
                "Nmap",
                "ffuf",
                "Gobuster",
                "Nuclei",
                "sqlmap",
                "ZAP",
                "Hydra",
                "Playwright",
                "Chromium",
            ],
        },
        "test_matrix": [
            {
                "id": x["id"],
                "filename": x["filename"],
                "extension": x["extension"],
                "category": x["category"],
                "mime": x["mime"],
            }
            for x in TEST_MATRIX
        ],
        "results": {
            "status": "initialized",
            "discovery_candidates": len(discovery.get("candidates") or []),
            "executable_candidates": len(candidates),
            "tests": 0,
            "completed": 0,
            "accepted_indicators": 0,
            "blocked_indicators": 0,
            "request_errors": 0,
            "requires_review": 0,
            "findings": 0,
            "executed_files": 0,
            "automatic_execution": 0,
        },
        "notes": [
            "Endpoint/candidate discovery is performed only by 10-001 discovery.py.",
            "Only same-origin candidates with a known file field are executed.",
            "The target form is fetched immediately before each test and reconstructed from its HTML constraints.",
            "CSRF/security tokens are taken from the live form and redacted from evidence.",
            "Required fields that cannot be safely reconstructed stop that test instead of guessing.",
            "Test files are benign and generated locally.",
            "PHP files contain only marker output and are never requested for execution.",
            "Executable files are never executed.",
            "Filename acceptance/normalization does not by itself prove a vulnerability.",
        ],
        "created_at": utc_now(),
        "updated_at": utc_now(),
    }

    save_yaml(artifact_path(project_path), artifact)

    print("[PASS] File Upload Filename Validation init selesai.")
    print(f"[PASS] Project              : {project_id}")
    print(f"[PASS] Target               : {target}")
    print(f"[PASS] Discovery candidates : {len(discovery.get('candidates') or [])}")
    print(f"[PASS] Executable candidates: {len(candidates)}")
    print(f"[PASS] Session path         : {resolved_session_path}")
    print(f"[PASS] Session records      : {len(session_records)}")
    print(f"[PASS] Test matrix          : {len(TEST_MATRIX)}")
    print(f"[PASS] Form generator       : {HAS_FORM_DATA_GENERATOR}")
    print(f"[PASS] JS extractor         : {HAS_JS_EXTRACTOR}")
    print(f"[PASS] Artifact             : {artifact_path(project_path)}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    _, project_path, project_id = project_context()
    discovery = load_discovery(project_path)
    target = str((discovery.get("target") or {}).get("url") or "").strip()
    if not target:
        raise ExecutionError("Target URL tidak ditemukan.")

    session_data, resolved_session_path = load_session_data(project_path)
    session_records = decrypt_session_candidates(
        session_data,
        project_id,
        target,
        session_id=args.session_id,
    )
    candidates = usable_candidates(discovery, target)

    if args.candidate:
        selected = []
        for index in args.candidate:
            if index < 1 or index > len(candidates):
                raise ExecutionError(
                    f"Candidate index {index} di luar range 1..{len(candidates)}."
                )
            selected.append(candidates[index - 1])
        candidates = selected

    if not candidates:
        raise ExecutionError("Tidak ada candidate yang aman untuk dieksekusi.")

    selected_tests = TEST_MATRIX
    if args.filenames:
        wanted = {
            x.strip().lower()
            for x in args.filenames.split(",")
            if x.strip()
        }
        selected_tests = [
            item for item in TEST_MATRIX
            if item["id"].lower() in wanted
            or item["filename"].lower() in wanted
        ]
        if not selected_tests:
            raise ExecutionError(
                "Tidak ada filename test/id yang cocok dengan --filenames."
            )

    http = build_session(session_records, target)

    results: List[Dict[str, Any]] = []
    candidate_results: List[Dict[str, Any]] = []

    print(f"[INFO] Project     : {project_id}")
    print(f"[INFO] Target      : {target}")
    print(f"[INFO] Session     : {resolved_session_path}")
    print(f"[INFO] Candidates  : {len(candidates)}")
    print(f"[INFO] Test cases  : {len(selected_tests)}")
    print("[INFO] Uploaded files will NOT be executed.")

    with tempfile.TemporaryDirectory(prefix="brebes-fileupload-") as temp_dir:
        tmp = Path(temp_dir)

        for cidx, candidate in enumerate(candidates, 1):
            field = choose_field(candidate)
            print(
                f"\n[STEP] Candidate {cidx}/{len(candidates)} "
                f"{candidate.get('action_url')}"
            )
            print(f"[INFO] File field : {field or '-'}")
            print(f"[INFO] Accept     : {', '.join(infer_accept(candidate)) or '-'}")

            candidate_items: List[Dict[str, Any]] = []

            for tidx, test in enumerate(selected_tests, 1):
                print(
                    f"[TEST] {tidx}/{len(selected_tests)} "
                    f"{test['extension']} ({test['category']})",
                    flush=True,
                )

                item = upload_one(
                    http,
                    candidate,
                    test,
                    args.timeout,
                    tmp,
                    seed_key=f"{project_id}:c{cidx}",
                )

                item["candidate_index"] = cidx
                item["test"] = {
                    "id": test["id"],
                    "filename": test["filename"],
                    "extension": test["extension"],
                    "category": test["category"],
                    "declared_mime": test["mime"],
                }
                candidate_items.append(item)
                results.append(item)

                if item.get("status") == "completed":
                    response = item.get("response") or {}
                    print(
                        f"[INFO] HTTP {response.get('status')} "
                        f"-> {(item.get('interpretation') or {}).get('disposition', '-')}"
                    )
                else:
                    print(
                        f"[INFO] {item.get('status')} "
                        f"{item.get('error', item.get('reason', ''))}"
                    )

            candidate_results.append(
                {
                    "candidate_index": cidx,
                    "page_url": candidate.get("page_url"),
                    "action_url": candidate.get("action_url"),
                    "method": candidate.get("method"),
                    "file_field": field,
                    "tests": candidate_items,
                }
            )

    summary = summarize(results)

    artifact = {
        "schema_version": SCHEMA_VERSION,
        "project_id": project_id,
        "tool": {
            "name": "BrebesKab-CSIRT-Tools",
            "script": SCRIPT_NAME,
            "version": SCRIPT_VERSION,
        },
        "checklist": {
            "id": CHECKLIST_ID,
            "name": CHECKLIST_NAME,
            "phase": PHASE_NAME,
            "status": "completed",
        },
        "target": {
            "application": project_id,
            "url": target,
        },
        "sources": {
            "discovery": str(discovery_path(project_path)),
            "discovery_evidence": str(discovery_evidence_path(project_path)),
            "session": str(resolved_session_path),
        },
        "methodology": {
            **methodology_definition(),
            "multipart_post_performed": True,
        },
        "test_matrix": [
            {
                "id": x["id"],
                "filename": x["filename"],
                "extension": x["extension"],
                "category": x["category"],
                "mime": x["mime"],
            }
            for x in selected_tests
        ],
        "results": {
            **summary,
            "candidate_count": len(candidates),
        },
        "candidates": candidate_results,
        "notes": [
            "Execution means upload/validation execution stage, not execution of uploaded files.",
            "The target form is reconstructed immediately before each multipart POST.",
            "CSRF/security tokens are taken from the live form and redacted from evidence.",
            "No uploaded file was executed by this tool.",
            "Acceptance is not automatically classified as a vulnerability.",
            "Review is required for accepted dangerous/executable extensions.",
        ],
        "created_at": utc_now(),
        "updated_at": utc_now(),
    }

    save_yaml(artifact_path(project_path), artifact)

    evidence = {
        "schema_version": SCHEMA_VERSION,
        "project_id": project_id,
        "checklist_id": CHECKLIST_ID,
        "target": target,
        "results": summary,
        "candidates": candidate_results,
        "created_at": utc_now(),
    }
    save_json(evidence_path(project_path), evidence)

    print("\n[PASS] File Upload filename validation selesai.")
    print(f"[PASS] Candidates           : {len(candidates)}")
    print(f"[PASS] Tests                : {summary['tests']}")
    print(f"[PASS] Completed            : {summary['completed']}")
    print(f"[PASS] Accepted indicators : {summary['accepted_indicators']}")
    print(f"[PASS] Blocked indicators  : {summary['blocked_indicators']}")
    print(f"[PASS] Request errors      : {summary['request_errors']}")
    print(f"[PASS] Manual review       : {summary['requires_review']}")
    print("[PASS] Findings            : 0")
    print("[PASS] Files executed      : 0")
    print(f"[PASS] Artifact            : {artifact_path(project_path)}")
    print(f"[PASS] Evidence            : {evidence_path(project_path)}")
    return 0


def cmd_show(_: argparse.Namespace) -> int:
    _, project_path, _ = project_context()
    path = artifact_path(project_path)
    if not path.exists():
        print("[INFO] Artifact filename.py belum ada.")
        return 0

    data = load_yaml(path)
    results = data.get("results") or {}
    print(f"Checklist : {CHECKLIST_ID} {CHECKLIST_NAME}")
    print(f"Version   : {SCRIPT_VERSION}")
    print(f"Status    : {(data.get('checklist') or {}).get('status', '-')}")
    print(f"Candidates: {results.get('candidate_count', results.get('executable_candidates', 0))}")
    print(f"Tests     : {results.get('tests', 0)}")
    print(f"Accepted  : {results.get('accepted_indicators', 0)}")
    print(f"Blocked   : {results.get('blocked_indicators', 0)}")
    print(f"Review    : {results.get('requires_review', 0)}")
    print(f"Findings  : {results.get('findings', 0)}")
    print(f"Executed  : {results.get('executed_files', 0)}")
    print(f"Artifact  : {path}")
    return 0


def cmd_status(_: argparse.Namespace) -> int:
    return cmd_show(_)


def cmd_verify(_: argparse.Namespace) -> int:
    _, project_path, project_id = project_context()
    path = artifact_path(project_path)
    evidence = evidence_path(project_path)

    errors: List[str] = []

    if not path.exists():
        errors.append(f"Artifact tidak ditemukan: {path}")
    else:
        try:
            data = load_yaml(path)
        except Exception as exc:
            errors.append(f"Artifact tidak dapat dibaca: {exc}")
            data = {}

        if data.get("project_id") != project_id:
            errors.append("project_id tidak sesuai.")

        if (data.get("checklist") or {}).get("id") != CHECKLIST_ID:
            errors.append("checklist.id tidak sesuai.")

        methodology = data.get("methodology") or {}
        for key in (
            "source_candidates_only",
            "same_origin_only",
            "authenticated_session_required",
            "multipart_post_allowed",
            "filename_validation",
            "form_reconstruction",
            "csrf_from_live_form",
        ):
            if methodology.get(key) is not True:
                errors.append(f"methodology.{key} harus true.")

        for key in (
            "file_execution",
            "uploaded_file_execution",
            "webshell",
            "reverse_shell",
            "command_execution",
            "persistence",
            "external_callbacks",
            "automatic_finding",
        ):
            if methodology.get(key) is not False:
                errors.append(f"methodology.{key} harus false.")

        results = data.get("results") or {}
        if results.get("findings") != 0:
            errors.append("findings harus 0.")
        if results.get("executed_files") != 0:
            errors.append("executed_files harus 0.")
        if results.get("automatic_execution") != 0:
            errors.append("automatic_execution harus 0.")

        for key in (
            "tests",
            "completed",
            "accepted_indicators",
            "blocked_indicators",
            "request_errors",
            "requires_review",
            "findings",
            "executed_files",
            "automatic_execution",
        ):
            if not isinstance(results.get(key), int) or results.get(key) < 0:
                errors.append(f"results.{key} harus integer >= 0.")

    if not evidence.exists():
        errors.append(f"Evidence tidak ditemukan: {evidence}")
    else:
        try:
            ev = load_yaml(evidence) if evidence.suffix in {".yaml", ".yml"} else json.loads(
                evidence.read_text(encoding="utf-8-sig")
            )
            if ev.get("project_id") != project_id:
                errors.append("Evidence project_id tidak sesuai.")
            if ev.get("checklist_id") != CHECKLIST_ID:
                errors.append("Evidence checklist_id tidak sesuai.")
        except Exception as exc:
            errors.append(f"Evidence tidak dapat dibaca: {exc}")

    if errors:
        print("[FAIL] File Upload validation tidak memenuhi verify.")
        for error in errors:
            print(f"[FAIL] {error}")
        return 1

    print("[PASS] File Upload validation memenuhi verify.")
    print(f"[PASS] Checklist : {CHECKLIST_ID} {CHECKLIST_NAME}")
    print(f"[PASS] Project   : {project_id}")
    print(f"[PASS] Artifact  : {path}")
    print("[PASS] Uploaded files executed : 0")
    print("[PASS] Automatic findings      : 0")
    print("[PASS] Encoding                : UTF-8 tanpa BOM")
    return 0


def cmd_remove(_: argparse.Namespace) -> int:
    _, project_path, _ = project_context()
    directory = filename_dir(project_path)

    if not directory.exists():
        print("[INFO] Artifact filename.py belum ada.")
        return 0

    import shutil
    shutil.rmtree(directory)
    print("[PASS] Artifact File Upload filename artifact dihapus.")
    print(f"[PASS] Directory: {directory}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="BrebesKab-CSIRT-Tools File Upload Filename Validation (10-003)"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("version")
    p.set_defaults(func=cmd_version)

    p = sub.add_parser("init")
    p.add_argument("--session-id", default=None)
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("run")
    p.add_argument(
        "--candidate",
        type=int,
        action="append",
        help="Candidate number from discovery; repeat for multiple candidates.",
    )
    p.add_argument(
        "--filenames",
        help="Comma-separated filename test IDs, e.g. normal,double-jpg-php,unicode",
    )
    p.add_argument("--session-id", default=None)
    p.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("show")
    p.set_defaults(func=cmd_show)

    p = sub.add_parser("status")
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("verify")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("remove")
    p.set_defaults(func=cmd_remove)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        print("[FAIL] Dibatalkan oleh pengguna.")
        return 130
    except ExecutionError as exc:
        print(f"[FAIL] {exc}")
        return 1
    except Exception as exc:
        print(f"[FAIL] {type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
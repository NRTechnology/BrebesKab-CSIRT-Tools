#!/usr/bin/env python3
"""
git.py - Git Repository / Metadata Exposure
Checklist: 04-007
Project: BrebesKab-CSIRT-Tools
Version: 1.0.3
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

try:
    import requests
    from requests import Response
except ImportError:
    print("[ERROR] Modul 'requests' belum terpasang.")
    print("        Install: python -m pip install requests")
    sys.exit(1)

try:
    import yaml
except ImportError:
    print("[ERROR] Modul 'PyYAML' belum terpasang.")
    print("        Install: python -m pip install pyyaml")
    sys.exit(1)


APP_NAME = "BrebesKab-CSIRT-Tools"
APP_VERSION = "1.0.3"
SCHEMA_VERSION = "1.0"

CHECKLIST_ID = "04-007"
CHECKLIST_NAME = "Git Exposure"

WIB = timezone(timedelta(hours=7))

METHODS = ("GET", "HEAD")
DEFAULT_TIMEOUT = 15
MAX_BODY_BYTES = 256 * 1024
BODY_SAMPLE_CHARS = 4000

ROOT_CANDIDATE_PATHS = (
    "/.git/",
    "/.git/HEAD",
    "/.git/config",
    "/.git/description",
    "/.git/index",
    "/.git/packed-refs",
    "/.git/refs/heads/",
    "/.git/refs/tags/",
    "/.git/logs/HEAD",
)

GIT_HEAD_RE = re.compile(
    r"(?m)^[ \t]*ref:[ \t]+refs/heads/[^\r\n]+[ \t]*$"
)

GIT_CONFIG_SECTION_RE = re.compile(
    r"(?mi)^[ \t]*\[(?:core|remote|branch|user|http|credential|submodule)"
    r"(?:\s+[^]]+)?\][ \t]*$"
)

GIT_CONFIG_ASSIGNMENT_RE = re.compile(
    r"(?mi)^[ \t]*(?:repositoryformatversion|filemode|bare|"
    r"logallrefupdates|url|fetch|merge|path|ignorecase)[ \t]*="
)

GIT_REF_RE = re.compile(
    r"(?mi)(?:^|\s)refs/(?:heads|tags)/[A-Za-z0-9._/@+\-]+"
)

GIT_LOG_RE = re.compile(
    r"(?mi)^[0-9a-f]{40}[ \t]+[0-9a-f]{40}[ \t]+"
    r".{1,120}(?:\t|[ \t]+).+"
)

GIT_INDEX_SIGNATURE = b"DIRC"

STATUS_ACCESS_CONTROL = {401, 403, 405}
STATUS_REDIRECT = {300, 301, 302, 303, 307, 308}
STATUS_NOT_FOUND = {404, 410}
STATUS_SERVER_ERROR = set(range(500, 600))


class NoAliasSafeDumper(yaml.SafeDumper):
    def ignore_aliases(self, data: Any) -> bool:
        return True


def wib_now() -> str:
    return datetime.now(WIB).isoformat()


def load_yaml(path: Path) -> Dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(str(path))
    with path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    if not isinstance(data, dict):
        raise ValueError(f"YAML root bukan object: {path}")
    return data


def atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(path.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def dump_yaml(path: Path, data: Dict[str, Any]) -> None:
    content = yaml.dump(
        data,
        Dumper=NoAliasSafeDumper,
        allow_unicode=True,
        sort_keys=False,
        default_flow_style=False,
    )
    atomic_write_text(path, content)


def dump_json(path: Path, data: Any) -> None:
    content = json.dumps(data, ensure_ascii=False, indent=2)
    atomic_write_text(path, content)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def find_project_root() -> Path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from context import require_active_project
    return Path(require_active_project().project_path).resolve()


def normalize_target(
    raw_value: str,
    authorized_ports: Optional[Iterable[int]] = None,
) -> Dict[str, Any]:
    if not isinstance(raw_value, str):
        raise ValueError("Target harus berupa string.")
    cleaned = raw_value.strip()
    if not cleaned:
        raise ValueError("Target tidak boleh kosong.")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError(f"Target mengandung spasi/malformed: {raw_value!r}")

    has_scheme = "://" in cleaned
    candidate = cleaned if has_scheme else f"https://{cleaned}"
    parts = urlsplit(candidate)

    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError(
            f"Skema target tidak diizinkan ({scheme!r}); hanya http/https."
        )
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ValueError("Target tidak boleh mengandung userinfo (user:pass@).")
    if parts.query or parts.fragment:
        raise ValueError("Target tidak boleh mengandung query string atau fragment.")

    hostname = parts.hostname
    if not hostname:
        raise ValueError(f"Hostname tidak valid pada target: {raw_value!r}")
    hostname = hostname.strip().rstrip(".").lower()
    if not hostname or "://" in hostname or "/" in hostname or "\\" in hostname:
        raise ValueError(f"Hostname malformed setelah normalisasi: {hostname!r}")

    ports_list: List[int] = []
    if authorized_ports is not None:
        ports_list = sorted(set(int(p) for p in authorized_ports))
        if not ports_list:
            raise ValueError("authorized_ports tidak boleh kosong.")
        for p in ports_list:
            if p < 1 or p > 65535:
                raise ValueError(f"Port di luar rentang valid: {p}")

    explicit_port = parts.port
    if explicit_port is not None:
        if ports_list and explicit_port not in ports_list:
            raise ValueError(
                f"Port {explicit_port} tidak ada dalam authorized_ports {ports_list}."
            )
        selected_port = explicit_port
    elif ports_list:
        if scheme == "https" and 443 in ports_list:
            selected_port = 443
        elif scheme == "http" and 80 in ports_list:
            selected_port = 80
        else:
            selected_port = ports_list[0]
            scheme = "http" if selected_port == 80 else "https"
    else:
        selected_port = 443 if scheme == "https" else 80

    default_port = 80 if scheme == "http" else 443
    host_display = (
        f"[{hostname}]" if ":" in hostname and not hostname.startswith("[") else hostname
    )
    base_url = (
        f"{scheme}://{host_display}/"
        if selected_port == default_port
        else f"{scheme}://{host_display}:{selected_port}/"
    )
    return {
        "hostname": hostname,
        "scheme": scheme,
        "port": selected_port,
        "url": base_url,
    }


def locate_scope(root: Path) -> Path:
    candidates = [
        root / "01-preparation" / "scope" / "scope.yaml",
        root / "01-preparation" / "scope" / "scope.yml",
        root / "scope.yaml",
        root / "scope.yml",
    ]
    for path in candidates:
        if path.exists():
            return path
    raise FileNotFoundError(
        "scope.yaml tidak ditemukan: " + ", ".join(str(c) for c in candidates)
    )


def discover_project_name(scope: Dict[str, Any], root: Path) -> str:
    project = scope.get("project")
    if isinstance(project, dict):
        for key in ("id", "name", "project_id", "project_name"):
            value = project.get(key)
            if value:
                return str(value)
    for key in ("project_id", "project_name", "name"):
        value = scope.get(key)
        if value:
            return str(value)
    return root.name


def extract_in_scope(scope: Dict[str, Any]) -> List[Dict[str, Any]]:
    scope_section = scope.get("scope", {})
    items = scope_section.get("in_scope", []) if isinstance(scope_section, dict) else []
    if not items:
        items = scope.get("in_scope", [])
    if not isinstance(items, list):
        raise ValueError("scope.in_scope harus berupa list.")

    normalized: List[Dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict) or not item.get("value"):
            continue
        raw_ports = item.get("ports", [80, 443])
        if not isinstance(raw_ports, list):
            raw_ports = [80, 443]
        ports = [int(p) for p in raw_ports if str(p).isdigit()]
        if not ports:
            raise ValueError(f"authorized_ports kosong pada scope {item.get('scope_id')}.")
        norm = normalize_target(str(item["value"]), ports)
        normalized.append(
            {
                "scope_id": str(item.get("scope_id") or "").strip(),
                "type": str(item.get("type") or "").strip(),
                "value": norm["hostname"],
                "url": norm["url"],
                "scheme": norm["scheme"],
                "ports": sorted(set(ports)),
            }
        )
    return normalized


def select_domain_target(scope: Dict[str, Any]) -> Tuple[str, List[int], str, str]:
    entries = extract_in_scope(scope)
    for item in entries:
        if item.get("type") == "domain":
            return item["value"], item["ports"], item["scope_id"], item["url"]
    for item in entries:
        value = item["value"]
        if "." in value and not value.replace(".", "").isdigit():
            return value, item["ports"], item["scope_id"], item["url"]
    raise ValueError("Domain target tidak ditemukan pada scope.")


def canonical_path(value: str) -> str:
    if not value:
        return "/"
    path = value.strip()
    if not path.startswith("/"):
        path = "/" + path
    path = path.split("?", 1)[0].split("#", 1)[0]
    return path or "/"


def load_recon_paths(root: Path) -> List[str]:
    path = root / "02-reconnaissance" / "directory" / "directory.yaml"
    data = load_yaml(path)
    source = data.get("directory", {})
    results = source.get("results", []) if isinstance(source, dict) else (source if isinstance(source, list) else [])

    paths: List[str] = []
    if isinstance(results, list):
        for item in results:
            if isinstance(item, str):
                paths.append(canonical_path(item))
            elif isinstance(item, dict):
                for key in ("path", "url_path", "endpoint", "uri"):
                    if item.get(key):
                        paths.append(canonical_path(str(item[key])))
                        break
    return list(dict.fromkeys(paths))


def is_git_path(path: str) -> bool:
    lower = canonical_path(path).lower()
    return lower.startswith("/.git/") or lower == "/.git"


def derive_git_candidates(recon_paths: List[str]) -> List[str]:
    candidates: List[str] = list(ROOT_CANDIDATE_PATHS)
    for path in recon_paths:
        normalized = canonical_path(path)
        lower = normalized.lower()
        if lower == "/.git" or lower.startswith("/.git/"):
            candidates.append(normalized)
    return list(dict.fromkeys(candidates))


def load_version_artifact(root: Path) -> Dict[str, Any]:
    path = root / "04-web-server-configuration" / "version" / "version.yaml"
    if not path.exists():
        return {}
    try:
        return load_yaml(path)
    except Exception:
        return {}


def load_error_artifact(root: Path) -> Dict[str, Any]:
    path = root / "04-web-server-configuration" / "errors" / "errors.yaml"
    if not path.exists():
        return {}
    try:
        return load_yaml(path)
    except Exception:
        return {}


def make_url(scheme: str, target: str, port: int, path: str) -> str:
    norm = normalize_target(f"{scheme}://{target}:{port}")
    return norm["url"].rstrip("/") + canonical_path(path)


def target_pairs(target: str, ports: List[int]) -> List[Tuple[str, int]]:
    pairs: List[Tuple[str, int]] = []
    for port in sorted(set(int(p) for p in ports)):
        if port == 80:
            pairs.append(("http", 80))
        elif port == 443:
            pairs.append(("https", 443))
    return pairs


def request_once(
    session: requests.Session,
    method: str,
    url: str,
    timeout: int,
) -> Dict[str, Any]:
    started = time.perf_counter()
    try:
        response: Response = session.request(
            method=method,
            url=url,
            timeout=timeout,
            allow_redirects=False,
            data=None,
            headers={
                "User-Agent": f"{APP_NAME}/{APP_VERSION} Git-Exposure-Assessment",
                "Accept": "*/*",
                "Connection": "close",
            },
            stream=True,
        )
        try:
            elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
            body_bytes = b""
            body_truncated = False
            if method == "GET":
                remaining = MAX_BODY_BYTES
                chunks: List[bytes] = []
                for chunk in response.iter_content(chunk_size=8192):
                    if not chunk:
                        continue
                    if len(chunk) > remaining:
                        chunks.append(chunk[:remaining])
                        body_truncated = True
                        break
                    chunks.append(chunk)
                    remaining -= len(chunk)
                    if remaining <= 0:
                        body_truncated = True
                        break
                body_bytes = b"".join(chunks)

            return {
                "request_ok": True,
                "status_code": response.status_code,
                "reason": response.reason,
                "headers": {
                    "content_type": response.headers.get("Content-Type", ""),
                    "content_length": response.headers.get("Content-Length"),
                    "location": response.headers.get("Location"),
                    "server": response.headers.get("Server"),
                    "etag": response.headers.get("ETag"),
                    "last_modified": response.headers.get("Last-Modified"),
                },
                "elapsed_ms": elapsed_ms,
                "body_bytes": body_bytes,
                "body_truncated": body_truncated,
                "error": None,
            }
        finally:
            response.close()
    except requests.RequestException as exc:
        elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
        return {
            "request_ok": False,
            "status_code": None,
            "reason": None,
            "headers": {},
            "elapsed_ms": elapsed_ms,
            "body_bytes": b"",
            "body_truncated": False,
            "error": f"{type(exc).__name__}: {exc}",
        }


def decode_body(body_bytes: bytes) -> Tuple[str, str]:
    if not body_bytes:
        return "", "utf-8"
    for encoding in ("utf-8", "utf-8-sig", "latin-1"):
        try:
            return body_bytes.decode(encoding), encoding
        except UnicodeDecodeError:
            continue
    return body_bytes.decode("utf-8", errors="replace"), "utf-8-replace"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def body_fingerprint(text: str) -> str:
    normalized = re.sub(r"\s+", " ", text).strip().lower()
    if not normalized:
        return ""
    return hashlib.sha256(
        normalized[:BODY_SAMPLE_CHARS].encode("utf-8", errors="replace")
    ).hexdigest()


def looks_like_application_response(content_type: str, text: str, path: str) -> bool:
    lower_text = text.lower()
    content_lower = (content_type or "").lower()
    if "text/html" in content_lower and (
        "<html" in lower_text or "<!doctype" in lower_text or "<body" in lower_text
    ):
        return True
    markers = (
        "codeigniter",
        "laravel",
        "debugbar",
        "kint",
        "page not found",
        "the requested url was not found",
        "route not found",
    )
    return any(m in lower_text for m in markers)


def detect_git_indicators(path: str, body_bytes: bytes, content_type: str) -> Dict[str, Any]:
    text, encoding = decode_body(body_bytes)
    lower_path = canonical_path(path).lower()
    names: List[str] = []
    strong = False
    metadata_like = False
    environment_like = False

    if GIT_HEAD_RE.search(text):
        names.append("git_head_ref")
        strong = True
        metadata_like = True
    if GIT_CONFIG_SECTION_RE.search(text):
        names.append("git_config_section")
        strong = True
        metadata_like = True
    if GIT_CONFIG_ASSIGNMENT_RE.search(text):
        names.append("git_config_assignment")
        strong = True
        metadata_like = True
    if GIT_REF_RE.search(text):
        names.append("git_ref")
        strong = True
        metadata_like = True
    if GIT_LOG_RE.search(text):
        names.append("git_reflog_like")
        strong = True
        metadata_like = True
    if lower_path.endswith("/index") and body_bytes.startswith(GIT_INDEX_SIGNATURE):
        names.append("git_index_signature")
        strong = True
        metadata_like = True
    if lower_path.endswith("/packed-refs") and re.search(
        rb"(?m)^(?:[0-9a-f]{40})[ \t]+refs/", body_bytes
    ):
        names.append("git_packed_refs")
        strong = True
        metadata_like = True
    if lower_path.endswith("/logs/head") and GIT_LOG_RE.search(text):
        names.append("git_logs_head")
        strong = True
        metadata_like = True
    if ".git/" in text.lower() and not names:
        names.append("git_path_marker")
        metadata_like = True
    if re.search(r"(?mi)^[ \t]*(?:export[ \t]+)?(?:[A-Z][A-Z0-9_]{1,80})[ \t]*=", text):
        environment_like = True

    is_textual = (
        not body_bytes
        or "text/" in (content_type or "").lower()
        or "json" in (content_type or "").lower()
        or "javascript" in (content_type or "").lower()
        or encoding.startswith("utf")
    )
    return {
        "indicator_names": names,
        "strong_git_indicator": strong,
        "metadata_like": metadata_like,
        "environment_like": environment_like,
        "textual": is_textual,
        "body_sample": text[:BODY_SAMPLE_CHARS],
        "body_sample_truncated": len(text) > BODY_SAMPLE_CHARS,
    }


def classify_response(method: str, path: str, result: Dict[str, Any]) -> str:
    if not result.get("request_ok"):
        return "probe-error"
    status = result.get("status_code")
    headers = result.get("headers") or {}
    content_type = str(headers.get("content_type") or "")
    body = result.get("body_bytes") or b""
    indicators = detect_git_indicators(path, body, content_type)

    if status in STATUS_SERVER_ERROR:
        return "server-error"
    if status in STATUS_ACCESS_CONTROL:
        return "access-controlled"
    if status in STATUS_REDIRECT:
        return "redirected"
    if status in STATUS_NOT_FOUND:
        return "not-found"
    if status is None:
        return "probe-error"
    if method == "HEAD":
        return "application-response"
    if indicators["strong_git_indicator"]:
        if path.lower().endswith("/config"):
            return "git-config-exposed"
        if path.lower().endswith("/head"):
            return "git-head-exposed"
        return "git-metadata-exposed"

    text, _ = decode_body(body)
    if (
        200 <= int(status) < 300
        and indicators["metadata_like"]
        and not looks_like_application_response(content_type, text, path)
    ):
        return "git-metadata-candidate"
    return "application-response"


def build_probe_record(
    result: Dict[str, Any],
    *,
    project: str,
    scope_id: str,
    target: str,
    scheme: str,
    port: int,
    path: str,
    method: str,
) -> Dict[str, Any]:
    classification = classify_response(method, path, result)
    body_bytes = result.get("body_bytes") or b""
    body_text, encoding = decode_body(body_bytes)
    headers = result.get("headers") or {}
    indicators = detect_git_indicators(
        path, body_bytes, str(headers.get("content_type") or "")
    )
    return {
        "project": project,
        "scope_id": scope_id,
        "target": target,
        "scheme": scheme,
        "port": int(port),
        "method": method,
        "path": canonical_path(path),
        "url": make_url(scheme, target, int(port), path),
        "request_ok": bool(result.get("request_ok")),
        "request_body": None,
        "mutation": False,
        "redirect_followed": False,
        "status_code": result.get("status_code"),
        "reason": result.get("reason"),
        "response_headers": headers,
        "response_time_ms": result.get("elapsed_ms"),
        "content_encoding": encoding,
        "body_length": len(body_bytes),
        "body_truncated": bool(result.get("body_truncated")),
        "body_sha256": sha256_bytes(body_bytes),
        "body_fingerprint": body_fingerprint(body_text),
        "body": body_text,
        "git_indicators": {
            "indicator_names": indicators["indicator_names"],
            "strong_git_indicator": indicators["strong_git_indicator"],
            "metadata_like": indicators["metadata_like"],
            "environment_like": indicators["environment_like"],
            "textual": indicators["textual"],
        },
        "classification": classification,
        "error": result.get("error"),
    }


def build_summary(probes: List[Dict[str, Any]]) -> Dict[str, int]:
    counts = {
        "git_metadata_exposed": 0,
        "git_config_exposed": 0,
        "git_head_exposed": 0,
        "git_metadata_candidate": 0,
        "access_controlled": 0,
        "redirected": 0,
        "not_found": 0,
        "application_response": 0,
        "server_errors": 0,
        "probe_errors": 0,
    }
    mapping = {
        "git-metadata-exposed": "git_metadata_exposed",
        "git-config-exposed": "git_config_exposed",
        "git-head-exposed": "git_head_exposed",
        "git-metadata-candidate": "git_metadata_candidate",
        "access-controlled": "access_controlled",
        "redirected": "redirected",
        "not-found": "not_found",
        "application-response": "application_response",
        "server-error": "server_errors",
        "probe-error": "probe_errors",
    }
    for probe in probes:
        key = mapping.get(probe.get("classification"))
        if key:
            counts[key] += 1
    return counts


def build_cve_correlation(version_data: Dict[str, Any]) -> Dict[str, Any]:
    vc = version_data.get("checklist", {}) if isinstance(version_data.get("checklist"), dict) else {}
    vt = version_data.get("target", {}) if isinstance(version_data.get("target"), dict) else {}
    vs = version_data.get("summary", {}) if isinstance(version_data.get("summary"), dict) else {}
    return {
        "source": "04-web-server-configuration/version/version.yaml" if version_data else None,
        "source_checklist": vc.get("id"),
        "source_target": vt.get("hostname") or vt.get("value"),
        "source_disclosed_versions": vs.get("unique_versions"),
        "candidate_count": 0,
        "candidates": [],
        "assessment_note": (
            "Tidak ada CVE yang dikaitkan otomatis dengan Git exposure. "
            "CVE/version evidence dari 04-001 hanya digunakan sebagai supporting traceability."
        ),
    }


def git_paths(root: Path) -> Tuple[Path, Path, Path]:
    base = root / "04-web-server-configuration" / "git"
    return base / "git.yaml", base / "evidence" / "git-probes.json", base / "archive"


def archive_existing(root: Path, reason: str = "analyze") -> Optional[Path]:
    artifact_path, evidence_path, archive_root = git_paths(root)
    if not artifact_path.exists() and not evidence_path.exists():
        return None
    stamp = datetime.now(WIB).strftime("%Y%m%d-%H%M%S")
    dest = archive_root / f"{stamp}_{reason}"
    dest.mkdir(parents=True, exist_ok=True)
    if artifact_path.exists():
        shutil.copy2(artifact_path, dest / "git.yaml")
    if evidence_path.exists():
        shutil.copy2(evidence_path, dest / "git-probes.json")
    return dest


def build_artifact(
    *,
    project: str,
    target: str,
    target_url: str,
    ports: List[int],
    scope_id: str,
    recon_count: int,
    candidates: List[str],
    probes: List[Dict[str, Any]],
    version_data: Dict[str, Any],
    error_data: Dict[str, Any],
    evidence_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    summary = build_summary(probes)
    total_probes = len(probes)
    all_failed = total_probes > 0 and summary["probe_errors"] == total_probes

    positive_count = (
        summary["git_metadata_exposed"]
        + summary["git_config_exposed"]
        + summary["git_head_exposed"]
        + summary["git_metadata_candidate"]
    )

    if all_failed:
        lifecycle_status = "failed"
        classification = "inconclusive"
        requires_review = True
        note = "Assessment could not be completed because all probes failed."
    elif summary["probe_errors"] > 0:
        lifecycle_status = "completed"
        classification = "probe-error-review"
        requires_review = True
        note = "Sebagian probe gagal dan memerlukan review manual."
    elif positive_count > 0:
        lifecycle_status = "completed"
        classification = "git-exposure-review"
        requires_review = True
        note = "Git metadata indicators are review evidence; no automatic vulnerability finding is created."
    else:
        lifecycle_status = "completed"
        classification = "no-git-exposure-observed"
        requires_review = False
        note = "No Git exposure indicator was observed in the controlled probes."

    now = wib_now()
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": APP_NAME, "script": "git.py", "version": APP_VERSION},
        "project_id": project,
        "checklist": {
            "id": CHECKLIST_ID,
            "name": "Git repository / metadata exposure",
            "phase": "04 Web Server Configuration",
            "focus": "Controlled assessment of accidentally exposed Git repository metadata through HTTP/HTTPS.",
            "status": lifecycle_status,
        },
        "target": {
            "application": target,
            "hostname": target,
            "url": target_url,
            "environment": "Production",
            "assessment_type": "Grey Box",
            "scope_id": scope_id,
            "scope_reference": "01-preparation/scope/scope.yaml",
            "authorized_ports": ports,
        },
        "methodology": {
            "methods": list(METHODS),
            "redirect_following": False,
            "mutation": False,
            "request_body": False,
            "repository_clone": False,
            "recursive_git_object_download": False,
            "discovery_bruteforce": False,
            "automatic_finding": False,
        },
        "baseline": {
            "scope_source": "01-preparation/scope/scope.yaml",
            "recon_source": "02-reconnaissance/directory/directory.yaml",
            "version_source": "04-web-server-configuration/version/version.yaml",
            "error_source": "04-web-server-configuration/errors/errors.yaml",
        },
        "toolchain": {"python": True, "requests": True, "pyyaml": True, "optional_tools": []},
        "probe": {
            "methods": list(METHODS),
            "authorized_ports": ports,
            "timeout_seconds": DEFAULT_TIMEOUT,
            "max_body_bytes": MAX_BODY_BYTES,
            "body_sample_chars": BODY_SAMPLE_CHARS,
            "redirects": False,
            "streaming": True,
            "mutation": False,
            "repository_clone": False,
        },
        "source_status": {
            "scope": "completed",
            "directory": "completed",
            "version": "completed" if version_data else "unknown",
            "errors": "completed" if error_data else "unknown",
        },
        "results": {
            "recon_path_count": recon_count,
            "candidate_count": len(candidates),
            "probe_count": total_probes,
            "summary": summary,
        },
        "summary": summary,
        "cve_correlation": build_cve_correlation(version_data),
        "assessment": {
            "result": classification,
            "finding": False,
            "requires_review": requires_review,
            "classification": classification,
            "note": note,
        },
        "evidence": {
            "raw_probe_file": "04-web-server-configuration/git/evidence/git-probes.json",
            "raw_probe_sha256": evidence_sha256,
            "raw_body_retained": True,
            "report_redaction": "separate report-generation layer",
            "supporting_artifacts": {
                "version": bool(version_data),
                "version_source": "04-web-server-configuration/version/version.yaml" if version_data else None,
                "errors": bool(error_data),
                "errors_source": "04-web-server-configuration/errors/errors.yaml" if error_data else None,
            },
        },
        "errors": [p.get("error") for p in probes if p.get("error")],
        "notes": [
            "Git exposure is not automatically mapped to a CVE.",
            "Repository cloning and recursive object retrieval are disabled.",
        ],
        "generated_at": now,
        "updated_at": now,
        "candidates": candidates,
        "probes": probes,
    }


def print_version() -> None:
    print(f"git.py v{APP_VERSION}")
    print(f"Schema: {SCHEMA_VERSION}")
    print(f"Checklist: {CHECKLIST_ID} {CHECKLIST_NAME}")
    print("Methods: GET, HEAD")
    print("Endpoint source: Recon directory.yaml + bounded Git candidates")
    print("Redirect following: disabled")
    print("Repository clone: disabled")
    print("Automatic finding: disabled")


def command_init(root: Path) -> int:
    scope = load_yaml(locate_scope(root))
    project = discover_project_name(scope, root)
    target, ports, scope_id, target_url = select_domain_target(scope)
    recon_paths = load_recon_paths(root)
    candidates = derive_git_candidates(recon_paths)
    output, _, _ = git_paths(root)

    artifact = {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": APP_NAME, "script": "git.py", "version": APP_VERSION},
        "project_id": project,
        "checklist": {
            "id": CHECKLIST_ID,
            "name": "Git repository / metadata exposure",
            "phase": "04 Web Server Configuration",
            "focus": "Controlled assessment of accidentally exposed Git repository metadata through HTTP/HTTPS.",
            "status": "initialized",
        },
        "target": {
            "application": target,
            "hostname": target,
            "url": target_url,
            "environment": "Production",
            "assessment_type": "Grey Box",
            "scope_id": scope_id,
            "scope_reference": "01-preparation/scope/scope.yaml",
            "authorized_ports": ports,
        },
        "methodology": {
            "methods": list(METHODS),
            "redirect_following": False,
            "mutation": False,
            "request_body": False,
            "repository_clone": False,
            "recursive_git_object_download": False,
            "discovery_bruteforce": False,
            "automatic_finding": False,
        },
        "baseline": {
            "scope_source": "01-preparation/scope/scope.yaml",
            "recon_source": "02-reconnaissance/directory/directory.yaml",
            "version_source": "04-web-server-configuration/version/version.yaml",
            "error_source": "04-web-server-configuration/errors/errors.yaml",
        },
        "toolchain": {"python": True, "requests": True, "pyyaml": True, "optional_tools": []},
        "probe": {
            "methods": list(METHODS),
            "authorized_ports": ports,
            "timeout_seconds": DEFAULT_TIMEOUT,
            "max_body_bytes": MAX_BODY_BYTES,
            "body_sample_chars": BODY_SAMPLE_CHARS,
            "redirects": False,
            "mutation": False,
            "repository_clone": False,
        },
        "source_status": {
            "scope": "completed",
            "directory": "completed",
            "version": "unknown",
            "errors": "unknown",
        },
        "results": {
            "recon_path_count": len(recon_paths),
            "candidate_count": len(candidates),
            "probe_count": 0,
            "summary": build_summary([]),
        },
        "summary": build_summary([]),
        "cve_correlation": build_cve_correlation({}),
        "assessment": {
            "result": "initialized",
            "finding": False,
            "requires_review": False,
            "classification": "initialized",
            "note": "Git metadata indicators are review evidence; no automatic vulnerability finding is created.",
        },
        "evidence": {
            "raw_probe_file": "04-web-server-configuration/git/evidence/git-probes.json",
            "raw_probe_sha256": None,
            "raw_body_retained": True,
            "report_redaction": "separate report-generation layer",
        },
        "errors": [],
        "notes": [
            "Repository cloning and recursive object retrieval are disabled.",
            "Automatic vulnerability finding is disabled.",
        ],
        "generated_at": wib_now(),
        "updated_at": wib_now(),
        "candidates": candidates,
        "probes": [],
    }
    dump_yaml(output, artifact)

    print("[PASS] Git Exposure berhasil diinisialisasi.")
    print(f"PROJECT         : {project}")
    print(f"TARGET          : {target}")
    print(f"URL             : {target_url}")
    print(f"PORTS           : {', '.join(map(str, ports))}")
    print(f"METHODS         : {', '.join(METHODS)}")
    print(f"RECON PATHS     : {len(recon_paths)}")
    print(f"CANDIDATES      : {len(candidates)}")
    print(f"FILE            : {output}")
    return 0


def command_status(root: Path) -> int:
    path, _, _ = git_paths(root)
    status = "not-initialized"
    if path.exists():
        artifact = load_yaml(path)
        if artifact.get("project_id") != root.name:
            raise ValueError("Artifact project_id tidak sesuai active project.")
        checklist = artifact.get("checklist", {})
        if checklist.get("id") != CHECKLIST_ID:
            raise ValueError("Artifact checklist.id tidak sesuai.")
        status = checklist.get("status", "unknown")

    print(f"PROJECT   : {root.name}")
    print(f"CHECKLIST : {CHECKLIST_ID}")
    print(f"STATUS    : {status}")
    print(f"FILE      : {path}")
    if not path.exists():
        print("[INFO] Artifact belum diinisialisasi. Jalankan init terlebih dahulu.")
        print(r"python .\scripts\webserver\git.py init")
    return 0


def command_analyze(
    root: Path,
    timeout: int,
    max_candidates: Optional[int] = None,
) -> int:
    scope = load_yaml(locate_scope(root))
    project = discover_project_name(scope, root)
    target, ports, scope_id, target_url = select_domain_target(scope)
    recon_paths = load_recon_paths(root)
    candidates = derive_git_candidates(recon_paths)

    if max_candidates is not None:
        if max_candidates < 1:
            raise ValueError("--max-candidates harus >= 1")
        candidates = candidates[:max_candidates]

    version_data = load_version_artifact(root)
    error_data = load_error_artifact(root)
    output, evidence_output, _ = git_paths(root)

    archived = archive_existing(root, reason="analyze")
    if archived:
        print(f"[INFO] Assessment lama diarsipkan ke: {archived}")

    session = requests.Session()
    probes: List[Dict[str, Any]] = []
    for scheme, port in target_pairs(target, ports):
        for path in candidates:
            for method in METHODS:
                url = make_url(scheme, target, port, path)
                result = request_once(session, method, url, timeout)
                probes.append(
                    build_probe_record(
                        result,
                        project=project,
                        scope_id=scope_id,
                        target=target,
                        scheme=scheme,
                        port=port,
                        path=path,
                        method=method,
                    )
                )

    evidence = {
        "schema_version": SCHEMA_VERSION,
        "project_id": project,
        "checklist": {"id": CHECKLIST_ID, "name": CHECKLIST_NAME},
        "target": {"hostname": target, "url": target_url, "scope_id": scope_id, "authorized_ports": ports},
        "tool": {"name": APP_NAME, "script": "git.py", "version": APP_VERSION},
        "generated_at": wib_now(),
        "probes": probes,
    }
    dump_json(evidence_output, evidence)
    evidence_sha256 = sha256_file(evidence_output)

    artifact = build_artifact(
        project=project,
        target=target,
        target_url=target_url,
        ports=ports,
        scope_id=scope_id,
        recon_count=len(recon_paths),
        candidates=candidates,
        probes=probes,
        version_data=version_data,
        error_data=error_data,
        evidence_sha256=evidence_sha256,
    )
    dump_yaml(output, artifact)

    summary = artifact["summary"]
    all_failed = artifact["checklist"]["status"] == "failed"
    if all_failed:
        print("[FAIL] Seluruh probe gagal. Assessment tidak dapat disimpulkan (inconclusive).")
    else:
        print("[PASS] Git Exposure berhasil dianalisis.")

    print(f"PROJECT         : {project}")
    print(f"TARGET          : {target}")
    print(f"URL             : {target_url}")
    print(f"LIFECYCLE       : {artifact['checklist']['status']}")
    print(f"CANDIDATES      : {len(candidates)}")
    print(f"METHODS         : {len(METHODS)}")
    print(f"PROBES          : {len(probes)}")
    print(f"GIT EXPOSED     : {summary['git_metadata_exposed']}")
    print(f"GIT CONFIG      : {summary['git_config_exposed']}")
    print(f"GIT HEAD        : {summary['git_head_exposed']}")
    print(f"GIT CANDIDATE   : {summary['git_metadata_candidate']}")
    print(f"ACCESS CONTROL  : {summary['access_controlled']}")
    print(f"REDIRECTED      : {summary['redirected']}")
    print(f"NOT FOUND       : {summary['not_found']}")
    print(f"APPLICATION     : {summary['application_response']}")
    print(f"SERVER ERRORS   : {summary['server_errors']}")
    print(f"PROBE ERRORS    : {summary['probe_errors']}")
    print(f"REQUIRES REVIEW : {artifact['assessment']['requires_review']}")
    print(f"STATUS          : {artifact['assessment']['classification']}")
    print(f"EVIDENCE SHA256 : {evidence_sha256}")
    print(f"FILE            : {output}")
    print(f"EVIDENCE        : {evidence_output}")
    return 1 if all_failed else 0


def load_existing_artifact(root: Path) -> Dict[str, Any]:
    path, _, _ = git_paths(root)
    return load_yaml(path)


def command_list(root: Path) -> int:
    artifact = load_existing_artifact(root)
    probes = artifact.get("probes", [])
    if not isinstance(probes, list):
        probes = []

    interesting_classifications = {
        "git-metadata-exposed",
        "git-config-exposed",
        "git-head-exposed",
        "git-metadata-candidate",
        "probe-error",
    }
    interesting = [p for p in probes if p.get("classification") in interesting_classifications]

    if not interesting:
        print("[INFO] Tidak ada Git exposure observation yang perlu ditampilkan.")
        return 0

    print(f"[INFO] {len(interesting)} observation(s) Git exposure/candidate:")
    for probe in interesting:
        print(
            f"- {str(probe.get('scheme', '')).upper()} "
            f"{probe.get('port')} {probe.get('method')} {probe.get('path')} "
            f"-> {probe.get('status_code')} [{probe.get('classification')}]"
        )
        names = (probe.get("git_indicators") or {}).get("indicator_names") or []
        if names:
            print(f"  indicators: {', '.join(names)}")
    return 0


def command_show(root: Path) -> int:
    artifact = load_existing_artifact(root)
    if artifact.get("project_id") != root.name:
        raise ValueError("Artifact project_id tidak sesuai active project.")

    safe_artifact = {
        key: artifact[key]
        for key in (
            "schema_version",
            "project_id",
            "tool",
            "checklist",
            "target",
            "methodology",
            "baseline",
            "source_status",
            "summary",
            "assessment",
            "evidence",
            "generated_at",
            "updated_at",
        )
        if key in artifact
    }
    print(
        yaml.dump(
            safe_artifact,
            Dumper=NoAliasSafeDumper,
            allow_unicode=True,
            sort_keys=False,
        )
    )
    return 0


def command_verify(root: Path) -> int:
    artifact = load_existing_artifact(root)
    errors: List[str] = []

    if artifact.get("schema_version") != SCHEMA_VERSION:
        errors.append("schema_version tidak sesuai.")
    if artifact.get("project_id") != root.name:
        errors.append("project_id tidak sesuai active project.")

    checklist = artifact.get("checklist", {})
    if checklist.get("id") not in {CHECKLIST_ID, CHECKLIST_ID[1:]}:
        errors.append("checklist.id tidak sesuai.")
    if checklist.get("status") not in {"initialized", "completed", "failed"}:
        errors.append("checklist.status tidak valid.")

    target = artifact.get("target", {})
    target_hostname = target.get("hostname")
    target_url = target.get("url")
    ports = target.get("authorized_ports") or []
    try:
        norm = normalize_target(str(target_hostname or ""), ports)
        if norm["hostname"] != target_hostname:
            errors.append(f"target.hostname belum ternormalisasi: {target_hostname!r}")
        if target_url and normalize_target(str(target_url), ports)["url"] != target_url:
            errors.append(f"target.url tidak konsisten: {target_url!r}")
    except ValueError as exc:
        errors.append(f"target tidak valid: {exc}")

    probes = artifact.get("probes", [])
    summary = artifact.get("summary", {})
    recalculated = build_summary(probes)
    for k, v in recalculated.items():
        if int(summary.get(k, -1)) != int(v):
            errors.append(f"summary.{k} tidak konsisten.")

    if errors:
        print("[FAIL] Git Exposure gagal validasi.")
        for err in errors:
            print(f"[FAIL] {err}")
        return 1

    print("[PASS] Git Exposure memenuhi validasi.")
    print(f"[PASS] Project : {artifact.get('project_id')}")
    print(f"[PASS] Target  : {target_hostname} ({target_url})")
    print(f"[PASS] Status  : {checklist.get('status')}")
    print(f"[PASS] Probes  : {len(probes)}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="04-007 Git Exposure - controlled Git metadata exposure assessment."
    )
    parser.add_argument(
        "command",
        choices=("version", "init", "status", "analyze", "list", "show", "verify"),
        help="Command yang dijalankan.",
    )
    parser.add_argument("--root", type=Path, default=None, help=argparse.SUPPRESS)
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT,
        help=f"HTTP timeout dalam detik. Default: {DEFAULT_TIMEOUT}",
    )
    parser.add_argument(
        "--max-candidates",
        type=int,
        default=None,
        help="Batasi jumlah kandidat untuk controlled test.",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if args.timeout < 1:
        parser.error("--timeout harus >= 1")

    try:
        if args.command == "version":
            print_version()
            return 0

        root = find_project_root()
        if args.root and args.root.resolve() != root:
            raise ValueError("--root tidak sesuai active project.")

        if args.command == "init":
            return command_init(root)
        if args.command == "status":
            return command_status(root)
        if args.command == "analyze":
            return command_analyze(root, timeout=args.timeout, max_candidates=args.max_candidates)
        if args.command == "list":
            return command_list(root)
        if args.command == "show":
            return command_show(root)
        if args.command == "verify":
            return command_verify(root)
        return 2
    except FileNotFoundError as exc:
        print(f"[ERROR] File tidak ditemukan: {exc}")
        return 1
    except ValueError as exc:
        print(f"[ERROR] {exc}")
        return 1
    except yaml.YAMLError as exc:
        print(f"[ERROR] YAML tidak valid: {exc}")
        return 1
    except KeyboardInterrupt:
        print("\n[WARN] Dihentikan oleh pengguna.")
        return 130
    except Exception as exc:
        print(f"[ERROR] {type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
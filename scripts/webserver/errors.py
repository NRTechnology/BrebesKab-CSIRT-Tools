#!/usr/bin/env python3
"""
BrebesKab-CSIRT-Tools
Web Server Assessment - 04-010 Error Information Disclosure

Version : 1.0.2
Schema  : 1.0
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
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urljoin, urlparse, urlsplit

import requests
import yaml


APP_NAME = "BrebesKab-CSIRT-Tools"
APP_VERSION = "1.0.2"
SCHEMA_VERSION = "1.0"

CHECKLIST_ID = "04-010"
CHECKLIST_NAME = "Errors / Error Information Disclosure"

WIB = timezone(timedelta(hours=7))

METHODS = ["GET", "HEAD"]

DEFAULT_TIMEOUT = 15
MAX_BODY_BYTES = 65536

PROJECT_ROOT = Path(__file__).resolve().parents[2]
PROJECTS_ROOT = PROJECT_ROOT / "projects"

RECON_DIRECTORY_REL = Path("02-reconnaissance") / "directory" / "directory.yaml"
VERSION_ARTIFACT_REL = (
    Path("04-web-server-configuration") / "version" / "version.yaml"
)
SCOPE_REL = Path("01-preparation") / "scope" / "scope.yaml"

WEBSERVER_REL = Path("04-web-server-configuration") / "errors"
ARTIFACT_NAME = "errors.yaml"
EVIDENCE_NAME = "errors-probes.json"

USER_AGENT = f"{APP_NAME}/{APP_VERSION} ({CHECKLIST_ID})"

DEFAULT_HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": "*/*",
}

INDICATORS = {
    "stack_trace": (
        r"traceback \(most recent call last\)",
        r"stack trace",
        r"stacktrace",
        r"exception at",
        r"at\s+[\w.$]+\([^)]*\)",
        r"caused by:",
    ),
    "filesystem_path": (
        r"/var/www/",
        r"/var/www/html/",
        r"/home/[^/\s]+/",
        r"/srv/www/",
        r"/opt/[^/\s]+/",
        r"[A-Za-z]:\\(?:[^\\\r\n]+\\)+",
        r"application[/\\](?:controllers|models|views|config)",
        r"system[/\\](?:core|database|libraries)",
    ),
    "php_error": (
        r"\bPHP\s+(?:Fatal error|Warning|Notice|Parse error|Deprecated)\b",
        r"\bFatal error:\b",
        r"\bWarning:\b.*\bon line\s+\d+",
        r"\bNotice:\b.*\bon line\s+\d+",
    ),
    "framework_debug": (
        r"codeigniter",
        r"laravel",
        r"symfony",
        r"yii framework",
        r"cakephp",
        r"slim framework",
        r"debug toolbar",
        r"whoops",
    ),
    "database_error": (
        r"SQLSTATE\[[0-9A-Z]+\]",
        r"mysql(?:nd)?\s+error",
        r"mysqli?_",
        r"pdo(?:exception|_exception)",
        r"postgres(?:ql)?\s+error",
        r"sqlite(?:3)?\s+error",
        r"ORA-\d{4,}",
        r"database connection",
        r"db connection",
    ),
    "debug_marker": (
        r"\bDEBUG\b\s*[:=]",
        r"\bAPP_DEBUG\b\s*[:=]",
        r"debug\s+mode",
        r"development\s+mode",
        r"environment\s*[:=]\s*(?:local|development|dev)",
    ),
    "credential_pattern": (
        r"(?:password|passwd|pwd)\s*[:=]\s*['\"]?[^'\"\s<]{3,}",
        r"(?:api[_-]?key|secret[_-]?key)\s*[:=]\s*['\"]?[^'\"\s<]{6,}",
        r"Authorization:\s*(?:Bearer|Basic)\s+\S+",
    ),
    "source_code_marker": (
        r"<\?php",
        r"\bnamespace\s+[A-Za-z_][\w\\]*\s*;",
        r"\bfunction\s+[A-Za-z_]\w*\s*\(",
    ),
}

FRAMEWORK_NAMES = ("codeigniter", "laravel", "symfony", "yii", "cakephp")


class NoAliasSafeDumper(yaml.SafeDumper):
    def ignore_aliases(self, data: Any) -> bool:
        return True


def wib_now() -> str:
    return datetime.now(WIB).isoformat()


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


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


def load_yaml(path: Path) -> Dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(f"File tidak ditemukan: {path}")
    with path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ValueError(f"Root YAML bukan mapping: {path}")
    return data


def save_yaml(path: Path, data: Dict[str, Any]) -> None:
    content = yaml.dump(
        data,
        Dumper=NoAliasSafeDumper,
        allow_unicode=True,
        sort_keys=False,
        default_flow_style=False,
    )
    atomic_write_text(path, content)


def save_json(path: Path, data: Any) -> None:
    content = json.dumps(data, ensure_ascii=False, indent=2)
    atomic_write_text(path, content)


def project_dir() -> Path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from context import require_active_project
    return Path(require_active_project().project_path).resolve()


def project_id_from_dir(project_dir_path: Path) -> str:
    return project_dir_path.name


def artifact_dir() -> Path:
    return project_dir() / WEBSERVER_REL


def artifact_path() -> Path:
    return artifact_dir() / ARTIFACT_NAME


def evidence_path() -> Path:
    return artifact_dir() / "evidence" / EVIDENCE_NAME


def archive_root() -> Path:
    return artifact_dir() / "archive"


def recon_directory_path() -> Path:
    return project_dir() / RECON_DIRECTORY_REL


def version_artifact_path() -> Path:
    return project_dir() / VERSION_ARTIFACT_REL


def archive_existing(reason: str = "analyze") -> Optional[Path]:
    art = artifact_path()
    ev = evidence_path()
    if not art.exists() and not ev.exists():
        return None
    stamp = datetime.now(WIB).strftime("%Y%m%d-%H%M%S")
    dest = archive_root() / f"{stamp}_{reason}"
    dest.mkdir(parents=True, exist_ok=True)
    if art.exists():
        shutil.copy2(art, dest / ARTIFACT_NAME)
    if ev.exists():
        shutil.copy2(ev, dest / EVIDENCE_NAME)
    return dest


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
        raise ValueError(f"Skema target tidak diizinkan ({scheme!r}); hanya http/https.")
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
    host_display = f"[{hostname}]" if ":" in hostname and not hostname.startswith("[") else hostname
    base_url = (
        f"{scheme}://{host_display}/"
        if selected_port == default_port
        else f"{scheme}://{host_display}:{selected_port}/"
    )
    return {"hostname": hostname, "scheme": scheme, "port": selected_port, "url": base_url}


def get_scope_entries(scope_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    scope = scope_data.get("scope", {})
    entries = scope.get("in_scope", []) if isinstance(scope, dict) else []
    if not entries:
        entries = scope_data.get("in_scope", [])
    if not isinstance(entries, list):
        return []
    return [entry for entry in entries if isinstance(entry, dict)]


def get_authorized_targets(scope_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    targets: List[Dict[str, Any]] = []
    for entry in get_scope_entries(scope_data):
        raw_value = str(entry.get("value", "")).strip()
        if not raw_value:
            continue
        entry_type = str(entry.get("type", "")).strip().lower()
        is_domain_like = entry_type in {"domain", "hostname", "url", "web", "app"} or (
            "." in raw_value and not raw_value.replace(".", "").isdigit()
        )
        if not is_domain_like:
            continue
        ports = entry.get("ports", [80, 443])
        if not isinstance(ports, list):
            ports = [80, 443]
        normalized_ports: List[int] = []
        for port in ports:
            try:
                p_int = int(port)
                if p_int in {80, 443}:
                    normalized_ports.append(p_int)
            except (TypeError, ValueError):
                continue
        if not normalized_ports:
            continue
        norm = normalize_target(raw_value, normalized_ports)
        targets.append(
            {
                "scope_id": entry.get("scope_id"),
                "type": entry_type or "domain",
                "value": norm["hostname"],
                "url": norm["url"],
                "ports": sorted(set(normalized_ports)),
            }
        )
    return targets


def choose_primary_scope(scope_data: Dict[str, Any]) -> Dict[str, Any]:
    targets = get_authorized_targets(scope_data)
    if not targets:
        raise ValueError("Domain target tidak ditemukan pada scope.in_scope.")
    return targets[0]


def load_project_scope() -> Dict[str, Any]:
    candidates = [
        project_dir() / SCOPE_REL,
        project_dir() / "scope.yaml",
        project_dir() / "scope.yml",
    ]
    for path in candidates:
        if path.exists():
            return load_yaml(path)
    expected = project_dir() / SCOPE_REL
    raise FileNotFoundError(f"scope.yaml tidak ditemukan. Lokasi canonical: {expected}")


def normalize_path(value: str) -> Optional[str]:
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value:
        return None
    parsed = urlparse(value)
    if parsed.scheme and parsed.netloc:
        value = parsed.path or "/"
        if parsed.query:
            value += "?" + parsed.query
    if not value.startswith("/"):
        value = "/" + value
    value = value.split("#", 1)[0]
    value = re.sub(r"/{2,}", "/", value)
    return value or "/"


def is_skip_path(path: str) -> bool:
    clean = path.split("?", 1)[0].rstrip("/") or "/"
    return clean in {"/robots.txt", "/favicon.ico"}


def extract_recon_results(data: Dict[str, Any]) -> List[Dict[str, Any]]:
    directory_block = data.get("directory", {})
    if not isinstance(directory_block, dict):
        return []
    results = directory_block.get("results", [])
    if not isinstance(results, list):
        return []
    return [item for item in results if isinstance(item, dict)]


def build_error_candidates(recon_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    results = extract_recon_results(recon_data)
    selected: Dict[str, Dict[str, Any]] = {}
    for item in results:
        path = normalize_path(
            item.get("path") or item.get("uri") or item.get("endpoint") or item.get("url") or ""
        )
        if not path or is_skip_path(path):
            continue
        key = path.lower()
        if key not in selected:
            selected[key] = {
                "path": path,
                "source": "recon-directory",
                "source_classification": item.get("classification"),
                "source_status_code": item.get("status_code"),
                "source_url": item.get("url"),
            }
    values = list(selected.values())
    values.sort(key=lambda item: item["path"].lower())
    return values


def build_error_paths(candidates: List[Dict[str, Any]], project_id: str) -> List[Dict[str, Any]]:
    selected: Dict[str, Dict[str, Any]] = {}
    slug = re.sub(r"[^a-z0-9]+", "_", project_id.lower()).strip("_") or "project"

    def add(path: str, source: str, parent: Optional[str] = None) -> None:
        normalized = normalize_path(path)
        if not normalized:
            return
        key = normalized.lower()
        if key not in selected:
            selected[key] = {
                "path": normalized,
                "source": source,
                "parent_path": parent,
            }

    add(f"/__brebes_csirt_404_{slug}__/", "controlled-nonexistent-baseline")

    for candidate in candidates:
        path = candidate["path"]
        child = (
            f"/__brebes_csirt_missing_child_{slug}__/"
            if path == "/"
            else f"{path.rstrip('/')}/__brebes_csirt_missing_child_{slug}__/"
        )
        add(child, "controlled-missing-child", parent=path)

    for candidate in candidates:
        add(candidate["path"], "recon-known-endpoint", parent=None)

    values = list(selected.values())
    values.sort(
        key=lambda item: (
            0 if item["source"] == "controlled-nonexistent-baseline" else 1,
            item["path"].lower(),
        )
    )
    return values


def build_urls(domain: str, ports: Iterable[int], path: str) -> List[Tuple[str, str, int, str]]:
    output: List[Tuple[str, str, int, str]] = []
    for port in ports:
        if port == 80:
            scheme = "http"
        elif port == 443:
            scheme = "https"
        else:
            continue
        base = f"{scheme}://{domain}"
        url = base + "/" if path == "/" else urljoin(base + "/", path.lstrip("/"))
        output.append((scheme.upper(), scheme, port, url))
    return output


def load_version_cves() -> List[Dict[str, Any]]:
    path = version_artifact_path()
    if not path.exists():
        return []
    try:
        data = load_yaml(path)
    except Exception:
        return []

    correlation = data.get("cve_correlation", {})
    products = correlation.get("products", []) if isinstance(correlation, dict) else []
    candidates: List[Dict[str, Any]] = []
    seen = set()
    keywords = (
        "error", "exception", "information disclosure", "stack trace",
        "debug", "http response", "http request", "http server",
    )

    if isinstance(products, list):
        for product_entry in products:
            if not isinstance(product_entry, dict):
                continue
            p_name = str(product_entry.get("product", "")).strip()
            p_ver = str(product_entry.get("version", "")).strip()
            for item in product_entry.get("cves", []):
                if not isinstance(item, dict):
                    continue
                cve_id = str(item.get("cve_id") or item.get("cve") or item.get("id") or "").strip()
                if not cve_id or cve_id in seen:
                    continue
                desc = " ".join(
                    str(item[k]) for k in ("description", "summary", "title", "details", "vulnerability")
                    if item.get(k) is not None
                ).strip()
                if not any(kw in desc.lower() for kw in keywords):
                    continue
                seen.add(cve_id)
                cand = {
                    "cve_id": cve_id,
                    "description": desc,
                    "source": str(path),
                    "correlation": "error-response-related keyword match",
                    "classification": "cve-candidate",
                }
                if p_name:
                    cand["product"] = p_name
                if p_ver:
                    cand["version"] = p_ver
                candidates.append(cand)
    return candidates


def response_headers_subset(headers: requests.structures.CaseInsensitiveDict) -> Dict[str, str]:
    interesting = (
        "server", "allow", "location", "content-type", "content-length",
        "www-authenticate", "x-powered-by", "x-generator", "x-runtime",
        "x-debug", "x-debug-token", "x-debug-token-link",
    )
    return {k: headers[k] for k in interesting if headers.get(k) is not None}


def safe_body_sample(body: bytes) -> str:
    try:
        return body[:MAX_BODY_BYTES].decode("utf-8", errors="replace")
    except Exception:
        return repr(body[:MAX_BODY_BYTES])


def detect_indicators(body_text: str) -> Dict[str, Any]:
    detected: Dict[str, List[str]] = {}
    lower = body_text.lower()
    for category, patterns in INDICATORS.items():
        matches = []
        for pattern in patterns:
            try:
                if re.search(pattern, body_text, flags=re.IGNORECASE):
                    matches.append(pattern)
            except re.error:
                continue
        if matches:
            detected[category] = matches
    framework_mentions = [name for name in FRAMEWORK_NAMES if name in lower]
    return {
        "detected": detected,
        "categories": sorted(detected.keys()),
        "framework_mentions": framework_mentions,
        "technical_disclosure_indicator": bool(
            detected.get("stack_trace")
            or detected.get("filesystem_path")
            or detected.get("php_error")
            or detected.get("database_error")
            or detected.get("debug_marker")
            or detected.get("credential_pattern")
            or detected.get("source_code_marker")
        ),
    }


def classify_error_response(
    status_code: Optional[int],
    indicators: Dict[str, Any],
    source: str,
) -> str:
    if status_code is None:
        return "probe-error"
    if 300 <= status_code <= 399:
        return "error-redirected"
    if status_code in {401, 403}:
        return "error-access-controlled"
    if status_code == 404:
        return "error-information-disclosure" if indicators.get("technical_disclosure_indicator") else "error-not-found"
    if status_code in {400, 408, 413, 414, 415, 422, 429}:
        return "error-information-disclosure" if indicators.get("technical_disclosure_indicator") else "error-response-normal"
    if 500 <= status_code <= 599:
        return "error-information-disclosure" if indicators.get("technical_disclosure_indicator") else "error-server-error"
    if indicators.get("technical_disclosure_indicator"):
        return "error-information-disclosure"
    return "known-endpoint-response" if source == "recon-known-endpoint" else "error-response-normal"


def probe_error(
    session: requests.Session,
    url: str,
    method: str,
    source: str,
    parent_path: Optional[str],
    timeout: int = DEFAULT_TIMEOUT,
) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "url": url,
        "method": method,
        "started_at": wib_now(),
        "allow_redirects": False,
        "timeout_seconds": timeout,
        "request_body_sent": False,
        "source": source,
        "parent_path": parent_path,
    }
    try:
        response = session.request(
            method=method,
            url=url,
            headers=DEFAULT_HEADERS,
            allow_redirects=False,
            timeout=timeout,
            verify=True,
            data=None,
        )
        body = response.content[:MAX_BODY_BYTES]
        body_text = safe_body_sample(body)
        indicators = detect_indicators(body_text)
        result.update(
            {
                "status_code": response.status_code,
                "reason": response.reason,
                "headers": response_headers_subset(response.headers),
                "server": response.headers.get("Server"),
                "allow": response.headers.get("Allow"),
                "location": response.headers.get("Location"),
                "content_type": response.headers.get("Content-Type"),
                "content_length": len(response.content),
                "body_sample_length": len(body),
                "body_sha256": sha256_bytes(body),
                "body_sample": body_text,
                "indicators": indicators,
                "classification": classify_error_response(response.status_code, indicators, source),
                "error": None,
                "completed_at": wib_now(),
            }
        )
    except requests.exceptions.SSLError as exc:
        result.update({"status_code": None, "classification": "probe-error", "error_type": "ssl-error", "error": str(exc), "completed_at": wib_now()})
    except requests.exceptions.Timeout as exc:
        result.update({"status_code": None, "classification": "probe-error", "error_type": "timeout", "error": str(exc), "completed_at": wib_now()})
    except requests.exceptions.RequestException as exc:
        result.update({"status_code": None, "classification": "probe-error", "error_type": "request-error", "error": str(exc), "completed_at": wib_now()})
    except Exception as exc:
        result.update({"status_code": None, "classification": "probe-error", "error_type": "unexpected-error", "error": repr(exc), "completed_at": wib_now()})
    return result


def summarize_probes(probes: List[Dict[str, Any]]) -> Dict[str, int]:
    summary = {
        "probes": len(probes),
        "information_disclosure": 0,
        "not_found": 0,
        "access_controlled": 0,
        "redirected": 0,
        "server_errors": 0,
        "normal_error": 0,
        "known_endpoint": 0,
        "probe_errors": 0,
        "other": 0,
    }
    for item in probes:
        c = item.get("classification")
        if c == "error-information-disclosure":
            summary["information_disclosure"] += 1
        elif c == "error-not-found":
            summary["not_found"] += 1
        elif c == "error-access-controlled":
            summary["access_controlled"] += 1
        elif c == "error-redirected":
            summary["redirected"] += 1
        elif c == "error-server-error":
            summary["server_errors"] += 1
        elif c == "error-response-normal":
            summary["normal_error"] += 1
        elif c == "known-endpoint-response":
            summary["known_endpoint"] += 1
        elif c == "probe-error":
            summary["probe_errors"] += 1
        else:
            summary["other"] += 1
    return summary


def assessment_from_probes(
    probes: List[Dict[str, Any]],
    cves: List[Dict[str, Any]],
) -> Tuple[str, Dict[str, Any]]:
    disclosures = [i for i in probes if i.get("classification") == "error-information-disclosure"]
    errors = [i for i in probes if i.get("classification") == "probe-error"]
    all_failed = len(probes) > 0 and len(errors) == len(probes)

    if all_failed:
        lifecycle = "failed"
        status = "inconclusive"
        summary = "Seluruh probe gagal sehingga assessment tidak dapat disimpulkan (inconclusive)."
        requires_review = True
    elif errors:
        lifecycle = "completed"
        status = "probe-errors"
        summary = "Error-response probing menghasilkan error dan memerlukan review."
        requires_review = True
    elif disclosures:
        lifecycle = "completed"
        status = "information-disclosure-review"
        summary = "Satu atau lebih error response menunjukkan indikator technical information disclosure."
        requires_review = True
    else:
        lifecycle = "completed"
        status = "errors-no-disclosure"
        summary = "Controlled error responses tidak menunjukkan indikator technical information disclosure."
        requires_review = False

    return lifecycle, {
        "status": status,
        "result": status,
        "finding": False,
        "requires_review": requires_review,
        "information_disclosure_count": len(disclosures),
        "probe_error_count": len(errors),
        "cve_candidate_count": len(cves),
        "summary": summary,
    }


def initialize_artifact() -> int:
    scope = load_project_scope()
    target = choose_primary_scope(scope)
    recon_path = recon_directory_path()
    if not recon_path.exists():
        raise FileNotFoundError(f"Recon directory.yaml tidak ditemukan: {recon_path}")

    project_id = project_id_from_dir(project_dir())
    recon_data = load_yaml(recon_path)
    recon_results = extract_recon_results(recon_data)
    candidates = build_error_candidates(recon_data)
    error_paths = build_error_paths(candidates, project_id)
    now = wib_now()

    recon_status = recon_data.get("directory", {})
    recon_status = recon_status.get("status", "unknown") if isinstance(recon_status, dict) else recon_data.get("status", "unknown")

    data = {
        "schema_version": SCHEMA_VERSION,
        "project_id": project_id,
        "tool": {"name": APP_NAME, "script": "errors.py", "version": APP_VERSION},
        "checklist": {
            "id": CHECKLIST_ID,
            "name": CHECKLIST_NAME,
            "phase": "04 Web Server Configuration",
            "focus": "Technical information disclosure in HTTP error responses",
            "status": "initialized",
        },
        "target": {
            "application": target["value"],
            "hostname": target["value"],
            "url": target["url"],
            "environment": "Production",
            "assessment_type": "Grey Box",
            "scope_id": target.get("scope_id"),
            "scope_reference": str(project_dir() / SCOPE_REL),
            "authorized_ports": target["ports"],
        },
        "methodology": {
            "endpoint_source": "Recon directory.yaml",
            "endpoint_source_path": str(recon_path),
            "discovery": False,
            "brute_force": False,
            "redirect_following": False,
            "mutation_payload": False,
            "raw_evidence_retained": True,
            "automatic_finding": False,
        },
        "baseline": {
            "recon_status": recon_status,
            "recon_paths": len(recon_results),
            "selected_candidates": len(candidates),
            "generated_error_paths": len(error_paths),
        },
        "probe": {
            "methods": METHODS,
            "authorized_ports": target["ports"],
            "timeout_seconds": DEFAULT_TIMEOUT,
            "max_body_bytes": MAX_BODY_BYTES,
            "allow_redirects": False,
            "verify_tls": True,
            "request_body_sent": False,
        },
        "source_status": {
            "directory": recon_status or "unknown",
            "version": "completed" if version_artifact_path().exists() else "missing",
        },
        "results": {"candidates": candidates, "error_paths": error_paths, "probes": []},
        "summary": summarize_probes([]),
        "cve_correlation": {"source": "04-001 version.yaml", "candidates": [], "candidate_count": 0},
        "assessment": {
            "status": "initialized",
            "result": "initialized",
            "finding": False,
            "requires_review": False,
            "information_disclosure_count": 0,
            "probe_error_count": 0,
            "cve_candidate_count": 0,
            "summary": "Artifact diinisialisasi; belum dilakukan error-response probing.",
        },
        "evidence": {"raw_probe_file": str(evidence_path()), "raw_probe_sha256": None},
        "errors": [],
        "generated_at": now,
        "updated_at": now,
    }
    save_yaml(artifact_path(), data)

    print("[PASS] Error Information Disclosure berhasil diinisialisasi.")
    print(f"PROJECT         : {data['project_id']}")
    print(f"TARGET          : {target['value']}")
    print(f"URL             : {target['url']}")
    print(f"PORTS           : {', '.join(map(str, target['ports']))}")
    print(f"METHODS         : {', '.join(METHODS)}")
    print(f"RECON PATHS     : {len(recon_results)}")
    print(f"CANDIDATES      : {len(candidates)}")
    print(f"ERROR PATHS     : {len(error_paths)}")
    print(f"FILE            : {artifact_path()}")
    return 0


def command_status() -> int:
    root = project_dir()
    path = artifact_path()
    status = "not-initialized"
    if path.exists():
        data = load_yaml(path)
        if data.get("project_id") != root.name:
            raise ValueError("Artifact project_id tidak sesuai active project.")
        checklist = data.get("checklist", {})
        if checklist.get("id") != CHECKLIST_ID:
            raise ValueError("Artifact checklist.id tidak sesuai.")
        status = checklist.get("status", "unknown")

    print(f"PROJECT   : {root.name}")
    print(f"CHECKLIST : {CHECKLIST_ID}")
    print(f"STATUS    : {status}")
    print(f"FILE      : {path}")
    if not path.exists():
        print("[INFO] Artifact belum diinisialisasi. Jalankan init terlebih dahulu.")
        print(r"python .\scripts\webserver\errors.py init")
    return 0


def analyze(timeout: int = DEFAULT_TIMEOUT) -> int:
    scope = load_project_scope()
    target = choose_primary_scope(scope)
    project_id = project_id_from_dir(project_dir())
    recon_path = recon_directory_path()
    recon_data = load_yaml(recon_path)
    recon_results = extract_recon_results(recon_data)
    candidates = build_error_candidates(recon_data)
    error_paths = build_error_paths(candidates, project_id)
    cves = load_version_cves()

    archived = archive_existing(reason="analyze")
    if archived:
        print(f"[INFO] Assessment lama diarsipkan ke: {archived}")

    session = requests.Session()
    session.headers.update(DEFAULT_HEADERS)
    probes: List[Dict[str, Any]] = []

    for ep in error_paths:
        path = ep["path"]
        for scheme_label, scheme, port, url in build_urls(target["value"], target["ports"], path):
            for method in METHODS:
                result = probe_error(session, url, method, ep["source"], ep.get("parent_path"), timeout=timeout)
                result.update({"scheme": scheme_label, "scheme_lower": scheme, "port": port, "path": path, "endpoint_source": ep["source"]})
                probes.append(result)

    summary = summarize_probes(probes)
    lifecycle, assessment = assessment_from_probes(probes, cves)
    now = wib_now()

    raw_evidence = {
        "schema_version": SCHEMA_VERSION,
        "project_id": project_id,
        "generated_at": now,
        "checklist_id": CHECKLIST_ID,
        "target": target,
        "methods": METHODS,
        "endpoint_source": {
            "type": "recon-directory",
            "path": str(recon_path),
            "recon_paths": len(recon_results),
            "selected_candidates": len(candidates),
            "generated_error_paths": len(error_paths),
        },
        "probes": probes,
    }
    save_json(evidence_path(), raw_evidence)
    ev_sha256 = sha256_file(evidence_path())

    recon_status = recon_data.get("directory", {})
    recon_status = recon_status.get("status", "unknown") if isinstance(recon_status, dict) else recon_data.get("status", "unknown")

    artifact = {
        "schema_version": SCHEMA_VERSION,
        "project_id": project_id,
        "tool": {"name": APP_NAME, "script": "errors.py", "version": APP_VERSION},
        "checklist": {
            "id": CHECKLIST_ID,
            "name": CHECKLIST_NAME,
            "phase": "04 Web Server Configuration",
            "focus": "Technical information disclosure in HTTP error responses",
            "status": lifecycle,
        },
        "target": {
            "application": target["value"],
            "hostname": target["value"],
            "url": target["url"],
            "environment": "Production",
            "assessment_type": "Grey Box",
            "scope_id": target.get("scope_id"),
            "scope_reference": str(project_dir() / SCOPE_REL),
            "authorized_ports": target["ports"],
        },
        "methodology": {
            "endpoint_source": "Recon directory.yaml",
            "endpoint_source_path": str(recon_path),
            "discovery": False,
            "brute_force": False,
            "redirect_following": False,
            "mutation_payload": False,
            "raw_evidence_retained": True,
            "automatic_finding": False,
        },
        "baseline": {
            "recon_status": recon_status,
            "recon_paths": len(recon_results),
            "selected_candidates": len(candidates),
            "generated_error_paths": len(error_paths),
        },
        "probe": {
            "methods": METHODS,
            "authorized_ports": target["ports"],
            "timeout_seconds": timeout,
            "max_body_bytes": MAX_BODY_BYTES,
            "allow_redirects": False,
            "verify_tls": True,
            "request_body_sent": False,
            "probe_count": len(probes),
        },
        "source_status": {
            "directory": recon_status or "unknown",
            "version": "completed" if version_artifact_path().exists() else "missing",
        },
        "results": {"candidates": candidates, "error_paths": error_paths, "probes": probes},
        "summary": summary,
        "cve_correlation": {"source": "04-001 version.yaml", "candidates": cves, "candidate_count": len(cves)},
        "assessment": assessment,
        "evidence": {"raw_probe_file": str(evidence_path()), "raw_probe_sha256": ev_sha256, "probe_count": len(probes)},
        "errors": [i for i in probes if i.get("classification") == "probe-error"],
        "generated_at": now,
        "updated_at": now,
    }
    save_yaml(artifact_path(), artifact)

    if lifecycle == "failed":
        print("[FAIL] Seluruh probe gagal. Assessment tidak dapat disimpulkan (inconclusive).")
    else:
        print("[PASS] Error Information Disclosure berhasil dianalisis.")

    print(f"PROJECT         : {artifact['project_id']}")
    print(f"TARGET          : {target['value']}")
    print(f"URL             : {target['url']}")
    print(f"LIFECYCLE       : {lifecycle}")
    print(f"ERROR PATHS     : {len(error_paths)}")
    print(f"METHODS         : {len(METHODS)}")
    print(f"PROBES          : {summary['probes']}")
    print(f"DISCLOSURE      : {summary['information_disclosure']}")
    print(f"NOT FOUND       : {summary['not_found']}")
    print(f"ACCESS CONTROL  : {summary['access_controlled']}")
    print(f"REDIRECTED      : {summary['redirected']}")
    print(f"SERVER ERRORS   : {summary['server_errors']}")
    print(f"PROBE ERRORS    : {summary['probe_errors']}")
    print(f"CVE CANDIDATES  : {len(cves)}")
    print(f"REQUIRES REVIEW : {assessment['requires_review']}")
    print(f"STATUS          : {assessment['status']}")
    print(f"EVIDENCE SHA256 : {ev_sha256}")
    print(f"FILE            : {artifact_path()}")
    print(f"EVIDENCE        : {evidence_path()}")
    return 1 if lifecycle == "failed" else 0


def load_artifact() -> Dict[str, Any]:
    return load_yaml(artifact_path())


def list_results() -> int:
    data = load_artifact()
    print(f"PROJECT: {data.get('project_id')}")
    print(f"STATUS : {data.get('checklist', {}).get('status')}")
    print(f"TARGET : {data.get('target', {}).get('hostname')}")
    print()
    print("SCHEME PORT METHOD PATH                           STATUS CLASSIFICATION")
    print("-" * 100)
    for item in data.get("results", {}).get("probes", []):
        if item.get("classification") in {"error-information-disclosure", "error-server-error", "probe-error"}:
            print(
                f"{str(item.get('scheme', '-')):<6} {str(item.get('port', '-')):<5} "
                f"{str(item.get('method', '-')):<7} {str(item.get('path', '-'))[:34]:<35} "
                f"{str(item.get('status_code', '-')):<6} {item.get('classification', '-')}"
            )
    print("\nSUMMARY")
    print("-" * 100)
    for key, value in data.get("summary", {}).items():
        print(f"{key}: {value}")
    return 0


def command_show() -> int:
    data = load_artifact()
    if data.get("project_id") != project_id_from_dir(project_dir()):
        raise ValueError("Artifact project_id tidak sesuai active project.")
    safe_artifact = {
        key: data[key]
        for key in (
            "schema_version", "project_id", "tool", "checklist", "target",
            "methodology", "baseline", "source_status", "summary",
            "assessment", "evidence", "generated_at", "updated_at",
        )
        if key in data
    }
    print(yaml.dump(safe_artifact, Dumper=NoAliasSafeDumper, allow_unicode=True, sort_keys=False))
    return 0


def verify() -> int:
    try:
        data = load_artifact()
    except Exception as exc:
        print(f"[FAIL] Tidak dapat membaca artifact: {exc}")
        return 1

    errors: List[str] = []
    if data.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"schema_version harus {SCHEMA_VERSION}")
    if data.get("project_id") != project_id_from_dir(project_dir()):
        errors.append("project_id tidak sesuai active project")

    checklist = data.get("checklist", {})
    if checklist.get("id") not in {CHECKLIST_ID, CHECKLIST_ID[1:]}:
        errors.append(f"checklist.id harus {CHECKLIST_ID}")
    if checklist.get("status") not in {"initialized", "completed", "failed"}:
        errors.append("checklist.status tidak valid")

    target = data.get("target", {})
    hostname = target.get("hostname")
    url = target.get("url")
    ports = target.get("authorized_ports") or []
    try:
        norm = normalize_target(str(hostname or ""), ports)
        if norm["hostname"] != hostname:
            errors.append(f"target.hostname belum ternormalisasi: {hostname!r}")
        if url and normalize_target(str(url), ports)["url"] != url:
            errors.append(f"target.url tidak konsisten: {url!r}")
    except ValueError as exc:
        errors.append(f"target tidak valid: {exc}")

    probes = data.get("results", {}).get("probes", [])
    summary = data.get("summary", {})
    recalculated = summarize_probes(probes if isinstance(probes, list) else [])
    for key, value in recalculated.items():
        if summary.get(key) != value:
            errors.append(f"summary.{key}={summary.get(key)} berbeda dari recalculation={value}")

    if errors:
        print("[FAIL] Error Information Disclosure gagal validasi.")
        for err in errors:
            print(f"[FAIL] {err}")
        return 1

    print("[PASS] Error Information Disclosure memenuhi validasi.")
    print(f"[PASS] Project : {data.get('project_id')}")
    print(f"[PASS] Target  : {hostname} ({url})")
    print(f"[PASS] Status  : {checklist.get('status')}")
    print(f"[PASS] Probes  : {len(probes)}")
    return 0


def show_version() -> int:
    print(f"errors.py v{APP_VERSION}")
    print(f"Schema: {SCHEMA_VERSION}")
    print(f"Checklist: {CHECKLIST_ID} {CHECKLIST_NAME}")
    print("Methods: " + ", ".join(METHODS))
    print("Endpoint source: Recon directory.yaml")
    print("CVE source: 04-001 version.yaml")
    print("Redirect following: disabled")
    print("Mutation payload: none")
    print("Automatic finding: disabled")
    return 0


def build_parser() -> argparse.ArgumentParser:
    epilog = (
        "commands:\n"
        "  version    Menampilkan versi script, schema, dan informasi checklist.\n"
        "  init       Inisialisasi artifact YAML sesuai scope active project.\n"
        "  status     Menampilkan status lifecycle assessment saat ini.\n"
        "  analyze    Menjalankan pengujian error information disclosure dan menyimpan evidence.\n"
        "  list       Menampilkan daftar observasi penting atau probe error.\n"
        "  show       Menampilkan ringkasan artifact secara aman.\n"
        "  verify     Memvalidasi konsistensi artifact, scope, dan summary.\n"
    )
    parser = argparse.ArgumentParser(
        description="BrebesKab-CSIRT-Tools - 04-010 Error Information Disclosure",
        epilog=epilog,
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument(
        "command",
        choices=["version", "init", "status", "analyze", "list", "show", "verify"],
        help="Perintah yang dijalankan (lihat daftar fungsi di bawah).",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT,
        help=f"HTTP timeout dalam detik. Default: {DEFAULT_TIMEOUT}",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if args.timeout < 1:
        parser.error("--timeout harus >= 1")

    try:
        if args.command == "version":
            return show_version()
        if args.command == "init":
            return initialize_artifact()
        if args.command == "status":
            return command_status()
        if args.command == "analyze":
            return analyze(timeout=args.timeout)
        if args.command == "list":
            return list_results()
        if args.command == "show":
            return command_show()
        if args.command == "verify":
            return verify()
        return 2
    except KeyboardInterrupt:
        print("\n[FAIL] Dihentikan oleh pengguna.")
        return 130
    except Exception as exc:
        print(f"[FAIL] {type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
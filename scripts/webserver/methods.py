#!/usr/bin/env python3
"""
BrebesKab-CSIRT-Tools
Web Server Assessment - 04-009 HTTP Methods Exposure

Version : 1.0.4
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
APP_VERSION = "1.0.4"
SCHEMA_VERSION = "1.0"

CHECKLIST_ID = "04-009"
CHECKLIST_NAME = "HTTP Methods / HTTP Method Exposure"

WIB = timezone(timedelta(hours=7))

METHODS = [
    "GET",
    "HEAD",
    "POST",
    "OPTIONS",
    "PUT",
    "PATCH",
    "DELETE",
    "TRACE",
]

DEFAULT_TIMEOUT = 15
MAX_BODY_BYTES = 65536

PROJECT_ROOT = Path(__file__).resolve().parents[2]
PROJECTS_ROOT = PROJECT_ROOT / "projects"

RECON_DIRECTORY_REL = Path("02-reconnaissance") / "directory" / "directory.yaml"
VERSION_ARTIFACT_REL = (
    Path("04-web-server-configuration") / "version" / "version.yaml"
)
SCOPE_REL = Path("01-preparation") / "scope" / "scope.yaml"

WEBSERVER_REL = Path("04-web-server-configuration") / "methods"
ARTIFACT_NAME = "methods.yaml"
EVIDENCE_NAME = "methods-probes.json"

USER_AGENT = f"{APP_NAME}/{APP_VERSION} ({CHECKLIST_ID})"

DEFAULT_HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": "*/*",
}

DIRECTORY_LIKE_FALLBACKS = {
    "assets", "backup", "cgi-bin", "controlpanel", "cpanel", "dashboard",
    "data", "docs", "files", "images", "isp", "livechat", "login", "logout",
    "myadmin", "phpmyadmin", "phpMyAdmin", "setting", "storage", "upload",
    "uploads", "user", "webapp", "webmail",
}

SKIP_PATH_PATTERNS = ("/robots.txt", "/favicon.ico")

FILE_EXTENSIONS = (
    ".7z", ".bak", ".backup", ".bin", ".bz2", ".conf", ".css", ".csv",
    ".doc", ".docx", ".gz", ".gif", ".ico", ".jpeg", ".jpg", ".js",
    ".json", ".log", ".map", ".pdf", ".png", ".rar", ".svg", ".tar",
    ".tgz", ".txt", ".webmanifest", ".webp", ".woff", ".woff2", ".xls",
    ".xlsx", ".xml", ".zip",
)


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


def project_id_from_dir(project_path: Path) -> str:
    return project_path.name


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


def path_extension(path: str) -> str:
    clean = path.split("?", 1)[0].lower()
    final = clean.rstrip("/").rsplit("/", 1)[-1]
    if "." not in final:
        return ""
    return "." + final.rsplit(".", 1)[-1]


def is_file_like(path: str) -> bool:
    return path_extension(path) in FILE_EXTENSIONS


def is_skip_path(path: str) -> bool:
    clean = path.split("?", 1)[0].rstrip("/") or "/"
    return clean in SKIP_PATH_PATTERNS


def is_directory_candidate(path: str, classification: str, status_code: Any) -> bool:
    path = normalize_path(path) or "/"
    classification = str(classification or "").lower()
    if path == "/":
        return True
    if is_skip_path(path) or is_file_like(path):
        return False
    if path.endswith("/"):
        return True
    if classification in {"discovery-candidate", "interesting", "directory", "directory-candidate"}:
        return True
    try:
        code = int(status_code)
    except (TypeError, ValueError):
        code = 0
    last = path.rstrip("/").rsplit("/", 1)[-1]
    if last in DIRECTORY_LIKE_FALLBACKS or code in {301, 302, 303, 307, 308}:
        return True
    return False


def extract_recon_results(data: Dict[str, Any]) -> List[Dict[str, Any]]:
    directory_block = data.get("directory", {})
    if not isinstance(directory_block, dict):
        return []
    results = directory_block.get("results", [])
    if not isinstance(results, list):
        return []
    return [item for item in results if isinstance(item, dict)]


def build_endpoint_candidates(recon_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    results = extract_recon_results(recon_data)
    selected: Dict[str, Dict[str, Any]] = {
        "/": {
            "path": "/",
            "source": "baseline",
            "source_classification": "authorized-baseline",
            "source_status_code": 200,
            "source_url": None,
        }
    }
    for item in results:
        path = normalize_path(
            item.get("path") or item.get("uri") or item.get("endpoint") or item.get("url") or ""
        )
        if not path or not is_directory_candidate(path, item.get("classification", ""), item.get("status_code")):
            continue
        if is_skip_path(path):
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
    values.sort(key=lambda item: (0 if item["path"] == "/" else 1, item["path"].lower()))
    return values


def classify_method_response(
    method: str,
    status_code: int,
    headers: Dict[str, str],
    body: bytes,
) -> str:
    if status_code in {401, 403}:
        return "method-access-controlled"
    if status_code == 405:
        return "method-not-allowed"
    if status_code in {400, 408, 413, 414, 415, 422, 429}:
        return "method-request-rejected"
    if status_code in {301, 302, 303, 307, 308}:
        return "method-redirected"
    if status_code == 404:
        return "method-not-found"
    if 500 <= status_code <= 599:
        return "method-server-error"
    if method == "OPTIONS" and status_code < 400:
        return "method-accepted"
    if 200 <= status_code <= 299:
        return "method-accepted"
    if 300 <= status_code <= 399:
        return "method-redirected"
    return "method-other-response" if body else "method-other"


def response_headers_subset(headers: requests.structures.CaseInsensitiveDict) -> Dict[str, str]:
    interesting = (
        "server", "allow", "location", "content-type", "content-length",
        "www-authenticate", "access-control-allow-methods",
        "access-control-allow-origin", "x-powered-by", "x-generator", "x-runtime",
    )
    return {k: headers[k] for k in interesting if headers.get(k) is not None}


def safe_body_sample(body: bytes) -> str:
    try:
        return body[:MAX_BODY_BYTES].decode("utf-8", errors="replace")
    except Exception:
        return repr(body[:MAX_BODY_BYTES])


def probe_method(
    session: requests.Session,
    url: str,
    method: str,
    timeout: int = DEFAULT_TIMEOUT,
) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "url": url,
        "method": method,
        "started_at": wib_now(),
        "allow_redirects": False,
        "timeout_seconds": timeout,
        "request_body_sent": False,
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
        headers = response_headers_subset(response.headers)
        result.update(
            {
                "status_code": response.status_code,
                "reason": response.reason,
                "headers": headers,
                "server": response.headers.get("Server"),
                "allow": response.headers.get("Allow"),
                "location": response.headers.get("Location"),
                "content_type": response.headers.get("Content-Type"),
                "content_length": len(response.content),
                "body_sample_length": len(body),
                "body_sha256": sha256_bytes(body),
                "body_sample": safe_body_sample(body),
                "classification": classify_method_response(
                    method, response.status_code, response.headers, body
                ),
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


def build_urls(domain: str, ports: Iterable[int], path: str) -> List[Tuple[str, str, int, str]]:
    output = []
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
    if not isinstance(correlation, dict):
        correlation = {}

    raw_candidates: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []
    products = correlation.get("products", [])
    if isinstance(products, list):
        for product in products:
            if not isinstance(product, dict):
                continue
            p_name = str(product.get("product", "")).strip()
            p_ver = str(product.get("version", "")).strip()
            for cve in product.get("cves", []):
                if isinstance(cve, dict):
                    raw_candidates.append(({"product": p_name, "version": p_ver}, cve))

    keywords = (
        "http method", "method handling", "request method", "trace",
        "put", "patch", "delete", "options", "webdav",
        "request smuggling", "http request", "http request parsing",
    )
    seen = set()
    candidates: List[Dict[str, Any]] = []
    for product_info, item in raw_candidates:
        cve_id = item.get("cve") or item.get("cve_id") or item.get("id")
        if not cve_id:
            continue
        cve_id = str(cve_id).strip()
        if not cve_id or cve_id in seen:
            continue
        desc = " ".join(
            str(item[k]) for k in ("description", "summary", "title", "details", "vulnerability")
            if item.get(k) is not None
        ).strip()
        if not any(kw in desc.lower() for kw in keywords):
            continue
        seen.add(cve_id)
        candidate = {
            "cve_id": cve_id,
            "description": desc,
            "source": str(path),
            "correlation": "http-method-related keyword match",
            "classification": "cve-candidate",
        }
        if product_info.get("product"):
            candidate["product"] = product_info["product"]
        if product_info.get("version"):
            candidate["version"] = product_info["version"]
        candidates.append(candidate)
    return candidates


def summarize_probes(probes: List[Dict[str, Any]]) -> Dict[str, int]:
    summary = {
        "probes": len(probes),
        "accepted": 0,
        "rejected": 0,
        "not_allowed": 0,
        "access_controlled": 0,
        "redirected": 0,
        "not_found": 0,
        "server_errors": 0,
        "request_rejected": 0,
        "probe_errors": 0,
        "other": 0,
    }
    for item in probes:
        c = item.get("classification")
        if c == "method-accepted":
            summary["accepted"] += 1
        elif c == "method-not-allowed":
            summary["not_allowed"] += 1
        elif c == "method-access-controlled":
            summary["access_controlled"] += 1
        elif c == "method-redirected":
            summary["redirected"] += 1
        elif c == "method-not-found":
            summary["not_found"] += 1
        elif c == "method-server-error":
            summary["server_errors"] += 1
        elif c == "method-request-rejected":
            summary["request_rejected"] += 1
        elif c == "probe-error":
            summary["probe_errors"] += 1
        elif c in {"method-other", "method-other-response"}:
            summary["other"] += 1
    return summary


def assessment_from_probes(
    probes: List[Dict[str, Any]],
    cves: List[Dict[str, Any]],
) -> Tuple[str, Dict[str, Any]]:
    accepted_mutating = [
        i for i in probes
        if i.get("method") in {"PUT", "PATCH", "DELETE"} and i.get("classification") == "method-accepted"
    ]
    accepted_trace = [
        i for i in probes
        if i.get("method") == "TRACE" and i.get("classification") == "method-accepted"
    ]
    accepted_post = [
        i for i in probes
        if i.get("method") == "POST" and i.get("classification") == "method-accepted"
    ]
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
        summary = "HTTP method probing menghasilkan error dan memerlukan review."
        requires_review = True
    elif accepted_mutating:
        lifecycle = "completed"
        status = "method-accepted-review"
        summary = "PUT/PATCH/DELETE diterima pada satu atau lebih endpoint; dicatat untuk review."
        requires_review = True
    elif accepted_trace:
        lifecycle = "completed"
        status = "trace-accepted-review"
        summary = "TRACE diterima pada satu atau lebih endpoint; dicatat untuk review."
        requires_review = True
    elif accepted_post:
        lifecycle = "completed"
        status = "post-accepted"
        summary = "POST diterima pada satu atau lebih endpoint; dapat sesuai fungsi aplikasi."
        requires_review = False
    else:
        lifecycle = "completed"
        status = "methods-restricted"
        summary = "HTTP methods selain yang diizinkan tidak menunjukkan acceptance berisiko."
        requires_review = False

    return lifecycle, {
        "status": status,
        "result": status,
        "finding": False,
        "requires_review": requires_review,
        "accepted_mutating_count": len(accepted_mutating),
        "accepted_trace_count": len(accepted_trace),
        "accepted_post_count": len(accepted_post),
        "cve_candidate_count": len(cves),
        "summary": summary,
    }


def build_source_status(version_data: Dict[str, Any], directory_data: Dict[str, Any]) -> Dict[str, str]:
    def artifact_status(data: Optional[Dict[str, Any]]) -> str:
        if not isinstance(data, dict) or not data:
            return "unknown"
        checklist = data.get("checklist")
        if isinstance(checklist, dict) and checklist.get("status"):
            return str(checklist["status"])
        status = data.get("status")
        return str(status) if status else "unknown"

    return {
        "version": artifact_status(version_data),
        "directory": artifact_status(directory_data),
    }


def initialize_artifact() -> int:
    scope = load_project_scope()
    target = choose_primary_scope(scope)
    recon_path = recon_directory_path()
    if not recon_path.exists():
        raise FileNotFoundError(f"Recon directory.yaml tidak ditemukan: {recon_path}")

    recon_data = load_yaml(recon_path)
    recon_results = extract_recon_results(recon_data)
    candidates = build_endpoint_candidates(recon_data)
    version_path = version_artifact_path()
    version_data = load_yaml(version_path) if version_path.exists() else {}
    now = wib_now()

    data = {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": APP_NAME, "script": "methods.py", "version": APP_VERSION},
        "project_id": project_id_from_dir(project_dir()),
        "checklist": {
            "id": CHECKLIST_ID,
            "name": CHECKLIST_NAME,
            "phase": "04 Web Server Configuration",
            "focus": "Controlled assessment of HTTP method exposure",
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
            "recon_paths": len(recon_results),
            "selected_candidates": len(candidates),
            "cve_source": "04-001 version.yaml",
            "methods": METHODS,
            "http_https_separate": True,
            "redirect_following": False,
            "mutation_payload": False,
            "request_body_sent": False,
            "automatic_finding": False,
            "raw_evidence_retained": True,
        },
        "baseline": {
            "scope": str(project_dir() / SCOPE_REL),
            "recon_directory": str(recon_path),
            "version_artifact": str(version_path),
        },
        "toolchain": {"python": True, "requests": True, "pyyaml": True},
        "probe": {
            "methods": METHODS,
            "authorized_ports": target["ports"],
            "timeout_seconds": DEFAULT_TIMEOUT,
            "max_body_bytes": MAX_BODY_BYTES,
            "allow_redirects": False,
            "verify_tls": True,
            "request_body_sent": False,
            "candidate_count": len(candidates),
            "target_count": len(target["ports"]),
            "expected_probe_count": len(candidates) * len(METHODS) * len(target["ports"]),
        },
        "source_status": build_source_status(version_data, recon_data),
        "results": {"candidates": candidates, "probes": []},
        "summary": summarize_probes([]),
        "cve_correlation": {
            "source": "04-001 version.yaml",
            "source_path": str(version_path),
            "candidate_count": 0,
            "candidates": [],
            "applicability_validated": False,
            "automatic_finding": False,
        },
        "assessment": {
            "status": "initialized",
            "result": "initialized",
            "finding": False,
            "requires_review": False,
            "accepted_mutating_count": 0,
            "accepted_trace_count": 0,
            "accepted_post_count": 0,
            "cve_candidate_count": 0,
            "summary": "Artifact diinisialisasi; belum dilakukan method probing.",
        },
        "evidence": {"raw_probe_file": str(evidence_path()), "raw_probe_sha256": None},
        "errors": [],
        "notes": [
            "Accepted HTTP methods are evidence, not automatic vulnerabilities.",
            "PUT/PATCH/DELETE probes send no request body.",
        ],
        "generated_at": now,
        "updated_at": now,
    }
    save_yaml(artifact_path(), data)

    print("[PASS] HTTP Methods berhasil diinisialisasi.")
    print(f"PROJECT         : {data['project_id']}")
    print(f"TARGET          : {target['value']}")
    print(f"URL             : {target['url']}")
    print(f"PORTS           : {', '.join(map(str, target['ports']))}")
    print(f"METHODS         : {', '.join(METHODS)}")
    print(f"RECON PATHS     : {len(recon_results)}")
    print(f"CANDIDATES      : {len(candidates)}")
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
        print(r"python .\scripts\webserver\methods.py init")
    return 0


def analyze(timeout: int = DEFAULT_TIMEOUT) -> int:
    scope = load_project_scope()
    target = choose_primary_scope(scope)
    recon_path = recon_directory_path()
    recon_data = load_yaml(recon_path)
    recon_results = extract_recon_results(recon_data)
    candidates = build_endpoint_candidates(recon_data)
    version_path = version_artifact_path()
    version_data = load_yaml(version_path) if version_path.exists() else {}
    cves = load_version_cves()

    archived = archive_existing(reason="analyze")
    if archived:
        print(f"[INFO] Assessment lama diarsipkan ke: {archived}")

    session = requests.Session()
    session.headers.update(DEFAULT_HEADERS)
    probes: List[Dict[str, Any]] = []

    for candidate in candidates:
        path = candidate["path"]
        for scheme_label, scheme, port, url in build_urls(target["value"], target["ports"], path):
            for method in METHODS:
                result = probe_method(session, url, method, timeout=timeout)
                result.update(
                    {
                        "scheme": scheme_label,
                        "scheme_lower": scheme,
                        "port": port,
                        "path": path,
                        "endpoint_source": candidate["source"],
                        "endpoint_source_classification": candidate["source_classification"],
                        "endpoint_source_status_code": candidate["source_status_code"],
                    }
                )
                probes.append(result)

    summary = summarize_probes(probes)
    lifecycle, assessment = assessment_from_probes(probes, cves)
    now = wib_now()

    raw_evidence = {
        "schema_version": SCHEMA_VERSION,
        "project_id": project_id_from_dir(project_dir()),
        "generated_at": now,
        "checklist_id": CHECKLIST_ID,
        "target": target,
        "methods": METHODS,
        "endpoint_source": {
            "type": "recon-directory",
            "path": str(recon_path),
            "recon_paths": len(recon_results),
            "selected_candidates": len(candidates),
        },
        "probes": probes,
    }
    save_json(evidence_path(), raw_evidence)
    ev_sha256 = sha256_file(evidence_path())

    artifact = {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": APP_NAME, "script": "methods.py", "version": APP_VERSION},
        "project_id": project_id_from_dir(project_dir()),
        "checklist": {
            "id": CHECKLIST_ID,
            "name": CHECKLIST_NAME,
            "phase": "04 Web Server Configuration",
            "focus": "Controlled assessment of HTTP method exposure",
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
            "recon_paths": len(recon_results),
            "selected_candidates": len(candidates),
            "cve_source": "04-001 version.yaml",
            "methods": METHODS,
            "http_https_separate": True,
            "redirect_following": False,
            "mutation_payload": False,
            "request_body_sent": False,
            "automatic_finding": False,
            "raw_evidence_retained": True,
        },
        "baseline": {
            "scope": str(project_dir() / SCOPE_REL),
            "recon_directory": str(recon_path),
            "version_artifact": str(version_path),
        },
        "toolchain": {"python": True, "requests": True, "pyyaml": True},
        "probe": {
            "methods": METHODS,
            "authorized_ports": target["ports"],
            "timeout_seconds": timeout,
            "max_body_bytes": MAX_BODY_BYTES,
            "allow_redirects": False,
            "verify_tls": True,
            "request_body_sent": False,
            "candidate_count": len(candidates),
            "target_count": len(target["ports"]),
            "expected_probe_count": len(candidates) * len(METHODS) * len(target["ports"]),
            "actual_probe_count": len(probes),
        },
        "source_status": build_source_status(version_data, recon_data),
        "results": {"candidates": candidates, "probes": probes},
        "summary": summary,
        "cve_correlation": {
            "source": "04-001 version.yaml",
            "source_path": str(version_path),
            "candidate_count": len(cves),
            "candidates": cves,
            "applicability_validated": False,
            "automatic_finding": False,
        },
        "assessment": assessment,
        "evidence": {
            "raw_probe_file": str(evidence_path()),
            "raw_probe_sha256": ev_sha256,
            "probe_count": len(probes),
        },
        "errors": [i for i in probes if i.get("classification") == "probe-error"],
        "notes": [
            "Accepted HTTP methods are evidence, not automatic vulnerabilities.",
            "PUT/PATCH/DELETE probes send no request body.",
        ],
        "generated_at": now,
        "updated_at": now,
    }
    save_yaml(artifact_path(), artifact)

    if lifecycle == "failed":
        print("[FAIL] Seluruh probe gagal. Assessment tidak dapat disimpulkan (inconclusive).")
    else:
        print("[PASS] HTTP Methods berhasil dianalisis.")

    print(f"PROJECT         : {artifact['project_id']}")
    print(f"TARGET          : {target['value']}")
    print(f"URL             : {target['url']}")
    print(f"LIFECYCLE       : {lifecycle}")
    print(f"ENDPOINTS       : {len(candidates)}")
    print(f"METHODS         : {len(METHODS)}")
    print(f"PROBES          : {summary['probes']}")
    print(f"ACCEPTED        : {summary['accepted']}")
    print(f"NOT ALLOWED     : {summary['not_allowed']}")
    print(f"ACCESS CONTROL  : {summary['access_controlled']}")
    print(f"REDIRECTED      : {summary['redirected']}")
    print(f"NOT FOUND       : {summary['not_found']}")
    print(f"REQUEST REJECT  : {summary['request_rejected']}")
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
    print("SCHEME PORT METHOD    PATH                         STATUS CLASSIFICATION")
    print("-" * 100)
    for item in data.get("results", {}).get("probes", []):
        print(
            f"{str(item.get('scheme', '-')):<6} {str(item.get('port', '-')):<5} "
            f"{str(item.get('method', '-')):<9} {str(item.get('path', '-'))[:28]:<29} "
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
        print("[FAIL] HTTP Methods gagal validasi.")
        for err in errors:
            print(f"[FAIL] {err}")
        return 1

    print("[PASS] HTTP Methods memenuhi validasi.")
    print(f"[PASS] Project : {data.get('project_id')}")
    print(f"[PASS] Target  : {hostname} ({url})")
    print(f"[PASS] Status  : {checklist.get('status')}")
    print(f"[PASS] Probes  : {len(probes)}")
    return 0


def show_version() -> int:
    print(f"methods.py v{APP_VERSION}")
    print(f"Schema: {SCHEMA_VERSION}")
    print(f"Checklist: {CHECKLIST_ID} {CHECKLIST_NAME}")
    print("Methods: " + ", ".join(METHODS))
    print("Endpoint source: Recon directory.yaml")
    print("CVE source: 04-001 version.yaml")
    print("Redirect following: disabled")
    print("Mutation payload: none")
    return 0


def build_parser() -> argparse.ArgumentParser:
    epilog = (
        "commands:\n"
        "  version    Menampilkan versi script, schema, dan informasi checklist.\n"
        "  init       Inisialisasi artifact YAML sesuai scope active project.\n"
        "  status     Menampilkan status lifecycle assessment saat ini.\n"
        "  analyze    Menjalankan pengujian HTTP methods dan menyimpan evidence.\n"
        "  list       Menampilkan daftar hasil probe HTTP methods.\n"
        "  show       Menampilkan ringkasan artifact secara aman.\n"
        "  verify     Memvalidasi konsistensi artifact, scope, dan summary.\n"
    )
    parser = argparse.ArgumentParser(
        description="BrebesKab-CSIRT-Tools - 04-009 HTTP Methods",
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
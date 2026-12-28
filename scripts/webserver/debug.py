#!/usr/bin/env python3
"""
BrebesKab-CSIRT-Tools
Web Server Assessment - 04-008 Debug Exposure

Version : 1.0.3
Schema  : 1.0

Purpose
-------
Controlled assessment for production debug exposure.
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
APP_VERSION = "1.0.3"
SCHEMA_VERSION = "1.0"

CHECKLIST_ID = "04-008"
CHECKLIST_NAME = "Debug Exposure"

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

WEBSERVER_REL = Path("04-web-server-configuration") / "debug"
ARTIFACT_NAME = "debug.yaml"
EVIDENCE_NAME = "debug-probes.json"

ERRORS_ARTIFACT_REL = (
    Path("04-web-server-configuration") / "errors" / "errors.yaml"
)

USER_AGENT = f"{APP_NAME}/{APP_VERSION} ({CHECKLIST_ID})"

DEFAULT_HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": "*/*",
}

# These are evidence indicators, not automatic vulnerability findings.
INDICATORS = {
    "debugbar": (
        r"\bdebugbar\b",
        r"\bdebugbar_loader\b",
        r"\bdebugbar_dynamic_script\b",
        r"\bdebugbar_dynamic_style\b",
    ),
    "kint": (
        r"\bkint\b",
        r"\bkint-rich-script\b",
        r"\bkint-rich\b",
    ),
    "debug_toolbar": (
        r"\bdebug\s*toolbar\b",
        r"\bdebug-toolbar\b",
        r"\btoolbar\b.{0,100}\bdebug\b",
    ),
    "stack_trace": (
        r"\bstack\s*trace\b",
        r"\bstacktrace\b",
        r"\btraceback\b",
        r'"trace"\s*:\s*\[',
        r"\bcaused by:\b",
    ),
    "exception_detail": (
        r"\b[A-Za-z_][A-Za-z0-9_\\]*Exception\b",
        r"\bPageNotFoundException\b",
        r"\bErrorException\b",
    ),
    "filesystem_path": (
        r"(?i)(?:/home|/var/www|/var/apps|/srv/www|/opt)[^<>\r\n]{2,}",
        r"(?i)[A-Za-z]:\\(?:[^\\\r\n]+\\)+",
    ),
    "runtime_debug": (
        r"\bmemory(?: usage|_usage)\b",
        r"\bexecution(?: time|_time)\b",
        r"\bloaded files?\b",
        r"\brequest(?: information|_information)\b",
        r"\benvironment(?: information|_information)\b",
        r"\bqueries?\b",
    ),
    "framework_debug": (
        r"\bcodeigniter\b",
        r"\bci_debug\b",
        r"\bdebugbar\b",
        r"\bkint\b",
    ),
    "source_code_marker": (
        r"<\?php",
        r"\bnamespace\s+[A-Za-z_][\w\\]*\s*;",
        r"\bfunction\s+[A-Za-z_]\w*\s*\(",
    ),
    "debug_header": (
        r"(?i)\bx-debug\b",
        r"(?i)\bx-debug-token\b",
        r"(?i)\bx-debug-token-link\b",
    ),
}

FRAMEWORK_NAMES = (
    "codeigniter",
    "laravel",
    "symfony",
    "yii",
    "cakephp",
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


def errors_artifact_path() -> Path:
    return project_dir() / ERRORS_ARTIFACT_REL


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
    target = targets[0]
    if not target["ports"]:
        raise ValueError("Scope target tidak memiliki port 80/443 untuk checklist 04-008.")
    return target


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
    value = value.split("#", 1)[0]
    if not value.startswith("/"):
        value = "/" + value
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


def build_candidates(recon_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    results = extract_recon_results(recon_data)
    selected: Dict[str, Dict[str, Any]] = {}
    for item in results:
        path = normalize_path(
            item.get("path")
            or item.get("uri")
            or item.get("endpoint")
            or item.get("url")
            or ""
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


def load_prior_debug_paths() -> List[str]:
    path = errors_artifact_path()
    if not path.exists():
        return []
    try:
        data = load_yaml(path)
    except Exception:
        return []
    block = data.get("errors", {})
    if not isinstance(block, dict):
        return []
    probes = block.get("probes", [])
    if not isinstance(probes, list):
        return []
    paths: set[str] = set()
    for item in probes:
        if not isinstance(item, dict):
            continue
        indicators = item.get("indicators", {})
        classification = str(item.get("classification", "")).lower()
        if (
            classification == "error-information-disclosure"
            or (isinstance(indicators, dict) and indicators.get("technical_disclosure_indicator"))
        ):
            p = normalize_path(str(item.get("path", "")))
            if p:
                paths.add(p)
    return sorted(paths)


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
            product_name = str(product.get("product") or "").strip()
            product_version = str(product.get("version") or "").strip()
            product_cves = product.get("cves", [])
            if not isinstance(product_cves, list):
                continue
            for item in product_cves:
                if isinstance(item, dict):
                    raw_candidates.append(
                        (item, {"product": product_name, "version": product_version})
                    )

    if not raw_candidates:
        candidates = correlation.get("candidates", [])
        if isinstance(candidates, list):
            raw_candidates.extend((item, {}) for item in candidates if isinstance(item, dict))

    selected: List[Dict[str, Any]] = []
    seen: set[str] = set()
    keywords = (
        "debug",
        "error",
        "exception",
        "information disclosure",
        "stack trace",
        "http response",
        "http request",
        "http server",
    )
    for item, product_context in raw_candidates:
        cve_id = item.get("cve") or item.get("cve_id") or item.get("id")
        if not cve_id:
            continue
        cve_id = str(cve_id).strip()
        if not cve_id or cve_id in seen:
            continue
        description_parts: List[str] = []
        for key in ("description", "summary", "title", "details", "vulnerability"):
            value = item.get(key)
            if value is not None:
                description_parts.append(str(value))
        description = " ".join(description_parts).strip()
        lower = description.lower()
        if not any(keyword in lower for keyword in keywords):
            continue
        seen.add(cve_id)
        selected_item: Dict[str, Any] = {
            "cve_id": cve_id,
            "description": description,
            "source": str(path),
            "correlation": (
                "debug/error-related keyword correlation from canonical "
                "04-001 cve_correlation.products[].cves"
            ),
            "classification": "cve-candidate",
        }
        if product_context.get("product"):
            selected_item["product"] = product_context["product"]
        if product_context.get("version"):
            selected_item["version"] = product_context["version"]
        for key in (
            "vuln_status", "published", "last_modified", "cwe", "cvss",
            "known_exploited_vulnerability", "kev_date_added",
            "applicability", "nvd_url", "correlation_basis",
            "requires_validation", "finding",
        ):
            if key in item:
                selected_item[key] = item[key]
        selected.append(selected_item)
    return selected


def build_urls(
    domain: str,
    ports: Iterable[int],
    path: str,
) -> List[Tuple[str, str, int, str]]:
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


def response_headers_subset(
    headers: requests.structures.CaseInsensitiveDict,
) -> Dict[str, str]:
    interesting = (
        "server", "content-type", "content-length", "location",
        "x-powered-by", "x-generator", "x-runtime",
        "x-debug", "x-debug-token", "x-debug-token-link",
    )
    output: Dict[str, str] = {}
    for key in interesting:
        value = headers.get(key)
        if value is not None:
            output[key] = value
    return output


def safe_body_sample(body: bytes) -> str:
    return body[:MAX_BODY_BYTES].decode("utf-8", errors="replace")


def detect_indicators(body_text: str) -> Dict[str, Any]:
    detected: Dict[str, List[str]] = {}
    for category, patterns in INDICATORS.items():
        matches: List[str] = []
        for pattern in patterns:
            try:
                if re.search(pattern, body_text, flags=re.IGNORECASE):
                    matches.append(pattern)
            except re.error:
                continue
        if matches:
            detected[category] = matches

    lower = body_text.lower()
    framework_mentions = [name for name in FRAMEWORK_NAMES if name in lower]
    high_confidence = sorted(
        category for category in detected
        if category in {
            "debugbar", "kint", "debug_toolbar", "stack_trace",
            "exception_detail", "runtime_debug", "debug_header",
        }
    )
    technical_disclosure = bool(
        high_confidence
        or detected.get("filesystem_path")
        or detected.get("source_code_marker")
    )
    return {
        "detected": detected,
        "categories": sorted(detected.keys()),
        "framework_mentions": framework_mentions,
        "high_confidence_categories": high_confidence,
        "technical_disclosure_indicator": technical_disclosure,
    }


def classify_debug_response(
    status_code: Optional[int],
    indicators: Dict[str, Any],
) -> str:
    if status_code is None:
        return "probe-error"
    if indicators.get("high_confidence_categories"):
        return "debug-information-disclosure"
    if indicators.get("technical_disclosure_indicator"):
        return "technical-information-disclosure"
    if 300 <= status_code <= 399:
        return "redirected"
    if status_code in {401, 403}:
        return "access-controlled"
    if status_code == 404:
        return "not-found"
    if 500 <= status_code <= 599:
        return "server-error"
    return "no-debug-indicator"


def probe_debug(
    session: requests.Session,
    url: str,
    method: str,
    source: str,
    prior_4_010: bool,
    prior_4_010_path: bool,
    timeout: int = DEFAULT_TIMEOUT,
) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "url": url,
        "method": method,
        "started_at": wib_now(),
        "allow_redirects": False,
        "timeout_seconds": timeout,
        "request_body_sent": False,
        "endpoint_source": source,
        "prior_4_010_correlation": prior_4_010,
        "prior_4_010_path_correlation": prior_4_010_path,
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
                "location": response.headers.get("Location"),
                "content_type": response.headers.get("Content-Type"),
                "content_length": len(response.content),
                "body_sample_length": len(body),
                "body_sha256": sha256_bytes(body),
                "body_sample": body_text,
                "indicators": indicators,
                "classification": classify_debug_response(response.status_code, indicators),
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
        "debug_information_disclosure": 0,
        "technical_information_disclosure": 0,
        "no_debug_indicator": 0,
        "not_found": 0,
        "access_controlled": 0,
        "redirected": 0,
        "server_errors": 0,
        "probe_errors": 0,
        "other": 0,
    }
    for item in probes:
        c = item.get("classification")
        if c == "debug-information-disclosure":
            summary["debug_information_disclosure"] += 1
        elif c == "technical-information-disclosure":
            summary["technical_information_disclosure"] += 1
        elif c == "no-debug-indicator":
            summary["no_debug_indicator"] += 1
        elif c == "not-found":
            summary["not_found"] += 1
        elif c == "access-controlled":
            summary["access_controlled"] += 1
        elif c == "redirected":
            summary["redirected"] += 1
        elif c == "server-error":
            summary["server_errors"] += 1
        elif c == "probe-error":
            summary["probe_errors"] += 1
        else:
            summary["other"] += 1
    return summary


def assessment_from_probes(
    probes: List[Dict[str, Any]],
    cves: List[Dict[str, Any]],
) -> Tuple[str, Dict[str, Any]]:
    debug_disclosures = [i for i in probes if i.get("classification") == "debug-information-disclosure"]
    technical_disclosures = [i for i in probes if i.get("classification") == "technical-information-disclosure"]
    probe_errors = [i for i in probes if i.get("classification") == "probe-error"]
    all_failed = len(probes) > 0 and len(probe_errors) == len(probes)

    if all_failed:
        lifecycle = "failed"
        status = "inconclusive"
        summary = "Seluruh probe gagal sehingga assessment tidak dapat disimpulkan (inconclusive)."
        requires_review = True
    elif probe_errors:
        lifecycle = "completed"
        status = "probe-errors"
        summary = "Debug exposure probing menghasilkan probe error dan memerlukan review. Tidak ada automatic vulnerability finding."
        requires_review = True
    elif debug_disclosures:
        lifecycle = "completed"
        status = "debug-exposure-review"
        summary = "Satu atau lebih response menunjukkan debug information yang terekspos kepada client. Evidence dicatat untuk manual review."
        requires_review = True
    elif technical_disclosures:
        lifecycle = "completed"
        status = "technical-disclosure-review"
        summary = "Response menunjukkan technical information yang berpotensi berhubungan dengan debug exposure. Evidence dicatat untuk manual review."
        requires_review = True
    else:
        lifecycle = "completed"
        status = "no-debug-exposure-observed"
        summary = "Controlled response tidak menunjukkan indikator debug exposure pada body yang diuji."
        requires_review = False

    return lifecycle, {
        "status": status,
        "finding": False,
        "requires_review": requires_review,
        "debug_information_disclosure_count": len(debug_disclosures),
        "technical_information_disclosure_count": len(technical_disclosures),
        "probe_error_count": len(probe_errors),
        "cve_candidate_count": len(cves),
        "summary": summary,
    }


def build_source_status(
    version_data: Dict[str, Any],
    directory_data: Dict[str, Any],
    errors_data: Optional[Dict[str, Any]],
) -> Dict[str, str]:
    def artifact_status(data: Optional[Dict[str, Any]]) -> str:
        if not isinstance(data, dict) or not data:
            return "unknown"
        checklist = data.get("checklist")
        if isinstance(checklist, dict) and checklist.get("status"):
            return str(checklist["status"])
        for block_name in ("directory", "errors", "webserver_version"):
            block = data.get(block_name)
            if isinstance(block, dict) and block.get("status"):
                return str(block["status"])
        status = data.get("status")
        return str(status) if status else "unknown"

    return {
        "version": artifact_status(version_data),
        "directory": artifact_status(directory_data),
        "errors": artifact_status(errors_data),
    }


def initialize_artifact() -> int:
    scope = load_project_scope()
    target = choose_primary_scope(scope)
    recon_path = recon_directory_path()
    if not recon_path.exists():
        raise FileNotFoundError(f"Recon directory.yaml tidak ditemukan: {recon_path}")

    recon_data = load_yaml(recon_path)
    recon_results = extract_recon_results(recon_data)
    candidates = build_candidates(recon_data)
    errors_path = errors_artifact_path()
    errors_data = load_yaml(errors_path) if errors_path.exists() else {}
    prior_paths = load_prior_debug_paths()
    version_path = version_artifact_path()
    version_data = load_yaml(version_path) if version_path.exists() else {}

    now = wib_now()
    data = {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": APP_NAME, "script": "debug.py", "version": APP_VERSION},
        "project_id": project_id_from_dir(project_dir()),
        "checklist": {
            "id": CHECKLIST_ID,
            "name": CHECKLIST_NAME,
            "phase": "04 Web Server Configuration",
            "focus": "Controlled assessment for production debug exposure",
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
            "supporting_evidence": "04-010 errors.yaml",
            "cve_source": "04-001 version.yaml",
            "methods": METHODS,
            "http_https_separate": True,
            "redirect_following": False,
            "mutation_payload": False,
            "discovery": False,
            "brute_force": False,
            "automatic_finding": False,
            "raw_evidence_retained": True,
        },
        "baseline": {
            "scope": str(project_dir() / SCOPE_REL),
            "recon_directory": str(recon_path),
            "version_artifact": str(version_path),
            "errors_artifact": str(errors_path),
        },
        "toolchain": {"python": True, "requests": True, "pyyaml": True, "curl": "optional"},
        "probe": {
            "methods": METHODS,
            "authorized_ports": target["ports"],
            "timeout_seconds": DEFAULT_TIMEOUT,
            "max_body_bytes": MAX_BODY_BYTES,
            "allow_redirects": False,
            "verify_tls": True,
            "request_body_sent": False,
            "candidate_count": len(candidates),
            "expected_probe_count": len(candidates) * len(METHODS) * len(target["ports"]),
        },
        "source_status": build_source_status(version_data, recon_data, errors_data),
        "results": {"candidates": candidates, "probes": []},
        "summary": summarize_probes([]),
        "cve_correlation": {
            "source": "04-001 version.yaml",
            "source_path": str(version_path),
            "candidate_count": 0,
            "candidates": [],
            "applicability_validated": False,
            "automatic_finding": False,
            "triage_note": "CVE correlation is heuristic candidate evidence only; no automatic vulnerability finding.",
        },
        "assessment": {
            "result": "initialized",
            "finding": False,
            "requires_review": False,
            "debug_information_disclosure_count": 0,
            "technical_information_disclosure_count": 0,
            "probe_error_count": 0,
            "cve_candidate_count": 0,
            "summary": "Artifact diinisialisasi; belum dilakukan debug-exposure probing.",
        },
        "evidence": {
            "raw_probe_file": str(evidence_path()),
            "raw_probe_sha256": None,
            "supporting_4_010": {
                "artifact": str(errors_path),
                "correlated_paths": prior_paths,
                "correlated_path_count": len(prior_paths),
            },
        },
        "errors": [],
        "notes": [
            "Debug indicators are evidence, not automatic vulnerabilities.",
            "Framework identification alone is not a vulnerability.",
            "No redirect following, mutation payload, or brute-force discovery.",
        ],
        "generated_at": now,
        "updated_at": now,
    }
    save_yaml(artifact_path(), data)

    print("[PASS] Debug Exposure berhasil diinisialisasi.")
    print(f"PROJECT           : {data['project_id']}")
    print(f"TARGET            : {target['value']}")
    print(f"URL               : {target['url']}")
    print(f"PORTS             : {', '.join(map(str, target['ports']))}")
    print(f"METHODS           : {', '.join(METHODS)}")
    print(f"RECON PATHS       : {len(recon_results)}")
    print(f"CANDIDATES        : {len(candidates)}")
    print(f"04-010 CORRELATION: {len(prior_paths)} path(s)")
    print(f"FILE              : {artifact_path()}")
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
        print(r"python .\scripts\webserver\debug.py init")
    return 0


def analyze(timeout: int = DEFAULT_TIMEOUT) -> int:
    scope = load_project_scope()
    target = choose_primary_scope(scope)
    recon_path = recon_directory_path()
    recon_data = load_yaml(recon_path)
    recon_results = extract_recon_results(recon_data)
    candidates = build_candidates(recon_data)
    prior_paths = set(load_prior_debug_paths())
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
                result = probe_debug(
                    session=session,
                    url=url,
                    method=method,
                    source="recon-directory",
                    prior_4_010=path in prior_paths,
                    prior_4_010_path=path in prior_paths,
                    timeout=timeout,
                )
                result.update({"scheme": scheme_label, "scheme_lower": scheme, "port": port, "path": path})
                probes.append(result)

    summary = summarize_probes(probes)
    lifecycle, assessment = assessment_from_probes(probes, cves)
    errors_path = errors_artifact_path()
    version_path = version_artifact_path()
    errors_data = load_yaml(errors_path) if errors_path.exists() else {}
    version_data = load_yaml(version_path) if version_path.exists() else {}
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
        "prior_4_010": {
            "artifact": str(errors_artifact_path()),
            "correlated_paths": sorted(prior_paths),
        },
        "probes": probes,
    }
    save_json(evidence_path(), raw_evidence)
    ev_sha256 = sha256_file(evidence_path())

    artifact = {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": APP_NAME, "script": "debug.py", "version": APP_VERSION},
        "project_id": project_id_from_dir(project_dir()),
        "checklist": {
            "id": CHECKLIST_ID,
            "name": CHECKLIST_NAME,
            "phase": "04 Web Server Configuration",
            "focus": "Controlled assessment for production debug exposure",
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
            "supporting_evidence": "04-010 errors.yaml",
            "cve_source": "04-001 version.yaml",
            "methods": METHODS,
            "http_https_separate": True,
            "redirect_following": False,
            "mutation_payload": False,
            "discovery": False,
            "brute_force": False,
            "automatic_finding": False,
            "raw_evidence_retained": True,
        },
        "baseline": {
            "scope": str(project_dir() / SCOPE_REL),
            "recon_directory": str(recon_path),
            "version_artifact": str(version_path),
            "errors_artifact": str(errors_path),
        },
        "toolchain": {"python": True, "requests": True, "pyyaml": True, "curl": "optional"},
        "probe": {
            "methods": METHODS,
            "authorized_ports": target["ports"],
            "timeout_seconds": timeout,
            "max_body_bytes": MAX_BODY_BYTES,
            "allow_redirects": False,
            "verify_tls": True,
            "request_body_sent": False,
            "candidate_count": len(candidates),
            "expected_probe_count": len(candidates) * len(METHODS) * len(target["ports"]),
            "actual_probe_count": len(probes),
        },
        "source_status": build_source_status(version_data, recon_data, errors_data),
        "results": {"candidates": candidates, "probes": probes},
        "summary": summary,
        "cve_correlation": {
            "source": "04-001 version.yaml",
            "source_path": str(version_path),
            "candidate_count": len(cves),
            "candidates": cves,
            "applicability_validated": False,
            "automatic_finding": False,
            "triage_note": "CVE correlation is heuristic candidate evidence only; no automatic vulnerability finding.",
        },
        "assessment": assessment,
        "evidence": {
            "raw_probe_file": str(evidence_path()),
            "raw_probe_sha256": ev_sha256,
            "supporting_4_010": {
                "artifact": str(errors_path),
                "correlated_paths": sorted(prior_paths),
                "correlated_path_count": len(prior_paths),
            },
        },
        "errors": [i.get("error") for i in probes if i.get("classification") == "probe-error" and i.get("error")],
        "notes": [
            "Debug indicators are evidence, not automatic vulnerabilities.",
            "Framework identification alone is not a vulnerability.",
            "No redirect following, mutation payload, or brute-force discovery.",
        ],
        "generated_at": now,
        "updated_at": now,
    }
    save_yaml(artifact_path(), artifact)

    if lifecycle == "failed":
        print("[FAIL] Seluruh probe gagal. Assessment tidak dapat disimpulkan (inconclusive).")
    else:
        print("[PASS] Debug Exposure berhasil dianalisis.")

    print(f"PROJECT         : {artifact['project_id']}")
    print(f"TARGET          : {target['value']}")
    print(f"URL             : {target['url']}")
    print(f"LIFECYCLE       : {lifecycle}")
    print(f"ENDPOINTS       : {len(candidates)}")
    print(f"METHODS         : {len(METHODS)}")
    print(f"PROBES          : {summary['probes']}")
    print(f"DEBUG DISCLOSURE: {summary['debug_information_disclosure']}")
    print(f"TECHNICAL INFO  : {summary['technical_information_disclosure']}")
    print(f"NO INDICATOR    : {summary['no_debug_indicator']}")
    print(f"ACCESS CONTROL  : {summary['access_controlled']}")
    print(f"REDIRECTED      : {summary['redirected']}")
    print(f"NOT FOUND       : {summary['not_found']}")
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
    checklist = data.get("checklist", {})
    target = data.get("target", {})
    probes = data.get("results", {}).get("probes", [])
    summary = data.get("summary", {})
    cves = data.get("cve_correlation", {}).get("candidates", [])
    assessment = data.get("assessment", {})

    print(f"PROJECT: {data.get('project_id')}")
    print(f"STATUS : {checklist.get('status')}")
    print(f"TARGET : {target.get('hostname')}")
    print()
    print("SCHEME PORT METHOD PATH                               STATUS CLASSIFICATION")
    print("-" * 100)

    observations = [
        item for item in (probes if isinstance(probes, list) else [])
        if isinstance(item, dict)
        and item.get("classification") in {
            "debug-information-disclosure",
            "technical-information-disclosure",
            "probe-error",
        }
    ]
    if not observations:
        print("[INFO] Tidak ada Debug exposure observation yang perlu ditampilkan.")
    else:
        for item in observations:
            print(
                f"{str(item.get('scheme', '-')):<6} {str(item.get('port', '-')):<5} "
                f"{str(item.get('method', '-')):<7} {str(item.get('path', '-'))[:34]:<35} "
                f"{str(item.get('status_code', '-')):<6} {item.get('classification', '-')}"
            )

    print("\nSUMMARY")
    print("-" * 100)
    for key, value in summary.items():
        print(f"{key}: {value}")
    print(f"\nCVE CANDIDATES: {len(cves)}")
    print(f"ASSESSMENT    : {assessment.get('status', assessment.get('result'))} (review={assessment.get('requires_review')})")
    return 0


def command_show() -> int:
    data = load_artifact()
    if data.get("project_id") != project_id_from_dir(project_dir()):
        raise ValueError("Artifact project_id tidak sesuai active project.")
    safe_artifact = {
        key: data[key]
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
        print("[FAIL] Debug Exposure gagal validasi.")
        for err in errors:
            print(f"[FAIL] {err}")
        return 1

    print("[PASS] Debug Exposure memenuhi validasi.")
    print(f"[PASS] Project : {data.get('project_id')}")
    print(f"[PASS] Target  : {hostname} ({url})")
    print(f"[PASS] Status  : {checklist.get('status')}")
    print(f"[PASS] Probes  : {len(probes)}")
    return 0


def show_version() -> int:
    print(f"debug.py v{APP_VERSION}")
    print(f"Schema: {SCHEMA_VERSION}")
    print(f"Checklist: {CHECKLIST_ID} {CHECKLIST_NAME}")
    print("Methods: GET, HEAD")
    print("Endpoint source: Recon directory.yaml")
    print("Supporting evidence: 04-010 errors.yaml")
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
        "  analyze    Menjalankan pengujian debug exposure dan menyimpan evidence.\n"
        "  list       Menampilkan daftar observasi penting atau probe error.\n"
        "  show       Menampilkan ringkasan artifact secara aman.\n"
        "  verify     Memvalidasi konsistensi artifact, scope, dan summary.\n"
    )
    parser = argparse.ArgumentParser(
        description="BrebesKab-CSIRT-Tools - 04-008 Debug Exposure",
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
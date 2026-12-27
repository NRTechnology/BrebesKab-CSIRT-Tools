#!/usr/bin/env python3
"""
env.py - Environment File Exposure
Checklist: 04-006
Project: BrebesKab-CSIRT-Tools
Version: 1.0.7

Purpose
-------
Controlled assessment of environment/configuration files that may be
accidentally exposed through HTTP/HTTPS.

This script:
- Uses the authorized scope from scope.yaml.
- Uses Recon directory.yaml as the authoritative endpoint source.
- Adds a small, bounded set of environment-file candidates.
- Probes only GET and HEAD.
- Does not follow redirects.
- Does not submit request bodies or mutate server state.
- Classifies responses based on HTTP behavior AND conservative content
  indicators, not status code alone.
- Correlates observed server product/version information with the
  existing 04-001 version.yaml CVE candidate evidence.
- Never treats a CVE/version match as a confirmed vulnerability.
- Keeps raw probe evidence intact for later audit/report processing.
- Preserves historical artifacts and evidence before overwriting.
- Seals evidence with SHA-256 and supports offline verification/refresh.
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
APP_VERSION = "1.0.7"
SCHEMA_VERSION = "1.0"

CHECKLIST_ID = "04-006"
CHECKLIST_NAME = "Environment File Exposure"

WIB = timezone(timedelta(hours=7))

METHODS = ("GET", "HEAD")
DEFAULT_TIMEOUT = 15
MAX_BODY_BYTES = 256 * 1024
BODY_SAMPLE_CHARS = 4000

ROOT_CANDIDATE_PATHS = (
    "/.env",
    "/.env.example",
    "/.env.local",
    "/.env.production",
    "/.env.dev",
    "/.env.backup",
)

ENV_ASSIGNMENT_RE = re.compile(
    r"(?m)^[ \t]*(?:export[ \t]+)?[A-Z][A-Z0-9_]{1,80}[ \t]*="
)

KEY_PATTERNS = {
    "app_environment": re.compile(
        r"(?mi)^[ \t]*(?:export[ \t]+)?APP_(?:ENV|DEBUG|URL)[ \t]*="
    ),
    "database_configuration": re.compile(
        r"(?mi)^[ \t]*(?:export[ \t]+)?"
        r"(?:DB_HOST|DB_PORT|DB_DATABASE|DB_USERNAME|DB_PASSWORD|"
        r"DATABASE_URL)[ \t]*="
    ),
    "secret_configuration": re.compile(
        r"(?mi)^[ \t]*(?:export[ \t]+)?"
        r"(?:API_KEY|SECRET_KEY|ENCRYPTION_KEY|JWT_SECRET|APP_KEY)[ \t]*="
    ),
    "generic_environment_assignment": ENV_ASSIGNMENT_RE,
}

ENV_VALUE_RE = re.compile(
    r"(?mi)^[ \t]*(?:export[ \t]+)?"
    r"[A-Z][A-Z0-9_]{1,80}[ \t]*=[ \t]*(?:[^\r\n#]*)(?:\r?$)"
)

SENSITIVE_KEY_RE = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?key|app[_-]?key|"
    r"encryption[_-]?key|jwt[_-]?secret|credential|authorization|"
    r"private[_-]?key|db_pass|access_key)"
)

TEXT_CONTENT_TYPES = (
    "text/plain",
    "text/css",
    "application/json",
    "application/javascript",
    "text/javascript",
    "text/html",
)

STATUS_ACCESS_CONTROL = {401, 403, 405}
STATUS_REDIRECT = {300, 301, 302, 303, 307, 308}
STATUS_NOT_FOUND = {404, 410}
STATUS_SERVER_ERROR = set(range(500, 600))


class NoAliasSafeDumper(yaml.SafeDumper):
    """YAML SafeDumper with anchors and aliases disabled."""

    def ignore_aliases(self, data: Any) -> bool:
        return True


def wib_now() -> str:
    return datetime.now(WIB).isoformat()


def wib_compact_timestamp() -> str:
    return datetime.now(WIB).strftime("%Y%m%d-%H%M%S")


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
    content = json.dumps(
        data,
        ensure_ascii=False,
        indent=2,
    )
    atomic_write_text(path, content)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def redact_text(value: str) -> str:
    """Redact credential-like assignments or tokens for console display."""
    if not value:
        return value

    def _replace_kv(match: re.Match[str]) -> str:
        key = match.group(1)
        sep = match.group(2)
        return f"{key}{sep}[REDACTED]"

    redacted = re.sub(
        r"(?i)\b([A-Z0-9_]*(?:PASS(?:WORD)?|SECRET|TOKEN|API[_-]?KEY|"
        r"APP[_-]?KEY|ENCRYPTION[_-]?KEY|JWT[_-]?SECRET|CREDENTIAL|"
        r"PRIVATE[_-]?KEY|ACCESS[_-]?KEY)[A-Z0-9_]*)\b([ \t]*[:=][ \t]*)([^\r\n]+)",
        _replace_kv,
        value,
    )
    redacted = re.sub(
        r"(?i)(Bearer\s+)[A-Za-z0-9._\-]+",
        r"\1[REDACTED]",
        redacted,
    )
    return redacted


def sanitize_for_display(obj: Any) -> Any:
    """Recursively redact sensitive keys/values before printing via `show`."""
    if isinstance(obj, dict):
        sanitized: Dict[str, Any] = {}
        for k, v in obj.items():
            if SENSITIVE_KEY_RE.search(str(k)):
                sanitized[k] = "[REDACTED]"
            else:
                sanitized[k] = sanitize_for_display(v)
        return sanitized
    if isinstance(obj, list):
        return [sanitize_for_display(item) for item in obj]
    if isinstance(obj, str):
        return redact_text(obj)
    return obj


def project_root_from_script() -> Path:
    # scripts/webserver/env.py -> repository root
    return Path(__file__).resolve().parents[2]


def load_active_context(root: Path) -> Dict[str, Any]:
    """
    Load the repository-level active project context.

    Canonical runtime layout:
        <repository>/.runtime/active-project.yaml
    """
    runtime_file = root / ".runtime" / "active-project.yaml"
    if not runtime_file.exists():
        return {}

    data = load_yaml(runtime_file)
    if not isinstance(data, dict):
        return {}

    project_path_raw = data.get("project_path")
    if project_path_raw:
        project_path = Path(str(project_path_raw))
        if not project_path.is_absolute():
            project_path = root / project_path
        data["_resolved_project_path"] = str(project_path.resolve())

    return data


def find_project_root() -> Path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from context import require_active_project
    return Path(require_active_project().project_path).resolve()


def normalize_target(
    raw_value: str,
    authorized_ports: Optional[Iterable[int]] = None,
) -> Dict[str, Any]:
    """
    Strictly normalize and validate a target hostname or URL using urlsplit.

    Rejects:
    - empty/malformed values
    - schemes other than http/https
    - userinfo (user:pass@host)
    - unauthorized ports (when authorized_ports is provided)
    - queries or fragments in the base target
    """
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

    explicit_port = parts.port
    ports_list: List[int] = []
    if authorized_ports is not None:
        ports_list = sorted(set(int(p) for p in authorized_ports))
        if not ports_list:
            raise ValueError("authorized_ports tidak boleh kosong.")
        for p in ports_list:
            if p < 1 or p > 65535:
                raise ValueError(f"Port di luar rentang valid: {p}")

    if explicit_port is not None:
        if explicit_port < 1 or explicit_port > 65535:
            raise ValueError(f"Port target tidak valid: {explicit_port}")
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
    host_display = f"[{hostname}]" if ":" in hostname and not hostname.startswith("[") else hostname

    if selected_port == default_port:
        base_url = f"{scheme}://{host_display}/"
    else:
        base_url = f"{scheme}://{host_display}:{selected_port}/"

    return {
        "hostname": hostname,
        "scheme": scheme,
        "port": selected_port,
        "url": base_url,
    }


def locate_scope(root: Path) -> Path:
    """Locate the authoritative project scope."""
    candidates = [
        root / "01-preparation" / "scope" / "scope.yaml",
        root / "01-preparation" / "scope" / "scope.yml",
        root / "scope.yaml",
        root / "scope.yml",
    ]

    for path in candidates:
        if path.exists():
            return path

    searched = ", ".join(str(item) for item in candidates)
    raise FileNotFoundError(
        "scope.yaml tidak ditemukan. Path yang diperiksa: "
        f"{searched}"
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
    """
    Extract and strictly validate authorized scope entries from scope.yaml.
    """
    scope_section = scope.get("scope", {})
    if isinstance(scope_section, dict):
        items = scope_section.get("in_scope", [])
    else:
        items = []

    if not items:
        items = scope.get("in_scope", [])

    if not isinstance(items, list):
        raise ValueError(
            "scope.in_scope harus berupa list pada struktur scope.yaml."
        )

    normalized: List[Dict[str, Any]] = []

    for item in items:
        if not isinstance(item, dict):
            continue

        raw_value = item.get("value")
        if not raw_value:
            continue

        raw_ports = item.get("ports", [80, 443])
        if not isinstance(raw_ports, list):
            raise ValueError(
                f"ports pada scope {item.get('scope_id')} harus berupa list."
            )

        ports: List[int] = []
        for port in raw_ports:
            if not str(port).isdigit():
                raise ValueError(f"Nilai port tidak valid pada scope: {port!r}")
            port_int = int(port)
            if port_int < 1 or port_int > 65535:
                raise ValueError(f"Port di luar rentang 1-65535: {port_int}")
            ports.append(port_int)

        if not ports:
            raise ValueError(
                f"authorized_ports kosong pada scope {item.get('scope_id')}."
            )

        norm_target = normalize_target(str(raw_value), ports)

        normalized.append(
            {
                "scope_id": str(item.get("scope_id") or "").strip(),
                "type": str(item.get("type") or "").strip(),
                "value": norm_target["hostname"],
                "url": norm_target["url"],
                "scheme": norm_target["scheme"],
                "ports": sorted(set(ports)),
            }
        )

    return normalized


def select_domain_target(scope: Dict[str, Any]) -> Tuple[str, List[int], str, str]:
    """Return (hostname, authorized_ports, scope_id, canonical_url)."""
    entries = extract_in_scope(scope)

    for item in entries:
        if item.get("type") == "domain":
            return (
                item["value"],
                item["ports"],
                item["scope_id"],
                item["url"],
            )

    for item in entries:
        value = item["value"]
        if "." in value and not value.replace(".", "").isdigit():
            return (
                value,
                item["ports"],
                item["scope_id"],
                item["url"],
            )

    raise ValueError("Domain target tidak ditemukan pada scope.")


def canonical_path(value: str) -> str:
    if not value:
        return "/"

    path = value.strip()
    if not path.startswith("/"):
        path = "/" + path

    path = path.split("?", 1)[0].split("#", 1)[0]
    if not path:
        return "/"

    return path


def load_recon_paths(root: Path) -> List[str]:
    path = root / "02-reconnaissance" / "directory" / "directory.yaml"
    data = load_yaml(path)

    source = data.get("directory", {})
    if isinstance(source, dict):
        results = source.get("results", [])
    elif isinstance(source, list):
        results = source
    else:
        results = []

    paths: List[str] = []

    if isinstance(results, list):
        for item in results:
            if isinstance(item, str):
                paths.append(canonical_path(item))
                continue

            if not isinstance(item, dict):
                continue

            for key in ("path", "url_path", "endpoint", "uri"):
                value = item.get(key)
                if value:
                    paths.append(canonical_path(str(value)))
                    break

    if not paths:
        for key in ("paths", "results", "endpoints"):
            source_list = data.get(key)
            if not isinstance(source_list, list):
                continue

            for item in source_list:
                if isinstance(item, str):
                    paths.append(canonical_path(item))
                elif isinstance(item, dict):
                    for path_key in (
                        "path",
                        "url_path",
                        "endpoint",
                        "uri",
                    ):
                        value = item.get(path_key)
                        if value:
                            paths.append(canonical_path(str(value)))
                            break

            if paths:
                break

    return sorted(set(paths))


def derive_environment_candidates(recon_paths: Iterable[str]) -> List[str]:
    """Build the bounded target set specifically for environment-file exposure."""
    environment_paths = set(ROOT_CANDIDATE_PATHS)

    for path in recon_paths:
        canonical = canonical_path(path)
        lower = canonical.lower()

        if (
            lower.startswith("/.env")
            or lower in {
                "/env",
                "/environment",
                "/config/.env",
                "/config/env",
                "/config/environment",
            }
        ):
            environment_paths.add(canonical)

    return sorted(
        environment_paths,
        key=lambda item: (
            0 if item in ROOT_CANDIDATE_PATHS else 1,
            item.lower(),
        ),
    )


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


def extract_cve_candidates(version_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Read CVE candidate evidence from the canonical 04-001 artifact."""
    candidates: List[Dict[str, Any]] = []

    correlation = version_data.get("cve_correlation")
    if isinstance(correlation, dict):
        products = correlation.get("products", [])
        if isinstance(products, list):
            for product in products:
                if not isinstance(product, dict):
                    continue
                product_name = product.get("product")
                product_version = product.get("version")
                cves = product.get("cves", [])
                if not isinstance(cves, list):
                    continue
                for item in cves:
                    if not isinstance(item, dict):
                        continue
                    enriched = dict(item)
                    if product_name is not None:
                        enriched.setdefault("product", product_name)
                    if product_version is not None:
                        enriched.setdefault("version", product_version)
                    candidates.append(enriched)

        for key in ("candidates", "results", "items"):
            value = correlation.get(key)
            if isinstance(value, list):
                candidates.extend(
                    item for item in value if isinstance(item, dict)
                )

    for container in (
        version_data.get("cve"),
        version_data.get("cves"),
        version_data.get("cve_candidates"),
        version_data.get("assessment"),
    ):
        if isinstance(container, list):
            candidates.extend(
                item for item in container if isinstance(item, dict)
            )
        elif isinstance(container, dict):
            for key in ("candidates", "results", "items"):
                value = container.get(key)
                if isinstance(value, list):
                    candidates.extend(
                        item for item in value if isinstance(item, dict)
                    )

    unique: Dict[str, Dict[str, Any]] = {}
    for item in candidates:
        cve_id = (
            item.get("cve_id")
            or item.get("id")
            or item.get("cve")
            or item.get("CVE")
        )
        if cve_id:
            unique[str(cve_id)] = item

    return list(unique.values())


def resolve_source_status(source: Dict[str, Any]) -> Tuple[str, Optional[str]]:
    """
    Read status from both nested checklist.status and root status.
    Detects conflicts if both exist and differ.
    """
    checklist = source.get("checklist")
    nested = None
    if isinstance(checklist, dict) and checklist.get("status"):
        nested = str(checklist.get("status")).strip()

    root_status = str(source.get("status")).strip() if source.get("status") else None

    if nested and root_status and nested != root_status:
        return nested, f"conflict: checklist.status={nested} vs root status={root_status}"

    if nested:
        return nested, None
    if root_status:
        return root_status, None
    return "missing", None


def build_source_status(
    *,
    recon_paths: List[str],
    version_data: Dict[str, Any],
    error_data: Dict[str, Any],
) -> Dict[str, Any]:
    ver_status, ver_conflict = resolve_source_status(version_data)
    err_status, err_conflict = resolve_source_status(error_data)

    cve_info = version_data.get("cve_correlation", {}) if isinstance(version_data, dict) else {}
    cve_status = "unknown"
    if isinstance(cve_info, dict) and cve_info.get("status"):
        cve_status = str(cve_info.get("status"))

    version_entry: Dict[str, Any] = {
        "path": "04-web-server-configuration/version/version.yaml",
        "status": ver_status,
        "cve_status": cve_status,
    }
    if ver_conflict:
        version_entry["status_conflict"] = ver_conflict

    error_entry: Dict[str, Any] = {
        "path": "04-web-server-configuration/errors/errors.yaml",
        "status": err_status,
    }
    if err_conflict:
        error_entry["status_conflict"] = err_conflict

    return {
        "scope": {
            "path": "01-preparation/scope/scope.yaml",
            "status": "available",
        },
        "recon_directory": {
            "path": "02-reconnaissance/directory/directory.yaml",
            "status": "available" if recon_paths else "missing",
        },
        "version_4_001": version_entry,
        "errors_4_010": error_entry,
    }


def get_content_type(response: Response) -> str:
    return response.headers.get("Content-Type", "")


def safe_body_text(response: Response) -> str:
    """Bound the amount of body read and retained in memory."""
    chunks: List[bytes] = []
    total = 0
    for chunk in response.iter_content(chunk_size=8192):
        if not chunk:
            continue
        remaining = MAX_BODY_BYTES - total
        if remaining <= 0:
            break
        chunks.append(chunk[:remaining])
        total += min(len(chunk), remaining)
        if total >= MAX_BODY_BYTES:
            break

    raw = b"".join(chunks)
    return raw.decode(
        response.encoding or "utf-8",
        errors="replace",
    )


def body_sample(text: str) -> str:
    if len(text) <= BODY_SAMPLE_CHARS:
        return text
    return text[:BODY_SAMPLE_CHARS] + "\n...[truncated]..."


def detect_environment_indicators(
    body: str,
    content_type: str,
    path: str,
) -> Dict[str, Any]:
    indicators: List[str] = []
    matched_lines: List[str] = []

    for name, pattern in KEY_PATTERNS.items():
        if pattern.search(body):
            indicators.append(name)

    for match in ENV_VALUE_RE.finditer(body):
        line = match.group(0).strip()
        if line and len(matched_lines) < 30:
            matched_lines.append(line)

    score = 0
    if "application/json" not in content_type.lower():
        score += 1
    if "generic_environment_assignment" in indicators:
        score += 2
    if "app_environment" in indicators:
        score += 2
    if "database_configuration" in indicators:
        score += 3
    if "secret_configuration" in indicators:
        score += 3
    if path in ROOT_CANDIDATE_PATHS:
        score += 1

    return {
        "indicator_names": sorted(set(indicators)),
        "matched_assignment_count": len(matched_lines),
        "matched_assignment_samples": matched_lines,
        "score": score,
        "environment_like": score >= 3,
    }


def classify_response(
    path: str,
    method: str,
    status_code: int,
    content_type: str,
    body: str,
    indicators: Dict[str, Any],
    is_environment_candidate: bool,
) -> str:
    if status_code in STATUS_ACCESS_CONTROL:
        return "access-controlled"

    if status_code in STATUS_REDIRECT:
        return "redirected"

    if status_code in STATUS_NOT_FOUND:
        return "not-found"

    if status_code in STATUS_SERVER_ERROR:
        return "server-error"

    if method == "HEAD":
        if 200 <= status_code < 300:
            if is_environment_candidate:
                return "candidate-accessible"
            return "application-response"
        return "application-response"

    if 200 <= status_code < 300:
        if indicators.get("environment_like"):
            if path == "/.env":
                return "environment-file-exposed"
            if path.endswith(".example"):
                return "environment-file-template-exposed"
            return "environment-file-candidate"

        if "text/html" in content_type.lower():
            return "application-response"
        return "application-response"

    return "application-response"


def make_url(scheme: str, target: str, port: int, path: str) -> str:
    norm = normalize_target(f"{scheme}://{target}:{port}")
    norm_path = canonical_path(path)
    return norm["url"].rstrip("/") + norm_path


def target_pairs(target: str, ports: Iterable[int]) -> List[Tuple[str, int]]:
    pairs: List[Tuple[str, int]] = []
    for port in sorted(set(int(port) for port in ports)):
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
        response = session.request(
            method=method,
            url=url,
            timeout=timeout,
            allow_redirects=False,
            stream=True,
            data=None,
            headers={
                "User-Agent": (
                    f"{APP_NAME}/{APP_VERSION} Checklist/{CHECKLIST_ID}"
                ),
                "Accept": "*/*",
            },
        )
        try:
            elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
            body = ""
            body_len = 0
            if method != "HEAD":
                body = safe_body_text(response)
                body_len = len(body.encode("utf-8", errors="replace"))
            else:
                cl = response.headers.get("Content-Length")
                body_len = int(cl) if cl and cl.isdigit() else 0

            content_type = get_content_type(response)

            return {
                "request_ok": True,
                "error": None,
                "status_code": response.status_code,
                "headers": {
                    "Content-Type": content_type,
                    "Content-Length": response.headers.get("Content-Length"),
                    "Location": response.headers.get("Location"),
                    "Server": response.headers.get("Server"),
                    "X-Powered-By": response.headers.get("X-Powered-By"),
                },
                "elapsed_ms": elapsed_ms,
                "body": body,
                "body_length": body_len,
                "body_sha256": sha256_text(body) if body else None,
                "response_url": response.url,
                "redirect_followed": False,
                "content_type": content_type,
            }
        finally:
            response.close()

    except requests.RequestException as exc:
        elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
        return {
            "request_ok": False,
            "error": f"{type(exc).__name__}: {exc}",
            "status_code": None,
            "headers": {},
            "elapsed_ms": elapsed_ms,
            "body": "",
            "body_length": 0,
            "body_sha256": None,
            "response_url": None,
            "redirect_followed": False,
            "content_type": "",
        }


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
    body = result.get("body", "")
    content_type = result.get("content_type", "")

    indicators = detect_environment_indicators(
        body,
        content_type,
        path,
    )

    if not result["request_ok"]:
        classification = "probe-error"
    else:
        classification = classify_response(
            path,
            method,
            int(result["status_code"]),
            content_type,
            body,
            indicators,
            path in ROOT_CANDIDATE_PATHS
            or path.lower().startswith("/.env"),
        )

    return {
        "timestamp": wib_now(),
        "project": project,
        "checklist_id": CHECKLIST_ID,
        "scope_id": scope_id,
        "target": target,
        "scheme": scheme,
        "port": port,
        "path": path,
        "method": method,
        "url": make_url(scheme, target, port, path),
        "status_code": result.get("status_code"),
        "headers": result.get("headers", {}),
        "content_type": content_type,
        "elapsed_ms": result.get("elapsed_ms"),
        "body_length": result.get("body_length", 0),
        "body_sha256": result.get("body_sha256"),
        "body_sample": body_sample(body) if body else "",
        "environment_indicators": indicators,
        "classification": classification,
        "request_ok": result.get("request_ok"),
        "error": result.get("error"),
        "redirect_followed": False,
        "mutation": False,
        "request_body": None,
    }


def is_sensitive_environment_classification(classification: str) -> bool:
    return classification in {
        "environment-file-exposed",
        "environment-file-template-exposed",
        "environment-file-candidate",
    }


def summarize_probes(probes: List[Dict[str, Any]]) -> Dict[str, int]:
    summary = {
        "environment_file_exposed": 0,
        "environment_file_template_exposed": 0,
        "environment_file_candidate": 0,
        "candidate_accessible": 0,
        "application_response": 0,
        "access_controlled": 0,
        "redirected": 0,
        "not_found": 0,
        "server_errors": 0,
        "probe_errors": 0,
    }

    for probe in probes:
        classification = probe.get("classification")
        if classification == "environment-file-exposed":
            summary["environment_file_exposed"] += 1
        elif classification == "environment-file-template-exposed":
            summary["environment_file_template_exposed"] += 1
        elif classification == "environment-file-candidate":
            summary["environment_file_candidate"] += 1
        elif classification == "candidate-accessible":
            summary["candidate_accessible"] += 1
        elif classification == "application-response":
            summary["application_response"] += 1
        elif classification == "access-controlled":
            summary["access_controlled"] += 1
        elif classification == "redirected":
            summary["redirected"] += 1
        elif classification == "not-found":
            summary["not_found"] += 1
        elif classification == "server-error":
            summary["server_errors"] += 1
        elif classification == "probe-error":
            summary["probe_errors"] += 1

    return summary


def find_duplicate_probes(probes: List[Dict[str, Any]]) -> List[Tuple[str, int, str, str]]:
    seen = set()
    duplicates = []
    for probe in probes:
        key = (
            str(probe.get("scheme", "")).lower(),
            int(probe.get("port", 0) or 0),
            str(probe.get("method", "")).upper(),
            str(probe.get("path", "")),
        )
        if key in seen:
            duplicates.append(key)
        else:
            seen.add(key)
    return duplicates


def relevant_cve_candidates(
    version_data: Dict[str, Any],
    probes: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    exposure_observed = any(
        is_sensitive_environment_classification(
            str(probe.get("classification", ""))
        )
        for probe in probes
    )

    if not exposure_observed:
        return []

    candidates = extract_cve_candidates(version_data)
    result = []
    for item in candidates:
        cve_id = (
            item.get("cve_id")
            or item.get("id")
            or item.get("cve")
            or item.get("CVE")
        )
        if not cve_id:
            continue

        result.append(
            {
                "cve_id": str(cve_id),
                "source": "04-001 version.yaml",
                "classification": "candidate",
                "reason": (
                    "Inherited from observed product/version correlation "
                    "in 04-001; environment-file exposure is separate "
                    "evidence and does not establish CVE applicability."
                ),
            }
        )

    return result


def env_paths(root: Path) -> Tuple[Path, Path, Path]:
    base = root / "04-web-server-configuration" / "env"
    artifact = base / "env.yaml"
    evidence = base / "evidence" / "env-probes.json"
    archive_dir = base / "archive"
    return artifact, evidence, archive_dir


def archive_existing(root: Path, reason: str = "pre-overwrite") -> Optional[Path]:
    """
    Archive existing env.yaml and env-probes.json without altering historical URLs.
    """
    artifact_path, evidence_path, archive_root = env_paths(root)
    if not artifact_path.exists() and not evidence_path.exists():
        return None

    stamp = wib_compact_timestamp()
    dest = archive_root / f"{stamp}_{reason}"
    counter = 1
    while dest.exists():
        dest = archive_root / f"{stamp}_{reason}_{counter}"
        counter += 1

    dest.mkdir(parents=True, exist_ok=True)
    if artifact_path.exists():
        shutil.copy2(artifact_path, dest / "env.yaml")
    if evidence_path.exists():
        shutil.copy2(evidence_path, dest / "env-probes.json")

    return dest


def build_artifact(
    *,
    root: Path,
    project: str,
    target: str,
    target_url: str,
    ports: List[int],
    scope_id: str,
    recon_paths: List[str],
    candidates: List[str],
    probes: List[Dict[str, Any]],
    version_data: Dict[str, Any],
    error_data: Dict[str, Any],
    evidence_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    summary = summarize_probes(probes)
    cve_candidates = relevant_cve_candidates(version_data, probes)

    total_probes = len(probes)
    all_failed = total_probes > 0 and summary["probe_errors"] == total_probes

    exposure_count = (
        summary["environment_file_exposed"]
        + summary["environment_file_template_exposed"]
        + summary["environment_file_candidate"]
    )

    technical_exposure = exposure_count > 0

    if all_failed:
        lifecycle_status = "failed"
        assessment_result = "inconclusive"
        requires_review = True
        statement = "Assessment could not be completed because all probes failed."
    else:
        lifecycle_status = "completed"
        requires_review = technical_exposure or summary["probe_errors"] > 0
        assessment_result = (
            "environment-file-exposure-review"
            if requires_review
            else "no-environment-file-exposure-observed"
        )
        statement = (
            "Environment/configuration file exposure indicators were "
            "observed and require manual security assessment."
            if technical_exposure
            else (
                "No environment-file exposure indicator was observed "
                "in the controlled probes."
            )
        )

    context = load_active_context(project_root_from_script())
    application = context.get("application") or ""
    environment = context.get("environment") or "Production"
    assessment_type = context.get("assessment_type") or "Grey Box"
    project_id = context.get("project_id") or project

    now = wib_now()

    return {
        "schema_version": SCHEMA_VERSION,
        "project_id": str(project_id),
        "tool": {
            "name": APP_NAME,
            "script": "env.py",
            "version": APP_VERSION,
        },
        "checklist": {
            "id": CHECKLIST_ID,
            "name": CHECKLIST_NAME,
            "phase": "04 Web Server Configuration",
            "focus": "Environment/configuration file exposure",
            "status": lifecycle_status,
        },
        "target": {
            "application": application,
            "hostname": target,
            "url": target_url,
            "environment": environment,
            "assessment_type": assessment_type,
            "scope_id": scope_id,
            "scope_reference": "01-preparation/scope/scope.yaml",
            "authorized_ports": ports,
        },
        "methodology": {
            "methods": list(METHODS),
            "redirect_following": False,
            "request_body": None,
            "mutation": False,
            "brute_force": False,
            "discovery": False,
            "body_limit_bytes": MAX_BODY_BYTES,
            "body_sample_chars": BODY_SAMPLE_CHARS,
            "candidate_source": (
                "Bounded environment/configuration paths; Recon used only "
                "to retain discovered environment-style paths"
            ),
            "boundary": (
                "Controlled GET/HEAD probes only; no authentication "
                "guessing, exploitation, mutation, or destructive action."
            ),
        },
        "baseline": {
            "recon_path_count": len(recon_paths),
            "candidate_count": len(candidates),
            "authorized_ports": ports,
            "methods": list(METHODS),
        },
        "toolchain": {
            "python": "runtime",
            "http_client": "requests",
            "yaml": "PyYAML",
            "supporting_checklist": "04-010 Error Information Disclosure",
            "cve_source": "04-001 Server Version Disclosure",
        },
        "probe": {
            "protocols": ["http", "https"],
            "methods": list(METHODS),
            "timeout_seconds": DEFAULT_TIMEOUT,
            "max_body_bytes": MAX_BODY_BYTES,
            "redirect_following": False,
            "request_body": None,
            "mutation": False,
        },
        "source_status": build_source_status(
            recon_paths=recon_paths,
            version_data=version_data,
            error_data=error_data,
        ),
        "results": {
            "candidates": candidates,
            "probes": probes,
        },
        "summary": {
            "probes": total_probes,
            **summary,
            "environment_exposure_observed": exposure_count,
        },
        "cve_correlation": {
            "source": "04-web-server-configuration/version/version.yaml",
            "candidate_count": len(cve_candidates),
            "candidates": cve_candidates,
            "triage": (
                "CVE candidates are inherited from 04-001 version "
                "correlation. Version/CVE match is not a vulnerability "
                "finding and requires prerequisite/configuration/target "
                "evidence."
            ),
        },
        "assessment": {
            "result": assessment_result,
            "finding": False,
            "requires_review": requires_review,
            "statement": statement,
            "automatic_finding_disabled": True,
        },
        "evidence": {
            "raw_probe_file": (
                "04-web-server-configuration/env/evidence/env-probes.json"
            ),
            "raw_probe_sha256": evidence_sha256,
            "supporting_4_010": {
                "available": bool(error_data),
                "path": "04-web-server-configuration/errors/errors.yaml",
                "role": "supporting evidence only",
            },
        },
        "errors": {
            "probe_errors": summary["probe_errors"],
        },
        "notes": [
            "Raw probe evidence is retained without report-layer redaction.",
            "Report generation/redaction is intentionally outside this script.",
            "CVE correlation is candidate evidence only; no automatic finding is created.",
        ],
        "generated_at": now,
        "updated_at": now,
    }


def print_version() -> None:
    print(f"{Path(__file__).name} v{APP_VERSION}")
    print(f"Schema: {SCHEMA_VERSION}")
    print(f"Checklist: {CHECKLIST_ID} {CHECKLIST_NAME}")
    print("Methods:")
    for method in METHODS:
        print(f"  - {method}")
    print("Endpoint source: Recon directory.yaml + bounded environment candidates")
    print("Supporting evidence: 04-010 errors.yaml")
    print("CVE source: 04-001 version.yaml")
    print("Redirect following: disabled")
    print("Mutation payload: none")
    print("Discovery/brute force: disabled")
    print("Automatic finding: disabled")
    print("Evidence integrity: SHA-256 + atomic writes + no YAML aliases")
    print("Timestamp timezone: WIB (UTC+7)")
    print("Report redaction: separate report-generation layer")


def command_init(root: Path, force: bool = False) -> int:
    scope_path = locate_scope(root)
    scope = load_yaml(scope_path)

    project = discover_project_name(scope, root)
    target, ports, scope_id, target_url = select_domain_target(scope)

    recon_paths = load_recon_paths(root)
    candidates = derive_environment_candidates(recon_paths)

    output, _, _ = env_paths(root)
    if output.exists():
        if not force:
            raise ValueError(
                f"Artifact sudah ada di {output}. "
                "Gunakan --force untuk mengarsipkan artifact lama sebelum init ulang."
            )
        archived = archive_existing(root, reason="init")
        if archived:
            print(f"[INFO] Artifact lama diarsipkan ke: {archived}")

    context = load_active_context(project_root_from_script())
    application = context.get("application") or ""
    environment = context.get("environment") or "Production"
    assessment_type = context.get("assessment_type") or "Grey Box"
    project_id = context.get("project_id") or project
    now = wib_now()

    version_data = load_version_artifact(root)
    error_data = load_error_artifact(root)

    artifact = {
        "schema_version": SCHEMA_VERSION,
        "project_id": str(project_id),
        "tool": {
            "name": APP_NAME,
            "script": "env.py",
            "version": APP_VERSION,
        },
        "checklist": {
            "id": CHECKLIST_ID,
            "name": CHECKLIST_NAME,
            "phase": "04 Web Server Configuration",
            "focus": "Environment/configuration file exposure",
            "status": "initialized",
        },
        "target": {
            "application": application,
            "hostname": target,
            "url": target_url,
            "environment": environment,
            "assessment_type": assessment_type,
            "scope_id": scope_id,
            "scope_reference": "01-preparation/scope/scope.yaml",
            "authorized_ports": ports,
        },
        "methodology": {
            "methods": list(METHODS),
            "redirect_following": False,
            "request_body": None,
            "mutation": False,
            "brute_force": False,
            "discovery": False,
            "body_limit_bytes": MAX_BODY_BYTES,
            "body_sample_chars": BODY_SAMPLE_CHARS,
            "candidate_source": (
                "Bounded environment/configuration paths; Recon used only "
                "to retain discovered environment-style paths"
            ),
        },
        "baseline": {
            "recon_path_count": len(recon_paths),
            "candidate_count": len(candidates),
            "authorized_ports": ports,
            "methods": list(METHODS),
        },
        "toolchain": {
            "http_client": "requests",
            "yaml": "PyYAML",
            "supporting_checklist": "04-010 Error Information Disclosure",
            "cve_source": "04-001 Server Version Disclosure",
        },
        "probe": {
            "protocols": ["http", "https"],
            "methods": list(METHODS),
            "timeout_seconds": DEFAULT_TIMEOUT,
            "max_body_bytes": MAX_BODY_BYTES,
            "redirect_following": False,
            "request_body": None,
            "mutation": False,
        },
        "source_status": build_source_status(
            recon_paths=recon_paths,
            version_data=version_data,
            error_data=error_data,
        ),
        "results": {
            "candidates": candidates,
            "probes": [],
        },
        "summary": {
            "probes": 0,
            **summarize_probes([]),
            "environment_exposure_observed": 0,
        },
        "cve_correlation": {
            "source": "04-web-server-configuration/version/version.yaml",
            "candidate_count": 0,
            "candidates": [],
            "triage": (
                "CVE candidates are candidate evidence only; no automatic "
                "vulnerability finding."
            ),
        },
        "assessment": {
            "result": "initialized",
            "finding": False,
            "requires_review": False,
            "automatic_finding_disabled": True,
        },
        "evidence": {
            "raw_probe_file": (
                "04-web-server-configuration/env/evidence/env-probes.json"
            ),
            "raw_probe_sha256": None,
        },
        "errors": {
            "probe_errors": 0,
        },
        "notes": [
            "Raw probe evidence is retained without report-layer redaction.",
            "Report generation/redaction is intentionally outside this script.",
        ],
        "generated_at": now,
        "updated_at": now,
    }

    dump_yaml(output, artifact)

    print("[PASS] Environment File Exposure berhasil diinisialisasi.")
    print(f"PROJECT         : {project_id}")
    print(f"TARGET          : {target}")
    print(f"URL             : {target_url}")
    print(f"PORTS           : {', '.join(map(str, ports))}")
    print(f"METHODS         : {', '.join(METHODS)}")
    print(f"RECON PATHS     : {len(recon_paths)}")
    print(f"CANDIDATES      : {len(candidates)}")
    print("SOURCE          : 02-reconnaissance/directory/directory.yaml")
    print(f"FILE            : {output}")

    return 0


def command_analyze(
    root: Path,
    timeout: int,
    max_candidates: Optional[int] = None,
) -> int:
    scope_path = locate_scope(root)
    scope = load_yaml(scope_path)

    project = discover_project_name(scope, root)
    target, ports, scope_id, target_url = select_domain_target(scope)

    recon_paths = load_recon_paths(root)
    candidates = derive_environment_candidates(recon_paths)

    if max_candidates is not None:
        if max_candidates < 1:
            raise ValueError("--max-candidates harus >= 1")
        candidates = candidates[:max_candidates]

    version_data = load_version_artifact(root)
    error_data = load_error_artifact(root)

    output, evidence_output, _ = env_paths(root)

    archived = archive_existing(root, reason="analyze")
    if archived:
        print(f"[INFO] Assessment lama diarsipkan ke: {archived}")

    session = requests.Session()
    probes: List[Dict[str, Any]] = []
    pairs = target_pairs(target, ports)

    for scheme, port in pairs:
        for path in candidates:
            for method in METHODS:
                url = make_url(scheme, target, port, path)
                result = request_once(session, method, url, timeout)
                probe = build_probe_record(
                    result,
                    project=project,
                    scope_id=scope_id,
                    target=target,
                    scheme=scheme,
                    port=port,
                    path=path,
                    method=method,
                )
                probes.append(probe)

    duplicates = find_duplicate_probes(probes)
    if duplicates:
        raise ValueError(f"Terdeteksi duplikasi record probe: {duplicates[:3]}")

    dump_json(
        evidence_output,
        {
            "schema_version": SCHEMA_VERSION,
            "tool": {
                "name": APP_NAME,
                "script": "env.py",
                "version": APP_VERSION,
            },
            "checklist": CHECKLIST_ID,
            "project_id": project,
            "target": {
                "hostname": target,
                "url": target_url,
                "scope_id": scope_id,
                "authorized_ports": ports,
            },
            "generated_at": wib_now(),
            "probes": probes,
        },
    )

    evidence_sha256 = sha256_file(evidence_output)

    artifact = build_artifact(
        root=root,
        project=project,
        target=target,
        target_url=target_url,
        ports=ports,
        scope_id=scope_id,
        recon_paths=recon_paths,
        candidates=candidates,
        probes=probes,
        version_data=version_data,
        error_data=error_data,
        evidence_sha256=evidence_sha256,
    )

    dump_yaml(output, artifact)

    summary = artifact["summary"]
    cve_count = artifact["cve_correlation"]["candidate_count"]
    lifecycle = artifact["checklist"]["status"]
    all_failed = lifecycle == "failed"

    if all_failed:
        print("[FAIL] Seluruh probe gagal. Assessment tidak dapat disimpulkan (inconclusive).")
    else:
        print("[PASS] Environment File Exposure berhasil dianalisis.")

    print(f"PROJECT         : {artifact['project_id']}")
    print(f"TARGET          : {target}")
    print(f"URL             : {target_url}")
    print(f"LIFECYCLE       : {lifecycle}")
    print(f"CANDIDATES      : {len(candidates)}")
    print(f"METHODS         : {len(METHODS)}")
    print(f"PROBES          : {len(probes)}")
    print(f"ENV EXPOSED     : {summary['environment_file_exposed']}")
    print(f"ENV TEMPLATE    : {summary['environment_file_template_exposed']}")
    print(f"ENV CANDIDATE   : {summary['environment_file_candidate']}")
    print(f"ACCESS CONTROL  : {summary['access_controlled']}")
    print(f"REDIRECTED      : {summary['redirected']}")
    print(f"NOT FOUND       : {summary['not_found']}")
    print(f"APPLICATION     : {summary['application_response']}")
    print(f"SERVER ERRORS   : {summary['server_errors']}")
    print(f"PROBE ERRORS    : {summary['probe_errors']}")
    print(f"CVE CANDIDATES  : {cve_count}")
    print(f"REQUIRES REVIEW : {artifact['assessment']['requires_review']}")
    print(f"RESULT          : {artifact['assessment']['result']}")
    print(f"EVIDENCE SHA256 : {evidence_sha256}")
    print(f"FILE            : {output}")
    print(f"EVIDENCE        : {evidence_output}")

    return 1 if all_failed else 0


def load_existing_artifact(root: Path) -> Dict[str, Any]:
    path, _, _ = env_paths(root)
    return load_yaml(path)


def command_status(root: Path) -> int:
    path, _, _ = env_paths(root)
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
        print(r"python .\scripts\webserver\env.py init")
    return 0


def command_list(root: Path) -> int:
    artifact = load_existing_artifact(root)

    probes = artifact.get("results", {}).get("probes", [])
    if not isinstance(probes, list):
        probes = []

    interesting = [
        probe
        for probe in probes
        if (
            probe.get("classification")
            in {
                "environment-file-exposed",
                "environment-file-template-exposed",
                "environment-file-candidate",
                "candidate-accessible",
                "probe-error",
            }
            and (
                str(probe.get("path", "")).lower().startswith("/.env")
                or str(probe.get("path", "")).lower() in {
                    "/env",
                    "/environment",
                    "/config/.env",
                    "/config/env",
                    "/config/environment",
                }
                or probe.get("classification") == "probe-error"
            )
        )
    ]

    if not interesting:
        print("[INFO] Tidak ada environment-file observation yang perlu ditampilkan.")
        return 0

    print(
        f"[INFO] {len(interesting)} observation(s) "
        "environment-file/candidate:"
    )

    for probe in interesting:
        print(
            f"- {probe.get('scheme', '').upper()} "
            f"{probe.get('port')} "
            f"{probe.get('method')} "
            f"{probe.get('path')} "
            f"-> {probe.get('status_code')} "
            f"[{probe.get('classification')}]"
        )
        indicators = probe.get("environment_indicators") or {}
        names = indicators.get("indicator_names") or []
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
            "errors",
            "generated_at",
            "updated_at",
        )
        if key in artifact
    }

    sanitized = sanitize_for_display(safe_artifact)
    print(
        yaml.dump(
            sanitized,
            Dumper=NoAliasSafeDumper,
            allow_unicode=True,
            sort_keys=False,
        )
    )
    return 0


def command_seal_evidence(root: Path) -> int:
    """Seal existing evidence JSON with SHA-256 offline."""
    artifact_path, evidence_path, _ = env_paths(root)
    artifact = load_existing_artifact(root)

    if artifact.get("project_id") != root.name:
        raise ValueError("Artifact project_id tidak sesuai active project.")

    if not evidence_path.exists():
        raise FileNotFoundError(f"Evidence file tidak ditemukan: {evidence_path}")

    digest = sha256_file(evidence_path)
    evidence_section = artifact.setdefault("evidence", {})
    if not isinstance(evidence_section, dict):
        evidence_section = {}
        artifact["evidence"] = evidence_section

    evidence_section["raw_probe_file"] = (
        "04-web-server-configuration/env/evidence/env-probes.json"
    )
    evidence_section["raw_probe_sha256"] = digest
    artifact["updated_at"] = wib_now()

    dump_yaml(artifact_path, artifact)

    print("[PASS] Evidence berhasil disegel secara offline.")
    print(f"EVIDENCE : {evidence_path}")
    print(f"SHA-256  : {digest}")
    return 0


def command_refresh_baselines(root: Path) -> int:
    """Refresh source_status and baseline metadata offline."""
    artifact_path, _, _ = env_paths(root)
    artifact = load_existing_artifact(root)

    if artifact.get("project_id") != root.name:
        raise ValueError("Artifact project_id tidak sesuai active project.")

    recon_paths = load_recon_paths(root)
    version_data = load_version_artifact(root)
    error_data = load_error_artifact(root)

    artifact["source_status"] = build_source_status(
        recon_paths=recon_paths,
        version_data=version_data,
        error_data=error_data,
    )
    baseline = artifact.setdefault("baseline", {})
    if isinstance(baseline, dict):
        baseline["recon_path_count"] = len(recon_paths)

    artifact["updated_at"] = wib_now()
    dump_yaml(artifact_path, artifact)

    print("[PASS] Metadata baseline berhasil diperbarui secara offline.")
    print(f"RECON PATHS : {len(recon_paths)}")
    print(f"VERSION 04-001 : {artifact['source_status']['version_4_001']['status']}")
    print(f"ERRORS  04-010 : {artifact['source_status']['errors_4_010']['status']}")
    return 0


def command_verify(root: Path) -> int:
    artifact_path, evidence_path, _ = env_paths(root)
    artifact = load_existing_artifact(root)
    errors: List[str] = []

    if artifact.get("schema_version") != SCHEMA_VERSION:
        errors.append("schema_version tidak sesuai.")

    if artifact.get("project_id") != root.name:
        errors.append("project_id tidak sesuai active project.")

    tool = artifact.get("tool", {})
    if not isinstance(tool, dict) or tool.get("script") != "env.py":
        errors.append("tool.script tidak sesuai.")

    checklist = artifact.get("checklist", {})
    if not isinstance(checklist, dict):
        errors.append("checklist harus berupa object.")
        checklist = {}

    if checklist.get("id") not in {CHECKLIST_ID, CHECKLIST_ID[1:]}:
        errors.append("checklist.id tidak sesuai.")

    target = artifact.get("target", {})
    if not isinstance(target, dict):
        errors.append("target harus berupa object.")
        target = {}

    target_hostname = target.get("hostname")
    target_url = target.get("url")
    ports = target.get("authorized_ports") or []

    if not target_hostname:
        errors.append("target.hostname tidak boleh kosong.")
    elif not isinstance(ports, list) or not ports:
        errors.append("target.authorized_ports harus berupa list non-kosong.")
    else:
        try:
            norm_host = normalize_target(str(target_hostname), ports)
            if norm_host["hostname"] != str(target_hostname):
                errors.append(
                    f"target.hostname belum ternormalisasi: {target_hostname!r}"
                )
            if target_url:
                norm_url = normalize_target(str(target_url), ports)
                if norm_url["url"] != str(target_url):
                    errors.append(
                        f"target.url tidak konsisten/ternormalisasi: {target_url!r}"
                    )
                if norm_url["hostname"] != norm_host["hostname"]:
                    errors.append(
                        "target.url hostname tidak sesuai target.hostname."
                    )
            else:
                errors.append("target.url tidak boleh kosong.")
        except ValueError as exc:
            errors.append(f"Validasi target gagal: {exc}")

    # Validate scope match against active project scope.yaml
    try:
        scope = load_yaml(locate_scope(root))
        s_host, s_ports, s_id, _ = select_domain_target(scope)
        if target_hostname and str(target_hostname) != s_host:
            errors.append(
                f"target.hostname ({target_hostname}) != scope ({s_host})."
            )
        if target.get("scope_id") and str(target.get("scope_id")) != s_id:
            errors.append(
                f"target.scope_id ({target.get('scope_id')}) != scope ({s_id})."
            )
        if isinstance(ports, list) and sorted(set(int(p) for p in ports if str(p).isdigit())) != s_ports:
            errors.append("target.authorized_ports tidak sesuai scope.yaml.")
    except Exception as exc:
        errors.append(f"Gagal memvalidasi scope.yaml: {exc}")

    results = artifact.get("results", {})
    if not isinstance(results, dict):
        errors.append("results harus berupa object.")
        results = {}

    probes = results.get("probes")
    if not isinstance(probes, list):
        errors.append("results.probes harus berupa list.")
        probes = []

    candidates = results.get("candidates")
    if not isinstance(candidates, list):
        errors.append("results.candidates harus berupa list.")
        candidates = []

    duplicates = find_duplicate_probes(probes)
    if duplicates:
        errors.append(f"Terdeteksi {len(duplicates)} duplicate probe record(s).")

    expected_pairs = len(
        target_pairs(
            str(target_hostname or ""),
            [int(p) for p in ports if str(p).isdigit()],
        )
    )
    expected_probes = len(candidates) * len(METHODS) * expected_pairs

    status = checklist.get("status")
    if status in {"completed", "failed"} and len(probes) != expected_probes:
        errors.append(
            f"Jumlah probes {len(probes)} != expected {expected_probes}."
        )

    allowed_classifications = {
        "environment-file-exposed",
        "environment-file-template-exposed",
        "environment-file-candidate",
        "candidate-accessible",
        "application-response",
        "access-controlled",
        "redirected",
        "not-found",
        "server-error",
        "probe-error",
    }

    for index, probe in enumerate(probes):
        if probe.get("method") not in METHODS:
            errors.append(f"Probe #{index}: method tidak valid.")
        if probe.get("classification") not in allowed_classifications:
            errors.append(f"Probe #{index}: classification tidak valid.")
        if probe.get("redirect_followed") is not False:
            errors.append(f"Probe #{index}: redirect_followed harus false.")
        if probe.get("request_body") is not None:
            errors.append(f"Probe #{index}: request_body harus None.")
        if probe.get("mutation") is not False:
            errors.append(f"Probe #{index}: mutation harus false.")

    summary = artifact.get("summary", {})
    if not isinstance(summary, dict):
        errors.append("summary harus berupa object.")
        summary = {}

    recalculated = summarize_probes(probes)
    for key, value in recalculated.items():
        if int(summary.get(key, -1)) != int(value):
            errors.append(
                f"summary.{key} tidak konsisten: {summary.get(key)} != {value}."
            )

    expected_exposure = (
        recalculated["environment_file_exposed"]
        + recalculated["environment_file_template_exposed"]
        + recalculated["environment_file_candidate"]
    )
    if int(summary.get("environment_exposure_observed", -1)) != expected_exposure:
        errors.append("summary.environment_exposure_observed tidak konsisten.")

    assessment = artifact.get("assessment", {})
    if not isinstance(assessment, dict):
        errors.append("assessment harus berupa object.")
        assessment = {}

    all_failed = len(probes) > 0 and recalculated["probe_errors"] == len(probes)
    expected_review = expected_exposure > 0 or recalculated["probe_errors"] > 0

    if all_failed:
        if status != "failed":
            errors.append("Seluruh probe gagal, checklist.status harus 'failed'.")
        if assessment.get("result") != "inconclusive":
            errors.append("Seluruh probe gagal, assessment.result harus 'inconclusive'.")

    if assessment.get("finding") is not False:
        errors.append("assessment.finding harus false; automatic finding disabled.")

    if assessment.get("requires_review") != expected_review:
        errors.append("assessment.requires_review tidak konsisten dengan summary.")

    # Evidence SHA-256 verification
    evidence_section = artifact.get("evidence", {})
    if not isinstance(evidence_section, dict):
        errors.append("evidence harus berupa object.")
        evidence_section = {}

    recorded_sha = evidence_section.get("raw_probe_sha256")
    if status in {"completed", "failed"}:
        if not evidence_path.exists():
            errors.append(f"Evidence file tidak ditemukan: {evidence_path}")
        elif not recorded_sha:
            errors.append(
                "evidence.raw_probe_sha256 kosong. Jalankan 'seal-evidence'."
            )
        else:
            actual_sha = sha256_file(evidence_path)
            if actual_sha != recorded_sha:
                errors.append(
                    "Evidence SHA-256 mismatch (kemungkinan file dimodifikasi/corrupt)."
                )

    # Check raw YAML has no anchors/aliases
    raw_yaml_text = artifact_path.read_text(encoding="utf-8")
    if re.search(r"(?m)(^|[ \t:])&[A-Za-z0-9_]+", raw_yaml_text) or re.search(
        r"(?m)(^|[ \t:])\*[A-Za-z0-9_]+", raw_yaml_text
    ):
        errors.append("Artifact YAML terdeteksi mengandung anchor/alias.")

    if errors:
        print("[FAIL] Environment File Exposure gagal validasi.")
        for error in errors:
            print(f"[FAIL] {error}")
        return 1

    print("[PASS] Environment File Exposure memenuhi validasi.")
    print(f"[PASS] Checklist : {CHECKLIST_ID} {CHECKLIST_NAME}")
    print(f"[PASS] Version   : {APP_VERSION}")
    print(f"[PASS] Status    : {status}")
    print(f"[PASS] Target    : {target_hostname} ({target_url})")
    print(f"[PASS] Probes    : {len(probes)}")
    print(f"[PASS] Exposed   : {summary.get('environment_file_exposed', 0)}")
    print(f"[PASS] Review    : {1 if assessment.get('requires_review') else 0}")
    if recorded_sha:
        print(f"[PASS] SHA-256   : {recorded_sha}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=f"{CHECKLIST_ID} {CHECKLIST_NAME} - {APP_NAME}"
    )

    parser.add_argument(
        "command",
        choices=(
            "version",
            "init",
            "status",
            "analyze",
            "list",
            "show",
            "verify",
            "seal-evidence",
            "refresh-baselines",
        ),
        help=(
            "Command: version, init, status, analyze, list, show, "
            "verify, seal-evidence (offline), refresh-baselines (offline)."
        ),
    )

    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT,
        help=f"HTTP timeout dalam detik (default: {DEFAULT_TIMEOUT}).",
    )

    parser.add_argument(
        "--max-candidates",
        type=int,
        default=None,
        help=(
            "Batasi jumlah candidate untuk controlled test. "
            "Opsional; jangan digunakan untuk assessment normal."
        ),
    )

    parser.add_argument(
        "--force",
        action="store_true",
        help="Arsipkan artifact existing sebelum init ulang.",
    )

    parser.add_argument(
        "--root",
        type=Path,
        default=None,
        help=argparse.SUPPRESS,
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

        if args.command == "status":
            return command_status(root)
        if args.command == "init":
            return command_init(root, force=args.force)
        if args.command == "analyze":
            return command_analyze(
                root,
                timeout=args.timeout,
                max_candidates=args.max_candidates,
            )
        if args.command == "list":
            return command_list(root)
        if args.command == "show":
            return command_show(root)
        if args.command == "verify":
            return command_verify(root)
        if args.command == "seal-evidence":
            return command_seal_evidence(root)
        if args.command == "refresh-baselines":
            return command_refresh_baselines(root)

        parser.error("Command tidak dikenal.")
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
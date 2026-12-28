#!/usr/bin/env python3
"""
BrebesKab-CSIRT-Tools
HTTP Header Security Assessment - 05-001

Version : 1.0.0
Schema  : 1.0

Menilai konfigurasi HTTP response header dan atribut cookie dari respons
aplikasi yang masuk scope menggunakan satu respons per URL.

Perintah:
    version   Menampilkan versi script, schema, dan informasi checklist.
    init      Inisialisasi skeleton artifact YAML sesuai scope active project.
    status    Menampilkan status lifecycle assessment saat ini.
    analyze   Mengambil/memeriksa respons HTTP/HTTPS dan menyimpan evidence tersanitasi.
    list      Menampilkan ringkasan status 13 kelompok pemeriksaan.
    show      Menampilkan ringkasan artifact secara aman.
    verify    Memvalidasi konsistensi artifact, scope, dan hash evidence.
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
from urllib.parse import urlsplit

import requests
import yaml


APP_NAME = "BrebesKab-CSIRT-Tools"
APP_VERSION = "1.0.0"
SCHEMA_VERSION = "1.0"

CHECKLIST_ID = "05-001"
CHECKLIST_NAME = "HTTP Header Security"
PHASE_NAME = "05 Security Headers"

WIB = timezone(timedelta(hours=7))

DEFAULT_TIMEOUT = 15
USER_AGENT = f"{APP_NAME}/{APP_VERSION} ({CHECKLIST_ID})"
DEFAULT_HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
}

SCOPE_REL = Path("01-preparation") / "scope" / "scope.yaml"
VERSION_ARTIFACT_REL = Path("04-web-server-configuration") / "version" / "version.yaml"
HEADERS_REL = Path("05-security-headers")
ARTIFACT_NAME = "security.yaml"
EVIDENCE_NAME = "security-headers.json"

STATUS_OK = "sesuai"
STATUS_REVIEW = "perlu ditinjau"
STATUS_NA = "tidak relevan"
STATUS_UNOBSERVED = "belum teramati"
VALID_CHECK_STATUSES = {STATUS_OK, STATUS_REVIEW, STATUS_NA, STATUS_UNOBSERVED}

TECH_HEADERS = (
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
    "x-runtime",
    "x-version",
)

LEGACY_HEADERS = (
    "x-xss-protection",
    "feature-policy",
    "expect-ct",
)

SINGLETON_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "content-security-policy-report-only",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-embedder-policy",
    "cross-origin-resource-policy",
    "access-control-allow-origin",
    "access-control-allow-credentials",
)


class NoAliasSafeDumper(yaml.SafeDumper):
    def ignore_aliases(self, data: Any) -> bool:
        return True


def wib_now() -> str:
    return datetime.now(WIB).isoformat(timespec="seconds")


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
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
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


def artifact_dir() -> Path:
    return project_dir() / HEADERS_REL


def artifact_path() -> Path:
    return artifact_dir() / ARTIFACT_NAME


def evidence_path() -> Path:
    return artifact_dir() / "evidence" / EVIDENCE_NAME


def archive_root() -> Path:
    return artifact_dir() / "archive"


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

    hostname = parts.hostname
    if not hostname:
        raise ValueError(f"Hostname tidak valid pada target: {raw_value!r}")
    hostname = hostname.strip().rstrip(".").lower()

    ports_list: List[int] = []
    if authorized_ports is not None:
        ports_list = sorted(set(int(p) for p in authorized_ports))
        if not ports_list:
            raise ValueError("authorized_ports tidak boleh kosong.")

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


def get_authorized_targets(scope_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    scope = scope_data.get("scope", {})
    entries = scope.get("in_scope", []) if isinstance(scope, dict) else []
    if not entries:
        entries = scope_data.get("in_scope", [])
    if not isinstance(entries, list):
        return []

    targets: List[Dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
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
                "hostname": norm["hostname"],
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


def load_version_reference() -> Dict[str, Any]:
    path = version_artifact_path()
    if not path.exists():
        return {"available": False, "source": str(path), "server": None, "summary": None}
    try:
        data = load_yaml(path)
    except Exception:
        return {"available": False, "source": str(path), "server": None, "summary": None}
    return {
        "available": True,
        "source": str(path),
        "status": data.get("checklist", {}).get("status"),
        "assessment": data.get("assessment", {}).get("status") or data.get("assessment", {}).get("result"),
        "summary": data.get("summary", {}),
    }


def extract_raw_headers(response: requests.Response) -> Dict[str, List[str]]:
    """Ambil semua header beserta baris duplikat (khususnya Set-Cookie)."""
    collected: Dict[str, List[str]] = {}
    raw_headers = getattr(getattr(response, "raw", None), "headers", None)
    if raw_headers is not None and hasattr(raw_headers, "getlist"):
        keys_seen = set()
        for key in raw_headers.keys():
            lk = key.lower()
            if lk in keys_seen:
                continue
            keys_seen.add(lk)
            collected[lk] = [str(v) for v in raw_headers.getlist(key)]
    else:
        for key, value in response.headers.items():
            collected.setdefault(key.lower(), []).append(str(value))
    return collected


def parse_set_cookie_sanitized(raw_cookie: str) -> Dict[str, Any]:
    """Parse satu baris Set-Cookie dan sensor nilainya sebelum disimpan."""
    parts = [p.strip() for p in raw_cookie.split(";") if p.strip()]
    if not parts:
        return {"name": "<invalid>", "value": "<redacted>", "attributes": {}, "raw_sanitized": "<invalid>"}

    first = parts[0]
    if "=" in first:
        name = first.split("=", 1)[0].strip()
    else:
        name = first.strip()

    attrs: Dict[str, Any] = {
        "secure": False,
        "httponly": False,
        "samesite": None,
        "domain": None,
        "path": None,
        "max_age": None,
        "expires": None,
    }
    sanitized_parts = [f"{name}=<redacted>"]

    for attr in parts[1:]:
        sanitized_parts.append(attr)
        if "=" in attr:
            k, v = attr.split("=", 1)
            kl = k.strip().lower()
            vv = v.strip()
            if kl == "samesite":
                attrs["samesite"] = vv
            elif kl == "domain":
                attrs["domain"] = vv
            elif kl == "path":
                attrs["path"] = vv
            elif kl == "max-age":
                attrs["max_age"] = vv
            elif kl == "expires":
                attrs["expires"] = vv
        else:
            kl = attr.lower()
            if kl == "secure":
                attrs["secure"] = True
            elif kl == "httponly":
                attrs["httponly"] = True

    return {
        "name": name,
        "value": "<redacted>",
        "attributes": attrs,
        "raw_sanitized": "; ".join(sanitized_parts),
    }


def sanitize_headers(raw_headers: Dict[str, List[str]]) -> Dict[str, List[str]]:
    sanitized: Dict[str, List[str]] = {}
    for key, values in raw_headers.items():
        if key == "set-cookie":
            sanitized[key] = [parse_set_cookie_sanitized(v)["raw_sanitized"] for v in values]
        else:
            sanitized[key] = list(values)
    return sanitized


def parse_csp(policy: str) -> Dict[str, List[str]]:
    directives: Dict[str, List[str]] = {}
    for chunk in policy.split(";"):
        chunk = chunk.strip()
        if not chunk:
            continue
        tokens = chunk.split()
        name = tokens[0].lower()
        values = tokens[1:]
        if name not in directives:
            directives[name] = values
    return directives


def check_item(
    check_id: str,
    group: str,
    status: str,
    reason: str,
    evidence: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    return {
        "id": check_id,
        "group": group,
        "status": status,
        "reason": reason,
        "evidence": evidence or {},
    }


def evaluate_response(
    url: str,
    scheme: str,
    status_code: int,
    raw_headers: Dict[str, List[str]],
    version_ref: Dict[str, Any],
) -> List[Dict[str, Any]]:
    checks: List[Dict[str, Any]] = []
    is_https = scheme == "https"

    def get_vals(name: str) -> List[str]:
        return raw_headers.get(name.lower(), [])

    def get_first(name: str) -> Optional[str]:
        vals = get_vals(name)
        return vals[0].strip() if vals else None

    # 1. HTTPS / HSTS
    hsts_vals = get_vals("strict-transport-security")
    if not is_https:
        checks.append(check_item(
            "https_hsts", "HTTPS (HSTS)", STATUS_NA,
            "HSTS hanya berlaku pada respons HTTPS.",
            {"scheme": scheme, "location": get_first("location")},
        ))
    elif not hsts_vals:
        checks.append(check_item(
            "https_hsts", "HTTPS (HSTS)", STATUS_REVIEW,
            "Header Strict-Transport-Security tidak ditemukan pada respons HTTPS.",
            {"strict-transport-security": []},
        ))
    else:
        val = hsts_vals[0]
        m = re.search(r"max-age\s*=\s*(\d+)", val, flags=re.IGNORECASE)
        max_age = int(m.group(1)) if m else None
        has_sub = bool(re.search(r"\bincludeSubDomains\b", val, flags=re.IGNORECASE))
        has_preload = bool(re.search(r"\bpreload\b", val, flags=re.IGNORECASE))
        if max_age is None or max_age <= 0:
            checks.append(check_item(
                "https_hsts", "HTTPS (HSTS)", STATUS_REVIEW,
                "HSTS ada tetapi max-age tidak valid atau bernilai 0.",
                {"value": val, "max_age": max_age, "includeSubDomains": has_sub, "preload": has_preload},
            ))
        elif max_age < 15552000:
            checks.append(check_item(
                "https_hsts", "HTTPS (HSTS)", STATUS_REVIEW,
                f"HSTS max-age ({max_age}) kurang dari 180 hari (15552000 detik).",
                {"value": val, "max_age": max_age, "includeSubDomains": has_sub, "preload": has_preload},
            ))
        else:
            checks.append(check_item(
                "https_hsts", "HTTPS (HSTS)", STATUS_OK,
                f"HSTS aktif dengan max-age={max_age}. Pastikan includeSubDomains/preload sesuai kebijakan domain.",
                {"value": val, "max_age": max_age, "includeSubDomains": has_sub, "preload": has_preload},
            ))

    # 2. Content Security Policy
    csp_vals = get_vals("content-security-policy")
    cspro_vals = get_vals("content-security-policy-report-only")
    if not csp_vals and not cspro_vals:
        checks.append(check_item(
            "csp", "Content Security Policy", STATUS_REVIEW,
            "Tidak ditemukan header Content-Security-Policy maupun Report-Only.",
            {"enforced": [], "report_only": []},
        ))
    elif not csp_vals and cspro_vals:
        checks.append(check_item(
            "csp", "Content Security Policy", STATUS_REVIEW,
            "Hanya Content-Security-Policy-Report-Only yang dikirim; kebijakan belum diterapkan (enforced).",
            {"enforced": [], "report_only": cspro_vals},
        ))
    else:
        parsed = parse_csp("; ".join(csp_vals))
        issues: List[str] = []
        for d in ("default-src", "script-src", "object-src", "base-uri", "form-action", "frame-ancestors"):
            if d not in parsed:
                issues.append(f"direktif '{d}' tidak ada")
        script_tokens = parsed.get("script-src") or parsed.get("default-src") or []
        for tok in script_tokens:
            if tok in {"'unsafe-inline'", "'unsafe-eval'", "*"}:
                issues.append(f"token berisiko '{tok}' pada script-src/default-src")
        status = STATUS_REVIEW if issues else STATUS_OK
        reason = (
            "CSP diterapkan, namun perlu ditinjau: " + "; ".join(issues) + "."
            if issues else "CSP diterapkan tanpa wildcard/unsafe-inline/unsafe-eval pada script-src."
        )
        checks.append(check_item(
            "csp", "Content Security Policy", status, reason,
            {"enforced": csp_vals, "report_only": cspro_vals, "directives": list(parsed.keys())},
        ))

    # 3. Clickjacking
    xfo_vals = get_vals("x-frame-options")
    frame_anc = None
    if csp_vals:
        frame_anc = parse_csp("; ".join(csp_vals)).get("frame-ancestors")
    if not xfo_vals and not frame_anc:
        checks.append(check_item(
            "clickjacking", "Clickjacking", STATUS_REVIEW,
            "Baik CSP frame-ancestors maupun X-Frame-Options tidak ditemukan.",
            {"x-frame-options": [], "frame-ancestors": None},
        ))
    else:
        xfo_norm = xfo_vals[0].strip().upper() if xfo_vals else None
        if xfo_norm and xfo_norm not in {"DENY", "SAMEORIGIN"}:
            checks.append(check_item(
                "clickjacking", "Clickjacking", STATUS_REVIEW,
                f"Nilai X-Frame-Options tidak standar atau usang: {xfo_norm}.",
                {"x-frame-options": xfo_vals, "frame-ancestors": frame_anc},
            ))
        else:
            checks.append(check_item(
                "clickjacking", "Clickjacking", STATUS_OK,
                "Proteksi clickjacking teramati melalui X-Frame-Options dan/atau CSP frame-ancestors.",
                {"x-frame-options": xfo_vals, "frame-ancestors": frame_anc},
            ))

    # 4. MIME dan unduhan
    xcto = get_first("x-content-type-options")
    ctype = get_first("content-type")
    cdisp = get_first("content-disposition")
    if xcto and xcto.lower() == "nosniff":
        checks.append(check_item(
            "mime_download", "MIME dan unduhan", STATUS_OK,
            "X-Content-Type-Options: nosniff aktif.",
            {"x-content-type-options": xcto, "content-type": ctype, "content-disposition": cdisp},
        ))
    else:
        checks.append(check_item(
            "mime_download", "MIME dan unduhan", STATUS_REVIEW,
            "X-Content-Type-Options tidak diset ke 'nosniff'.",
            {"x-content-type-options": xcto, "content-type": ctype, "content-disposition": cdisp},
        ))

    # 5. Privasi referrer
    ref = get_first("referrer-policy")
    safe_refs = {"no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"}
    if not ref:
        checks.append(check_item(
            "referrer_policy", "Privasi referrer", STATUS_REVIEW,
            "Header Referrer-Policy tidak ditemukan.",
            {"referrer-policy": None},
        ))
    elif ref.lower() in safe_refs:
        checks.append(check_item(
            "referrer_policy", "Privasi referrer", STATUS_OK,
            f"Referrer-Policy dikonfigurasi dengan kebijakan aman: {ref}.",
            {"referrer-policy": ref},
        ))
    else:
        checks.append(check_item(
            "referrer_policy", "Privasi referrer", STATUS_REVIEW,
            f"Referrer-Policy '{ref}' perlu ditinjau cakupan pengiriman URL ke origin lain.",
            {"referrer-policy": ref},
        ))

    # 6. Izin fitur browser
    perm = get_first("permissions-policy")
    if not perm:
        checks.append(check_item(
            "permissions_policy", "Izin fitur browser", STATUS_REVIEW,
            "Header Permissions-Policy tidak ditemukan.",
            {"permissions-policy": None},
        ))
    else:
        checks.append(check_item(
            "permissions_policy", "Izin fitur browser", STATUS_OK,
            "Header Permissions-Policy dikonfigurasi; pastikan camera/microphone/geolocation sesuai kebutuhan.",
            {"permissions-policy": perm},
        ))

    # 7. CORS
    acao = get_first("access-control-allow-origin")
    acac = get_first("access-control-allow-credentials")
    aceh = get_first("access-control-expose-headers")
    vary = get_first("vary")
    if not acao and not acac and not aceh:
        checks.append(check_item(
            "cors", "CORS", STATUS_UNOBSERVED,
            "Tidak ada header CORS pada respons ini; kesimpulan dibatasi pada respons yang tersedia.",
            {"access-control-allow-origin": None, "vary": vary},
        ))
    elif acao == "*" and acac and acac.lower() == "true":
        checks.append(check_item(
            "cors", "CORS", STATUS_REVIEW,
            "Access-Control-Allow-Origin '*' dikombinasikan dengan Allow-Credentials: true.",
            {"access-control-allow-origin": acao, "access-control-allow-credentials": acac, "vary": vary},
        ))
    else:
        checks.append(check_item(
            "cors", "CORS", STATUS_REVIEW,
            "Header CORS teramati; tinjau kesesuaian origin, credentials, dan Vary: Origin.",
            {"access-control-allow-origin": acao, "access-control-allow-credentials": acac, "access-control-expose-headers": aceh, "vary": vary},
        ))

    # 8. Isolasi lintas origin
    coop = get_first("cross-origin-opener-policy")
    coep = get_first("cross-origin-embedder-policy")
    corp = get_first("cross-origin-resource-policy")
    if not coop and not coep and not corp:
        checks.append(check_item(
            "cross_origin_isolation", "Isolasi lintas origin", STATUS_REVIEW,
            "Header COOP, COEP, dan CORP tidak ditemukan; tinjau sesuai kebutuhan integrasi aplikasi.",
            {"coop": None, "coep": None, "corp": None},
        ))
    else:
        checks.append(check_item(
            "cross_origin_isolation", "Isolasi lintas origin", STATUS_OK,
            "Salah satu atau lebih header isolasi lintas origin (COOP/COEP/CORP) teramati.",
            {"coop": coop, "coep": coep, "corp": corp},
        ))

    # 9. Cookie
    raw_cookies = get_vals("set-cookie")
    if not raw_cookies:
        checks.append(check_item(
            "cookies", "Cookie", STATUS_UNOBSERVED,
            "Tidak ada header Set-Cookie pada respons ini; atribut cookie sesi belum teramati.",
            {"count": 0, "cookies": []},
        ))
    else:
        parsed_cookies = [parse_set_cookie_sanitized(c) for c in raw_cookies]
        cookie_issues: List[str] = []
        for pc in parsed_cookies:
            name = pc["name"]
            a = pc["attributes"]
            if is_https and not a["secure"]:
                cookie_issues.append(f"{name}: missing Secure")
            if not a["httponly"]:
                cookie_issues.append(f"{name}: missing HttpOnly")
            if not a["samesite"]:
                cookie_issues.append(f"{name}: missing SameSite")
            if name.startswith("__Host-"):
                if not a["secure"] or a["path"] != "/" or a["domain"] is not None:
                    cookie_issues.append(f"{name}: melanggar aturan prefiks __Host-")
            if name.startswith("__Secure-") and not a["secure"]:
                cookie_issues.append(f"{name}: melanggar aturan prefiks __Secure-")
        checks.append(check_item(
            "cookies", "Cookie", STATUS_REVIEW if cookie_issues else STATUS_OK,
            "Isu atribut cookie: " + "; ".join(cookie_issues) + "." if cookie_issues else "Seluruh cookie yang teramati memenuhi atribut dasar keamanan.",
            {"count": len(parsed_cookies), "cookies": parsed_cookies},
        ))

    # 10. Cache
    cc = get_first("cache-control")
    pragma = get_first("pragma")
    expires = get_first("expires")
    if not cc and not pragma and not expires:
        checks.append(check_item(
            "cache", "Cache", STATUS_REVIEW,
            "Header Cache-Control, Pragma, dan Expires tidak ditemukan.",
            {"cache-control": None, "pragma": None, "expires": None, "vary": vary},
        ))
    else:
        checks.append(check_item(
            "cache", "Cache", STATUS_OK,
            "Kebijakan cache teramati; tinjau kesesuaiannya untuk halaman publik vs respons autentikasi/sensitif.",
            {"cache-control": cc, "pragma": pragma, "expires": expires, "vary": vary},
        ))

    # 11. Pengungkapan teknologi
    exposed = {h: get_vals(h) for h in TECH_HEADERS if get_vals(h)}
    if exposed:
        checks.append(check_item(
            "tech_disclosure", "Pengungkapan teknologi", STATUS_REVIEW,
            "Header teknologi/versi teramati: " + ", ".join(exposed.keys()) + ".",
            {"headers": exposed, "ref_04_001_available": version_ref.get("available", False)},
        ))
    else:
        checks.append(check_item(
            "tech_disclosure", "Pengungkapan teknologi", STATUS_OK,
            "Tidak ada header pengungkapan versi framework/server yang teramati pada respons ini.",
            {"headers": {}, "ref_04_001_available": version_ref.get("available", False)},
        ))

    # 12. Header lawas
    legacy_found = {h: get_vals(h) for h in LEGACY_HEADERS if get_vals(h)}
    if legacy_found:
        checks.append(check_item(
            "legacy_headers", "Header lawas", STATUS_REVIEW,
            "Header lawas teramati: " + ", ".join(legacy_found.keys()) + ".",
            {"headers": legacy_found},
        ))
    else:
        checks.append(check_item(
            "legacy_headers", "Header lawas", STATUS_OK,
            "Tidak ditemukan header lawas (X-XSS-Protection, Feature-Policy, Expect-CT).",
            {"headers": {}},
        ))

    # 13. Konsistensi
    consistency_issues: List[str] = []
    for key, values in raw_headers.items():
        if any(not v.strip() for v in values):
            consistency_issues.append(f"header '{key}' memiliki nilai kosong")
        if key in SINGLETON_HEADERS and len(values) > 1:
            consistency_issues.append(f"header '{key}' dikirim duplikat ({len(values)}x)")
    checks.append(check_item(
        "consistency", "Konsistensi", STATUS_REVIEW if consistency_issues else STATUS_OK,
        "Isu konsistensi: " + "; ".join(consistency_issues) + "." if consistency_issues else "Tidak ada header kosong atau duplikasi singleton header.",
        {"issues": consistency_issues, "status_code": status_code, "url": url},
    ))

    return checks


def summarize_checks(responses: List[Dict[str, Any]]) -> Dict[str, int]:
    counts = {
        "urls": len(responses),
        "checks_total": 0,
        STATUS_OK: 0,
        STATUS_REVIEW: 0,
        STATUS_NA: 0,
        STATUS_UNOBSERVED: 0,
        "probe_errors": 0,
    }
    for resp in responses:
        if resp.get("error"):
            counts["probe_errors"] += 1
            continue
        for chk in resp.get("checks", []):
            counts["checks_total"] += 1
            st = chk.get("status")
            if st in counts:
                counts[st] += 1
    return counts


def initialize_artifact() -> int:
    scope = load_project_scope()
    target = choose_primary_scope(scope)
    pid = project_dir().name
    now = wib_now()

    data = {
        "schema_version": SCHEMA_VERSION,
        "project_id": pid,
        "tool": {"name": APP_NAME, "script": "security.py", "version": APP_VERSION},
        "checklist": {
            "id": CHECKLIST_ID,
            "name": CHECKLIST_NAME,
            "phase": PHASE_NAME,
            "status": "initialized",
        },
        "target": {
            "hostname": target["hostname"],
            "url": target["url"],
            "authorized_ports": target["ports"],
            "scope_id": target.get("scope_id"),
            "scope_reference": str(project_dir() / SCOPE_REL),
        },
        "methodology": {
            "requests_per_url": 1,
            "redirect_following": False,
            "set_cookie_redacted": True,
            "automatic_finding": False,
            "version_reference": str(version_artifact_path()),
        },
        "responses": [],
        "summary": summarize_checks([]),
        "assessment": {
            "status": "initialized",
            "finding": False,
            "requires_review": False,
            "summary": "Artifact diinisialisasi; belum dilakukan pengambilan respons HTTP/HTTPS.",
        },
        "evidence": {"raw_file": str(evidence_path()), "sha256": None},
        "generated_at": now,
        "updated_at": now,
    }
    save_yaml(artifact_path(), data)

    print("[PASS] HTTP Header Security berhasil diinisialisasi.")
    print(f"PROJECT : {pid}")
    print(f"TARGET  : {target['hostname']} ({target['url']})")
    print(f"PORTS   : {', '.join(map(str, target['ports']))}")
    print(f"FILE    : {artifact_path()}")
    return 0


def command_status() -> int:
    root = project_dir()
    path = artifact_path()
    status = "not-initialized"
    if path.exists():
        data = load_yaml(path)
        if data.get("project_id") != root.name:
            raise ValueError("Artifact project_id tidak sesuai active project.")
        status = data.get("checklist", {}).get("status", "unknown")

    print(f"PROJECT   : {root.name}")
    print(f"CHECKLIST : {CHECKLIST_ID}")
    print(f"STATUS    : {status}")
    print(f"FILE      : {path}")
    if not path.exists():
        print("[INFO] Artifact belum diinisialisasi. Jalankan init terlebih dahulu.")
        print(r"python .\scripts\httpheaders\security.py init")
    return 0


def analyze(timeout: int = DEFAULT_TIMEOUT) -> int:
    scope = load_project_scope()
    target = choose_primary_scope(scope)
    pid = project_dir().name
    version_ref = load_version_reference()

    archived = archive_existing(reason="analyze")
    if archived:
        print(f"[INFO] Assessment lama diarsipkan ke: {archived}")

    urls_to_check: List[Tuple[str, int, str]] = []
    for port in target["ports"]:
        scheme = "http" if port == 80 else "https"
        urls_to_check.append((scheme, port, f"{scheme}://{target['hostname']}/"))

    session = requests.Session()
    session.headers.update(DEFAULT_HEADERS)
    responses: List[Dict[str, Any]] = []
    evidence_entries: List[Dict[str, Any]] = []

    for scheme, port, url in urls_to_check:
        ts = wib_now()
        try:
            resp = session.get(
                url,
                allow_redirects=False,
                timeout=timeout,
                verify=True,
            )
            raw_headers = extract_raw_headers(resp)
            sanitized = sanitize_headers(raw_headers)
            checks = evaluate_response(url, scheme, resp.status_code, raw_headers, version_ref)

            responses.append({
                "url": url,
                "scheme": scheme.upper(),
                "port": port,
                "source": "live-http-get",
                "timestamp": ts,
                "status_code": resp.status_code,
                "reason": resp.reason,
                "error": None,
                "checks": checks,
            })
            evidence_entries.append({
                "url": url,
                "scheme": scheme.upper(),
                "port": port,
                "source": "live-http-get",
                "timestamp": ts,
                "status_code": resp.status_code,
                "reason": resp.reason,
                "headers_sanitized": sanitized,
            })
        except requests.RequestException as exc:
            responses.append({
                "url": url,
                "scheme": scheme.upper(),
                "port": port,
                "source": "live-http-get",
                "timestamp": ts,
                "status_code": None,
                "error": str(exc),
                "checks": [],
            })
            evidence_entries.append({
                "url": url,
                "scheme": scheme.upper(),
                "port": port,
                "source": "live-http-get",
                "timestamp": ts,
                "status_code": None,
                "error": str(exc),
            })

    now = wib_now()
    save_json(evidence_path(), {
        "schema_version": SCHEMA_VERSION,
        "checklist_id": CHECKLIST_ID,
        "project_id": pid,
        "generated_at": now,
        "target": target,
        "responses": evidence_entries,
    })
    ev_sha = sha256_file(evidence_path())

    summary = summarize_checks(responses)
    all_failed = summary["urls"] > 0 and summary["probe_errors"] == summary["urls"]
    requires_review = summary[STATUS_REVIEW] > 0 or summary["probe_errors"] > 0
    lifecycle = "failed" if all_failed else "completed"

    artifact = {
        "schema_version": SCHEMA_VERSION,
        "project_id": pid,
        "tool": {"name": APP_NAME, "script": "security.py", "version": APP_VERSION},
        "checklist": {
            "id": CHECKLIST_ID,
            "name": CHECKLIST_NAME,
            "phase": PHASE_NAME,
            "status": lifecycle,
        },
        "target": {
            "hostname": target["hostname"],
            "url": target["url"],
            "authorized_ports": target["ports"],
            "scope_id": target.get("scope_id"),
            "scope_reference": str(project_dir() / SCOPE_REL),
        },
        "methodology": {
            "requests_per_url": 1,
            "redirect_following": False,
            "set_cookie_redacted": True,
            "automatic_finding": False,
            "version_reference": str(version_artifact_path()),
        },
        "version_reference": version_ref,
        "responses": responses,
        "summary": summary,
        "assessment": {
            "status": "inconclusive" if all_failed else ("headers-review" if requires_review else "headers-ok"),
            "finding": False,
            "requires_review": requires_review,
            "summary": "Observasi 'perlu ditinjau' tidak otomatis menjadi temuan (finding: false).",
        },
        "evidence": {"raw_file": str(evidence_path()), "sha256": ev_sha},
        "generated_at": now,
        "updated_at": now,
    }
    save_yaml(artifact_path(), artifact)

    if all_failed:
        print("[FAIL] Seluruh permintaan HTTP/HTTPS gagal (inconclusive).")
    else:
        print("[PASS] HTTP Header Security berhasil dianalisis.")
    print(f"PROJECT         : {pid}")
    print(f"TARGET          : {target['hostname']} ({target['url']})")
    print(f"URLS CHECKED    : {summary['urls']}")
    print(f"SESUAI          : {summary[STATUS_OK]}")
    print(f"PERLU DITINJAU  : {summary[STATUS_REVIEW]}")
    print(f"TIDAK RELEVAN   : {summary[STATUS_NA]}")
    print(f"BELUM TERAMATI  : {summary[STATUS_UNOBSERVED]}")
    print(f"PROBE ERRORS    : {summary['probe_errors']}")
    print(f"EVIDENCE SHA256 : {ev_sha}")
    print(f"FILE            : {artifact_path()}")
    return 1 if all_failed else 0


def command_list() -> int:
    data = load_yaml(artifact_path())
    print(f"PROJECT: {data.get('project_id')} | TARGET: {data.get('target', {}).get('hostname')}")
    print("=" * 96)
    for resp in data.get("responses", []):
        print(f"\n[{resp.get('scheme')}] {resp.get('url')} -> HTTP {resp.get('status_code')}")
        if resp.get("error"):
            print(f"  ERROR: {resp.get('error')}")
            continue
        for chk in resp.get("checks", []):
            print(f"  - {chk['group']:<24} [{chk['status']:<14}] {chk['reason']}")
    return 0


def command_show() -> int:
    data = load_yaml(artifact_path())
    if data.get("project_id") != project_dir().name:
        raise ValueError("Artifact project_id tidak sesuai active project.")
    safe = {
        k: data[k]
        for k in (
            "schema_version", "project_id", "tool", "checklist", "target",
            "methodology", "summary", "assessment", "evidence", "generated_at",
        )
        if k in data
    }
    print(yaml.dump(safe, Dumper=NoAliasSafeDumper, allow_unicode=True, sort_keys=False))
    return 0


def verify() -> int:
    try:
        data = load_yaml(artifact_path())
    except Exception as exc:
        print(f"[FAIL] Tidak dapat membaca artifact: {exc}")
        return 1

    errors: List[str] = []
    if data.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"schema_version harus {SCHEMA_VERSION}")
    if data.get("project_id") != project_dir().name:
        errors.append("project_id tidak sesuai active project")
    if data.get("checklist", {}).get("id") != CHECKLIST_ID:
        errors.append(f"checklist.id harus {CHECKLIST_ID}")
    if data.get("assessment", {}).get("finding") is not False:
        errors.append("assessment.finding harus False")

    ev_info = data.get("evidence", {})
    ev_file = Path(ev_info.get("raw_file", "")) if ev_info.get("raw_file") else None
    if ev_info.get("sha256") and ev_file and ev_file.exists():
        actual_sha = sha256_file(ev_file)
        if actual_sha != ev_info.get("sha256"):
            errors.append("SHA-256 evidence tidak cocok")

    recalculated = summarize_checks(data.get("responses", []))
    summary = data.get("summary", {})
    for key, val in recalculated.items():
        if summary.get(key) != val:
            errors.append(f"summary.{key}={summary.get(key)} != recalculation={val}")

    if errors:
        print("[FAIL] HTTP Header Security gagal validasi.")
        for err in errors:
            print(f"[FAIL] {err}")
        return 1

    print("[PASS] HTTP Header Security memenuhi validasi.")
    print(f"[PASS] Project : {data.get('project_id')}")
    print(f"[PASS] Target  : {data.get('target', {}).get('hostname')} ({data.get('target', {}).get('url')})")
    print(f"[PASS] Status  : {data.get('checklist', {}).get('status')}")
    print(f"[PASS] Checks  : {summary.get('checks_total', 0)}")
    return 0


def show_version() -> int:
    print(f"security.py v{APP_VERSION}")
    print(f"Schema: {SCHEMA_VERSION}")
    print(f"Checklist: {CHECKLIST_ID} {CHECKLIST_NAME}")
    print("Output: 05-security-headers/security.yaml")
    print("Evidence: 05-security-headers/evidence/security-headers.json")
    print("Set-Cookie redaction: enabled")
    print("Automatic finding: disabled")
    return 0


def build_parser() -> argparse.ArgumentParser:
    epilog = (
        "commands:\n"
        "  version    Menampilkan versi script, schema, dan informasi checklist.\n"
        "  init       Inisialisasi skeleton security.yaml sesuai active project.\n"
        "  status     Menampilkan status lifecycle assessment saat ini.\n"
        "  analyze    Mengambil respons HTTP/HTTPS (1 request/URL) dan mengevaluasi 13 kelompok pemeriksaan.\n"
        "  list       Menampilkan hasil per kelompok pemeriksaan beserta alasannya.\n"
        "  show       Menampilkan ringkasan artifact secara aman.\n"
        "  verify     Memvalidasi konsistensi artifact, summary, dan SHA-256 evidence.\n"
    )
    parser = argparse.ArgumentParser(
        description=f"{APP_NAME} - {CHECKLIST_ID} {CHECKLIST_NAME}",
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
            return command_list()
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
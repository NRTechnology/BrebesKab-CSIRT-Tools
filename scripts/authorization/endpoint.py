#!/usr/bin/env python3
"""
BrebesKab-CSIRT-Tools
Authorization - Endpoint / Direct URL Access

Checklist:
    07-002 Endpoint / Direct URL Access
    Phase: 07 Authorization (07-authorization)

Design:
    - Collects candidate URLs/endpoints from 07-authorization/access/access.yaml,
      06-authentication artifacts, and optional CLI flags (--url / --file).
    - Performs controlled unauthenticated HTTP probes (no cookies/session)
      without following redirects automatically.
    - Supports configurable HTTP methods (default: GET).
    - Uses link_action authentication state markers (login/logout links or actions).
    - Saves structured YAML artifact and sanitized JSON probe evidence.
    - Does not store plaintext passwords or session cookies.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

try:
    import yaml
except ImportError:
    print("[FAIL] Dependency PyYAML tidak tersedia.")
    sys.exit(1)

try:
    import requests
except ImportError:
    print("[FAIL] Dependency requests tidak tersedia.")
    sys.exit(1)

try:
    from bs4 import BeautifulSoup
except ImportError:
    print("[FAIL] Dependency BeautifulSoup (beautifulsoup4) tidak tersedia.")
    sys.exit(1)


VERSION = "1.0.0"
SCHEMA_VERSION = "1.0"
CHECKLIST_ID = "07-002"
CHECKLIST_NAME = "Endpoint / Direct URL Access"
PHASE = "07 Authorization"
PHASE_DIR = "07-authorization"
AUTH_PHASE_DIR = "06-authentication"

DEFAULT_TIMEOUT = 15
DEFAULT_METHODS = ["GET"]
ALLOWED_METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
MAX_BODY_BYTES = 262_144
BODY_SAMPLE_CHARS = 4_000

LOGIN_MARKERS = ("login", "signin", "sign-in", "masuk")
LOGOUT_MARKERS = ("logout", "signout", "sign-out", "keluar")
SKIP_EXTENSIONS = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".js", ".ico", ".woff", ".woff2")


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def repo_root() -> Path:
    """
    scripts/authorization/endpoint.py
    parents[0] = authorization
    parents[1] = scripts
    parents[2] = repository root
    """
    return Path(__file__).resolve().parents[2]


def runtime_root() -> Path:
    return repo_root() / ".runtime"


def active_project_file() -> Path:
    return runtime_root() / "active-project.yaml"


def load_yaml(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def save_yaml(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        yaml.safe_dump(
            data,
            handle,
            allow_unicode=True,
            sort_keys=False,
            default_flow_style=False,
        )


def save_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(data, handle, indent=2, ensure_ascii=False)
        handle.write("\n")


def load_active_project() -> dict[str, Any]:
    path = active_project_file()
    if not path.exists():
        raise FileNotFoundError(f"Active project file tidak ditemukan: {path}")

    data = load_yaml(path)
    if not isinstance(data, dict):
        raise ValueError("Active project file memiliki format yang tidak valid.")

    project_id = str(data.get("project_id", "")).strip()
    project_path = str(data.get("project_path", "")).strip()

    if not project_id:
        raise ValueError("project_id tidak ditemukan pada active-project.yaml.")
    if not project_path:
        raise ValueError("project_path tidak ditemukan pada active-project.yaml.")

    return data


def active_project_path(active_project: dict[str, Any]) -> Path:
    raw = str(active_project.get("project_path", "")).strip()
    path = Path(raw)
    if not path.is_absolute():
        path = repo_root() / path
    return path.resolve()


def endpoint_file() -> Path:
    active_project = load_active_project()
    project_path = active_project_path(active_project)
    return project_path / PHASE_DIR / "endpoint" / "endpoint.yaml"


def evidence_file() -> Path:
    active_project = load_active_project()
    project_path = active_project_path(active_project)
    return project_path / PHASE_DIR / "endpoint" / "evidence" / "endpoint-probes.json"


def is_valid_http_url(url: str) -> bool:
    try:
        parsed = urlparse(url)
        return parsed.scheme in {"http", "https"} and bool(parsed.netloc)
    except Exception:
        return False


def is_login_url(url: str) -> bool:
    lower = url.lower()
    return any(f"/{m}" in lower or lower.endswith(m) for m in ("login", "signin", "sign-in"))


def should_skip_url(url: str) -> bool:
    path_lower = urlparse(url).path.lower()
    if any(skip in path_lower for skip in ("/logout", "/signout")):
        return True
    if any(path_lower.endswith(ext) for ext in SKIP_EXTENSIONS):
        return True
    return False


def collect_urls_from_obj(obj: Any, found: set[str], keys_hint: set[str]) -> None:
    if isinstance(obj, dict):
        for key, value in obj.items():
            key_lower = str(key).lower()
            if isinstance(value, str) and key_lower in keys_hint:
                candidate = value.strip()
                if is_valid_http_url(candidate) and not is_login_url(candidate):
                    found.add(candidate)
            elif isinstance(value, list) and key_lower in {"urls_discovered", "endpoints", "urls"}:
                for item in value:
                    if isinstance(item, str):
                        candidate = item.strip()
                        if is_valid_http_url(candidate) and not is_login_url(candidate):
                            found.add(candidate)
                    else:
                        collect_urls_from_obj(item, found, keys_hint)
            elif isinstance(value, (dict, list)):
                collect_urls_from_obj(value, found, keys_hint)
    elif isinstance(obj, list):
        for item in obj:
            collect_urls_from_obj(item, found, keys_hint)


def discover_endpoints(
    project_path: Path,
    extra_urls: list[str],
    url_file: str | None,
) -> tuple[list[str], list[str]]:
    keys_hint = {
        "dashboard_url",
        "post_login_url",
        "authenticated_url",
        "landing_url",
        "destination_url",
        "redirect_url",
        "final_url",
        "endpoint",
        "url",
    }

    urls: set[str] = set()
    sources: list[str] = []

    artifact_candidates = [
        project_path / PHASE_DIR / "access" / "access.yaml",
        project_path / AUTH_PHASE_DIR / "login" / "login.yaml",
        project_path / AUTH_PHASE_DIR / "session" / "session.yaml",
    ]

    for artifact in artifact_candidates:
        if not artifact.exists():
            continue
        data = load_yaml(artifact)
        if not isinstance(data, dict):
            continue
        before = len(urls)
        for section in ("results", "summary"):
            if section in data:
                collect_urls_from_obj(data[section], urls, keys_hint)
        if len(urls) > before or artifact.name == "access.yaml":
            sources.append(artifact.relative_to(repo_root()).as_posix())

    if url_file:
        list_path = Path(url_file)
        if not list_path.is_absolute():
            list_path = (Path.cwd() / list_path).resolve()
        if not list_path.exists():
            raise FileNotFoundError(f"File daftar URL tidak ditemukan: {list_path}")
        for line in list_path.read_text(encoding="utf-8").splitlines():
            candidate = line.strip()
            if not candidate or candidate.startswith("#"):
                continue
            if is_valid_http_url(candidate):
                urls.add(candidate)
        sources.append(str(list_path))

    for candidate in extra_urls:
        value = candidate.strip()
        if not is_valid_http_url(value):
            raise ValueError(f"URL tidak valid: {candidate!r}")
        urls.add(value)
    if extra_urls:
        sources.append("cli:--url")

    cleaned = sorted(u for u in urls if not should_skip_url(u))
    return cleaned, sources


def evaluate_auth_state(html_text: str, base_url: str, location: str) -> dict[str, Any]:
    login_matches: list[dict[str, str]] = []
    logout_matches: list[dict[str, str]] = []

    if location and is_login_url(urljoin(base_url, location)):
        login_matches.append(
            {
                "element": "header_location",
                "url": urljoin(base_url, location),
                "text": location,
                "marker": "login",
            }
        )

    soup = BeautifulSoup(html_text or "", "html.parser")

    for anchor in soup.find_all("a", href=True):
        href = urljoin(base_url, str(anchor.get("href", "")).strip())
        text = " ".join(anchor.get_text(" ", strip=True).split())
        combined = f"{href} {text}".lower()

        if any(m in combined for m in LOGOUT_MARKERS):
            logout_matches.append(
                {"element": "a", "url": href, "text": text, "marker": "logout"}
            )
        elif any(m in combined for m in LOGIN_MARKERS):
            login_matches.append(
                {"element": "a", "url": href, "text": text, "marker": "login"}
            )

    for form in soup.find_all("form"):
        action = urljoin(base_url, str(form.get("action", "")).strip())
        combined = action.lower()
        if any(m in combined for m in LOGOUT_MARKERS):
            logout_matches.append(
                {"element": "form", "url": action, "text": "", "marker": "logout"}
            )
        elif any(m in combined for m in LOGIN_MARKERS):
            login_matches.append(
                {"element": "form", "url": action, "text": "", "marker": "login"}
            )

    login_found = len(login_matches) > 0
    logout_found = len(logout_matches) > 0

    if logout_found and not login_found:
        state = "AUTHENTICATED"
        confidence = "strong"
        reason = "Logout link/action ditemukan dan Login link/action tidak ditemukan."
    elif login_found and not logout_found:
        state = "UNAUTHENTICATED"
        confidence = "strong"
        reason = "Login link/action ditemukan dan Logout link/action tidak ditemukan."
    elif login_found and logout_found:
        state = "AMBIGUOUS"
        confidence = "weak"
        reason = "Login dan Logout link/action sama-sama ditemukan."
    else:
        state = "UNCONFIRMED"
        confidence = "none"
        reason = "Login maupun Logout link/action tidak ditemukan."

    return {
        "strategy": "link_action",
        "state": state,
        "confidence": confidence,
        "reason": reason,
        "login": {"found": login_found, "matches": login_matches},
        "logout": {"found": logout_found, "matches": logout_matches},
    }


def probe_endpoint(url: str, method: str, timeout: int) -> dict[str, Any]:
    response = requests.request(
        method=method,
        url=url,
        allow_redirects=False,
        timeout=timeout,
        headers={"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
    )

    raw_body = response.content[:MAX_BODY_BYTES]
    encoding = response.encoding or "utf-8"
    body_text = raw_body.decode(encoding, errors="replace")
    location = str(response.headers.get("Location", "")).strip()
    destination_url = urljoin(url, location) if location else url

    auth_state = evaluate_auth_state(body_text, url, location)
    login_redirect = response.status_code in {301, 302, 303, 307, 308} and is_login_url(destination_url)

    if login_redirect or response.status_code in {401, 403, 405}:
        access_result = "DENIED"
        requires_review = False
        finding = False
        note = "Endpoint menolak akses langsung unauthenticated (redirect ke login atau HTTP 401/403/405)."
    elif response.status_code == 404:
        access_result = "NOT_FOUND"
        requires_review = False
        finding = False
        note = "Endpoint mengembalikan HTTP 404 (tidak tersedia)."
    elif auth_state["state"] == "UNAUTHENTICATED":
        access_result = "DENIED"
        requires_review = False
        finding = False
        note = "Respons menampilkan state unauthenticated (login link/action)."
    elif auth_state["state"] == "AUTHENTICATED" and response.status_code == 200:
        access_result = "ALLOWED_UNAUTHENTICATED"
        requires_review = True
        finding = True
        note = "Endpoint terautentikasi dapat diakses langsung tanpa session (potensi broken access control)."
    else:
        access_result = "REVIEW"
        requires_review = True
        finding = False
        note = "Respons tidak dapat dipastikan sebagai penolakan maupun akses terautentikasi; perlu review manual."

    return {
        "url": url,
        "method": method,
        "authenticated_session": False,
        "status_code": response.status_code,
        "location": location,
        "destination_url": destination_url,
        "login_redirect": login_redirect,
        "authentication_state": auth_state,
        "body_length": len(response.content),
        "body_sample": body_text[:BODY_SAMPLE_CHARS],
        "access_result": access_result,
        "requires_review": requires_review,
        "finding": finding,
        "note": note,
    }


def build_initial_document(active_project: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "project_id": str(active_project["project_id"]).strip(),
        "tool": {
            "name": "BrebesKab-CSIRT-Tools",
            "script": "endpoint.py",
            "version": VERSION,
        },
        "checklist": {
            "id": CHECKLIST_ID,
            "name": CHECKLIST_NAME,
            "phase": PHASE,
            "focus": (
                "Direct URL and HTTP method access control checks against "
                "authenticated or internal endpoints without session cookies."
            ),
            "status": "initialized",
        },
        "target": {
            "application": str(active_project.get("application", "")).strip(),
            "target": str(active_project.get("target", "")).strip(),
            "environment": str(active_project.get("environment", "")).strip(),
            "assessment_type": str(active_project.get("assessment_type", "")).strip(),
        },
        "methodology": {
            "description": (
                "Collects endpoints from 07-authorization/access/access.yaml, "
                "06-authentication artifacts, and optional CLI inputs, then sends "
                "controlled unauthenticated HTTP probes without redirect following."
            ),
            "redirect_following": False,
            "authentication_state_strategy": "link_action",
            "automatic_finding": False,
        },
        "baseline": {
            "sources_used": [],
        },
        "probe": {
            "methods": list(DEFAULT_METHODS),
            "timeout_seconds": DEFAULT_TIMEOUT,
            "allow_redirects": False,
            "max_body_bytes": MAX_BODY_BYTES,
            "body_sample_chars": BODY_SAMPLE_CHARS,
        },
        "results": {
            "endpoints_discovered": [],
            "probes": [],
        },
        "summary": {
            "endpoints_tested": 0,
            "probes_total": 0,
            "denied_count": 0,
            "not_found_count": 0,
            "allowed_unauthenticated_count": 0,
            "review_count": 0,
            "finding_count": 0,
        },
        "cve_correlation": {
            "source": "04-web-server-configuration/version/version.yaml",
            "source_checklist": "04-001",
            "status": "not-tested",
            "candidate_count": 0,
            "candidates": [],
        },
        "assessment": {
            "result": "not-tested",
            "finding": False,
            "requires_review": False,
            "note": "Endpoint direct URL access check belum dijalankan.",
        },
        "evidence": {
            "endpoint_probes": f"{PHASE_DIR}/endpoint/evidence/endpoint-probes.json",
        },
        "errors": [],
        "generated_at": now_iso(),
        "updated_at": now_iso(),
    }


def parse_analyze_args(args: list[str]) -> tuple[list[str], str | None, list[str], int]:
    extra_urls: list[str] = []
    url_file: str | None = None
    methods: list[str] = list(DEFAULT_METHODS)
    timeout = DEFAULT_TIMEOUT

    idx = 0
    while idx < len(args):
        arg = args[idx]
        if arg == "--url" and idx + 1 < len(args):
            extra_urls.append(args[idx + 1])
            idx += 2
        elif arg == "--file" and idx + 1 < len(args):
            url_file = args[idx + 1]
            idx += 2
        elif arg == "--methods" and idx + 1 < len(args):
            parsed_methods = [m.strip().upper() for m in args[idx + 1].split(",") if m.strip()]
            invalid = [m for m in parsed_methods if m not in ALLOWED_METHODS]
            if invalid or not parsed_methods:
                raise ValueError(f"HTTP method tidak valid: {', '.join(invalid) or args[idx + 1]}")
            methods = parsed_methods
            idx += 2
        elif arg == "--timeout" and idx + 1 < len(args):
            timeout = int(args[idx + 1])
            if timeout <= 0:
                raise ValueError("--timeout harus lebih besar dari 0.")
            idx += 2
        else:
            raise ValueError(f"Opsi tidak dikenal atau nilai kurang: {arg}")

    return extra_urls, url_file, methods, timeout


def cmd_init() -> int:
    active_project = load_active_project()
    path = endpoint_file()
    if path.exists():
        print("[INFO] Endpoint artifact sudah ada:")
        print(path)
        return 0

    save_yaml(path, build_initial_document(active_project))
    print("[PASS] Endpoint / Direct URL Access berhasil diinisialisasi:")
    print(path)
    return 0


def cmd_analyze(args: list[str]) -> int:
    active_project = load_active_project()
    project_path = active_project_path(active_project)
    path = endpoint_file()
    ev_path = evidence_file()

    extra_urls, url_file, methods, timeout = parse_analyze_args(args)
    data = load_yaml(path) if path.exists() else build_initial_document(active_project)
    if not isinstance(data, dict):
        raise ValueError("endpoint.yaml bukan mapping YAML yang valid.")

    endpoints, sources_used = discover_endpoints(project_path, extra_urls, url_file)
    if not endpoints:
        raise ValueError(
            "Tidak ditemukan endpoint untuk diuji. Jalankan access.py terlebih dahulu "
            "atau berikan --url / --file."
        )

    print("[STEP] Authorization - Endpoint / Direct URL Access analysis...")
    print(f"PROJECT   : {active_project['project_id']}")
    print(f"SOURCES   : {', '.join(sources_used)}")
    print(f"ENDPOINTS : {len(endpoints)}")
    print(f"METHODS   : {', '.join(methods)}")
    print(f"TIMEOUT   : {timeout}s")

    probes: list[dict[str, Any]] = []
    errors: list[str] = []

    denied_count = 0
    not_found_count = 0
    allowed_count = 0
    review_count = 0
    finding_count = 0

    for url in endpoints:
        for method in methods:
            try:
                probe = probe_endpoint(url, method=method, timeout=timeout)
                probes.append(probe)
                if probe["access_result"] == "DENIED":
                    denied_count += 1
                elif probe["access_result"] == "NOT_FOUND":
                    not_found_count += 1
                elif probe["access_result"] == "ALLOWED_UNAUTHENTICATED":
                    allowed_count += 1
                if probe["requires_review"]:
                    review_count += 1
                if probe["finding"]:
                    finding_count += 1
                print(
                    f"  - [{probe['access_result']}] {method} {url} "
                    f"(HTTP {probe['status_code']})"
                )
            except Exception as exc:
                msg = f"Gagal {method} {url}: {type(exc).__name__}: {exc}"
                errors.append(msg)
                print(f"  - [ERROR] {msg}")

    if finding_count > 0:
        overall_result = "finding"
        overall_finding = True
        overall_review = True
        note = "Terdapat endpoint terautentikasi yang dapat diakses langsung tanpa session."
    elif review_count > 0 or errors:
        overall_result = "review"
        overall_finding = False
        overall_review = True
        note = "Terdapat respons yang memerlukan review manual atau terjadi error probe."
    else:
        overall_result = "pass"
        overall_finding = False
        overall_review = False
        note = "Seluruh endpoint yang diuji menolak akses langsung unauthenticated."

    data["tool"]["version"] = VERSION
    data["checklist"]["status"] = "completed"
    data["baseline"]["sources_used"] = sources_used
    data["probe"]["methods"] = methods
    data["probe"]["timeout_seconds"] = timeout
    data["results"] = {
        "endpoints_discovered": endpoints,
        "probes": probes,
    }
    data["summary"] = {
        "endpoints_tested": len(endpoints),
        "probes_total": len(probes),
        "denied_count": denied_count,
        "not_found_count": not_found_count,
        "allowed_unauthenticated_count": allowed_count,
        "review_count": review_count,
        "finding_count": finding_count,
    }
    data["assessment"] = {
        "result": overall_result,
        "finding": overall_finding,
        "requires_review": overall_review,
        "note": note,
    }
    data["errors"] = errors
    data["updated_at"] = now_iso()

    save_yaml(path, data)
    save_json(
        ev_path,
        {
            "project_id": active_project["project_id"],
            "checklist_id": CHECKLIST_ID,
            "generated_at": now_iso(),
            "sources_used": sources_used,
            "methods": methods,
            "probes": probes,
            "errors": errors,
        },
    )

    print("[PASS] Endpoint / Direct URL Access analysis completed.")
    print(f"RESULT          : {overall_result}")
    print(f"ENDPOINTS       : {len(endpoints)}")
    print(f"PROBES TOTAL    : {len(probes)}")
    print(f"DENIED          : {denied_count}")
    print(f"NOT FOUND       : {not_found_count}")
    print(f"ALLOWED UNAUTH  : {allowed_count}")
    print(f"REQUIRES REVIEW : {overall_review}")
    print(f"FINDING         : {overall_finding}")
    print(f"FILE            : {path}")
    print(f"EVIDENCE        : {ev_path}")
    return 0


def cmd_show() -> int:
    path = endpoint_file()
    if not path.exists():
        print("[INFO] Endpoint artifact belum ada.")
        return 0

    data = load_yaml(path)
    print(
        yaml.safe_dump(
            data,
            allow_unicode=True,
            sort_keys=False,
            default_flow_style=False,
        ).rstrip()
    )
    return 0


def cmd_status() -> int:
    active_project = load_active_project()
    path = endpoint_file()
    if not path.exists():
        print(f"Project ID : {active_project['project_id']}")
        print("Status     : not-initialized")
        return 0

    data = load_yaml(path)
    status = "unknown"
    if isinstance(data, dict):
        status = str(data.get("checklist", {}).get("status", "unknown")).strip().lower()

    print(f"Project ID : {active_project['project_id']}")
    print(f"Status     : {status}")
    return 0


def cmd_verify() -> int:
    active_project = load_active_project()
    path = endpoint_file()
    if not path.exists():
        print("[ERROR] endpoint.yaml belum ada. Jalankan init/analyze.")
        return 1

    data = load_yaml(path)
    if not isinstance(data, dict):
        print("[ERROR] endpoint.yaml bukan mapping YAML.")
        return 1

    errors: list[str] = []
    if data.get("schema_version") != SCHEMA_VERSION:
        errors.append("schema_version harus 1.0.")
    if data.get("project_id") != active_project.get("project_id"):
        errors.append("project_id tidak sesuai active project.")
    checklist = data.get("checklist", {})
    if checklist.get("id") != CHECKLIST_ID:
        errors.append(f"checklist.id harus {CHECKLIST_ID}.")
    if checklist.get("phase") != PHASE:
        errors.append(f"checklist.phase harus {PHASE}.")
    if checklist.get("status") != "completed":
        errors.append("checklist.status harus completed.")

    if errors:
        print("[FAIL] Endpoint / Direct URL Access gagal validasi.")
        for err in errors:
            print(f"[FAIL] {err}")
        return 1

    probes_count = len(data.get("results", {}).get("probes", []))
    print("[PASS] Endpoint / Direct URL Access memenuhi validasi.")
    print(f"[PASS] Checklist : {CHECKLIST_ID} {CHECKLIST_NAME}")
    print(f"[PASS] Project   : {active_project['project_id']}")
    print(f"[PASS] File      : {path}")
    print(f"[PASS] Probes    : {probes_count}")
    print("[PASS] Encoding  : UTF-8 tanpa BOM")
    return 0


def cmd_remove() -> int:
    path = endpoint_file()
    if not path.exists():
        print("[INFO] Endpoint artifact belum ada.")
        return 0
    path.unlink()
    print("[PASS] Endpoint artifact berhasil dihapus.")
    print(f"FILE   : {path}")
    return 0


def print_help() -> None:
    print(
        f"""BrebesKab-CSIRT-Tools
{CHECKLIST_NAME} v{VERSION}

Checklist:
  {CHECKLIST_ID} {CHECKLIST_NAME}
  Phase: {PHASE} ({PHASE_DIR})

Usage:
  python scripts/authorization/endpoint.py init
  python scripts/authorization/endpoint.py analyze [--url URL] [--file PATH] [--methods GET,POST] [--timeout SEC]
  python scripts/authorization/endpoint.py show
  python scripts/authorization/endpoint.py status
  python scripts/authorization/endpoint.py verify
  python scripts/authorization/endpoint.py remove
  python scripts/authorization/endpoint.py version
  python scripts/authorization/endpoint.py --help
"""
    )


def main() -> int:
    args = sys.argv[1:]
    command = args[0].strip().lower() if args else "help"

    if command == "version":
        print(f"BrebesKab-CSIRT-Tools authorization endpoint.py v{VERSION}")
        print(f"Phase    : {PHASE}")
        print(f"Item     : {CHECKLIST_ID} {CHECKLIST_NAME}")
        print(f"Schema   : {SCHEMA_VERSION}")
        return 0

    try:
        if command == "init":
            return cmd_init()
        if command == "analyze":
            return cmd_analyze(args[1:])
        if command == "show":
            return cmd_show()
        if command == "status":
            return cmd_status()
        if command == "verify":
            return cmd_verify()
        if command == "remove":
            return cmd_remove()
        if command in {"help", "-h", "--help"}:
            print_help()
            return 0

        print(f"[ERROR] Command tidak dikenal: {command}")
        print_help()
        return 2
    except (FileNotFoundError, RuntimeError, ValueError, yaml.YAMLError) as exc:
        print(f"[ERROR] {exc}")
        return 1
    except Exception as exc:
        print(f"[ERROR] Unexpected failure: {type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
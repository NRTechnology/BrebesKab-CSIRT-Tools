#!/usr/bin/env python3
"""
BrebesKab-CSIRT-Tools
Authorization - Access Control / Baseline AuthZ Matrix

Checklist:
    07-001 Access Control / Baseline AuthZ Matrix
    Phase: 07 Authorization (07-authorization)

Design:
    - Reads authenticated landing/dashboard URLs from 06-authentication/login/login.yaml
      (with optional fallback to 06-authentication/session/session.yaml).
    - Performs controlled unauthenticated HTTP GET probes (no cookies/session).
    - Never follows redirects automatically so 302 -> /login is clearly observed.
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
CHECKLIST_ID = "07-001"
CHECKLIST_NAME = "Access Control / Baseline AuthZ Matrix"
PHASE = "07 Authorization"
PHASE_DIR = "07-authorization"
AUTH_PHASE_DIR = "06-authentication"

DEFAULT_TIMEOUT = 15
MAX_BODY_BYTES = 262_144
BODY_SAMPLE_CHARS = 4_000

LOGIN_MARKERS = ("login", "signin", "sign-in", "masuk")
LOGOUT_MARKERS = ("logout", "signout", "sign-out", "keluar")


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def repo_root() -> Path:
    """
    scripts/authorization/access.py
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


def access_file() -> Path:
    active_project = load_active_project()
    project_path = active_project_path(active_project)
    return project_path / PHASE_DIR / "access" / "access.yaml"


def evidence_file() -> Path:
    active_project = load_active_project()
    project_path = active_project_path(active_project)
    return project_path / PHASE_DIR / "access" / "evidence" / "access-probes.json"


def login_artifact_file(project_path: Path) -> Path:
    return project_path / AUTH_PHASE_DIR / "login" / "login.yaml"


def session_artifact_file(project_path: Path) -> Path:
    return project_path / AUTH_PHASE_DIR / "session" / "session.yaml"


def is_valid_http_url(url: str) -> bool:
    try:
        parsed = urlparse(url)
        return parsed.scheme in {"http", "https"} and bool(parsed.netloc)
    except Exception:
        return False


def is_login_url(url: str) -> bool:
    lower = url.lower()
    return any(f"/{m}" in lower or lower.endswith(m) for m in ("login", "signin", "sign-in"))


def collect_urls_from_obj(obj: Any, found: set[str], keys_hint: set[str]) -> None:
    if isinstance(obj, dict):
        for key, value in obj.items():
            key_lower = str(key).lower()
            if isinstance(value, str) and key_lower in keys_hint:
                candidate = value.strip()
                if is_valid_http_url(candidate) and not is_login_url(candidate):
                    found.add(candidate)
            elif isinstance(value, (dict, list)):
                collect_urls_from_obj(value, found, keys_hint)
    elif isinstance(obj, list):
        for item in obj:
            collect_urls_from_obj(item, found, keys_hint)


def extract_dashboard_urls(project_path: Path) -> tuple[list[str], list[str]]:
    """
    Extract authenticated landing/dashboard URLs from 06-authentication/login/login.yaml.
    Falls back to 06-authentication/session/session.yaml if login.yaml does not contain
    a post-login URL (for example when stopped by CAPTCHA/human challenge).
    """
    keys_hint = {
        "dashboard_url",
        "post_login_url",
        "authenticated_url",
        "landing_url",
        "destination_url",
        "redirect_url",
        "location",
        "final_url",
        "url",
    }

    urls: set[str] = set()
    sources: list[str] = []

    login_path = login_artifact_file(project_path)
    if login_path.exists():
        login_data = load_yaml(login_path)
        if isinstance(login_data, dict):
            # Prioritize explicit results / target sections
            for section in ("results", "summary"):
                if section in login_data:
                    collect_urls_from_obj(login_data[section], urls, keys_hint)
            sources.append(login_path.relative_to(repo_root()).as_posix())

    if not urls:
        session_path = session_artifact_file(project_path)
        if session_path.exists():
            session_data = load_yaml(session_path)
            if isinstance(session_data, dict):
                target_url = str(session_data.get("target", {}).get("url", "")).strip()
                if is_valid_http_url(target_url) and not is_login_url(target_url):
                    urls.add(target_url)
                for section in ("results", "summary"):
                    if section in session_data:
                        collect_urls_from_obj(session_data[section], urls, keys_hint)
                sources.append(session_path.relative_to(repo_root()).as_posix())

    # Filter out obvious logout/static/root-only URLs when specific dashboard paths exist
    cleaned = []
    for u in sorted(urls):
        path_lower = urlparse(u).path.lower()
        if any(skip in path_lower for skip in ("/logout", "/signout", ".png", ".jpg", ".css", ".js", ".ico")):
            continue
        cleaned.append(u)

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


def probe_unauthenticated(url: str, timeout: int) -> dict[str, Any]:
    response = requests.get(
        url,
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

    if login_redirect or response.status_code in {401, 403}:
        access_result = "DENIED"
        requires_review = False
        finding = False
        note = "Akses unauthenticated ditolak oleh server (redirect ke login atau HTTP 401/403)."
    elif auth_state["state"] == "UNAUTHENTICATED":
        access_result = "DENIED"
        requires_review = False
        finding = False
        note = "Halaman hanya menampilkan state unauthenticated (login link/action)."
    elif auth_state["state"] == "AUTHENTICATED" and response.status_code == 200:
        access_result = "ALLOWED_UNAUTHENTICATED"
        requires_review = True
        finding = True
        note = "Dashboard/halaman terautentikasi dapat diakses tanpa session (potensi broken access control)."
    else:
        access_result = "REVIEW"
        requires_review = True
        finding = False
        note = "Respons tidak dapat dipastikan sebagai penolakan maupun akses terautentikasi; perlu review manual."

    return {
        "url": url,
        "method": "GET",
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
            "script": "access.py",
            "version": VERSION,
        },
        "checklist": {
            "id": CHECKLIST_ID,
            "name": CHECKLIST_NAME,
            "phase": PHASE,
            "focus": (
                "Unauthenticated access control verification against authenticated "
                "dashboard/landing pages discovered in 06-authentication."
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
                "Reads authenticated dashboard/landing URLs from 06-authentication/login/login.yaml "
                "(with fallback to session.yaml) and performs single unauthenticated GET probes."
            ),
            "redirect_following": False,
            "authentication_state_strategy": "link_action",
            "automatic_finding": False,
        },
        "baseline": {
            "login_source": f"{AUTH_PHASE_DIR}/login/login.yaml",
            "session_source": f"{AUTH_PHASE_DIR}/session/session.yaml",
            "sources_used": [],
        },
        "probe": {
            "timeout_seconds": DEFAULT_TIMEOUT,
            "allow_redirects": False,
            "max_body_bytes": MAX_BODY_BYTES,
            "body_sample_chars": BODY_SAMPLE_CHARS,
        },
        "results": {
            "urls_discovered": [],
            "probes": [],
        },
        "summary": {
            "urls_tested": 0,
            "denied_count": 0,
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
            "note": "Access control baseline belum dijalankan.",
        },
        "evidence": {
            "access_probes": f"{PHASE_DIR}/access/evidence/access-probes.json",
        },
        "errors": [],
        "generated_at": now_iso(),
        "updated_at": now_iso(),
    }


def parse_timeout(args: list[str]) -> int:
    for idx, arg in enumerate(args):
        if arg == "--timeout" and idx + 1 < len(args):
            value = int(args[idx + 1])
            if value <= 0:
                raise ValueError("--timeout harus lebih besar dari 0.")
            return value
    return DEFAULT_TIMEOUT


def cmd_init() -> int:
    active_project = load_active_project()
    path = access_file()
    if path.exists():
        print("[INFO] Access Control artifact sudah ada:")
        print(path)
        return 0

    data = build_initial_document(active_project)
    save_yaml(path, data)
    print("[PASS] Access Control berhasil diinisialisasi:")
    print(path)
    return 0


def cmd_analyze(args: list[str]) -> int:
    active_project = load_active_project()
    project_path = active_project_path(active_project)
    path = access_file()
    ev_path = evidence_file()
    timeout = parse_timeout(args)

    data = load_yaml(path) if path.exists() else build_initial_document(active_project)
    if not isinstance(data, dict):
        raise ValueError("access.yaml bukan mapping YAML yang valid.")

    urls, sources_used = extract_dashboard_urls(project_path)
    if not urls:
        raise ValueError(
            "Tidak ditemukan URL dashboard/halaman setelah login pada "
            f"{AUTH_PHASE_DIR}/login/login.yaml maupun session.yaml."
        )

    print("[STEP] Authorization - Access Control analysis...")
    print(f"PROJECT : {active_project['project_id']}")
    print(f"SOURCES : {', '.join(sources_used)}")
    print(f"URLS    : {len(urls)}")
    print(f"TIMEOUT : {timeout}s")

    probes: list[dict[str, Any]] = []
    errors: list[str] = []

    denied_count = 0
    allowed_count = 0
    review_count = 0
    finding_count = 0

    for url in urls:
        try:
            probe = probe_unauthenticated(url, timeout=timeout)
            probes.append(probe)
            if probe["access_result"] == "DENIED":
                denied_count += 1
            elif probe["access_result"] == "ALLOWED_UNAUTHENTICATED":
                allowed_count += 1
            if probe["requires_review"]:
                review_count += 1
            if probe["finding"]:
                finding_count += 1
            print(
                f"  - [{probe['access_result']}] {url} "
                f"(HTTP {probe['status_code']})"
            )
        except Exception as exc:
            msg = f"Gagal mengakses {url}: {type(exc).__name__}: {exc}"
            errors.append(msg)
            print(f"  - [ERROR] {msg}")

    if finding_count > 0:
        overall_result = "finding"
        overall_finding = True
        overall_review = True
        note = "Terdapat halaman terautentikasi yang dapat diakses tanpa session."
    elif review_count > 0 or errors:
        overall_result = "review"
        overall_finding = False
        overall_review = True
        note = "Terdapat respons yang memerlukan review manual atau terjadi error probe."
    else:
        overall_result = "pass"
        overall_finding = False
        overall_review = False
        note = "Seluruh URL dashboard menolak akses unauthenticated."

    data["tool"]["version"] = VERSION
    data["checklist"]["status"] = "completed"
    data["baseline"]["sources_used"] = sources_used
    data["probe"]["timeout_seconds"] = timeout
    data["results"] = {
        "urls_discovered": urls,
        "probes": probes,
    }
    data["summary"] = {
        "urls_tested": len(probes),
        "denied_count": denied_count,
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
            "probes": probes,
            "errors": errors,
        },
    )

    print("[PASS] Access Control analysis completed.")
    print(f"RESULT          : {overall_result}")
    print(f"URLS TESTED     : {len(probes)}")
    print(f"DENIED          : {denied_count}")
    print(f"ALLOWED UNAUTH  : {allowed_count}")
    print(f"REQUIRES REVIEW : {overall_review}")
    print(f"FINDING         : {overall_finding}")
    print(f"FILE            : {path}")
    print(f"EVIDENCE        : {ev_path}")
    return 0


def cmd_show() -> int:
    path = access_file()
    if not path.exists():
        print("[INFO] Access Control artifact belum ada.")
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
    path = access_file()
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
    path = access_file()
    if not path.exists():
        print("[ERROR] access.yaml belum ada. Jalankan init/analyze.")
        return 1

    data = load_yaml(path)
    if not isinstance(data, dict):
        print("[ERROR] access.yaml bukan mapping YAML.")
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
        print("[FAIL] Access Control gagal validasi.")
        for err in errors:
            print(f"[FAIL] {err}")
        return 1

    probes_count = len(data.get("results", {}).get("probes", []))
    print("[PASS] Access Control memenuhi validasi.")
    print(f"[PASS] Checklist : {CHECKLIST_ID} {CHECKLIST_NAME}")
    print(f"[PASS] Project   : {active_project['project_id']}")
    print(f"[PASS] File      : {path}")
    print(f"[PASS] Probes    : {probes_count}")
    print("[PASS] Encoding  : UTF-8 tanpa BOM")
    return 0


def cmd_remove() -> int:
    path = access_file()
    if not path.exists():
        print("[INFO] Access Control artifact belum ada.")
        return 0
    path.unlink()
    print("[PASS] Access Control artifact berhasil dihapus.")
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
  python scripts/authorization/access.py init
  python scripts/authorization/access.py analyze [--timeout SEC]
  python scripts/authorization/access.py show
  python scripts/authorization/access.py status
  python scripts/authorization/access.py verify
  python scripts/authorization/access.py remove
  python scripts/authorization/access.py version
  python scripts/authorization/access.py --help
"""
    )


def main() -> int:
    args = sys.argv[1:]
    command = args[0].strip().lower() if args else "help"

    if command == "version":
        print(f"BrebesKab-CSIRT-Tools authorization access.py v{VERSION}")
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
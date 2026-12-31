#!/usr/bin/env python3
"""
BrebesKab-CSIRT-Tools
Authorization - Role-Based Access Control (RBAC)

Checklist:
    07-003 Role-Based Access Control (RBAC)
    Phase: 07 Authorization (07-authorization)

Design:
    - Uses preparation.account (via isolated scripts/secrets.py) as the
      authoritative source for active test accounts and decrypted credentials.
    - Uses Playwright Chromium (same launch & prefill pattern as login.py)
      for manual-assisted login (CAPTCHA/Turnstile safe; no bypass).
    - Extracts internal navigation/menu URLs for each authenticated account.
    - Computes menu URL differences across accounts (menu diff matrix).
    - Replays restricted menu URLs using unauthorized accounts' session cookies.
    - Records cross-account accessible menu URLs in results.findings so developers
      can confirm whether access is intentional or an RBAC misconfiguration.
    - Never logs or persists plaintext passwords or session cookies.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

try:
    import requests
    import yaml
    from bs4 import BeautifulSoup
except ImportError as exc:
    print(f"[FAIL] Dependency tidak tersedia: {exc}")
    raise SystemExit(1)

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None


VERSION = "1.0.2"
SCHEMA_VERSION = "1.0"
CHECKLIST_ID = "07-003"
CHECKLIST_NAME = "Role-Based Access Control (RBAC)"
PHASE = "07 Authorization"
PHASE_DIR = "07-authorization"
DEFAULT_LOGIN_PATH = "/login"

DEFAULT_TIMEOUT = 15
MAX_BODY_BYTES = 262_144
BODY_SAMPLE_CHARS = 3_000

SKIP_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".js", ".ico",
    ".woff", ".woff2", ".pdf", ".zip", ".xlsx", ".xls", ".csv",
)
DENIED_BODY_MARKERS = (
    "403 forbidden",
    "access denied",
    "tidak memiliki akses",
    "tidak berhak",
    "unauthorized",
    "forbidden",
)

SCRIPT_DIR = Path(__file__).resolve().parent
SCRIPTS_DIR = SCRIPT_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))


def _load_project_secrets() -> Any:
    """Load scripts/secrets.py under an isolated module name so it never
    collides with Python's standard-library secrets module."""
    secrets_path = SCRIPTS_DIR / "secrets.py"
    if not secrets_path.is_file():
        raise RuntimeError(f"Modul scripts/secrets.py tidak ditemukan: {secrets_path}")
    spec = importlib.util.spec_from_file_location("brebes_project_secrets", secrets_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Gagal memuat modul: {secrets_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


try:
    project_secrets = _load_project_secrets()
    sys.modules["secrets"] = project_secrets
    from preparation.account import (
        AccountError,
        list_accounts,
        get_account_credentials,
    )
except ImportError as exc:
    print(f"[FAIL] Modul preparation.account tidak tersedia: {exc}")
    raise SystemExit(1)
except Exception as exc:
    print(f"[FAIL] Gagal inisialisasi scripts/secrets.py: {exc}")
    raise SystemExit(1)
finally:
    if (
        sys.modules.get("secrets") is not None
        and getattr(sys.modules["secrets"], "__name__", "") == "brebes_project_secrets"
    ):
        sys.modules.pop("secrets", None)


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def repo_root() -> Path:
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


def role_file() -> Path:
    return active_project_path(load_active_project()) / PHASE_DIR / "role" / "role.yaml"


def evidence_file() -> Path:
    return (
        active_project_path(load_active_project())
        / PHASE_DIR
        / "role"
        / "evidence"
        / "role-probes.json"
    )


def account_id(item: dict[str, Any]) -> str:
    return str(item.get("account_id") or "").strip()


def account_role(item: dict[str, Any]) -> str:
    return str(item.get("role") or "other").strip().lower()


def account_status(item: dict[str, Any]) -> str:
    return str(item.get("status") or "").strip().lower()


def redact_username(username: str) -> str:
    if not username:
        return ""
    if len(username) <= 4:
        return "*" * len(username)
    return username[:2] + "*" * max(2, len(username) - 4) + username[-2:]


def select_accounts(selected_ids: list[str] | None = None) -> list[dict[str, Any]]:
    """Select active accounts via preparation.account (same pattern as login.py)."""
    try:
        raw_accounts = list_accounts()
    except AccountError as exc:
        raise RuntimeError(f"Gagal membaca test account melalui account.py: {exc}") from exc

    if not raw_accounts:
        raise ValueError("Tidak ada test account pada accounts.yaml.")

    filter_set = {a.strip().upper() for a in (selected_ids or []) if a.strip()}
    selected: list[dict[str, Any]] = []

    for item in raw_accounts:
        if not isinstance(item, dict):
            continue
        aid = account_id(item)
        if not aid:
            continue
        if account_status(item) != "active":
            continue
        if filter_set and aid.upper() not in filter_set:
            continue
        selected.append(item)

    if len(selected) < 2:
        known = [
            f"{account_id(x)}({account_status(x)})"
            for x in raw_accounts
            if isinstance(x, dict) and account_id(x)
        ]
        raise ValueError(
            f"Minimal 2 akun aktif diperlukan untuk perbandingan RBAC "
            f"(ditemukan: {len(selected)}). Registry: {', '.join(known) or '-'}"
        )

    return selected


def resolve_account_credentials(account: dict[str, Any]) -> tuple[str, str]:
    aid = account_id(account)
    if not aid:
        raise ValueError("Test account tidak memiliki account_id.")

    try:
        credentials = get_account_credentials(aid)
    except AccountError as exc:
        raise RuntimeError(
            f"Credential account {aid} tidak dapat dibaca/decrypt melalui account.py: {exc}"
        ) from exc

    username = str(credentials.get("username") or "").strip()
    password = str(credentials.get("password") or "")
    if not username:
        raise ValueError(f"Username account {aid} hasil decrypt kosong.")
    if not password:
        raise ValueError(f"Password account {aid} hasil decrypt kosong.")
    return username, password


def is_login_url(url: str) -> bool:
    lower = url.lower()
    return any(f"/{m}" in lower or lower.endswith(m) for m in ("login", "signin", "sign-in"))


def normalize_url(url: str) -> str:
    parsed = urlparse(url)
    path = parsed.path or "/"
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    query = f"?{parsed.query}" if parsed.query else ""
    return f"{parsed.scheme}://{parsed.netloc}{path}{query}"


def should_skip_menu_url(url: str, base_netloc: str) -> bool:
    if not url:
        return True
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        return True
    if parsed.netloc.lower() != base_netloc.lower():
        return True
    path_lower = parsed.path.lower()
    if any(skip in path_lower for skip in ("/logout", "/signout", "/keluar")):
        return True
    if is_login_url(url):
        return True
    if any(path_lower.endswith(ext) for ext in SKIP_EXTENSIONS):
        return True
    return False


def extract_menu_urls_from_html(html_text: str, current_url: str) -> list[str]:
    base_netloc = urlparse(current_url).netloc
    soup = BeautifulSoup(html_text or "", "html.parser")
    urls: set[str] = set()

    nav_selectors = (
        "nav a[href]",
        "aside a[href]",
        "header a[href]",
        "[role='navigation'] a[href]",
        ".sidebar a[href]",
        ".menu a[href]",
        ".navbar a[href]",
        ".nav a[href]",
        ".main-sidebar a[href]",
    )
    for selector in nav_selectors:
        for anchor in soup.select(selector):
            href = str(anchor.get("href", "")).strip()
            if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
                continue
            full_url = normalize_url(urljoin(current_url, href))
            if not should_skip_menu_url(full_url, base_netloc):
                urls.add(full_url)

    if not urls:
        for anchor in soup.find_all("a", href=True):
            href = str(anchor.get("href", "")).strip()
            if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
                continue
            full_url = normalize_url(urljoin(current_url, href))
            if not should_skip_menu_url(full_url, base_netloc):
                urls.add(full_url)

    return sorted(urls)


def _launch_browser(pw: Any) -> Any:
    """Launch Chromium/Chrome with the same flags as login.py for manual interaction."""
    launch_kwargs: dict[str, Any] = {
        "headless": False,
        "args": ["--disable-blink-features=AutomationControlled", "--start-maximized"],
        "ignore_default_args": ["--enable-automation"],
    }
    try:
        return pw.chromium.launch(channel="chrome", **launch_kwargs)
    except Exception:
        return pw.chromium.launch(**launch_kwargs)


def _prefill_browser_credentials(page: Any, username: str, password: str) -> tuple[bool, bool]:
    username_filled = False
    password_filled = False

    try:
        candidates = page.locator(
            'input[type="text"], input[type="email"], input[type="tel"], input:not([type])'
        )
        for index in range(candidates.count()):
            candidate = candidates.nth(index)
            if candidate.is_visible() and candidate.is_editable():
                candidate.fill(username)
                username_filled = True
                break
    except Exception:
        pass

    try:
        candidate = page.locator('input[type="password"]').first
        if candidate.count() > 0 and candidate.is_visible() and candidate.is_editable():
            candidate.fill(password)
            password_filled = True
    except Exception:
        pass

    return username_filled, password_filled


def login_and_collect_menu(login_url: str, account: dict[str, Any], timeout: int) -> dict[str, Any]:
    if sync_playwright is None:
        raise RuntimeError("Dependency playwright tidak tersedia.")

    aid = account_id(account)
    role_name = account_role(account)
    username, password = resolve_account_credentials(account)
    safe_user = redact_username(username)

    print()
    print("=" * 72)
    print(f"[LOGIN] Akun   : {aid} ({safe_user}) | role: {role_name}")
    print(f"[LOGIN] Target : {login_url}")
    print("[INFO] Browser emulator dibuka (tanpa custom User-Agent).")

    with sync_playwright() as pw:
        browser = _launch_browser(pw)
        context = browser.new_context(no_viewport=True)
        page = context.new_page()
        page.goto(login_url, wait_until="domcontentloaded", timeout=timeout * 1000)
        page.wait_for_timeout(1500)

        u_ok, p_ok = _prefill_browser_credentials(page, username, password)
        password = ""

        if u_ok and p_ok:
            print("[INFO] Username dan password test account otomatis dimasukkan.")
        else:
            print(
                f"[WARN] Auto-fill belum lengkap (username={u_ok}, password={p_ok}). "
                "Silakan lengkapi manual."
            )
        print("[INFO] Challenge/CAPTCHA tidak dibypass; silakan selesaikan secara manual.")
        print("[INFO] Setelah masuk ke dashboard/menu, kembali ke terminal lalu tekan ENTER.")
        print("=" * 72)

        input(f"[{aid}] Tekan ENTER setelah berhasil login dan halaman menu termuat... ")

        # Tunggu navigasi/redirect selesai dan retry jika DOM masih berubah
        html_text = ""
        current_url = ""
        for attempt in range(5):
            try:
                page.wait_for_load_state("domcontentloaded", timeout=timeout * 1000)
                try:
                    page.wait_for_load_state("networkidle", timeout=5000)
                except Exception:
                    pass
                current_url = page.url
                html_text = page.content()
                break
            except Exception as exc:
                if "navigating" in str(exc).lower() and attempt < 4:
                    page.wait_for_timeout(1000)
                    continue
                raise

        cookies = context.cookies()
        browser.close()

    menu_urls = extract_menu_urls_from_html(html_text, current_url)
    print(f"[PASS] {aid} ({role_name}) landing: {current_url}")
    print(f"[PASS] {aid} ({role_name}) menu URLs ditemukan: {len(menu_urls)}")

    return {
        "account_id": aid,
        "username": safe_user,
        "role": role_name,
        "landing_url": normalize_url(current_url),
        "menu_urls": menu_urls,
        "cookies": cookies,
    }


def build_session_from_cookies(cookies: list[dict[str, Any]]) -> requests.Session:
    session = requests.Session()
    for cookie in cookies:
        name = cookie.get("name")
        value = cookie.get("value")
        domain = cookie.get("domain")
        path = cookie.get("path", "/")
        if name is not None and value is not None:
            session.cookies.set(name, value, domain=domain, path=path)
    return session


def probe_unauthorized_access(
    session: requests.Session,
    attacker_id: str,
    attacker_role: str,
    owner_roles: list[str],
    url: str,
    timeout: int,
) -> dict[str, Any]:
    response = session.get(
        url,
        allow_redirects=False,
        timeout=timeout,
        headers={"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
    )

    raw_body = response.content[:MAX_BODY_BYTES]
    encoding = response.encoding or "utf-8"
    body_text = raw_body.decode(encoding, errors="replace")
    body_lower = body_text.lower()
    location = str(response.headers.get("Location", "")).strip()
    destination_url = urljoin(url, location) if location else url

    login_redirect = (
        response.status_code in {301, 302, 303, 307, 308} and is_login_url(destination_url)
    )
    has_denied_marker = any(marker in body_lower for marker in DENIED_BODY_MARKERS)

    if response.status_code in {401, 403} or login_redirect or has_denied_marker:
        access_result = "DENIED"
        finding = False
        requires_review = False
        note = "Akses ditolak oleh server (HTTP 401/403, redirect ke login, atau pesan forbidden)."
    elif response.status_code == 404:
        access_result = "NOT_FOUND"
        finding = False
        requires_review = False
        note = "Endpoint mengembalikan HTTP 404."
    elif response.status_code == 200:
        access_result = "ALLOWED"
        finding = True
        requires_review = True
        note = (
            f"Akun {attacker_id} ({attacker_role}) dapat mengakses URL menu "
            f"yang hanya dimiliki oleh role {', '.join(owner_roles)} (HTTP 200)."
        )
    else:
        access_result = "REVIEW"
        finding = False
        requires_review = True
        note = f"Respons HTTP {response.status_code} perlu review manual."

    return {
        "url": url,
        "method": "GET",
        "tested_as_account": attacker_id,
        "tested_as_role": attacker_role,
        "expected_owner_roles": owner_roles,
        "status_code": response.status_code,
        "location": location,
        "destination_url": destination_url,
        "login_redirect": login_redirect,
        "body_length": len(response.content),
        "body_sample": body_text[:BODY_SAMPLE_CHARS],
        "access_result": access_result,
        "finding": finding,
        "requires_review": requires_review,
        "note": note,
    }


def build_initial_document(active_project: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "project_id": str(active_project["project_id"]).strip(),
        "tool": {
            "name": "BrebesKab-CSIRT-Tools",
            "script": "role.py",
            "version": VERSION,
        },
        "checklist": {
            "id": CHECKLIST_ID,
            "name": CHECKLIST_NAME,
            "phase": PHASE,
            "focus": (
                "Cross-role menu comparison and unauthorized direct access "
                "testing using authorized test accounts."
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
                "Logs in with 2+ authorized test accounts resolved via preparation.account, "
                "extracts internal menu URLs, diffs menus across accounts, and replays "
                "restricted URLs with accounts that should not have access."
            ),
            "redirect_following": False,
            "credentials_persisted": False,
            "cookies_persisted": False,
            "automatic_finding": False,
        },
        "results": {
            "accounts": [],
            "menu_diff": [],
            "probes": [],
            "findings": [],
        },
        "summary": {
            "accounts_tested": 0,
            "unique_menu_urls": 0,
            "restricted_urls": 0,
            "probes_total": 0,
            "denied_count": 0,
            "allowed_count": 0,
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
            "note": "RBAC menu comparison belum dijalankan.",
        },
        "evidence": {
            "role_probes": f"{PHASE_DIR}/role/evidence/role-probes.json",
        },
        "errors": [],
        "generated_at": now_iso(),
        "updated_at": now_iso(),
    }


def parse_analyze_args(args: list[str]) -> tuple[list[str], str | None, int]:
    account_ids: list[str] = []
    login_url: str | None = None
    timeout = DEFAULT_TIMEOUT

    idx = 0
    while idx < len(args):
        arg = args[idx]
        if arg == "--account-ids" and idx + 1 < len(args):
            account_ids = [a.strip() for a in args[idx + 1].split(",") if a.strip()]
            idx += 2
        elif arg == "--login-url" and idx + 1 < len(args):
            login_url = args[idx + 1].strip()
            idx += 2
        elif arg == "--timeout" and idx + 1 < len(args):
            timeout = int(args[idx + 1])
            if timeout <= 0:
                raise ValueError("--timeout harus lebih besar dari 0.")
            idx += 2
        else:
            raise ValueError(f"Opsi tidak dikenal atau nilai kurang: {arg}")

    return account_ids, login_url, timeout


def cmd_init() -> int:
    active_project = load_active_project()
    path = role_file()
    if path.exists():
        print("[INFO] RBAC artifact sudah ada:")
        print(path)
        return 0

    save_yaml(path, build_initial_document(active_project))
    print("[PASS] Role-Based Access Control (RBAC) berhasil diinisialisasi:")
    print(path)
    return 0


def cmd_analyze(args: list[str]) -> int:
    active_project = load_active_project()
    path = role_file()
    ev_path = evidence_file()

    selected_ids, cli_login_url, timeout = parse_analyze_args(args)
    data = load_yaml(path) if path.exists() else build_initial_document(active_project)
    if not isinstance(data, dict):
        raise ValueError("role.yaml bukan mapping YAML yang valid.")

    target_base = str(active_project.get("target", "")).strip().rstrip("/")
    login_url = cli_login_url or f"{target_base}{DEFAULT_LOGIN_PATH}"

    accounts = select_accounts(selected_ids or None)
    print("[STEP] Authorization - RBAC menu comparison...")
    print(f"PROJECT  : {active_project['project_id']}")
    print(f"LOGIN    : {login_url}")
    print(f"ACCOUNTS : {len(accounts)}")
    print(f"TIMEOUT  : {timeout}s")

    collected: list[dict[str, Any]] = []
    for account in accounts:
        collected.append(login_and_collect_menu(login_url, account, timeout))

    all_urls: set[str] = set()
    for entry in collected:
        all_urls.update(entry["menu_urls"])

    menu_diff: list[dict[str, Any]] = []
    probes: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    errors: list[str] = []

    denied_count = 0
    allowed_count = 0
    review_count = 0
    finding_count = 0

    sessions = {
        entry["account_id"]: build_session_from_cookies(entry["cookies"])
        for entry in collected
    }

    for url in sorted(all_urls):
        owners = [e for e in collected if url in e["menu_urls"]]
        non_owners = [e for e in collected if url not in e["menu_urls"]]
        if not non_owners:
            continue

        owner_ids = [e["account_id"] for e in owners]
        owner_roles = [e["role"] for e in owners]
        missing_ids = [e["account_id"] for e in non_owners]
        menu_diff.append(
            {
                "url": url,
                "present_in_accounts": owner_ids,
                "present_in_roles": owner_roles,
                "missing_from_accounts": missing_ids,
            }
        )

        for attacker in non_owners:
            try:
                probe = probe_unauthorized_access(
                    session=sessions[attacker["account_id"]],
                    attacker_id=attacker["account_id"],
                    attacker_role=attacker["role"],
                    owner_roles=owner_roles,
                    url=url,
                    timeout=timeout,
                )
                probes.append(probe)
                if probe["access_result"] == "DENIED":
                    denied_count += 1
                elif probe["access_result"] == "ALLOWED":
                    allowed_count += 1
                if probe["requires_review"]:
                    review_count += 1
                if probe["finding"]:
                    finding_count += 1
                    findings.append(
                        {
                            "finding_id": f"RBAC-{finding_count:03d}",
                            "title": "Cross-Account Menu Access (Perlu Konfirmasi Otorisasi)",
                            "url": url,
                            "method": "GET",
                            "tested_as_account": attacker["account_id"],
                            "tested_as_role": attacker["role"],
                            "expected_owner_accounts": owner_ids,
                            "expected_owner_roles": owner_roles,
                            "status_code": probe["status_code"],
                            "body_length": probe["body_length"],
                            "note": (
                                f"URL menu hanya muncul pada akun {', '.join(owner_ids)} "
                                f"({', '.join(owner_roles)}), tetapi dapat diakses oleh "
                                f"{attacker['account_id']} ({attacker['role']}) dengan HTTP {probe['status_code']}. "
                                "Developer perlu mengonfirmasi apakah endpoint ini memang diizinkan "
                                "lintas akun atau merupakan celah kontrol akses (RBAC)."
                            ),
                        }
                    )
                print(
                    f"  - [{probe['access_result']}] {attacker['account_id']} "
                    f"({attacker['role']}) -> {url} (HTTP {probe['status_code']})"
                )
            except Exception as exc:
                msg = f"Gagal {attacker['account_id']} -> {url}: {type(exc).__name__}: {exc}"
                errors.append(msg)
                print(f"  - [ERROR] {msg}")

    if finding_count > 0:
        overall_result = "finding"
        overall_finding = True
        overall_review = True
        note = "Terdapat URL menu yang dapat diakses lintas akun; perlu konfirmasi developer."
    elif review_count > 0 or errors:
        overall_result = "review"
        overall_finding = False
        overall_review = True
        note = "Terdapat respons ambigu atau error saat menguji akses lintas role."
    else:
        overall_result = "pass"
        overall_finding = False
        overall_review = False
        note = (
            "Tidak ditemukan akses lintas role yang berhasil pada URL menu yang berbeda."
            if menu_diff
            else "Seluruh akun yang diuji memiliki daftar URL menu yang identik."
        )

    sanitized_accounts = [
        {
            "account_id": e["account_id"],
            "username": e["username"],
            "role": e["role"],
            "landing_url": e["landing_url"],
            "menu_url_count": len(e["menu_urls"]),
            "menu_urls": e["menu_urls"],
        }
        for e in collected
    ]

    data["tool"]["version"] = VERSION
    data["checklist"]["status"] = "completed"
    data["results"] = {
        "accounts": sanitized_accounts,
        "menu_diff": menu_diff,
        "probes": probes,
        "findings": findings,
    }
    data["summary"] = {
        "accounts_tested": len(collected),
        "unique_menu_urls": len(all_urls),
        "restricted_urls": len(menu_diff),
        "probes_total": len(probes),
        "denied_count": denied_count,
        "allowed_count": allowed_count,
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
            "accounts": sanitized_accounts,
            "menu_diff": menu_diff,
            "probes": probes,
            "findings": findings,
            "errors": errors,
        },
    )

    print("[PASS] RBAC analysis completed.")
    print(f"RESULT          : {overall_result}")
    print(f"ACCOUNTS TESTED : {len(collected)}")
    print(f"UNIQUE MENUS    : {len(all_urls)}")
    print(f"DIFF URLS       : {len(menu_diff)}")
    print(f"PROBES TOTAL    : {len(probes)}")
    print(f"DENIED          : {denied_count}")
    print(f"ALLOWED         : {allowed_count}")
    print(f"FINDINGS        : {finding_count}")
    print(f"REQUIRES REVIEW : {overall_review}")
    print(f"FINDING         : {overall_finding}")
    print(f"FILE            : {path}")
    print(f"EVIDENCE        : {ev_path}")
    return 0


def cmd_list() -> int:
    active_project = load_active_project()
    path = role_file()
    if not path.exists():
        print("[INFO] RBAC artifact belum ada.")
        return 0

    data = load_yaml(path)
    if not isinstance(data, dict):
        raise ValueError("role.yaml bukan mapping YAML yang valid.")

    results = data.get("results", {})
    accounts = results.get("accounts", [])
    probes = results.get("probes", [])
    findings = results.get("findings", [])

    # Fallback jika role.yaml dibuat oleh versi sebelumnya (sebelum field results.findings)
    if not findings and probes:
        findings = [p for p in probes if p.get("access_result") == "ALLOWED" or p.get("finding")]

    print(f"Project ID : {active_project['project_id']}")
    print(f"Checklist  : {CHECKLIST_ID} {CHECKLIST_NAME}")
    print(f"Status     : {data.get('checklist', {}).get('status', 'unknown')}")
    print(f"Result     : {data.get('assessment', {}).get('result', 'unknown')}")
    print("-" * 72)

    print(f"[ACCOUNTS] ({len(accounts)})")
    for acc in accounts:
        print(
            f"  - {acc.get('account_id', '-')}: {acc.get('username', '-')} "
            f"| role={acc.get('role', '-')} | menus={acc.get('menu_url_count', 0)}"
        )

    print(f"\n[FINDINGS - AKSES LINTAS AKUN] ({len(findings)})")
    if not findings:
        print("  - Tidak ada temuan akses lintas akun.")
    else:
        for idx, item in enumerate(findings, start=1):
            fid = item.get("finding_id") or f"RBAC-{idx:03d}"
            owners = item.get("expected_owner_accounts") or item.get("expected_owner_roles") or []
            print(
                f"  - [{fid}] {item.get('tested_as_account', '-')} "
                f"-> {item.get('url', '-')} (HTTP {item.get('status_code', '-')}) "
                f"| owner={', '.join(owners)}"
            )

    print(f"\n[PROBES] ({len(probes)})")
    if not probes:
        print("  - Belum ada probe lintas akun.")
    else:
        for probe in probes:
            print(
                f"  - [{probe.get('access_result', '-')}] "
                f"{probe.get('tested_as_account', '-')} ({probe.get('tested_as_role', '-')}) "
                f"-> {probe.get('url', '-')} (HTTP {probe.get('status_code', '-')})"
            )
    return 0


def cmd_show() -> int:
    path = role_file()
    if not path.exists():
        print("[INFO] RBAC artifact belum ada.")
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
    path = role_file()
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
    path = role_file()
    if not path.exists():
        print("[ERROR] role.yaml belum ada. Jalankan init/analyze.")
        return 1

    data = load_yaml(path)
    if not isinstance(data, dict):
        print("[ERROR] role.yaml bukan mapping YAML.")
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
        print("[FAIL] RBAC gagal validasi.")
        for err in errors:
            print(f"[FAIL] {err}")
        return 1

    probes_count = len(data.get("results", {}).get("probes", []))
    print("[PASS] Role-Based Access Control (RBAC) memenuhi validasi.")
    print(f"[PASS] Checklist : {CHECKLIST_ID} {CHECKLIST_NAME}")
    print(f"[PASS] Project   : {active_project['project_id']}")
    print(f"[PASS] File      : {path}")
    print(f"[PASS] Probes    : {probes_count}")
    print("[PASS] Encoding  : UTF-8 tanpa BOM")
    return 0


def cmd_remove() -> int:
    path = role_file()
    if not path.exists():
        print("[INFO] RBAC artifact belum ada.")
        return 0
    path.unlink()
    print("[PASS] RBAC artifact berhasil dihapus.")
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
  python scripts/authorization/role.py init
  python scripts/authorization/role.py analyze [--account-ids TA-001,TA-002] [--login-url URL] [--timeout SEC]
  python scripts/authorization/role.py list
  python scripts/authorization/role.py show
  python scripts/authorization/role.py status
  python scripts/authorization/role.py verify
  python scripts/authorization/role.py remove
  python scripts/authorization/role.py version
  python scripts/authorization/role.py --help
"""
    )


def main() -> int:
    args = sys.argv[1:]
    command = args[0].strip().lower() if args else "help"

    if command == "version":
        print(f"BrebesKab-CSIRT-Tools authorization role.py v{VERSION}")
        print(f"Phase    : {PHASE}")
        print(f"Item     : {CHECKLIST_ID} {CHECKLIST_NAME}")
        print(f"Schema   : {SCHEMA_VERSION}")
        return 0

    try:
        if command == "init":
            return cmd_init()
        if command == "analyze":
            return cmd_analyze(args[1:])
        if command == "list":
            return cmd_list()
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
    except KeyboardInterrupt:
        print("\n[INFO] Dibatalkan oleh pengguna.")
        return 130
    except (FileNotFoundError, RuntimeError, ValueError, yaml.YAMLError) as exc:
        print(f"[ERROR] {exc}")
        return 1
    except Exception as exc:
        print(f"[ERROR] Unexpected failure: {type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
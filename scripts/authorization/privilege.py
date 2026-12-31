#!/usr/bin/env python3
"""
BrebesKab-CSIRT-Tools
Authorization - Privilege Escalation

Checklist:
    07-004 Privilege Escalation
    Phase: 07 Authorization (07-authorization)

Design:
    - Uses preparation.account (via isolated scripts/secrets.py) as the
      authoritative source for active test accounts and decrypted credentials.
    - Uses Playwright Chromium (same launch & prefill pattern as login.py / role.py)
      for manual-assisted login (CAPTCHA/Turnstile safe; no bypass).
    - Supports vertical privilege escalation checks by comparing a low-privilege
      account against a high-privilege account's menu URLs (and optional --urls).
    - Replays privileged URLs using the lower-privilege account's session cookies.
    - Records accessible privileged URLs in results.findings so developers can
      confirm whether access is intentional or a privilege escalation vulnerability.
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


VERSION = "1.0.0"
SCHEMA_VERSION = "1.0"
CHECKLIST_ID = "07-004"
CHECKLIST_NAME = "Privilege Escalation"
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


def privilege_file() -> Path:
    return active_project_path(load_active_project()) / PHASE_DIR / "privilege" / "privilege.yaml"


def evidence_file() -> Path:
    return (
        active_project_path(load_active_project())
        / PHASE_DIR
        / "privilege"
        / "evidence"
        / "privilege-probes.json"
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


def get_account_by_id(target_id: str) -> dict[str, Any]:
    try:
        raw_accounts = list_accounts()
    except AccountError as exc:
        raise RuntimeError(f"Gagal membaca test account melalui account.py: {exc}") from exc

    for item in raw_accounts:
        if isinstance(item, dict) and account_id(item).upper() == target_id.strip().upper():
            if account_status(item) != "active":
                raise ValueError(f"Akun {target_id} tidak berstatus active.")
            return item

    raise ValueError(f"Akun {target_id} tidak ditemukan pada accounts.yaml.")


def select_default_pair() -> tuple[dict[str, Any], dict[str, Any]]:
    try:
        raw_accounts = [
            x for x in list_accounts()
            if isinstance(x, dict) and account_id(x) and account_status(x) == "active"
        ]
    except AccountError as exc:
        raise RuntimeError(f"Gagal membaca test account melalui account.py: {exc}") from exc

    if len(raw_accounts) < 2:
        raise ValueError(
            f"Minimal 2 akun aktif diperlukan untuk pengujian privilege escalation "
            f"(ditemukan: {len(raw_accounts)})."
        )

    return raw_accounts[0], raw_accounts[1]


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


def login_and_collect(login_url: str, account: dict[str, Any], label: str, timeout: int) -> dict[str, Any]:
    if sync_playwright is None:
        raise RuntimeError("Dependency playwright tidak tersedia.")

    aid = account_id(account)
    role_name = account_role(account)
    username, password = resolve_account_credentials(account)
    safe_user = redact_username(username)

    print()
    print("=" * 72)
    print(f"[LOGIN] {label}: {aid} ({safe_user}) | role: {role_name}")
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


def probe_privileged_url(
    session: requests.Session,
    low_id: str,
    low_role: str,
    high_id: str,
    high_role: str,
    url: str,
    source: str,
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
            f"Akun {low_id} ({low_role}) berhasil mengakses endpoint privileged "
            f"milik {high_id} ({high_role}) dengan HTTP 200."
        )
    else:
        access_result = "REVIEW"
        finding = False
        requires_review = True
        note = f"Respons HTTP {response.status_code} perlu review manual."

    return {
        "url": url,
        "method": "GET",
        "source": source,
        "tested_as_account": low_id,
        "tested_as_role": low_role,
        "target_owner_account": high_id,
        "target_owner_role": high_role,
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
            "script": "privilege.py",
            "version": VERSION,
        },
        "checklist": {
            "id": CHECKLIST_ID,
            "name": CHECKLIST_NAME,
            "phase": PHASE,
            "focus": (
                "Vertical privilege escalation testing using a lower-privilege account "
                "against privileged menu URLs and custom endpoints."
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
                "Logs in with a low-privilege account and a high-privilege account "
                "resolved via preparation.account, identifies URLs exclusive to the "
                "high-privilege account (plus optional --urls), and replays them using "
                "the low-privilege session cookies."
            ),
            "redirect_following": False,
            "credentials_persisted": False,
            "cookies_persisted": False,
            "automatic_finding": False,
        },
        "results": {
            "low_account": {},
            "high_account": {},
            "target_urls": [],
            "probes": [],
            "findings": [],
        },
        "summary": {
            "low_menu_count": 0,
            "high_menu_count": 0,
            "target_url_count": 0,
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
            "note": "Privilege escalation test belum dijalankan.",
        },
        "evidence": {
            "privilege_probes": f"{PHASE_DIR}/privilege/evidence/privilege-probes.json",
        },
        "errors": [],
        "generated_at": now_iso(),
        "updated_at": now_iso(),
    }


def parse_analyze_args(args: list[str]) -> tuple[str | None, str | None, list[str], str | None, int]:
    low_id: str | None = None
    high_id: str | None = None
    custom_urls: list[str] = []
    login_url: str | None = None
    timeout = DEFAULT_TIMEOUT

    idx = 0
    while idx < len(args):
        arg = args[idx]
        if arg == "--low-account" and idx + 1 < len(args):
            low_id = args[idx + 1].strip()
            idx += 2
        elif arg == "--high-account" and idx + 1 < len(args):
            high_id = args[idx + 1].strip()
            idx += 2
        elif arg == "--urls" and idx + 1 < len(args):
            custom_urls = [u.strip() for u in args[idx + 1].split(",") if u.strip()]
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

    return low_id, high_id, custom_urls, login_url, timeout


def cmd_init() -> int:
    active_project = load_active_project()
    path = privilege_file()
    if path.exists():
        print("[INFO] Privilege escalation artifact sudah ada:")
        print(path)
        return 0

    save_yaml(path, build_initial_document(active_project))
    print("[PASS] Privilege Escalation artifact berhasil diinisialisasi:")
    print(path)
    return 0


def cmd_analyze(args: list[str]) -> int:
    active_project = load_active_project()
    path = privilege_file()
    ev_path = evidence_file()

    low_id_arg, high_id_arg, custom_urls, cli_login_url, timeout = parse_analyze_args(args)
    data = load_yaml(path) if path.exists() else build_initial_document(active_project)
    if not isinstance(data, dict):
        raise ValueError("privilege.yaml bukan mapping YAML yang valid.")

    target_base = str(active_project.get("target", "")).strip().rstrip("/")
    login_url = cli_login_url or f"{target_base}{DEFAULT_LOGIN_PATH}"

    if low_id_arg and high_id_arg:
        low_account = get_account_by_id(low_id_arg)
        high_account = get_account_by_id(high_id_arg)
    else:
        low_account, high_account = select_default_pair()

    print("[STEP] Authorization - Privilege Escalation testing...")
    print(f"PROJECT      : {active_project['project_id']}")
    print(f"LOGIN        : {login_url}")
    print(f"LOW ACCOUNT  : {account_id(low_account)} (role: {account_role(low_account)})")
    print(f"HIGH ACCOUNT : {account_id(high_account)} (role: {account_role(high_account)})")
    print(f"TIMEOUT      : {timeout}s")

    low_data = login_and_collect(login_url, low_account, "LOW-PRIV ACCOUNT", timeout)
    high_data = login_and_collect(login_url, high_account, "HIGH-PRIV ACCOUNT", timeout)

    low_set = set(low_data["menu_urls"])
    high_only_urls = sorted(u for u in high_data["menu_urls"] if u not in low_set)

    targets: list[tuple[str, str]] = [(u, "high-menu-diff") for u in high_only_urls]
    seen_targets = {u for u, _ in targets}
    for raw_url in custom_urls:
        full_url = normalize_url(urljoin(f"{target_base}/", raw_url))
        if full_url not in seen_targets:
            targets.append((full_url, "custom-arg"))
            seen_targets.add(full_url)

    low_session = build_session_from_cookies(low_data["cookies"])
    probes: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    errors: list[str] = []

    denied_count = 0
    allowed_count = 0
    review_count = 0
    finding_count = 0

    for url, source in targets:
        try:
            probe = probe_privileged_url(
                session=low_session,
                low_id=low_data["account_id"],
                low_role=low_data["role"],
                high_id=high_data["account_id"],
                high_role=high_data["role"],
                url=url,
                source=source,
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
                        "finding_id": f"PRIV-{finding_count:03d}",
                        "title": "Potential Privilege Escalation (Perlu Konfirmasi Otorisasi)",
                        "url": url,
                        "method": "GET",
                        "source": source,
                        "tested_as_account": low_data["account_id"],
                        "tested_as_role": low_data["role"],
                        "target_owner_account": high_data["account_id"],
                        "target_owner_role": high_data["role"],
                        "status_code": probe["status_code"],
                        "body_length": probe["body_length"],
                        "note": (
                            f"Akun {low_data['account_id']} ({low_data['role']}) dapat mengakses "
                            f"endpoint milik {high_data['account_id']} ({high_data['role']}) "
                            f"dengan HTTP {probe['status_code']}. Developer perlu mengonfirmasi "
                            "apakah akses ini disengaja atau merupakan celah privilege escalation."
                        ),
                    }
                )
            print(
                f"  - [{probe['access_result']}] {low_data['account_id']} "
                f"-> {url} (HTTP {probe['status_code']})"
            )
        except Exception as exc:
            msg = f"Gagal {low_data['account_id']} -> {url}: {type(exc).__name__}: {exc}"
            errors.append(msg)
            print(f"  - [ERROR] {msg}")

    if finding_count > 0:
        overall_result = "finding"
        overall_finding = True
        overall_review = True
        note = "Terdapat endpoint privileged yang dapat diakses akun berhak rendah; perlu konfirmasi developer."
    elif review_count > 0 or errors:
        overall_result = "review"
        overall_finding = False
        overall_review = True
        note = "Terdapat respons ambigu atau error saat menguji privilege escalation."
    else:
        overall_result = "pass"
        overall_finding = False
        overall_review = False
        note = (
            "Seluruh endpoint privileged yang diuji berhasil ditolak untuk akun berhak rendah."
            if targets
            else "Tidak ada URL eksklusif pada akun high-privilege untuk diuji."
        )

    sanitized_low = {
        "account_id": low_data["account_id"],
        "username": low_data["username"],
        "role": low_data["role"],
        "landing_url": low_data["landing_url"],
        "menu_url_count": len(low_data["menu_urls"]),
        "menu_urls": low_data["menu_urls"],
    }
    sanitized_high = {
        "account_id": high_data["account_id"],
        "username": high_data["username"],
        "role": high_data["role"],
        "landing_url": high_data["landing_url"],
        "menu_url_count": len(high_data["menu_urls"]),
        "menu_urls": high_data["menu_urls"],
    }

    data["tool"]["version"] = VERSION
    data["checklist"]["status"] = "completed"
    data["results"] = {
        "low_account": sanitized_low,
        "high_account": sanitized_high,
        "target_urls": [{"url": u, "source": s} for u, s in targets],
        "probes": probes,
        "findings": findings,
    }
    data["summary"] = {
        "low_menu_count": len(low_data["menu_urls"]),
        "high_menu_count": len(high_data["menu_urls"]),
        "target_url_count": len(targets),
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
            "low_account": sanitized_low,
            "high_account": sanitized_high,
            "target_urls": [{"url": u, "source": s} for u, s in targets],
            "probes": probes,
            "findings": findings,
            "errors": errors,
        },
    )

    print("[PASS] Privilege Escalation analysis completed.")
    print(f"RESULT          : {overall_result}")
    print(f"TARGET URLS     : {len(targets)}")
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
    path = privilege_file()
    if not path.exists():
        print("[INFO] Privilege escalation artifact belum ada.")
        return 0

    data = load_yaml(path)
    if not isinstance(data, dict):
        raise ValueError("privilege.yaml bukan mapping YAML yang valid.")

    results = data.get("results", {})
    low_acc = results.get("low_account", {})
    high_acc = results.get("high_account", {})
    probes = results.get("probes", [])
    findings = results.get("findings", [])

    print(f"Project ID : {active_project['project_id']}")
    print(f"Checklist  : {CHECKLIST_ID} {CHECKLIST_NAME}")
    print(f"Status     : {data.get('checklist', {}).get('status', 'unknown')}")
    print(f"Result     : {data.get('assessment', {}).get('result', 'unknown')}")
    print("-" * 72)

    print("[ACCOUNTS]")
    if low_acc:
        print(
            f"  - LOW : {low_acc.get('account_id', '-')}: {low_acc.get('username', '-')} "
            f"| role={low_acc.get('role', '-')} | menus={low_acc.get('menu_url_count', 0)}"
        )
    if high_acc:
        print(
            f"  - HIGH: {high_acc.get('account_id', '-')}: {high_acc.get('username', '-')} "
            f"| role={high_acc.get('role', '-')} | menus={high_acc.get('menu_url_count', 0)}"
        )

    print(f"\n[FINDINGS - PRIVILEGE ESCALATION] ({len(findings)})")
    if not findings:
        print("  - Tidak ada temuan privilege escalation.")
    else:
        for item in findings:
            print(
                f"  - [{item.get('finding_id', '-')}] {item.get('tested_as_account', '-')} "
                f"-> {item.get('url', '-')} (HTTP {item.get('status_code', '-')}) "
                f"| owner={item.get('target_owner_account', '-')}"
            )

    print(f"\n[PROBES] ({len(probes)})")
    if not probes:
        print("  - Belum ada probe.")
    else:
        for probe in probes:
            print(
                f"  - [{probe.get('access_result', '-')}] {probe.get('tested_as_account', '-')} "
                f"-> {probe.get('url', '-')} (HTTP {probe.get('status_code', '-')})"
            )
    return 0


def cmd_show() -> int:
    path = privilege_file()
    if not path.exists():
        print("[INFO] Privilege escalation artifact belum ada.")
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
    path = privilege_file()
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
    path = privilege_file()
    if not path.exists():
        print("[ERROR] privilege.yaml belum ada. Jalankan init/analyze.")
        return 1

    data = load_yaml(path)
    if not isinstance(data, dict):
        print("[ERROR] privilege.yaml bukan mapping YAML.")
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
        print("[FAIL] Privilege Escalation gagal validasi.")
        for err in errors:
            print(f"[FAIL] {err}")
        return 1

    probes_count = len(data.get("results", {}).get("probes", []))
    print("[PASS] Privilege Escalation memenuhi validasi.")
    print(f"[PASS] Checklist : {CHECKLIST_ID} {CHECKLIST_NAME}")
    print(f"[PASS] Project   : {active_project['project_id']}")
    print(f"[PASS] File      : {path}")
    print(f"[PASS] Probes    : {probes_count}")
    print("[PASS] Encoding  : UTF-8 tanpa BOM")
    return 0


def cmd_remove() -> int:
    path = privilege_file()
    if not path.exists():
        print("[INFO] Privilege escalation artifact belum ada.")
        return 0
    path.unlink()
    print("[PASS] Privilege Escalation artifact berhasil dihapus.")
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
  python scripts/authorization/privilege.py init
  python scripts/authorization/privilege.py analyze [--low-account TA-001] [--high-account TA-002] [--urls /admin,/settings] [--login-url URL] [--timeout SEC]
  python scripts/authorization/privilege.py list
  python scripts/authorization/privilege.py show
  python scripts/authorization/privilege.py status
  python scripts/authorization/privilege.py verify
  python scripts/authorization/privilege.py remove
  python scripts/authorization/privilege.py version
  python scripts/authorization/privilege.py --help
"""
    )


def main() -> int:
    args = sys.argv[1:]
    command = args[0].strip().lower() if args else "help"

    if command == "version":
        print(f"BrebesKab-CSIRT-Tools authorization privilege.py v{VERSION}")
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
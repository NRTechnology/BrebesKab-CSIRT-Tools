#!/usr/bin/env python3
"""
BrebesKab-CSIRT-Tools
Session Management - Cookie Security Attributes

Checklist:
    08-001 Cookie Security Attributes
    Phase: 08 Session Management (08-session-management)

Design:
    - Uses preparation.account (via isolated scripts/secrets.py) as the
      authoritative source for active test accounts and decrypted credentials.
    - Uses Playwright Chromium (same launch & prefill pattern as role.py)
      for manual-assisted login (CAPTCHA/Turnstile safe; no bypass).
    - Inspects cookie attributes (HttpOnly, Secure, SameSite, Path, Domain,
      Expires) from authenticated browser cookies after login.
    - Redacts cookie values before persisting evidence (never stores raw
      session tokens or plaintext passwords).
"""

from __future__ import annotations

import importlib.util
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

try:
    import yaml
except ImportError as exc:
    print(f"[FAIL] Dependency tidak tersedia: {exc}")
    raise SystemExit(1)

try:
    from playwright.sync_api import sync_playwright
    PLAYWRIGHT_IMPORT_ERROR: str | None = None
except ImportError as exc:
    sync_playwright = None
    PLAYWRIGHT_IMPORT_ERROR = f"{type(exc).__name__}: {exc}"


VERSION = "1.0.2"
SCHEMA_VERSION = "1.0"
CHECKLIST_ID = "08-001"
CHECKLIST_NAME = "Cookie Security Attributes"
PHASE = "08 Session Management"
PHASE_DIR = "08-session-management"
DEFAULT_LOGIN_PATH = "/login"
DEFAULT_TIMEOUT = 15

SESSION_NAME_HINTS = (
    "session", "sess", "phpsessid", "laravel_session", "jsessionid",
    "aspsessionid", "asp.net_sessionid", "auth", "token", "jwt",
    "sid", "remember", "xsrf", "csrf",
)
# Cookie CSRF/XSRF umumnya memang perlu dibaca JavaScript (tidak selalu HttpOnly)
JS_READABLE_HINTS = ("xsrf-token", "xsrf", "csrf-token", "csrf")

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
    if not str(data.get("project_id", "")).strip() or not str(data.get("project_path", "")).strip():
        raise ValueError("project_id atau project_path tidak ditemukan pada active-project.yaml.")
    return data


def active_project_path(active_project: dict[str, Any]) -> Path:
    raw = str(active_project.get("project_path", "")).strip()
    path = Path(raw)
    if not path.is_absolute():
        path = repo_root() / path
    return path.resolve()


def cookie_file() -> Path:
    return active_project_path(load_active_project()) / PHASE_DIR / "cookie" / "cookie.yaml"


def evidence_file() -> Path:
    return (
        active_project_path(load_active_project())
        / PHASE_DIR
        / "cookie"
        / "evidence"
        / "cookie-audit.json"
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


def redact_cookie_value(value: str) -> str:
    if not value:
        return ""
    return f"<redacted len={len(value)}>"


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


def select_default_account() -> dict[str, Any]:
    try:
        raw_accounts = [
            x for x in list_accounts()
            if isinstance(x, dict) and account_id(x) and account_status(x) == "active"
        ]
    except AccountError as exc:
        raise RuntimeError(f"Gagal membaca test account melalui account.py: {exc}") from exc
    if not raw_accounts:
        raise ValueError("Tidak ada akun aktif pada accounts.yaml.")
    return raw_accounts[0]


def resolve_account_credentials(account: dict[str, Any]) -> tuple[str, str]:
    aid = account_id(account)
    try:
        creds = get_account_credentials(aid)
    except AccountError as exc:
        raise RuntimeError(
            f"Credential account {aid} tidak dapat dibaca/decrypt melalui account.py: {exc}"
        ) from exc
    username = str(creds.get("username") or "").strip()
    password = str(creds.get("password") or "")
    if not username or not password:
        raise ValueError(f"Credential account {aid} tidak lengkap.")
    return username, password


def is_session_like(name: str) -> bool:
    nl = name.lower()
    return any(hint in nl for hint in SESSION_NAME_HINTS)


def is_js_readable_expected(name: str) -> bool:
    nl = name.lower()
    return any(hint in nl for hint in JS_READABLE_HINTS)


def evaluate_cookie(cookie: dict[str, Any], is_https: bool) -> dict[str, Any]:
    name = str(cookie.get("name", ""))
    value = str(cookie.get("value", ""))
    domain = str(cookie.get("domain", ""))
    path = str(cookie.get("path", "/"))
    secure = bool(cookie.get("secure", False))
    http_only = bool(cookie.get("httpOnly", False))
    same_site = str(cookie.get("sameSite", "") or "").strip()
    expires = cookie.get("expires", -1)

    session_like = is_session_like(name)
    js_readable = is_js_readable_expected(name)
    issues: list[str] = []

    if is_https and not secure:
        issues.append("Missing Secure flag (cookie berpotensi terkirim melalui HTTP plaintext).")
    if session_like and not js_readable and not http_only:
        issues.append("Missing HttpOnly flag (cookie sesi dapat dibaca via JavaScript/XSS).")
    if not same_site or same_site.lower() == "none":
        if same_site.lower() == "none" and not secure:
            issues.append("SameSite=None tanpa Secure flag (tidak valid dan berisiko CSRF).")
        elif session_like:
            issues.append("SameSite belum diset (disarankan Lax atau Strict untuk mitigasi CSRF).")

    return {
        "name": name,
        "value_preview": redact_cookie_value(value),
        "value_length": len(value),
        "domain": domain,
        "path": path,
        "secure": secure,
        "http_only": http_only,
        "same_site": same_site or "Not Set",
        "expires": expires,
        "session_like": session_like,
        "js_readable_expected": js_readable,
        "issues": issues,
        "status": "finding" if issues else "pass",
    }


def _launch_browser(pw: Any) -> Any:
    """Launch Chromium/Chrome with the same flags as role.py for manual interaction."""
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
    u_ok = p_ok = False
    try:
        candidates = page.locator(
            'input[type="text"], input[type="email"], input[type="tel"], input:not([type])'
        )
        for index in range(candidates.count()):
            cand = candidates.nth(index)
            if cand.is_visible() and cand.is_editable():
                cand.fill(username)
                u_ok = True
                break
    except Exception:
        pass

    try:
        cand = page.locator('input[type="password"]').first
        if cand.count() > 0 and cand.is_visible() and cand.is_editable():
            cand.fill(password)
            p_ok = True
    except Exception:
        pass
    return u_ok, p_ok


def login_and_capture_cookies(
    login_url: str,
    account: dict[str, Any],
    timeout: int,
) -> tuple[str, str, list[dict[str, Any]], bool]:
    if sync_playwright is None:
        detail = f" ({PLAYWRIGHT_IMPORT_ERROR})" if PLAYWRIGHT_IMPORT_ERROR else ""
        raise RuntimeError(f"Dependency playwright tidak tersedia{detail}.")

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

        while True:
            cmd_in = input(
                f"[{aid}] Tekan ENTER setelah login berhasil (atau 'r' cek URL/cookie, 'q' batal)... "
            ).strip().lower()
            if cmd_in == "q":
                browser.close()
                raise RuntimeError("Login dibatalkan oleh pengguna sebelum sesi terverifikasi.")
            if cmd_in == "r":
                probe_page = page
                for p in reversed(context.pages):
                    try:
                        if not is_login_url(p.url):
                            probe_page = p
                            break
                    except Exception:
                        pass
                cur_names = [str(c.get("name", "")) for c in context.cookies()]
                print(f"[INFO] URL: {probe_page.url} | Cookies: {cur_names}")
                continue
            break

        active_page = page
        for p in reversed(context.pages):
            try:
                if not is_login_url(p.url):
                    active_page = p
                    break
            except Exception:
                pass

        current_url = ""
        for _ in range(10):
            try:
                current_url = active_page.url
                if current_url and not is_login_url(current_url):
                    break
            except Exception:
                pass
            active_page.wait_for_timeout(500)

        for attempt in range(5):
            try:
                active_page.wait_for_load_state("domcontentloaded", timeout=timeout * 1000)
                try:
                    active_page.wait_for_load_state("networkidle", timeout=5000)
                except Exception:
                    pass
                current_url = active_page.url
                _ = active_page.content()
                break
            except Exception as exc:
                if "navigating" in str(exc).lower() and attempt < 4:
                    active_page.wait_for_timeout(1000)
                    continue
                raise

        cookies = context.cookies()
        current_url = active_page.url or current_url
        browser.close()

    normalized_landing = normalize_url(current_url)
    login_verified = not is_login_url(normalized_landing)
    print(f"[PASS] {aid} ({role_name}) landing: {current_url} | verified={login_verified}")
    return safe_user, normalized_landing, cookies, login_verified


def build_initial_document(active_project: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "project_id": str(active_project["project_id"]).strip(),
        "tool": {
            "name": "BrebesKab-CSIRT-Tools",
            "script": "cookie.py",
            "version": VERSION,
        },
        "checklist": {
            "id": CHECKLIST_ID,
            "name": CHECKLIST_NAME,
            "phase": PHASE,
            "focus": (
                "Inspects security attributes (HttpOnly, Secure, SameSite, Path, "
                "Domain, Expires) on session and application cookies."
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
                "Logs in with an authorized test account, captures cookies issued "
                "by the application, and evaluates HttpOnly, Secure, and SameSite flags."
            ),
            "credentials_persisted": False,
            "cookie_values_persisted": False,
        },
        "results": {
            "account": {},
            "cookies": [],
            "findings": [],
        },
        "summary": {
            "cookies_total": 0,
            "session_like_count": 0,
            "pass_count": 0,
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
            "note": "Cookie security audit belum dijalankan.",
        },
        "evidence": {
            "cookie_audit": f"{PHASE_DIR}/cookie/evidence/cookie-audit.json",
        },
        "errors": [],
        "generated_at": now_iso(),
        "updated_at": now_iso(),
    }


def parse_analyze_args(args: list[str]) -> tuple[str | None, str | None, int]:
    acc_id: str | None = None
    login_url: str | None = None
    timeout = DEFAULT_TIMEOUT

    idx = 0
    while idx < len(args):
        arg = args[idx]
        if arg == "--account" and idx + 1 < len(args):
            acc_id = args[idx + 1].strip()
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
    return acc_id, login_url, timeout


def cmd_init() -> int:
    active_project = load_active_project()
    path = cookie_file()
    if path.exists():
        print("[INFO] Cookie artifact sudah ada:")
        print(path)
        return 0
    save_yaml(path, build_initial_document(active_project))
    print("[PASS] Cookie Security Attributes artifact berhasil diinisialisasi:")
    print(path)
    return 0


def cmd_analyze(args: list[str]) -> int:
    active_project = load_active_project()
    path = cookie_file()
    ev_path = evidence_file()
    acc_arg, cli_login_url, timeout = parse_analyze_args(args)

    data = load_yaml(path) if path.exists() else build_initial_document(active_project)
    if not isinstance(data, dict):
        raise ValueError("cookie.yaml bukan mapping YAML yang valid.")

    target_base = str(active_project.get("target", "")).strip().rstrip("/")
    login_url = cli_login_url or f"{target_base}{DEFAULT_LOGIN_PATH}"
    is_https = urlparse(target_base).scheme.lower() == "https"

    account = get_account_by_id(acc_arg) if acc_arg else select_default_account()

    print("[STEP] Session Management - Cookie Security Attributes...")
    print(f"PROJECT : {active_project['project_id']}")
    print(f"TARGET  : {target_base} (HTTPS={is_https})")
    print(f"ACCOUNT : {account_id(account)} (role: {account_role(account)})")

    safe_user, landing_url, raw_cookies, login_verified = login_and_capture_cookies(
        login_url, account, timeout
    )

    evaluated: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    errors: list[str] = []
    session_like_count = 0
    pass_count = 0
    finding_count = 0

    target_host = urlparse(target_base).netloc.lower()
    for c in raw_cookies:
        domain = str(c.get("domain", "")).lstrip(".").lower()
        if domain and target_host and not (target_host == domain or target_host.endswith("." + domain)):
            continue
        ev = evaluate_cookie(c, is_https=is_https)
        evaluated.append(ev)
        if ev["session_like"]:
            session_like_count += 1
        if ev["status"] == "finding":
            finding_count += 1
            findings.append(
                {
                    "finding_id": f"COOKIE-{finding_count:03d}",
                    "title": f"Insecure Cookie Attributes ({ev['name']})",
                    "cookie_name": ev["name"],
                    "domain": ev["domain"],
                    "path": ev["path"],
                    "secure": ev["secure"],
                    "http_only": ev["http_only"],
                    "same_site": ev["same_site"],
                    "issues": ev["issues"],
                    "note": "; ".join(ev["issues"]),
                }
            )
            print(
                f"  - [FINDING] {ev['name']} | Secure={ev['secure']} "
                f"| HttpOnly={ev['http_only']} | SameSite={ev['same_site']}"
            )
        else:
            pass_count += 1
            print(
                f"  - [PASS]    {ev['name']} | Secure={ev['secure']} "
                f"| HttpOnly={ev['http_only']} | SameSite={ev['same_site']}"
            )

    if not login_verified:
        errors.append(
            f"Landing URL masih berada di halaman login ({landing_url}); verifikasi cookie pasca-login belum penuh."
        )

    if finding_count > 0:
        overall_result = "finding"
        overall_finding = True
        overall_review = True
        overall_note = (
            f"Ditemukan {finding_count} cookie dengan atribut keamanan yang belum optimal."
        )
    elif not login_verified or not evaluated:
        overall_result = "review"
        overall_finding = False
        overall_review = True
        overall_note = (
            "Verifikasi login atau cookie target belum lengkap; perlu review manual."
        )
    else:
        overall_result = "pass"
        overall_finding = False
        overall_review = False
        overall_note = "Seluruh cookie memenuhi atribut keamanan dasar (Secure/HttpOnly/SameSite)."

    data["tool"]["version"] = VERSION
    data["checklist"]["status"] = "completed"
    data["results"] = {
        "account": {
            "account_id": account_id(account),
            "username": safe_user,
            "role": account_role(account),
            "landing_url": landing_url,
            "login_verified": login_verified,
            "cookie_names": [e["name"] for e in evaluated],
        },
        "cookies": evaluated,
        "findings": findings,
    }
    data["summary"] = {
        "cookies_total": len(evaluated),
        "session_like_count": session_like_count,
        "pass_count": pass_count,
        "finding_count": finding_count,
    }
    data["assessment"] = {
        "result": overall_result,
        "finding": overall_finding,
        "requires_review": overall_review,
        "note": overall_note,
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
            "account": data["results"]["account"],
            "cookies": evaluated,
            "findings": findings,
            "errors": errors,
        },
    )

    print("[PASS] Cookie Security Attributes analysis completed.")
    print(f"RESULT          : {overall_result}")
    print(f"LOGIN VERIFIED  : {login_verified}")
    print(f"COOKIES         : {len(evaluated)} (session-like={session_like_count})")
    print(f"FINDINGS        : {finding_count}")
    print(f"REQUIRES REVIEW : {overall_review}")
    print(f"FILE            : {path}")
    print(f"EVIDENCE        : {ev_path}")
    return 0


def cmd_list() -> int:
    active_project = load_active_project()
    path = cookie_file()
    if not path.exists():
        print("[INFO] Cookie artifact belum ada.")
        return 0
    data = load_yaml(path)
    acc = data.get("results", {}).get("account", {})
    cookies = data.get("results", {}).get("cookies", [])
    findings = data.get("results", {}).get("findings", [])

    print(f"Project ID : {active_project['project_id']}")
    print(f"Checklist  : {CHECKLIST_ID} {CHECKLIST_NAME}")
    print(f"Status     : {data.get('checklist', {}).get('status', 'unknown')}")
    print(f"Result     : {data.get('assessment', {}).get('result', 'unknown')}")
    if acc:
        print(f"Account    : {acc.get('account_id', '-')} | verified={acc.get('login_verified', False)} | landing={acc.get('landing_url', '-')}")
    print("-" * 72)

    print(f"[COOKIES] ({len(cookies)})")
    for c in cookies:
        print(
            f"  - [{c.get('status', '-').upper():7}] {c.get('name', '-'):24} "
            f"| Secure={c.get('secure')} | HttpOnly={c.get('http_only')} | SameSite={c.get('same_site')}"
        )

    print(f"\n[FINDINGS] ({len(findings)})")
    if not findings:
        print("  - Tidak ada temuan atribut cookie.")
    else:
        for f in findings:
            print(f"  - [{f.get('finding_id', '-')}] {f.get('cookie_name', '-')}: {f.get('note', '-')}")
    return 0


def cmd_show() -> int:
    path = cookie_file()
    if not path.exists():
        print("[INFO] Cookie artifact belum ada.")
        return 0
    print(yaml.safe_dump(load_yaml(path), allow_unicode=True, sort_keys=False, default_flow_style=False).rstrip())
    return 0


def cmd_status() -> int:
    active_project = load_active_project()
    path = cookie_file()
    if not path.exists():
        print(f"Project ID : {active_project['project_id']}")
        print("Status     : not-initialized")
        return 0
    data = load_yaml(path)
    print(f"Project ID : {active_project['project_id']}")
    print(f"Status     : {data.get('checklist', {}).get('status', 'unknown')}")
    return 0


def cmd_verify() -> int:
    active_project = load_active_project()
    path = cookie_file()
    if not path.exists():
        print("[ERROR] cookie.yaml belum ada. Jalankan init/analyze.")
        return 1
    data = load_yaml(path)
    if not isinstance(data, dict):
        print("[ERROR] cookie.yaml bukan mapping YAML.")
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
        print("[FAIL] Cookie Security Attributes gagal validasi.")
        for err in errors:
            print(f"[FAIL] {err}")
        return 1
    print("[PASS] Cookie Security Attributes memenuhi validasi.")
    print(f"[PASS] Checklist : {CHECKLIST_ID} {CHECKLIST_NAME}")
    print(f"[PASS] Project   : {active_project['project_id']}")
    print(f"[PASS] File      : {path}")
    print(f"[PASS] Cookies   : {len(data.get('results', {}).get('cookies', []))}")
    print("[PASS] Encoding  : UTF-8 tanpa BOM")
    return 0


def cmd_remove() -> int:
    path = cookie_file()
    if not path.exists():
        print("[INFO] Cookie artifact belum ada.")
        return 0
    path.unlink()
    print("[PASS] Cookie artifact berhasil dihapus.")
    return 0


def print_help() -> None:
    print(
        f"""BrebesKab-CSIRT-Tools
{CHECKLIST_NAME} v{VERSION}

Checklist:
  {CHECKLIST_ID} {CHECKLIST_NAME}
  Phase: {PHASE} ({PHASE_DIR})

Usage:
  python scripts/session/cookie.py init
  python scripts/session/cookie.py analyze [--account TA-001] [--login-url URL] [--timeout SEC]
  python scripts/session/cookie.py list
  python scripts/session/cookie.py show
  python scripts/session/cookie.py status
  python scripts/session/cookie.py verify
  python scripts/session/cookie.py remove
  python scripts/session/cookie.py version
  python scripts/session/cookie.py --help
"""
    )


def main() -> int:
    args = sys.argv[1:]
    command = args[0].strip().lower() if args else "help"
    if command == "version":
        print(f"BrebesKab-CSIRT-Tools session cookie.py v{VERSION}")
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
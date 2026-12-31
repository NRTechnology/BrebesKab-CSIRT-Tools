#!/usr/bin/env python3
"""
BrebesKab-CSIRT-Tools
Session Management - Concurrent Sessions

Checklist:
    08-006 Concurrent Sessions
    Phase: 08 Session Management (08-session-management)

Design:
    - Uses preparation.account (via isolated scripts/secrets.py) as the
      authoritative source for active test accounts and decrypted credentials.
    - Uses Playwright Chromium (same launch, prefill, and active_page pattern
      as role.py, cookie.py, fixation.py, timeout.py, logout.py, and sid.py)
      for manual-assisted login (CAPTCHA/Turnstile safe; no bypass).
    - Opens N concurrent browser contexts for the same account, captures
      session cookie digests, and replays each session against a protected
      endpoint to verify whether simultaneous sessions stay active.
    - Never persists raw session tokens or plaintext passwords.
"""

from __future__ import annotations

import hashlib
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
except ImportError as exc:
    print(f"[FAIL] Dependency tidak tersedia: {exc}")
    raise SystemExit(1)

try:
    from playwright.sync_api import sync_playwright
    PLAYWRIGHT_IMPORT_ERROR: str | None = None
except ImportError as exc:
    sync_playwright = None
    PLAYWRIGHT_IMPORT_ERROR = f"{type(exc).__name__}: {exc}"


VERSION = "1.0.0"
SCHEMA_VERSION = "1.0"
CHECKLIST_ID = "08-006"
CHECKLIST_NAME = "Concurrent Sessions"
PHASE = "08 Session Management"
PHASE_DIR = "08-session-management"
DEFAULT_LOGIN_PATH = "/login"
DEFAULT_PROBE_PATH = "/home"
DEFAULT_TIMEOUT = 15
DEFAULT_SESSIONS = 2

SESSION_NAME_HINTS = (
    "session", "sess", "phpsessid", "laravel_session", "jsessionid",
    "aspsessionid", "asp.net_sessionid", "auth", "token", "jwt", "sid",
)
DENIED_BODY_MARKERS = (
    "403 forbidden",
    "access denied",
    "session expired",
    "unauthenticated",
    "unauthorized",
)

SCRIPT_DIR = Path(__file__).resolve().parent
SCRIPTS_DIR = SCRIPT_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))


def _load_project_secrets() -> Any:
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


def pool_file() -> Path:
    return active_project_path(load_active_project()) / PHASE_DIR / "pool" / "pool.yaml"


def evidence_file() -> Path:
    return (
        active_project_path(load_active_project())
        / PHASE_DIR
        / "pool"
        / "evidence"
        / "pool-audit.json"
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


def digest_value(value: str) -> str:
    if not value:
        return ""
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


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


def is_session_cookie(name: str) -> bool:
    nl = name.lower()
    return any(hint in nl for hint in SESSION_NAME_HINTS)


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


def _launch_browser(pw: Any) -> Any:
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


def _pick_active_page(context: Any, fallback_page: Any) -> Any:
    for p in reversed(context.pages):
        try:
            if not is_login_url(p.url):
                return p
        except Exception:
            pass
    return fallback_page


def capture_concurrent_sessions(
    login_url: str,
    target_host: str,
    account: dict[str, Any],
    sessions_count: int,
    timeout: int,
) -> tuple[str, str, bool, list[dict[str, Any]], list[list[dict[str, Any]]]]:
    if sync_playwright is None:
        detail = f" ({PLAYWRIGHT_IMPORT_ERROR})" if PLAYWRIGHT_IMPORT_ERROR else ""
        raise RuntimeError(f"Dependency playwright tidak tersedia{detail}.")

    aid = account_id(account)
    role_name = account_role(account)
    username, password = resolve_account_credentials(account)
    safe_user = redact_username(username)

    contexts: list[Any] = []
    slot_meta: list[dict[str, Any]] = []
    slot_cookies_raw: list[list[dict[str, Any]]] = []
    last_landing = login_url
    any_verified = False

    with sync_playwright() as pw:
        browser = _launch_browser(pw)
        try:
            for slot in range(1, sessions_count + 1):
                print()
                print("=" * 72)
                print(f"[LOGIN] Slot {slot}/{sessions_count} | Akun: {aid} ({safe_user}) | role: {role_name}")
                print(f"[LOGIN] Target : {login_url}")
                print("[INFO] Browser emulator dibuka (tanpa custom User-Agent).")

                context = browser.new_context(no_viewport=True)
                contexts.append(context)
                page = context.new_page()
                page.goto(login_url, wait_until="domcontentloaded", timeout=timeout * 1000)
                page.wait_for_timeout(1500)

                u_ok, p_ok = _prefill_browser_credentials(page, username, password)
                if u_ok and p_ok:
                    print("[INFO] Username dan password test account otomatis dimasukkan.")
                else:
                    print(f"[WARN] Auto-fill belum lengkap (username={u_ok}, password={p_ok}).")
                print("[INFO] Challenge/CAPTCHA tidak dibypass; silakan selesaikan secara manual.")
                print("[INFO] Setelah masuk ke dashboard/menu, kembali ke terminal lalu tekan ENTER.")
                print("=" * 72)

                while True:
                    cmd_in = input(
                        f"[{aid} slot#{slot}] Tekan ENTER setelah login berhasil (atau 'r' cek URL/cookie, 'q' batal)... "
                    ).strip().lower()
                    if cmd_in == "q":
                        raise RuntimeError("Pengujian concurrent session dibatalkan oleh pengguna.")
                    if cmd_in == "r":
                        probe_page = _pick_active_page(context, page)
                        cur_names = [str(c.get("name", "")) for c in context.cookies()]
                        print(f"[INFO] URL: {probe_page.url} | Cookies: {cur_names}")
                        continue
                    break

                active_page = _pick_active_page(context, page)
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
                last_landing = normalize_url(current_url)
                verified = not is_login_url(last_landing)
                any_verified = any_verified or verified
                print(f"[PASS] Slot #{slot} landing: {current_url} | verified={verified}")

                filtered: list[dict[str, Any]] = []
                digests: dict[str, str] = {}
                for c in cookies:
                    domain = str(c.get("domain", "")).lstrip(".").lower()
                    if domain and target_host and not (target_host == domain or target_host.endswith("." + domain)):
                        continue
                    filtered.append(c)
                    cname = str(c.get("name", ""))
                    if is_session_cookie(cname):
                        digests[cname] = digest_value(str(c.get("value", "")))

                slot_cookies_raw.append(filtered)
                slot_meta.append(
                    {
                        "slot": slot,
                        "landing_url": last_landing,
                        "login_verified": verified,
                        "session_digests": digests,
                    }
                )
        finally:
            password = ""
            for ctx in contexts:
                try:
                    ctx.close()
                except Exception:
                    pass
            browser.close()

    return safe_user, last_landing, any_verified, slot_meta, slot_cookies_raw


def probe_slot_endpoint(
    cookies: list[dict[str, Any]],
    probe_url: str,
    timeout: int,
) -> dict[str, Any]:
    session = requests.Session()
    for c in cookies:
        name = c.get("name")
        value = c.get("value")
        if name is not None and value is not None:
            session.cookies.set(
                str(name),
                str(value),
                domain=c.get("domain"),
                path=str(c.get("path", "/")),
            )

    resp = session.get(
        probe_url,
        allow_redirects=False,
        timeout=timeout,
        headers={"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
    )
    location = str(resp.headers.get("Location", "")).strip()
    destination = urljoin(probe_url, location) if location else probe_url
    body_lower = resp.text[:4096].lower()

    redirected_to_login = resp.status_code in {301, 302, 303, 307, 308} and is_login_url(destination)
    has_denied_marker = any(m in body_lower for m in DENIED_BODY_MARKERS)

    if resp.status_code in {401, 403} or redirected_to_login or has_denied_marker:
        state = "revoked_or_denied"
    elif resp.status_code == 200:
        state = "active"
    else:
        state = "review"

    return {
        "url": probe_url,
        "status_code": resp.status_code,
        "location": location,
        "destination": destination,
        "redirected_to_login": redirected_to_login,
        "state": state,
    }


def build_initial_document(active_project: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "project_id": str(active_project["project_id"]).strip(),
        "tool": {
            "name": "BrebesKab-CSIRT-Tools",
            "script": "pool.py",
            "version": VERSION,
        },
        "checklist": {
            "id": CHECKLIST_ID,
            "name": CHECKLIST_NAME,
            "phase": PHASE,
            "focus": (
                "Checks whether multiple concurrent sessions for the same account "
                "remain active simultaneously or revoke prior sessions."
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
                "Opens multiple browser contexts for one account, captures session "
                "cookie digests, and probes a protected endpoint per slot."
            ),
            "credentials_persisted": False,
            "cookie_values_persisted": False,
        },
        "results": {
            "account": {},
            "sessions": [],
            "findings": [],
        },
        "summary": {
            "sessions_requested": 0,
            "active_sessions_count": 0,
            "revoked_sessions_count": 0,
            "finding_count": 0,
        },
        "assessment": {
            "result": "not-tested",
            "finding": False,
            "requires_review": False,
            "note": "Concurrent sessions audit belum dijalankan.",
        },
        "evidence": {
            "pool_audit": f"{PHASE_DIR}/pool/evidence/pool-audit.json",
        },
        "errors": [],
        "generated_at": now_iso(),
        "updated_at": now_iso(),
    }


def parse_analyze_args(args: list[str]) -> tuple[str | None, str | None, str, int, int]:
    acc_id: str | None = None
    login_url: str | None = None
    probe_path = DEFAULT_PROBE_PATH
    sessions = DEFAULT_SESSIONS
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
        elif arg == "--probe-path" and idx + 1 < len(args):
            probe_path = args[idx + 1].strip() or DEFAULT_PROBE_PATH
            idx += 2
        elif arg == "--sessions" and idx + 1 < len(args):
            sessions = int(args[idx + 1])
            if sessions < 2:
                raise ValueError("--sessions minimal 2.")
            idx += 2
        elif arg == "--timeout" and idx + 1 < len(args):
            timeout = int(args[idx + 1])
            if timeout <= 0:
                raise ValueError("--timeout harus lebih besar dari 0.")
            idx += 2
        else:
            raise ValueError(f"Opsi tidak dikenal atau nilai kurang: {arg}")
    return acc_id, login_url, probe_path, sessions, timeout


def cmd_init() -> int:
    active_project = load_active_project()
    path = pool_file()
    if path.exists():
        print("[INFO] Pool artifact sudah ada:")
        print(path)
        return 0
    save_yaml(path, build_initial_document(active_project))
    print("[PASS] Concurrent Sessions artifact berhasil diinisialisasi:")
    print(path)
    return 0


def cmd_analyze(args: list[str]) -> int:
    active_project = load_active_project()
    path = pool_file()
    ev_path = evidence_file()
    acc_arg, cli_login_url, probe_path, sessions_count, timeout = parse_analyze_args(args)

    data = load_yaml(path) if path.exists() else build_initial_document(active_project)
    if not isinstance(data, dict):
        raise ValueError("pool.yaml bukan mapping YAML yang valid.")

    target_base = str(active_project.get("target", "")).strip().rstrip("/")
    target_host = urlparse(target_base).netloc.lower()
    login_url = cli_login_url or f"{target_base}{DEFAULT_LOGIN_PATH}"
    probe_url = urljoin(target_base + "/", probe_path.lstrip("/"))
    account = get_account_by_id(acc_arg) if acc_arg else select_default_account()

    print("[STEP] Session Management - Concurrent Sessions...")
    print(f"PROJECT  : {active_project['project_id']}")
    print(f"TARGET   : {target_base}")
    print(f"PROBE    : {probe_url}")
    print(f"SESSIONS : {sessions_count}")
    print(f"ACCOUNT  : {account_id(account)} (role: {account_role(account)})")

    safe_user, landing_url, login_verified, slot_meta, slot_cookies_raw = capture_concurrent_sessions(
        login_url=login_url,
        target_host=target_host,
        account=account,
        sessions_count=sessions_count,
        timeout=timeout,
    )

    errors: list[str] = []
    session_rows: list[dict[str, Any]] = []
    for meta, cookies in zip(slot_meta, slot_cookies_raw):
        try:
            probe = probe_slot_endpoint(cookies, probe_url, timeout)
        except Exception as exc:
            msg = f"Gagal probe slot #{meta['slot']}: {type(exc).__name__}: {exc}"
            errors.append(msg)
            probe = {"url": probe_url, "state": "error"}
        session_rows.append({**meta, "probe": probe})

    active_count = sum(1 for s in session_rows if s["probe"].get("state") == "active")
    revoked_count = sum(1 for s in session_rows if s["probe"].get("state") == "revoked_or_denied")

    findings: list[dict[str, Any]] = []
    if active_count >= 2:
        findings.append(
            {
                "finding_id": "POL-001",
                "title": "Concurrent Sessions Allowed",
                "url": probe_url,
                "active_sessions": active_count,
                "note": (
                    f"{active_count} sesi konkuren untuk akun {account_id(account)} "
                    "tetap aktif secara bersamaan (perlu tinjauan kebijakan)."
                ),
            }
        )

    if not login_verified:
        errors.append(f"Login belum terverifikasi (landing_url={landing_url}).")

    finding_count = len(findings)
    if finding_count > 0:
        overall_result = "finding"
        overall_finding = True
        overall_review = True
        overall_note = f"Ditemukan {active_count} sesi konkuren aktif secara bersamaan."
    elif errors:
        overall_result = "review"
        overall_finding = False
        overall_review = True
        overall_note = "Pengujian sesi konkuren memerlukan review manual."
    else:
        overall_result = "pass"
        overall_finding = False
        overall_review = False
        overall_note = "Sesi sebelumnya otomatis di-revoke saat sesi konkuren dibuat."

    data["tool"]["version"] = VERSION
    data["checklist"]["status"] = "completed"
    data["results"] = {
        "account": {
            "account_id": account_id(account),
            "username": safe_user,
            "role": account_role(account),
            "landing_url": landing_url,
            "login_verified": login_verified,
        },
        "sessions": session_rows,
        "findings": findings,
    }
    data["summary"] = {
        "sessions_requested": sessions_count,
        "active_sessions_count": active_count,
        "revoked_sessions_count": revoked_count,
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
            "sessions": session_rows,
            "findings": findings,
            "errors": errors,
        },
    )

    print("[PASS] Concurrent Sessions analysis completed.")
    print(f"RESULT   : {overall_result}")
    print(f"ACTIVE   : {active_count}/{sessions_count} (revoked={revoked_count})")
    print(f"FINDINGS : {finding_count}")
    print(f"FILE     : {path}")
    print(f"EVIDENCE : {ev_path}")
    return 0


def cmd_list() -> int:
    active_project = load_active_project()
    path = pool_file()
    if not path.exists():
        print("[INFO] Pool artifact belum ada.")
        return 0
    data = load_yaml(path)
    sessions = data.get("results", {}).get("sessions", [])
    findings = data.get("results", {}).get("findings", [])

    print(f"Project ID : {active_project['project_id']}")
    print(f"Checklist  : {CHECKLIST_ID} {CHECKLIST_NAME}")
    print(f"Status     : {data.get('checklist', {}).get('status', 'unknown')}")
    print(f"Result     : {data.get('assessment', {}).get('result', 'unknown')}")
    print("-" * 72)

    print(f"[SESSIONS] ({len(sessions)})")
    for s in sessions:
        p = s.get("probe", {})
        print(
            f"  - Slot #{s.get('slot', '-')} | HTTP {p.get('status_code', '-')} "
            f"| state={p.get('state', '-')} | digests={s.get('session_digests', {})}"
        )

    print(f"\n[FINDINGS] ({len(findings)})")
    if not findings:
        print("  - Tidak ada temuan concurrent sessions.")
    else:
        for f in findings:
            print(f"  - [{f.get('finding_id', '-')}] {f.get('note', '-')}")
    return 0


def cmd_show() -> int:
    path = pool_file()
    if not path.exists():
        print("[INFO] Pool artifact belum ada.")
        return 0
    print(yaml.safe_dump(load_yaml(path), allow_unicode=True, sort_keys=False, default_flow_style=False).rstrip())
    return 0


def cmd_status() -> int:
    active_project = load_active_project()
    path = pool_file()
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
    path = pool_file()
    if not path.exists():
        print("[ERROR] pool.yaml belum ada. Jalankan init/analyze.")
        return 1
    data = load_yaml(path)
    if not isinstance(data, dict):
        print("[ERROR] pool.yaml bukan mapping YAML.")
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
        print("[FAIL] Concurrent Sessions gagal validasi.")
        for err in errors:
            print(f"[FAIL] {err}")
        return 1
    print("[PASS] Concurrent Sessions memenuhi validasi.")
    print(f"[PASS] Checklist : {CHECKLIST_ID} {CHECKLIST_NAME}")
    print(f"[PASS] Project   : {active_project['project_id']}")
    print(f"[PASS] File      : {path}")
    print(f"[PASS] Sessions  : {len(data.get('results', {}).get('sessions', []))}")
    print("[PASS] Encoding  : UTF-8 tanpa BOM")
    return 0


def cmd_remove() -> int:
    path = pool_file()
    if not path.exists():
        print("[INFO] Pool artifact belum ada.")
        return 0
    path.unlink()
    print("[PASS] Pool artifact berhasil dihapus.")
    return 0


def print_help() -> None:
    print(
        f"""BrebesKab-CSIRT-Tools
{CHECKLIST_NAME} v{VERSION}

Checklist:
  {CHECKLIST_ID} {CHECKLIST_NAME}
  Phase: {PHASE} ({PHASE_DIR})

Usage:
  python scripts/session/pool.py init
  python scripts/session/pool.py analyze [--account TA-001] [--login-url URL] [--probe-path /home] [--sessions 2] [--timeout SEC]
  python scripts/session/pool.py list
  python scripts/session/pool.py show
  python scripts/session/pool.py status
  python scripts/session/pool.py verify
  python scripts/session/pool.py remove
  python scripts/session/pool.py version
  python scripts/session/pool.py --help
"""
    )


def main() -> int:
    args = sys.argv[1:]
    command = args[0].strip().lower() if args else "help"
    if command == "version":
        print(f"BrebesKab-CSIRT-Tools session pool.py v{VERSION}")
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
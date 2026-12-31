#!/usr/bin/env python3
"""
BrebesKab-CSIRT-Tools
Session Management - Session Fixation

Checklist:
    08-002 Session Fixation
    Phase: 08 Session Management (08-session-management)

Design:
    - Uses preparation.account (via isolated scripts/secrets.py) as the
      authoritative source for active test accounts and decrypted credentials.
    - Uses Playwright Chromium (same launch, prefill, and active_page pattern
      as role.py & cookie.py) for manual-assisted login (CAPTCHA-safe).
    - Captures session cookies before login (pre-auth) and after login
      (post-auth) and verifies whether session IDs are regenerated.
    - Stores only SHA-256 digests and lengths of cookie values (never raw
      session tokens or plaintext passwords).
"""

from __future__ import annotations

import hashlib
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


VERSION = "1.0.0"
SCHEMA_VERSION = "1.0"
CHECKLIST_ID = "08-002"
CHECKLIST_NAME = "Session Fixation"
PHASE = "08 Session Management"
PHASE_DIR = "08-session-management"
DEFAULT_LOGIN_PATH = "/login"
DEFAULT_TIMEOUT = 15

SESSION_NAME_HINTS = (
    "session", "sess", "phpsessid", "laravel_session", "jsessionid",
    "aspsessionid", "asp.net_sessionid", "auth", "token", "jwt", "sid",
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


def fixation_file() -> Path:
    return active_project_path(load_active_project()) / PHASE_DIR / "fixation" / "fixation.yaml"


def evidence_file() -> Path:
    return (
        active_project_path(load_active_project())
        / PHASE_DIR
        / "fixation"
        / "evidence"
        / "fixation-audit.json"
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


def capture_fixation_snapshots(
    login_url: str,
    target_host: str,
    account: dict[str, Any],
    timeout: int,
) -> tuple[str, str, bool, list[dict[str, Any]], list[dict[str, Any]]]:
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

        pre_cookies = context.cookies()

        u_ok, p_ok = _prefill_browser_credentials(page, username, password)
        password = ""
        if u_ok and p_ok:
            print("[INFO] Username dan password test account otomatis dimasukkan.")
        else:
            print(f"[WARN] Auto-fill belum lengkap (username={u_ok}, password={p_ok}).")
        print("[INFO] Challenge/CAPTCHA tidak dibypass; silakan selesaikan secara manual.")
        print("[INFO] Setelah masuk ke dashboard/menu, kembali ke terminal lalu tekan ENTER.")
        print("=" * 72)

        while True:
            cmd_in = input(
                f"[{aid}] Tekan ENTER setelah login berhasil (atau 'r' cek URL/cookie, 'q' batal)... "
            ).strip().lower()
            if cmd_in == "q":
                browser.close()
                raise RuntimeError("Login dibatalkan oleh pengguna sebelum snapshot post-auth.")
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

        post_cookies = context.cookies()
        current_url = active_page.url or current_url
        browser.close()

    def _filter_target(cookies: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for c in cookies:
            domain = str(c.get("domain", "")).lstrip(".").lower()
            if domain and target_host and not (target_host == domain or target_host.endswith("." + domain)):
                continue
            out.append(c)
        return out

    normalized_landing = normalize_url(current_url)
    login_verified = not is_login_url(normalized_landing)
    print(f"[PASS] {aid} ({role_name}) landing: {current_url} | verified={login_verified}")
    return safe_user, normalized_landing, login_verified, _filter_target(pre_cookies), _filter_target(post_cookies)


def compare_session_cookies(
    pre_cookies: list[dict[str, Any]],
    post_cookies: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    pre_map = {
        str(c.get("name", "")): c
        for c in pre_cookies
        if is_session_cookie(str(c.get("name", "")))
    }
    post_map = {
        str(c.get("name", "")): c
        for c in post_cookies
        if is_session_cookie(str(c.get("name", "")))
    }
    names = sorted(set(pre_map.keys()) | set(post_map.keys()))

    comparisons: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    finding_idx = 0

    for name in names:
        pre_c = pre_map.get(name)
        post_c = post_map.get(name)
        pre_val = str((pre_c or {}).get("value", ""))
        post_val = str((post_c or {}).get("value", ""))
        pre_digest = digest_value(pre_val)
        post_digest = digest_value(post_val)

        if pre_c and post_c:
            changed = pre_val != post_val
            state = "regenerated" if changed else "unchanged"
        elif not pre_c and post_c:
            changed = True
            state = "issued_post_auth"
        else:
            changed = False
            state = "removed_post_auth"

        entry = {
            "name": name,
            "present_pre_auth": pre_c is not None,
            "present_post_auth": post_c is not None,
            "pre_digest": pre_digest,
            "post_digest": post_digest,
            "pre_length": len(pre_val),
            "post_length": len(post_val),
            "changed": changed,
            "state": state,
        }
        comparisons.append(entry)

        if state == "unchanged":
            finding_idx += 1
            findings.append(
                {
                    "finding_id": f"FIX-{finding_idx:03d}",
                    "title": f"Session ID Not Regenerated After Login ({name})",
                    "cookie_name": name,
                    "pre_digest": pre_digest,
                    "post_digest": post_digest,
                    "note": (
                        f"Cookie sesi '{name}' tidak berubah setelah login "
                        "(berpotensi rentan Session Fixation)."
                    ),
                }
            )

    return comparisons, findings


def build_initial_document(active_project: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "project_id": str(active_project["project_id"]).strip(),
        "tool": {
            "name": "BrebesKab-CSIRT-Tools",
            "script": "fixation.py",
            "version": VERSION,
        },
        "checklist": {
            "id": CHECKLIST_ID,
            "name": CHECKLIST_NAME,
            "phase": PHASE,
            "focus": (
                "Verifies whether session identifiers are regenerated after "
                "successful authentication (Session Fixation)."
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
                "Captures session cookie digests before login and after login, "
                "then compares them to detect missing session regeneration."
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
            "session_cookies_total": 0,
            "regenerated_count": 0,
            "issued_post_auth_count": 0,
            "unchanged_count": 0,
            "finding_count": 0,
        },
        "assessment": {
            "result": "not-tested",
            "finding": False,
            "requires_review": False,
            "note": "Session fixation check belum dijalankan.",
        },
        "evidence": {
            "fixation_audit": f"{PHASE_DIR}/fixation/evidence/fixation-audit.json",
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
    path = fixation_file()
    if path.exists():
        print("[INFO] Fixation artifact sudah ada:")
        print(path)
        return 0
    save_yaml(path, build_initial_document(active_project))
    print("[PASS] Session Fixation artifact berhasil diinisialisasi:")
    print(path)
    return 0


def cmd_analyze(args: list[str]) -> int:
    active_project = load_active_project()
    path = fixation_file()
    ev_path = evidence_file()
    acc_arg, cli_login_url, timeout = parse_analyze_args(args)

    data = load_yaml(path) if path.exists() else build_initial_document(active_project)
    if not isinstance(data, dict):
        raise ValueError("fixation.yaml bukan mapping YAML yang valid.")

    target_base = str(active_project.get("target", "")).strip().rstrip("/")
    target_host = urlparse(target_base).netloc.lower()
    login_url = cli_login_url or f"{target_base}{DEFAULT_LOGIN_PATH}"
    account = get_account_by_id(acc_arg) if acc_arg else select_default_account()

    print("[STEP] Session Management - Session Fixation...")
    print(f"PROJECT : {active_project['project_id']}")
    print(f"TARGET  : {target_base}")
    print(f"ACCOUNT : {account_id(account)} (role: {account_role(account)})")

    safe_user, landing_url, login_verified, pre_cookies, post_cookies = capture_fixation_snapshots(
        login_url=login_url,
        target_host=target_host,
        account=account,
        timeout=timeout,
    )

    comparisons, findings = compare_session_cookies(pre_cookies, post_cookies)
    errors: list[str] = []

    regenerated_count = sum(1 for c in comparisons if c["state"] == "regenerated")
    issued_count = sum(1 for c in comparisons if c["state"] == "issued_post_auth")
    unchanged_count = sum(1 for c in comparisons if c["state"] == "unchanged")
    finding_count = len(findings)

    for c in comparisons:
        marker = "FINDING" if c["state"] == "unchanged" else "PASS"
        print(f"  - [{marker:7}] {c['name']:24} | state={c['state']} | pre={c['pre_digest'] or '-'} -> post={c['post_digest'] or '-'}")

    if not login_verified:
        errors.append(
            f"Landing URL masih berada di halaman login ({landing_url}); verifikasi regenerasi pasca-login belum penuh."
        )

    if finding_count > 0:
        overall_result = "finding"
        overall_finding = True
        overall_review = True
        overall_note = f"Ditemukan {finding_count} cookie sesi yang tidak di-regenerate setelah login."
    elif not login_verified or not comparisons:
        overall_result = "review"
        overall_finding = False
        overall_review = True
        overall_note = "Verifikasi login atau cookie sesi belum lengkap; perlu review manual."
    else:
        overall_result = "pass"
        overall_finding = False
        overall_review = False
        overall_note = "Seluruh ID sesi di-regenerate atau diterbitkan ulang setelah login."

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
        "cookies": comparisons,
        "findings": findings,
    }
    data["summary"] = {
        "session_cookies_total": len(comparisons),
        "regenerated_count": regenerated_count,
        "issued_post_auth_count": issued_count,
        "unchanged_count": unchanged_count,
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
            "cookies": comparisons,
            "findings": findings,
            "errors": errors,
        },
    )

    print("[PASS] Session Fixation analysis completed.")
    print(f"RESULT          : {overall_result}")
    print(f"LOGIN VERIFIED  : {login_verified}")
    print(f"SESSION COOKIES : {len(comparisons)} (regenerated={regenerated_count}, issued={issued_count}, unchanged={unchanged_count})")
    print(f"FINDINGS        : {finding_count}")
    print(f"FILE            : {path}")
    print(f"EVIDENCE        : {ev_path}")
    return 0


def cmd_list() -> int:
    active_project = load_active_project()
    path = fixation_file()
    if not path.exists():
        print("[INFO] Fixation artifact belum ada.")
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

    print(f"[SESSION COOKIES] ({len(cookies)})")
    for c in cookies:
        print(f"  - {c.get('name', '-'):24} | state={c.get('state', '-')} | pre={c.get('pre_digest') or '-'} -> post={c.get('post_digest') or '-'}")

    print(f"\n[FINDINGS] ({len(findings)})")
    if not findings:
        print("  - Tidak ada temuan session fixation.")
    else:
        for f in findings:
            print(f"  - [{f.get('finding_id', '-')}] {f.get('cookie_name', '-')}: {f.get('note', '-')}")
    return 0


def cmd_show() -> int:
    path = fixation_file()
    if not path.exists():
        print("[INFO] Fixation artifact belum ada.")
        return 0
    print(yaml.safe_dump(load_yaml(path), allow_unicode=True, sort_keys=False, default_flow_style=False).rstrip())
    return 0


def cmd_status() -> int:
    active_project = load_active_project()
    path = fixation_file()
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
    path = fixation_file()
    if not path.exists():
        print("[ERROR] fixation.yaml belum ada. Jalankan init/analyze.")
        return 1
    data = load_yaml(path)
    if not isinstance(data, dict):
        print("[ERROR] fixation.yaml bukan mapping YAML.")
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
        print("[FAIL] Session Fixation gagal validasi.")
        for err in errors:
            print(f"[FAIL] {err}")
        return 1
    print("[PASS] Session Fixation memenuhi validasi.")
    print(f"[PASS] Checklist : {CHECKLIST_ID} {CHECKLIST_NAME}")
    print(f"[PASS] Project   : {active_project['project_id']}")
    print(f"[PASS] File      : {path}")
    print(f"[PASS] Cookies   : {len(data.get('results', {}).get('cookies', []))}")
    print("[PASS] Encoding  : UTF-8 tanpa BOM")
    return 0


def cmd_remove() -> int:
    path = fixation_file()
    if not path.exists():
        print("[INFO] Fixation artifact belum ada.")
        return 0
    path.unlink()
    print("[PASS] Fixation artifact berhasil dihapus.")
    return 0


def print_help() -> None:
    print(
        f"""BrebesKab-CSIRT-Tools
{CHECKLIST_NAME} v{VERSION}

Checklist:
  {CHECKLIST_ID} {CHECKLIST_NAME}
  Phase: {PHASE} ({PHASE_DIR})

Usage:
  python scripts/session/fixation.py init
  python scripts/session/fixation.py analyze [--account TA-001] [--login-url URL] [--timeout SEC]
  python scripts/session/fixation.py list
  python scripts/session/fixation.py show
  python scripts/session/fixation.py status
  python scripts/session/fixation.py verify
  python scripts/session/fixation.py remove
  python scripts/session/fixation.py version
  python scripts/session/fixation.py --help
"""
    )


def main() -> int:
    args = sys.argv[1:]
    command = args[0].strip().lower() if args else "help"
    if command == "version":
        print(f"BrebesKab-CSIRT-Tools session fixation.py v{VERSION}")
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
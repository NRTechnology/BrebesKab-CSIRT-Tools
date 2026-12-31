#!/usr/bin/env python3
"""
BrebesKab-CSIRT-Tools
Session Management - Session ID Entropy & Format

Checklist:
    08-005 Session ID Entropy & Format
    Phase: 08 Session Management (08-session-management)

Design:
    - Uses preparation.account (via isolated scripts/secrets.py) as the
      authoritative source for active test accounts and decrypted credentials.
    - Uses Playwright Chromium (same launch, prefill, and active_page pattern
      as role.py, cookie.py, fixation.py, timeout.py, and logout.py) for
      manual-assisted login (CAPTCHA/Turnstile safe; no bypass).
    - Collects session cookie samples across login/reload cycles, computes
      Shannon entropy and format heuristics, and records SHA-256 digests.
    - Never persists raw session tokens or plaintext passwords.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import math
import re
import sys
from collections import Counter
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
CHECKLIST_ID = "08-005"
CHECKLIST_NAME = "Session ID Entropy & Format"
PHASE = "08 Session Management"
PHASE_DIR = "08-session-management"
DEFAULT_LOGIN_PATH = "/login"
DEFAULT_TIMEOUT = 15
DEFAULT_SAMPLES = 2

SESSION_NAME_HINTS = (
    "session", "sess", "phpsessid", "laravel_session", "jsessionid",
    "aspsessionid", "asp.net_sessionid", "auth", "token", "jwt", "sid",
    "xsrf", "csrf",
)

RE_HEX = re.compile(r"^[0-9a-fA-F]+$")
RE_NUMERIC = re.compile(r"^[0-9]+$")
RE_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
RE_JWT = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")
RE_BASE64 = re.compile(r"^[A-Za-z0-9+/=%_-]+$")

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


def sid_file() -> Path:
    return active_project_path(load_active_project()) / PHASE_DIR / "sid" / "sid.yaml"


def evidence_file() -> Path:
    return (
        active_project_path(load_active_project())
        / PHASE_DIR
        / "sid"
        / "evidence"
        / "sid-audit.json"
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


def shannon_entropy_per_char(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    entropy = 0.0
    for count in counts.values():
        prob = count / length
        entropy -= prob * math.log2(prob)
    return round(entropy, 4)


def detect_format(value: str) -> str:
    if not value:
        return "empty"
    if RE_UUID.match(value):
        return "uuid"
    if RE_JWT.match(value):
        return "jwt"
    if RE_NUMERIC.match(value):
        return "numeric"
    if RE_HEX.match(value):
        return "hex"
    if RE_BASE64.match(value):
        return "base64_or_url_safe"
    return "opaque"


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


def collect_session_samples(
    login_url: str,
    target_host: str,
    account: dict[str, Any],
    samples_count: int,
    timeout: int,
) -> tuple[str, str, bool, list[dict[str, Any]]]:
    if sync_playwright is None:
        detail = f" ({PLAYWRIGHT_IMPORT_ERROR})" if PLAYWRIGHT_IMPORT_ERROR else ""
        raise RuntimeError(f"Dependency playwright tidak tersedia{detail}.")

    aid = account_id(account)
    role_name = account_role(account)
    username, password = resolve_account_credentials(account)
    safe_user = redact_username(username)

    collected_rows: list[dict[str, Any]] = []
    last_landing = login_url
    any_verified = False

    with sync_playwright() as pw:
        browser = _launch_browser(pw)
        for sample_idx in range(1, samples_count + 1):
            print()
            print("=" * 72)
            print(f"[LOGIN] Sample {sample_idx}/{samples_count} | Akun: {aid} ({safe_user}) | role: {role_name}")
            print(f"[LOGIN] Target : {login_url}")
            print("[INFO] Browser emulator dibuka (tanpa custom User-Agent).")

            context = browser.new_context(no_viewport=True)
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
                    f"[{aid} #{sample_idx}] Tekan ENTER setelah login berhasil (atau 'r' cek URL/cookie, 'q' batal)... "
                ).strip().lower()
                if cmd_in == "q":
                    context.close()
                    browser.close()
                    raise RuntimeError("Pengambilan sampel dibatalkan oleh pengguna.")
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
            context.close()

            last_landing = normalize_url(current_url)
            verified = not is_login_url(last_landing)
            any_verified = any_verified or verified
            print(f"[PASS] Sample #{sample_idx} landing: {current_url} | verified={verified}")

            for c in cookies:
                domain = str(c.get("domain", "")).lstrip(".").lower()
                if domain and target_host and not (target_host == domain or target_host.endswith("." + domain)):
                    continue
                name = str(c.get("name", ""))
                if not is_session_cookie(name):
                    continue
                val = str(c.get("value", ""))
                ent = shannon_entropy_per_char(val)
                fmt = detect_format(val)
                issues: list[str] = []
                if len(val) < 16:
                    issues.append("Panjang ID sesi terlalu pendek (< 16 karakter).")
                if fmt == "numeric":
                    issues.append("Format ID sesi murni numerik (mudah ditebak).")
                if len(val) >= 8 and ent < 3.5:
                    issues.append(f"Entropi per karakter rendah ({ent} bits/char).")

                collected_rows.append(
                    {
                        "sample": sample_idx,
                        "name": name,
                        "digest": digest_value(val),
                        "length": len(val),
                        "format": fmt,
                        "entropy_per_char": ent,
                        "estimated_entropy_bits": round(ent * len(val), 2),
                        "issues": issues,
                        "status": "finding" if issues else "pass",
                    }
                )

        password = ""
        browser.close()

    return safe_user, last_landing, any_verified, collected_rows


def build_initial_document(active_project: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "project_id": str(active_project["project_id"]).strip(),
        "tool": {
            "name": "BrebesKab-CSIRT-Tools",
            "script": "sid.py",
            "version": VERSION,
        },
        "checklist": {
            "id": CHECKLIST_ID,
            "name": CHECKLIST_NAME,
            "phase": PHASE,
            "focus": (
                "Analyzes session identifier length, format, uniqueness across "
                "samples, and Shannon entropy."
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
                "Captures post-login session cookie samples, computes SHA-256 "
                "digests, format heuristics, and Shannon entropy per character."
            ),
            "credentials_persisted": False,
            "cookie_values_persisted": False,
        },
        "results": {
            "account": {},
            "samples": [],
            "uniqueness": [],
            "findings": [],
        },
        "summary": {
            "samples_requested": 0,
            "session_samples_total": 0,
            "unique_digests_total": 0,
            "finding_count": 0,
        },
        "assessment": {
            "result": "not-tested",
            "finding": False,
            "requires_review": False,
            "note": "Session ID entropy audit belum dijalankan.",
        },
        "evidence": {
            "sid_audit": f"{PHASE_DIR}/sid/evidence/sid-audit.json",
        },
        "errors": [],
        "generated_at": now_iso(),
        "updated_at": now_iso(),
    }


def parse_analyze_args(args: list[str]) -> tuple[str | None, str | None, int, int]:
    acc_id: str | None = None
    login_url: str | None = None
    samples = DEFAULT_SAMPLES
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
        elif arg == "--samples" and idx + 1 < len(args):
            samples = int(args[idx + 1])
            if samples <= 0:
                raise ValueError("--samples harus lebih besar dari 0.")
            idx += 2
        elif arg == "--timeout" and idx + 1 < len(args):
            timeout = int(args[idx + 1])
            if timeout <= 0:
                raise ValueError("--timeout harus lebih besar dari 0.")
            idx += 2
        else:
            raise ValueError(f"Opsi tidak dikenal atau nilai kurang: {arg}")
    return acc_id, login_url, samples, timeout


def cmd_init() -> int:
    active_project = load_active_project()
    path = sid_file()
    if path.exists():
        print("[INFO] SID artifact sudah ada:")
        print(path)
        return 0
    save_yaml(path, build_initial_document(active_project))
    print("[PASS] Session ID Entropy & Format artifact berhasil diinisialisasi:")
    print(path)
    return 0


def cmd_analyze(args: list[str]) -> int:
    active_project = load_active_project()
    path = sid_file()
    ev_path = evidence_file()
    acc_arg, cli_login_url, samples_count, timeout = parse_analyze_args(args)

    data = load_yaml(path) if path.exists() else build_initial_document(active_project)
    if not isinstance(data, dict):
        raise ValueError("sid.yaml bukan mapping YAML yang valid.")

    target_base = str(active_project.get("target", "")).strip().rstrip("/")
    target_host = urlparse(target_base).netloc.lower()
    login_url = cli_login_url or f"{target_base}{DEFAULT_LOGIN_PATH}"
    account = get_account_by_id(acc_arg) if acc_arg else select_default_account()

    print("[STEP] Session Management - Session ID Entropy & Format...")
    print(f"PROJECT : {active_project['project_id']}")
    print(f"TARGET  : {target_base}")
    print(f"SAMPLES : {samples_count}")
    print(f"ACCOUNT : {account_id(account)} (role: {account_role(account)})")

    safe_user, landing_url, login_verified, sample_rows = collect_session_samples(
        login_url=login_url,
        target_host=target_host,
        account=account,
        samples_count=samples_count,
        timeout=timeout,
    )

    by_name: dict[str, list[dict[str, Any]]] = {}
    for row in sample_rows:
        by_name.setdefault(row["name"], []).append(row)

    uniqueness: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    finding_idx = 0

    for name, rows in sorted(by_name.items()):
        digests = [r["digest"] for r in rows if r["digest"]]
        unique_digests = len(set(digests))
        uniqueness.append(
            {
                "name": name,
                "samples_count": len(rows),
                "unique_digests": unique_digests,
                "all_distinct": unique_digests == len(rows) if len(rows) > 1 else True,
            }
        )
        for r in rows:
            for issue in r["issues"]:
                finding_idx += 1
                findings.append(
                    {
                        "finding_id": f"SID-{finding_idx:03d}",
                        "title": f"Weak Session ID Property ({name} #{r['sample']})",
                        "cookie_name": name,
                        "sample": r["sample"],
                        "note": issue,
                    }
                )

    errors: list[str] = []
    if not login_verified:
        errors.append(f"Login belum terverifikasi (landing_url={landing_url}).")

    finding_count = len(findings)
    if finding_count > 0:
        overall_result = "finding"
        overall_finding = True
        overall_review = True
        overall_note = f"Ditemukan {finding_count} indikasi kelemahan panjang/format/entropi ID sesi."
    elif errors or not sample_rows:
        overall_result = "review"
        overall_finding = False
        overall_review = True
        overall_note = "Sampel ID sesi belum lengkap atau perlu review manual."
    else:
        overall_result = "pass"
        overall_finding = False
        overall_review = False
        overall_note = "Panjang, format, dan entropi ID sesi memenuhi kriteria dasar."

    unique_digests_total = len({r["digest"] for r in sample_rows if r["digest"]})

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
        "samples": sample_rows,
        "uniqueness": uniqueness,
        "findings": findings,
    }
    data["summary"] = {
        "samples_requested": samples_count,
        "session_samples_total": len(sample_rows),
        "unique_digests_total": unique_digests_total,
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
            "samples": sample_rows,
            "uniqueness": uniqueness,
            "findings": findings,
            "errors": errors,
        },
    )

    print("[PASS] Session ID Entropy & Format analysis completed.")
    print(f"RESULT   : {overall_result}")
    print(f"SAMPLES  : {len(sample_rows)} (unique digests={unique_digests_total})")
    print(f"FINDINGS : {finding_count}")
    print(f"FILE     : {path}")
    print(f"EVIDENCE : {ev_path}")
    return 0


def cmd_list() -> int:
    active_project = load_active_project()
    path = sid_file()
    if not path.exists():
        print("[INFO] SID artifact belum ada.")
        return 0
    data = load_yaml(path)
    samples = data.get("results", {}).get("samples", [])
    findings = data.get("results", {}).get("findings", [])

    print(f"Project ID : {active_project['project_id']}")
    print(f"Checklist  : {CHECKLIST_ID} {CHECKLIST_NAME}")
    print(f"Status     : {data.get('checklist', {}).get('status', 'unknown')}")
    print(f"Result     : {data.get('assessment', {}).get('result', 'unknown')}")
    print("-" * 72)

    print(f"[SAMPLES] ({len(samples)})")
    for s in samples:
        print(
            f"  - #{s.get('sample', '-')} {s.get('name', '-'):22} "
            f"| len={s.get('length')} | fmt={s.get('format')} | ent={s.get('entropy_per_char')}"
        )

    print(f"\n[FINDINGS] ({len(findings)})")
    if not findings:
        print("  - Tidak ada temuan entropi/format session ID.")
    else:
        for f in findings:
            print(f"  - [{f.get('finding_id', '-')}] {f.get('cookie_name', '-')}: {f.get('note', '-')}")
    return 0


def cmd_show() -> int:
    path = sid_file()
    if not path.exists():
        print("[INFO] SID artifact belum ada.")
        return 0
    print(yaml.safe_dump(load_yaml(path), allow_unicode=True, sort_keys=False, default_flow_style=False).rstrip())
    return 0


def cmd_status() -> int:
    active_project = load_active_project()
    path = sid_file()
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
    path = sid_file()
    if not path.exists():
        print("[ERROR] sid.yaml belum ada. Jalankan init/analyze.")
        return 1
    data = load_yaml(path)
    if not isinstance(data, dict):
        print("[ERROR] sid.yaml bukan mapping YAML.")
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
        print("[FAIL] Session ID Entropy & Format gagal validasi.")
        for err in errors:
            print(f"[FAIL] {err}")
        return 1
    print("[PASS] Session ID Entropy & Format memenuhi validasi.")
    print(f"[PASS] Checklist : {CHECKLIST_ID} {CHECKLIST_NAME}")
    print(f"[PASS] Project   : {active_project['project_id']}")
    print(f"[PASS] File      : {path}")
    print(f"[PASS] Samples   : {len(data.get('results', {}).get('samples', []))}")
    print("[PASS] Encoding  : UTF-8 tanpa BOM")
    return 0


def cmd_remove() -> int:
    path = sid_file()
    if not path.exists():
        print("[INFO] SID artifact belum ada.")
        return 0
    path.unlink()
    print("[PASS] SID artifact berhasil dihapus.")
    return 0


def print_help() -> None:
    print(
        f"""BrebesKab-CSIRT-Tools
{CHECKLIST_NAME} v{VERSION}

Checklist:
  {CHECKLIST_ID} {CHECKLIST_NAME}
  Phase: {PHASE} ({PHASE_DIR})

Usage:
  python scripts/session/sid.py init
  python scripts/session/sid.py analyze [--account TA-001] [--login-url URL] [--samples 2] [--timeout SEC]
  python scripts/session/sid.py list
  python scripts/session/sid.py show
  python scripts/session/sid.py status
  python scripts/session/sid.py verify
  python scripts/session/sid.py remove
  python scripts/session/sid.py version
  python scripts/session/sid.py --help
"""
    )


def main() -> int:
    args = sys.argv[1:]
    command = args[0].strip().lower() if args else "help"
    if command == "version":
        print(f"BrebesKab-CSIRT-Tools session sid.py v{VERSION}")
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
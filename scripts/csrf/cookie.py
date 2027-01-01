#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Checklist 12-003 Session Cookie SameSite & Attribute Audit.

Passive audit of cookie security attributes (`SameSite`, `Secure`, `HttpOnly`,
`Domain`, `Path`) from HTTP `Set-Cookie` headers, `12-001` discovery context,
or Playwright browser context cookies under `<project_root>/12-csrf/cookie`.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any, Dict, List

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

try:
    from csrf.core import (
        DEFAULT_TIMEOUT,
        CoreError,
        active_project,
        artifact_path,
        build_http_session,
        evidence_path,
        fetch_same_origin_text,
        load_session_records,
        load_yaml,
        resolve_target_url,
        sha256_text,
    )
    from csrf.store import (
        build_artifact_payload,
        build_evidence_payload,
        load_module_artifact,
        remove_module_outputs,
        save_module_outputs,
        verify_module_outputs,
    )
    from csrf.web import (
        BrowserError,
        build_auth_headers,
        collect_csrf_snapshot,
        inject_session_cookies,
        is_playwright_available,
        open_page,
    )
except ImportError:
    from core import (  # type: ignore[no-redef]
        DEFAULT_TIMEOUT,
        CoreError,
        active_project,
        artifact_path,
        build_http_session,
        evidence_path,
        fetch_same_origin_text,
        load_session_records,
        load_yaml,
        resolve_target_url,
        sha256_text,
    )
    from store import (  # type: ignore[no-redef]
        build_artifact_payload,
        build_evidence_payload,
        load_module_artifact,
        remove_module_outputs,
        save_module_outputs,
        verify_module_outputs,
    )
    from web import (  # type: ignore[no-redef]
        BrowserError,
        build_auth_headers,
        collect_csrf_snapshot,
        inject_session_cookies,
        is_playwright_available,
        open_page,
    )

SCRIPT_NAME = "cookie.py"
SCRIPT_VERSION = "1.0.0"
CHECKLIST_ID = "12-003"
MODULE_SLUG = "cookie"

SESSION_COOKIE_RE = re.compile(
    r"(session|sess|sid|auth|token|jwt|php|jsession|aspnet|laravel)",
    flags=re.IGNORECASE,
)


def audit_cookie_metadata(cookie: Dict[str, Any], source: str) -> Dict[str, Any]:
    """Audit cookie flags without persisting raw values."""
    name = str(cookie.get("name") or "").strip()
    domain = str(cookie.get("domain") or "").strip()
    path = str(cookie.get("path") or "/").strip()
    http_only = bool(cookie.get("httpOnly"))
    secure = bool(cookie.get("secure"))
    same_site = str(cookie.get("sameSite") or "").strip().capitalize()
    if same_site == "Lax":
        same_site_norm = "Lax"
    elif same_site == "Strict":
        same_site_norm = "Strict"
    elif same_site == "None":
        same_site_norm = "None"
    else:
        same_site_norm = "Unspecified"

    looks_session = bool(SESSION_COOKIE_RE.search(name))
    signals: List[str] = []
    if same_site_norm == "Unspecified":
        signals.append("samesite_unspecified")
    if same_site_norm == "None" and not secure:
        signals.append("samesite_none_without_secure")
    if looks_session and not http_only:
        signals.append("session_cookie_missing_httponly")
    if looks_session and not secure:
        signals.append("session_cookie_missing_secure")

    requires_review = bool(
        (same_site_norm == "None" and not secure)
        or (looks_session and same_site_norm == "Unspecified")
    )

    return {
        "status": "completed",
        "source": source,
        "cookie_hash": sha256_text(f"{name}|{domain}|{path}")[:16],
        "looks_session_cookie": looks_session,
        "domain": domain,
        "path": path,
        "http_only": http_only,
        "secure": secure,
        "same_site": same_site_norm,
        "signals": signals,
        "requires_review": requires_review,
        "automatic_finding": False,
    }


def _records_from_discovery(project_root: Path) -> List[Dict[str, Any]]:
    dpath = project_root / "12-csrf" / "discovery" / "discovery.yaml"
    if not dpath.exists():
        return []
    data = load_yaml(dpath)
    if not isinstance(data, dict):
        return []

    out: List[Dict[str, Any]] = []
    for rec in data.get("records") or []:
        if not isinstance(rec, dict):
            continue
        for c in rec.get("context_cookies") or []:
            if isinstance(c, dict):
                out.append(audit_cookie_metadata(c, "discovery_context_cookies"))
    return out


def cmd_version(_: argparse.Namespace) -> int:
    print(f"BrebesKab-CSIRT-Tools {SCRIPT_NAME}\nVersion   : {SCRIPT_VERSION}\nChecklist : {CHECKLIST_ID}")
    return 0


def cmd_init(args: argparse.Namespace) -> int:
    _, root, pid = active_project()
    target = resolve_target_url(root, args.target)
    spath, records = load_session_records(root, pid, target, session_id=args.session_id)
    artifact = build_artifact_payload(
        project_id=pid,
        project_root=root,
        checklist_id=CHECKLIST_ID,
        script_name=SCRIPT_NAME,
        script_version=SCRIPT_VERSION,
        target_url=target,
        status="initialized",
        records=[],
        summary={
            "targets_checked": 0,
            "completed": 0,
            "skipped": 0,
            "request_errors": 0,
            "requires_review": 0,
            "findings": 0,
            "automatic_findings": 0,
            "executed_payloads": 0,
            "automatic_execution": 0,
            "human_interaction_not_completed": 0,
        },
        extra={"session_id": args.session_id or "", "session_records_available": len(records)},
        browser_simulator=False,
        session_path_used=spath,
    )
    ap, _ = save_module_outputs(project_root=root, slug=MODULE_SLUG, artifact=artifact)
    print(f"[PASS] 12-003 init selesai: {ap}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    _, root, pid = active_project()
    target = resolve_target_url(root, args.target)
    spath, records = load_session_records(root, pid, target, session_id=args.session_id)

    audited = _records_from_discovery(root) if args.from_discovery else []
    if not audited:
        http = build_http_session(records, target)
        fetched = fetch_same_origin_text(http, target, target, timeout=args.timeout)
        if fetched.get("status") != "completed":
            audited.append({"url": target, "status": fetched.get("status"), "fetch": fetched})
        else:
            for c in http.cookies:
                audited.append(
                    audit_cookie_metadata(
                        {
                            "name": c.name,
                            "domain": c.domain or "",
                            "path": c.path or "/",
                            "httpOnly": bool(c._rest.get("HttpOnly")),  # type: ignore[attr-defined]
                            "secure": bool(c.secure),
                            "sameSite": str(c._rest.get("SameSite") or ""),  # type: ignore[attr-defined]
                        },
                        "http_jar",
                    )
                )

    artifact = build_artifact_payload(
        project_id=pid,
        project_root=root,
        checklist_id=CHECKLIST_ID,
        script_name=SCRIPT_NAME,
        script_version=SCRIPT_VERSION,
        target_url=target,
        status="completed",
        records=audited,
        extra={"method": "requests", "from_discovery": bool(args.from_discovery)},
        browser_simulator=False,
        session_path_used=spath,
    )
    evidence = build_evidence_payload(
        project_id=pid,
        checklist_id=CHECKLIST_ID,
        target_url=target,
        method="requests",
        records=audited,
    )
    ap, ep = save_module_outputs(project_root=root, slug=MODULE_SLUG, artifact=artifact, evidence=evidence)
    print(f"[PASS] 12-003 selesai ({len(audited)} cookie) -> {ap} | {ep}")
    return 0


def cmd_browser_run(args: argparse.Namespace) -> int:
    if not is_playwright_available():
        raise BrowserError("Playwright belum terpasang.")
    from playwright.sync_api import sync_playwright

    _, root, pid = active_project()
    target = resolve_target_url(root, args.target)
    spath, records = load_session_records(root, pid, target, session_id=args.session_id)
    headless = False if args.headed else bool(args.headless)
    if not args.headed and not args.headless:
        headless = False

    audited: List[Dict[str, Any]] = []
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=headless)
        context = browser.new_context(ignore_https_errors=args.ignore_https_errors)
        inject_session_cookies(context, records, target)
        headers = build_auth_headers(records)
        if headers:
            context.set_extra_http_headers(headers)
        page = context.new_page()

        nav = open_page(page, target, target, timeout_seconds=args.timeout, pause_on_challenge=not headless)
        if nav.get("status") != "completed":
            audited.append({"url": target, "status": nav.get("status"), "navigation": nav})
        else:
            snap = collect_csrf_snapshot(page, context=context, target_url=target)
            for c in snap.get("context_cookies") or []:
                if isinstance(c, dict):
                    audited.append(audit_cookie_metadata(c, "browser_context"))
        browser.close()

    artifact = build_artifact_payload(
        project_id=pid,
        project_root=root,
        checklist_id=CHECKLIST_ID,
        script_name=SCRIPT_NAME,
        script_version=SCRIPT_VERSION,
        target_url=target,
        status="completed",
        records=audited,
        extra={"method": "browser-simulator", "headless": headless},
        browser_simulator=True,
        session_path_used=spath,
    )
    evidence = build_evidence_payload(
        project_id=pid,
        checklist_id=CHECKLIST_ID,
        target_url=target,
        method="browser-simulator",
        records=audited,
    )
    ap, ep = save_module_outputs(project_root=root, slug=MODULE_SLUG, artifact=artifact, evidence=evidence)
    print(f"[PASS] 12-003 browser-run selesai ({len(audited)} cookie) -> {ap} | {ep}")
    return 0


def cmd_show(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    try:
        ap, data = load_module_artifact(root, MODULE_SLUG)
    except FileNotFoundError:
        print("[INFO] Artifact 12-003 belum ada.")
        return 0
    res = data.get("results") or {}
    print(
        f"Checklist : {CHECKLIST_ID}\n"
        f"Status    : {res.get('status', '-')}\n"
        f"Checked   : {res.get('targets_checked', 0)}\n"
        f"Review    : {res.get('requires_review', 0)}\n"
        f"Artifact  : {ap}"
    )
    return 0


def cmd_verify(_: argparse.Namespace) -> int:
    _, root, pid = active_project()
    ok, errors = verify_module_outputs(
        project_root=root,
        project_id=pid,
        checklist_id=CHECKLIST_ID,
        slug=MODULE_SLUG,
        require_evidence=False,
    )
    ap = artifact_path(root, MODULE_SLUG)
    ep = evidence_path(root, MODULE_SLUG)
    if (
        ap.exists()
        and str((load_module_artifact(root, MODULE_SLUG)[1].get("results") or {}).get("status") or "") == "completed"
        and not ep.exists()
    ):
        errors.append(f"Evidence JSON wajib ada: {ep}")
        ok = False
    if not ok:
        for e in errors:
            print(f"[FAIL] {e}")
        return 1
    print(f"[PASS] 12-003 verify OK -> {ap}")
    return 0


def cmd_remove(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    removed, mdir = remove_module_outputs(root, MODULE_SLUG)
    print(f"[PASS] Dihapus: {mdir}" if removed else "[INFO] Direktori 12-003 belum ada.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="BrebesKab-CSIRT-Tools 12-003 CSRF Cookie Audit")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("version").set_defaults(func=cmd_version)

    p_init = sub.add_parser("init")
    p_init.add_argument("--target", default=None)
    p_init.add_argument("--session-id", default=None)
    p_init.set_defaults(func=cmd_init)

    p_run = sub.add_parser("run")
    p_run.add_argument("--target", default=None)
    p_run.add_argument("--session-id", default=None)
    p_run.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    p_run.add_argument("--from-discovery", action="store_true")
    p_run.set_defaults(func=cmd_run)

    p_br = sub.add_parser("browser-run")
    p_br.add_argument("--target", default=None)
    p_br.add_argument("--session-id", default=None)
    p_br.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    p_br.add_argument("--headed", action="store_true")
    p_br.add_argument("--headless", action="store_true")
    p_br.add_argument("--ignore-https-errors", action="store_true")
    p_br.set_defaults(func=cmd_browser_run)

    sub.add_parser("show").set_defaults(func=cmd_show)
    sub.add_parser("status").set_defaults(func=cmd_show)
    sub.add_parser("verify").set_defaults(func=cmd_verify)
    sub.add_parser("remove").set_defaults(func=cmd_remove)
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        return 130
    except (CoreError, BrowserError, FileNotFoundError, ValueError) as exc:
        print(f"[FAIL] {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
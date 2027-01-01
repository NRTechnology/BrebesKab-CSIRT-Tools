#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Checklist 12-004 Origin & Referer Validation Signals.

Passive/controlled audit of `Origin` and `Referer` handling signals on
same-origin targets and mutation endpoints discovered in `12-001`
(`discovery.yaml`), checking baseline header posture, cross-origin/null
`Origin` header behavior on safe/read-only probes or OPTIONS preflight,
and CORS/CSRF-relevant response headers. Artifacts are stored under
`<project_root>/12-csrf/origin`.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import requests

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
        load_session_records,
        load_yaml,
        redact_headers,
        resolve_target_url,
        same_origin,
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
        load_session_records,
        load_yaml,
        redact_headers,
        resolve_target_url,
        same_origin,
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
        inject_session_cookies,
        is_playwright_available,
        open_page,
    )

SCRIPT_NAME = "origin.py"
SCRIPT_VERSION = "1.0.0"
CHECKLIST_ID = "12-004"
MODULE_SLUG = "origin"


def _candidate_endpoints_from_discovery(project_root: Path, target_url: str, limit: int = 10) -> List[str]:
    dpath = project_root / "12-csrf" / "discovery" / "discovery.yaml"
    urls: List[str] = [target_url]
    if not dpath.exists():
        return urls
    try:
        data = load_yaml(dpath)
    except Exception:
        return urls
    if not isinstance(data, dict):
        return urls

    idx = data.get("surface_index") if isinstance(data.get("surface_index"), dict) else {}
    for item in idx.get("mutation_forms") or []:
        if not isinstance(item, dict):
            continue
        action = str(item.get("action_url") or "").strip()
        if action and same_origin(action, target_url) and action not in urls:
            urls.append(action)
        if len(urls) >= limit:
            break
    return urls


def _header_lookup(headers: Dict[str, Any], name: str) -> str:
    want = name.lower()
    for k, v in (headers or {}).items():
        if str(k).lower() == want:
            return str(v or "")
    return ""


def _probe_origin_headers(
    session: requests.Session,
    url: str,
    target_url: str,
    timeout: int,
    include_preflight: bool = True,
) -> Dict[str, Any]:
    """Send safe/read-only GET probes with varying Origin/Referer headers and optional OPTIONS."""
    if not same_origin(url, target_url):
        return {"url": url, "status": "skipped", "reason": "cross_origin_blocked"}

    parsed = urlparse(target_url)
    same_origin_val = f"{parsed.scheme}://{parsed.netloc}"
    foreign_origin_val = "https://evil.example.invalid"

    variants: List[Dict[str, Optional[str]]] = [
        {"label": "baseline", "Origin": None, "Referer": None},
        {"label": "same_origin", "Origin": same_origin_val, "Referer": f"{same_origin_val}/"},
        {"label": "foreign_origin", "Origin": foreign_origin_val, "Referer": f"{foreign_origin_val}/"},
        {"label": "null_origin", "Origin": "null", "Referer": None},
    ]

    probe_results: List[Dict[str, Any]] = []
    for var in variants:
        hdrs: Dict[str, str] = {}
        if var["Origin"] is not None:
            hdrs["Origin"] = var["Origin"]
        if var["Referer"] is not None:
            hdrs["Referer"] = var["Referer"]
        try:
            resp = session.get(url, headers=hdrs, timeout=timeout, allow_redirects=False)
            rh = dict(resp.headers)
            acao = _header_lookup(rh, "Access-Control-Allow-Origin")
            acac = _header_lookup(rh, "Access-Control-Allow-Credentials")
            probe_results.append(
                {
                    "variant": var["label"],
                    "sent_origin": var["Origin"] or "",
                    "http_status": resp.status_code,
                    "acao": acao,
                    "acac": acac,
                    "reflects_foreign_origin": bool(acao == foreign_origin_val),
                    "wildcard_with_credentials": bool(acao == "*" and acac.lower() == "true"),
                    "headers": redact_headers(rh),
                }
            )
        except requests.RequestException as exc:
            probe_results.append(
                {
                    "variant": var["label"],
                    "sent_origin": var["Origin"] or "",
                    "status": "request_error",
                    "error": f"{type(exc).__name__}: {exc}",
                }
            )

    preflight: Optional[Dict[str, Any]] = None
    if include_preflight:
        try:
            resp = session.options(
                url,
                headers={
                    "Origin": foreign_origin_val,
                    "Access-Control-Request-Method": "POST",
                    "Access-Control-Request-Headers": "content-type,x-csrf-token",
                },
                timeout=timeout,
                allow_redirects=False,
            )
            rh = dict(resp.headers)
            preflight = {
                "http_status": resp.status_code,
                "acao": _header_lookup(rh, "Access-Control-Allow-Origin"),
                "acam": _header_lookup(rh, "Access-Control-Allow-Methods"),
                "acah": _header_lookup(rh, "Access-Control-Allow-Headers"),
                "acac": _header_lookup(rh, "Access-Control-Allow-Credentials"),
                "headers": redact_headers(rh),
            }
        except requests.RequestException as exc:
            preflight = {"status": "request_error", "error": f"{type(exc).__name__}: {exc}"}

    foreign_reflected = any(p.get("reflects_foreign_origin") for p in probe_results)
    wildcard_creds = any(p.get("wildcard_with_credentials") for p in probe_results)
    preflight_reflects = bool(preflight and preflight.get("acao") == foreign_origin_val)

    signals: List[str] = []
    if foreign_reflected:
        signals.append("foreign_origin_reflected_on_get")
    if wildcard_creds:
        signals.append("wildcard_acao_with_credentials")
    if preflight_reflects:
        signals.append("foreign_origin_reflected_on_preflight")

    has_error = any(p.get("status") == "request_error" for p in probe_results)
    return {
        "status": "request_error" if (has_error and all(p.get("status") == "request_error" for p in probe_results)) else "completed",
        "url": url,
        "probes": probe_results,
        "preflight": preflight,
        "signals": signals,
        "requires_review": bool(foreign_reflected or wildcard_creds or preflight_reflects),
        "automatic_finding": False,
    }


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
    print(f"[PASS] 12-004 init selesai: {ap}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    _, root, pid = active_project()
    target = resolve_target_url(root, args.target)
    spath, records = load_session_records(root, pid, target, session_id=args.session_id)

    endpoints = _candidate_endpoints_from_discovery(root, target, limit=args.limit) if args.from_discovery else [target]
    http = build_http_session(records, target)
    audited = [
        _probe_origin_headers(
            http,
            url,
            target,
            timeout=args.timeout,
            include_preflight=not args.no_preflight,
        )
        for url in endpoints
    ]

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
    print(f"[PASS] 12-004 selesai ({len(audited)} endpoint) -> {ap} | {ep}")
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

    endpoints = _candidate_endpoints_from_discovery(root, target, limit=args.limit) if args.from_discovery else [target]
    auth_headers = build_auth_headers(records)
    audited: List[Dict[str, Any]] = []

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=headless)
        context = browser.new_context(ignore_https_errors=args.ignore_https_errors)
        inject_session_cookies(context, records, target)
        if auth_headers:
            context.set_extra_http_headers(auth_headers)
        page = context.new_page()

        for url in endpoints:
            nav = open_page(page, url, target, timeout_seconds=args.timeout, pause_on_challenge=not headless)
            rh = nav.get("headers") if isinstance(nav.get("headers"), dict) else {}
            acao = _header_lookup(rh, "Access-Control-Allow-Origin")
            acac = _header_lookup(rh, "Access-Control-Allow-Credentials")
            audited.append(
                {
                    "status": nav.get("status") or "completed",
                    "url": url,
                    "final_url": nav.get("final_url") or url,
                    "http_status": nav.get("http_status"),
                    "headers": redact_headers(rh),
                    "acao": acao,
                    "acac": acac,
                    "requires_review": bool(acao == "*" and acac.lower() == "true"),
                    "automatic_finding": False,
                }
            )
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
    print(f"[PASS] 12-004 browser-run selesai ({len(audited)} endpoint) -> {ap} | {ep}")
    return 0


def cmd_show(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    try:
        ap, data = load_module_artifact(root, MODULE_SLUG)
    except FileNotFoundError:
        print("[INFO] Artifact 12-004 belum ada.")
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
    print(f"[PASS] 12-004 verify OK -> {ap}")
    return 0


def cmd_remove(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    removed, mdir = remove_module_outputs(root, MODULE_SLUG)
    print(f"[PASS] Dihapus: {mdir}" if removed else "[INFO] Direktori 12-004 belum ada.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="BrebesKab-CSIRT-Tools 12-004 Origin Audit")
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
    p_run.add_argument("--limit", type=int, default=10)
    p_run.add_argument("--from-discovery", action="store_true")
    p_run.add_argument("--no-preflight", action="store_true")
    p_run.set_defaults(func=cmd_run)

    p_br = sub.add_parser("browser-run")
    p_br.add_argument("--target", default=None)
    p_br.add_argument("--session-id", default=None)
    p_br.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    p_br.add_argument("--limit", type=int, default=10)
    p_br.add_argument("--from-discovery", action="store_true")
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
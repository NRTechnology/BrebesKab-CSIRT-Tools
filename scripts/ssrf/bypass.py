#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Checklist 14-007 Filter Bypass & Evasion Signals.

Read-only aggregator and consistency analyzer for SSRF filter-bypass
indicators across `14-001` through `14-006` plus controlled same-origin
baseline checks using Phase 06 session (fallback Phase 07). Does not
execute exploit payloads or external callbacks. Artifacts are saved under
`<project_root>/14-ssrf/bypass`.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any, Dict, List

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

try:
    from ssrf.core import (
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
        same_origin,
    )
    from ssrf.store import (
        build_artifact_payload,
        build_evidence_payload,
        load_module_artifact,
        remove_module_outputs,
        save_module_outputs,
        verify_module_outputs,
    )
    from ssrf.web import (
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

SCRIPT_NAME = "bypass.py"
SCRIPT_VERSION = "1.0.0"
CHECKLIST_ID = "14-007"
MODULE_SLUG = "bypass"

PRIOR_SLUGS = ("discovery", "params", "urlparse", "redirect", "cloud", "protocol")


def _collect_prior_signals(project_root: Path) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    for slug in PRIOR_SLUGS:
        p = project_root / "14-ssrf" / slug / f"{slug}.yaml"
        if not p.exists():
            continue
        try:
            data = load_yaml(p)
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        for rec in data.get("records") or []:
            if not isinstance(rec, dict):
                continue
            sigs = [str(s) for s in (rec.get("signals") or []) if s]
            if sigs:
                records.append(
                    {
                        "status": "completed",
                        "kind": f"prior_{slug}_signal",
                        "url": str(rec.get("url") or ""),
                        "signals": sigs,
                        "requires_review": True,
                        "automatic_finding": False,
                    }
                )
    return records


def _endpoints_from_discovery(project_root: Path, target_url: str, limit: int = 12) -> List[str]:
    urls: List[str] = [target_url]
    dpath = project_root / "14-ssrf" / "discovery" / "discovery.yaml"
    if not dpath.exists():
        return urls
    try:
        data = load_yaml(dpath)
    except Exception:
        return urls
    if not isinstance(data, dict):
        return urls
    idx = data.get("surface_index") if isinstance(data.get("surface_index"), dict) else {}
    for bucket in ("api_endpoints", "discovered_urls"):
        for raw in idx.get(bucket) or []:
            u = str(raw or "").strip()
            if u and same_origin(u, target_url) and u not in urls:
                urls.append(u)
            if len(urls) >= limit:
                return urls
    return urls


def _audit_bypass_endpoint(session: Any, url: str, target_url: str, timeout: int) -> Dict[str, Any]:
    if not same_origin(url, target_url):
        return {
            "status": "skipped",
            "reason": "cross_origin_blocked",
            "url": url,
            "requires_review": False,
            "automatic_finding": False,
        }

    fetched = fetch_same_origin_text(session, url, target_url, timeout=timeout, allow_redirects=False)
    if fetched.get("status") != "completed":
        return {
            "status": str(fetched.get("status") or "request_error"),
            "kind": "baseline_check",
            "url": url,
            "fetch": fetched,
            "requires_review": False,
            "automatic_finding": False,
        }

    hdrs = fetched.get("headers") if isinstance(fetched.get("headers"), dict) else {}
    signals: List[str] = []
    via = str(hdrs.get("Via") or hdrs.get("via") or "").strip()
    x_cache = str(hdrs.get("X-Cache") or hdrs.get("x-cache") or "").strip()
    if via:
        signals.append("proxy_via_header_present")
    if x_cache:
        signals.append("cache_layer_present")

    return {
        "status": "completed",
        "kind": "baseline_check",
        "url": url,
        "http_status": fetched.get("http_status"),
        "proxy_headers": {"via": via, "x_cache": x_cache},
        "signals": sorted(set(signals)),
        "requires_review": bool(signals),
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
    print(f"[PASS] 14-007 init selesai: {ap}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    _, root, pid = active_project()
    target = resolve_target_url(root, args.target)
    spath, records = load_session_records(root, pid, target, session_id=args.session_id)

    audited: List[Dict[str, Any]] = []
    if args.from_discovery:
        audited.extend(_collect_prior_signals(root))

    endpoints = _endpoints_from_discovery(root, target, limit=args.limit) if args.from_discovery else [target]
    http = build_http_session(records, target)
    audited.extend(_audit_bypass_endpoint(http, url, target, timeout=args.timeout) for url in endpoints)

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
    print(f"[PASS] 14-007 selesai ({len(audited)} item) -> {ap} | {ep}")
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
    if args.from_discovery:
        audited.extend(_collect_prior_signals(root))

    endpoints = _endpoints_from_discovery(root, target, limit=args.limit) if args.from_discovery else [target]
    headers = build_auth_headers(records)

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=headless)
        context = browser.new_context(ignore_https_errors=args.ignore_https_errors)
        inject_session_cookies(context, records, target)
        if headers:
            context.set_extra_http_headers(headers)
        page = context.new_page()

        for url in endpoints:
            nav = open_page(page, url, target, timeout_seconds=args.timeout, pause_on_challenge=not headless)
            hdrs = nav.get("headers") if isinstance(nav.get("headers"), dict) else {}
            signals: List[str] = []
            if hdrs.get("Via") or hdrs.get("via"):
                signals.append("proxy_via_header_present")
            audited.append(
                {
                    "status": nav.get("status") or "completed",
                    "kind": "browser_baseline_check",
                    "url": url,
                    "final_url": nav.get("final_url") or url,
                    "signals": signals,
                    "requires_review": bool(signals),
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
    print(f"[PASS] 14-007 browser-run selesai ({len(audited)} item) -> {ap} | {ep}")
    return 0


def cmd_show(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    try:
        ap, data = load_module_artifact(root, MODULE_SLUG)
    except FileNotFoundError:
        print("[INFO] Artifact 14-007 belum ada.")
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
    print(f"[PASS] 14-007 verify OK -> {ap}")
    return 0


def cmd_remove(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    removed, mdir = remove_module_outputs(root, MODULE_SLUG)
    print(f"[PASS] Dihapus: {mdir}" if removed else "[INFO] Direktori 14-007 belum ada.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="BrebesKab-CSIRT-Tools 14-007 SSRF Bypass Signals")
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
    p_run.add_argument("--limit", type=int, default=12)
    p_run.add_argument("--from-discovery", action="store_true")
    p_run.set_defaults(func=cmd_run)

    p_br = sub.add_parser("browser-run")
    p_br.add_argument("--target", default=None)
    p_br.add_argument("--session-id", default=None)
    p_br.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    p_br.add_argument("--limit", type=int, default=12)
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
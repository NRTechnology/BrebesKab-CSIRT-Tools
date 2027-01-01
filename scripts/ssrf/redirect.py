#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Checklist 14-004 Open Redirect & Hop Chain Audit.

Controlled single-hop / bounded-hop redirect inspection on same-origin
endpoints and candidate URLs from `14-001` (`discovery.yaml`) using Phase 06
session (fallback Phase 07). Detects cross-origin `Location` headers,
protocol-relative targets, meta/JS refresh signals, and redirect loops
without external callbacks or exploit payloads. Artifacts are stored under
`<project_root>/14-ssrf/redirect`.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Set
from urllib.parse import urljoin, urlparse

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

SCRIPT_NAME = "redirect.py"
SCRIPT_VERSION = "1.0.0"
CHECKLIST_ID = "14-004"
MODULE_SLUG = "redirect"

META_REFRESH_RE = re.compile(r"<meta[^>]+http-equiv=[\"']?refresh[\"']?[^>]*>", re.I)


def _endpoints_from_discovery(project_root: Path, target_url: str, limit: int = 20) -> List[str]:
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
    for hop in idx.get("redirect_hops") or []:
        if isinstance(hop, dict):
            u = str(hop.get("url") or "").strip()
            if u and same_origin(u, target_url) and u not in urls:
                urls.append(u)
    for bucket in ("api_endpoints", "discovered_urls"):
        for raw in idx.get(bucket) or []:
            u = str(raw or "").strip()
            if u and same_origin(u, target_url) and u not in urls:
                urls.append(u)
            if len(urls) >= limit:
                return urls
    return urls


def _trace_same_origin_hops(
    session: Any,
    start_url: str,
    target_url: str,
    timeout: int,
    max_hops: int = 5,
) -> Dict[str, Any]:
    if not same_origin(start_url, target_url):
        return {
            "status": "skipped",
            "reason": "cross_origin_blocked",
            "url": start_url,
            "requires_review": False,
            "automatic_finding": False,
        }

    hops: List[Dict[str, Any]] = []
    seen_urls: Set[str] = set()
    signals: List[str] = []
    current = start_url

    for hop_idx in range(max_hops):
        if current in seen_urls:
            signals.append("redirect_loop_detected")
            break
        seen_urls.add(current)

        fetched = fetch_same_origin_text(
            session,
            current,
            target_url,
            timeout=timeout,
            allow_redirects=False,
        )
        if fetched.get("status") != "completed":
            hops.append({"hop": hop_idx + 1, "url": current, "status": fetched.get("status"), "error": fetched.get("error", "")})
            break

        code = int(fetched.get("http_status") or 0)
        loc = str(fetched.get("location") or "").strip()
        body_text = str(fetched.get("text") or "")
        meta_refresh = bool(META_REFRESH_RE.search(body_text))
        if meta_refresh:
            signals.append("meta_refresh_present")

        resolved_loc = urljoin(current, loc) if loc else ""
        is_cross_origin = bool(resolved_loc and not same_origin(resolved_loc, target_url))
        is_scheme_relative = loc.startswith("//")

        if is_scheme_relative:
            signals.append("protocol_relative_redirect")
        if is_cross_origin:
            signals.append("cross_origin_redirect_location")
            parsed_loc = urlparse(resolved_loc)
            if (parsed_loc.scheme or "").lower() not in {"http", "https"}:
                signals.append("non_http_redirect_scheme")

        hops.append(
            {
                "hop": hop_idx + 1,
                "url": current,
                "http_status": code,
                "location": loc,
                "resolved_location": resolved_loc,
                "same_origin_location": not is_cross_origin if resolved_loc else True,
                "meta_refresh": meta_refresh,
            }
        )

        if not (300 <= code < 400 and resolved_loc):
            break
        if is_cross_origin:
            break
        current = resolved_loc

    all_err = bool(hops) and all(str(h.get("status") or "") == "request_error" for h in hops)
    return {
        "status": "request_error" if all_err else "completed",
        "url": start_url,
        "hop_count": len(hops),
        "hops": hops,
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
    print(f"[PASS] 14-004 init selesai: {ap}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    _, root, pid = active_project()
    target = resolve_target_url(root, args.target)
    spath, records = load_session_records(root, pid, target, session_id=args.session_id)

    endpoints = _endpoints_from_discovery(root, target, limit=args.limit) if args.from_discovery else [target]
    http = build_http_session(records, target)
    audited = [
        _trace_same_origin_hops(http, url, target, timeout=args.timeout, max_hops=args.max_hops)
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
        extra={"method": "requests", "from_discovery": bool(args.from_discovery), "max_hops": args.max_hops},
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
    print(f"[PASS] 14-004 selesai ({len(audited)} endpoint) -> {ap} | {ep}")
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

    endpoints = _endpoints_from_discovery(root, target, limit=args.limit) if args.from_discovery else [target]
    headers = build_auth_headers(records)
    audited: List[Dict[str, Any]] = []

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=headless)
        context = browser.new_context(ignore_https_errors=args.ignore_https_errors)
        inject_session_cookies(context, records, target)
        if headers:
            context.set_extra_http_headers(headers)
        page = context.new_page()

        for url in endpoints:
            nav = open_page(page, url, target, timeout_seconds=args.timeout, pause_on_challenge=not headless)
            chain = nav.get("redirect_chain") or []
            signals: List[str] = []
            for hop in chain:
                if isinstance(hop, dict):
                    loc = str(hop.get("location") or "").strip()
                    if loc.startswith("//"):
                        signals.append("protocol_relative_redirect")
                    if loc and not same_origin(urljoin(url, loc), target):
                        signals.append("cross_origin_redirect_location")
            audited.append(
                {
                    "status": nav.get("status") or "completed",
                    "url": url,
                    "final_url": nav.get("final_url") or url,
                    "hop_count": len(chain),
                    "hops": chain,
                    "signals": sorted(set(signals)),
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
    print(f"[PASS] 14-004 browser-run selesai ({len(audited)} endpoint) -> {ap} | {ep}")
    return 0


def cmd_show(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    try:
        ap, data = load_module_artifact(root, MODULE_SLUG)
    except FileNotFoundError:
        print("[INFO] Artifact 14-004 belum ada.")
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
    print(f"[PASS] 14-004 verify OK -> {ap}")
    return 0


def cmd_remove(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    removed, mdir = remove_module_outputs(root, MODULE_SLUG)
    print(f"[PASS] Dihapus: {mdir}" if removed else "[INFO] Direktori 14-004 belum ada.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="BrebesKab-CSIRT-Tools 14-004 SSRF Redirect Audit")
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
    p_run.add_argument("--limit", type=int, default=20)
    p_run.add_argument("--max-hops", type=int, default=5)
    p_run.add_argument("--from-discovery", action="store_true")
    p_run.set_defaults(func=cmd_run)

    p_br = sub.add_parser("browser-run")
    p_br.add_argument("--target", default=None)
    p_br.add_argument("--session-id", default=None)
    p_br.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    p_br.add_argument("--limit", type=int, default=20)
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
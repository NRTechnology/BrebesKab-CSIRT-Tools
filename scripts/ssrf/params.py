#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Checklist 14-002 URL & Host Parameter Audit.

Read-only/controlled audit of URL, host, redirect, callback, and webhook
parameters discovered in `14-001` (`discovery.yaml`) and same-origin
targets using Phase 06 session (fallback Phase 07). Does not send exploit
payloads or external callbacks. Artifacts are saved under
`<project_root>/14-ssrf/params`.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import parse_qs, urlparse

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
        collect_ssrf_snapshot,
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
        collect_ssrf_snapshot,
        inject_session_cookies,
        is_playwright_available,
        open_page,
    )

SCRIPT_NAME = "params.py"
SCRIPT_VERSION = "1.0.0"
CHECKLIST_ID = "14-002"
MODULE_SLUG = "params"

PARAM_CLASS_RULES: List[tuple[str, re.Pattern[str]]] = [
    ("redirect_or_next", re.compile(r"(?:redirect|next|return|goto|continue|forward|url)", re.I)),
    ("webhook_or_callback", re.compile(r"(?:callback|webhook|notify|hook|ping)", re.I)),
    ("proxy_or_fetch", re.compile(r"(?:proxy|fetch|load|feed|remote|import|export|render)", re.I)),
    ("host_or_origin", re.compile(r"(?:host|domain|origin|server|endpoint|target)", re.I)),
    ("media_or_path", re.compile(r"(?:src|href|img|image|avatar|icon|file|path|uri)", re.I)),
]


def _classify_param(name: str) -> str:
    for label, pat in PARAM_CLASS_RULES:
        if pat.search(name):
            return label
    return "general_candidate"


def _collect_candidates_from_discovery(project_root: Path, target_url: str, limit: int = 40) -> List[Dict[str, Any]]:
    dpath = project_root / "14-ssrf" / "discovery" / "discovery.yaml"
    items: List[Dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()

    if dpath.exists():
        try:
            data = load_yaml(dpath)
        except Exception:
            data = {}
        if isinstance(data, dict):
            idx = data.get("surface_index") if isinstance(data.get("surface_index"), dict) else {}
            for raw in idx.get("candidate_params") or []:
                if not isinstance(raw, dict):
                    continue
                url = str(raw.get("url") or target_url).strip()
                name = str(raw.get("name") or "").strip()
                loc = str(raw.get("location") or "query").strip()
                if not name or not same_origin(url, target_url):
                    continue
                key = (url, loc, name.lower())
                if key in seen:
                    continue
                seen.add(key)
                items.append(
                    {
                        "url": url,
                        "location": loc,
                        "name": name,
                        "category": _classify_param(name),
                        "sample_value": str(raw.get("sample_value") or "")[:120],
                    }
                )
                if len(items) >= limit:
                    return items

    parsed = urlparse(target_url)
    for k, vals in parse_qs(parsed.query, keep_blank_values=True).items():
        key = (target_url, "query", k.lower())
        if key not in seen:
            seen.add(key)
            items.append(
                {
                    "url": target_url,
                    "location": "query",
                    "name": k,
                    "category": _classify_param(k),
                    "sample_value": str(vals[0] if vals else "")[:120],
                }
            )
    return items


def _audit_param_record(session: Any, candidate: Dict[str, Any], target_url: str, timeout: int) -> Dict[str, Any]:
    url = str(candidate.get("url") or target_url)
    name = str(candidate.get("name") or "")
    loc = str(candidate.get("location") or "query")
    category = str(candidate.get("category") or _classify_param(name))
    sample_val = str(candidate.get("sample_value") or "")

    if not same_origin(url, target_url):
        return {
            "status": "skipped",
            "reason": "cross_origin_blocked",
            "url": url,
            "name": name,
            "location": loc,
            "category": category,
            "requires_review": False,
            "automatic_finding": False,
        }

    signals: List[str] = [f"param_category_{category}"]
    if re.match(r"^https?://", sample_val, flags=re.I):
        signals.append("sample_value_contains_url")
    if category in {"webhook_or_callback", "proxy_or_fetch", "host_or_origin"}:
        signals.append("high_interest_ssrf_parameter")

    fetched = fetch_same_origin_text(
        session,
        url,
        target_url,
        timeout=timeout,
        allow_redirects=False,
    )
    status = str(fetched.get("status") or "completed")
    http_status = fetched.get("http_status")
    location = str(fetched.get("location") or "").strip()
    if isinstance(http_status, int) and 300 <= http_status < 400 and location:
        signals.append("endpoint_returns_redirect")

    return {
        "status": status,
        "url": url,
        "name": name,
        "location": loc,
        "category": category,
        "sample_value": sample_val,
        "http_status": http_status,
        "location_header": location,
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
    print(f"[PASS] 14-002 init selesai: {ap}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    _, root, pid = active_project()
    target = resolve_target_url(root, args.target)
    spath, records = load_session_records(root, pid, target, session_id=args.session_id)

    candidates = _collect_candidates_from_discovery(root, target, limit=args.limit) if args.from_discovery else [
        {"url": target, "location": "target", "name": "target_url", "category": "general_candidate", "sample_value": target}
    ]
    http = build_http_session(records, target)
    audited = [_audit_param_record(http, cand, target, timeout=args.timeout) for cand in candidates]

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
    print(f"[PASS] 14-002 selesai ({len(audited)} parameter) -> {ap} | {ep}")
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

    headers = build_auth_headers(records)
    audited: List[Dict[str, Any]] = []

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=headless)
        context = browser.new_context(ignore_https_errors=args.ignore_https_errors)
        inject_session_cookies(context, records, target)
        if headers:
            context.set_extra_http_headers(headers)
        page = context.new_page()

        nav = open_page(page, target, target, timeout_seconds=args.timeout, pause_on_challenge=not headless)
        snap = collect_ssrf_snapshot(page, target_url=target) if nav.get("status") == "completed" else {}
        for inp in snap.get("inputs") or []:
            if not isinstance(inp, dict):
                continue
            name = str(inp.get("name") or inp.get("id") or "").strip()
            if not name:
                continue
            cat = _classify_param(name)
            if cat == "general_candidate" and str(inp.get("type") or "").lower() != "url":
                continue
            audited.append(
                {
                    "status": "completed",
                    "url": target,
                    "name": name,
                    "location": "dom_input",
                    "category": cat,
                    "signals": [f"param_category_{cat}"],
                    "requires_review": cat in {"webhook_or_callback", "proxy_or_fetch", "host_or_origin"},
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
    print(f"[PASS] 14-002 browser-run selesai ({len(audited)} parameter) -> {ap} | {ep}")
    return 0


def cmd_show(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    try:
        ap, data = load_module_artifact(root, MODULE_SLUG)
    except FileNotFoundError:
        print("[INFO] Artifact 14-002 belum ada.")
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
    print(f"[PASS] 14-002 verify OK -> {ap}")
    return 0


def cmd_remove(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    removed, mdir = remove_module_outputs(root, MODULE_SLUG)
    print(f"[PASS] Dihapus: {mdir}" if removed else "[INFO] Direktori 14-002 belum ada.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="BrebesKab-CSIRT-Tools 14-002 SSRF Params Audit")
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
    p_run.add_argument("--limit", type=int, default=40)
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
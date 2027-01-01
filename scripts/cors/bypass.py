#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Checklist 13-007 Origin Validation Bypass Signals.

Controlled read-only audit of origin-validation consistency signals (subdomain
suffix/prefix variants, scheme downgrade, and prior 13-001..13-006 indicators)
on same-origin endpoints using Phase 06 session (fallback Phase 07).
Artifacts are stored under `<project_root>/13-cors/bypass`.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import urlparse

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

try:
    from cors.core import (
        DEFAULT_TIMEOUT,
        CoreError,
        active_project,
        artifact_path,
        build_http_session,
        evidence_path,
        load_session_records,
        load_yaml,
        probe_cors_request,
        resolve_target_url,
        same_origin,
    )
    from cors.store import (
        build_artifact_payload,
        build_evidence_payload,
        load_module_artifact,
        remove_module_outputs,
        save_module_outputs,
        verify_module_outputs,
    )
    from cors.web import (
        BrowserError,
        build_auth_headers,
        inject_session_cookies,
        is_playwright_available,
        open_page_cors,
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
        probe_cors_request,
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
        open_page_cors,
    )

SCRIPT_NAME = "bypass.py"
SCRIPT_VERSION = "1.0.0"
CHECKLIST_ID = "13-007"
MODULE_SLUG = "bypass"


def _endpoints_from_discovery(project_root: Path, target_url: str, limit: int = 12) -> List[str]:
    dpath = project_root / "13-cors" / "discovery" / "discovery.yaml"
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
    for bucket in ("api_endpoints", "discovered_urls"):
        for raw in idx.get(bucket) or []:
            u = str(raw or "").strip()
            if u and same_origin(u, target_url) and u not in urls:
                urls.append(u)
            if len(urls) >= limit:
                return urls
    return urls


def _candidate_origins(target_url: str) -> List[tuple[str, str]]:
    parsed = urlparse(target_url)
    host = (parsed.hostname or "").lower()
    scheme = (parsed.scheme or "https").lower()
    out: List[tuple[str, str]] = []
    if host:
        out.append(("prefix_lookalike", f"{scheme}://{host}.attacker.example.invalid"))
        out.append(("suffix_lookalike", f"{scheme}://evil-{host}"))
        if scheme == "https":
            out.append(("scheme_downgrade", f"http://{host}"))
    out.append(("null_origin", "null"))
    return out


def _collect_prior_signals(project_root: Path) -> List[Dict[str, Any]]:
    prior: List[Dict[str, Any]] = []
    for slug in ("acao", "creds", "preflight", "headers", "null"):
        p = project_root / "13-cors" / slug / f"{slug}.yaml"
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
                prior.append(
                    {
                        "status": "completed",
                        "kind": f"prior_{slug}_signal",
                        "url": str(rec.get("url") or ""),
                        "signals": sigs,
                        "requires_review": True,
                        "automatic_finding": False,
                    }
                )
    return prior


def _audit_bypass_endpoint(session: Any, url: str, target_url: str, timeout: int) -> Dict[str, Any]:
    if not same_origin(url, target_url):
        return {"url": url, "status": "skipped", "reason": "cross_origin_blocked"}

    probes: List[Dict[str, Any]] = []
    signals: List[str] = []

    for label, orig in _candidate_origins(target_url):
        res = probe_cors_request(
            session,
            method="GET",
            url=url,
            target_url=target_url,
            origin_value=orig,
            timeout=timeout,
        )
        res["case"] = label
        acao = str(res.get("acao") or "").strip()
        acac_true = str(res.get("acac") or "").strip().lower() == "true"

        if acao == orig:
            signals.append(f"reflected_{label}")
            if acac_true:
                signals.append(f"reflected_{label}_with_credentials")
        probes.append(res)

    all_err = all(p.get("status") == "request_error" for p in probes)
    return {
        "status": "request_error" if all_err else "completed",
        "kind": "origin_variant_probe",
        "url": url,
        "probes": probes,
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
    print(f"[PASS] 13-007 init selesai: {ap}")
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
    print(f"[PASS] 13-007 selesai ({len(audited)} item) -> {ap} | {ep}")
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
            nav = open_page_cors(page, url, target, timeout_seconds=args.timeout, pause_on_challenge=not headless)
            cors_hdrs = nav.get("cors_headers") if isinstance(nav.get("cors_headers"), dict) else {}
            acao = str(cors_hdrs.get("access-control-allow-origin") or "")
            audited.append(
                {
                    "status": nav.get("status") or "completed",
                    "url": url,
                    "final_url": nav.get("final_url") or url,
                    "cors_headers": cors_hdrs,
                    "signals": ["wildcard_acao"] if acao == "*" else [],
                    "requires_review": acao == "*",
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
    print(f"[PASS] 13-007 browser-run selesai ({len(audited)} item) -> {ap} | {ep}")
    return 0


def cmd_show(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    try:
        ap, data = load_module_artifact(root, MODULE_SLUG)
    except FileNotFoundError:
        print("[INFO] Artifact 13-007 belum ada.")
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
    print(f"[PASS] 13-007 verify OK -> {ap}")
    return 0


def cmd_remove(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    removed, mdir = remove_module_outputs(root, MODULE_SLUG)
    print(f"[PASS] Dihapus: {mdir}" if removed else "[INFO] Direktori 13-007 belum ada.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="BrebesKab-CSIRT-Tools 13-007 CORS Bypass Signals")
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
#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Checklist 15-006 Debug, Stacktrace & Log Leakage Audit.

Read-only/controlled audit of verbose error pages, stack traces, framework
debug banners, and exposed log/trace endpoints on same-origin endpoints
and `15-001` (`discovery.yaml`) artifacts using Phase 06 session (fallback
Phase 07). Does not send exploit payloads or external callbacks. Artifacts
are stored under `<project_root>/15-sensitive-data/logs`.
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
    from sensitivedata.core import (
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
        sha256_text,
    )
    from sensitivedata.store import (
        build_artifact_payload,
        build_evidence_payload,
        load_module_artifact,
        remove_module_outputs,
        save_module_outputs,
        verify_module_outputs,
    )
    from sensitivedata.web import (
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
        fetch_same_origin_text,
        load_session_records,
        load_yaml,
        resolve_target_url,
        same_origin,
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
        inject_session_cookies,
        is_playwright_available,
        open_page,
    )

SCRIPT_NAME = "logs.py"
SCRIPT_VERSION = "1.0.0"
CHECKLIST_ID = "15-006"
MODULE_SLUG = "logs"

LOG_PATH_HINTS = (
    "/logs",
    "/log",
    "/debug",
    "/trace",
    "/actuator/logfile",
    "/actuator/heapdump",
    "/elmah.axd",
    "/error.log",
    "/debug.log",
)

LEAK_PATTERNS: List[tuple[str, re.Pattern[str]]] = [
    ("python_traceback", re.compile(r"Traceback \(most recent call last\):")),
    ("dotnet_stacktrace", re.compile(r"\b(?:System\.\w+Exception|at\s+[\w.]+\([^\)]*\)\s+in\s+[A-Za-z]:\\)")),
    ("java_stacktrace", re.compile(r"(?m)^\s*at\s+[a-z0-9_$.]+\([A-Za-z0-9_$.]+:\d+\)")),
    ("php_fatal_error", re.compile(r"(?i)(?:Fatal error|Parse error|Warning):\s+.*?\s+in\s+/[^\s]+")),
    ("django_debug_banner", re.compile(r"DisallowedHost|DJANGO_SETTINGS_MODULE|You're seeing this error because you have DEBUG = True")),
    ("laravel_debug_mode", re.compile(r"Ignition\\|Facade\\Ignition|APP_DEBUG")),
    ("syslog_or_timestamp_line", re.compile(r"(?m)^(?:\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}|\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}).*?(?:ERROR|WARN|CRITICAL|EXCEPTION)")),
]


def _targets_from_discovery(project_root: Path, target_url: str, limit: int = 25) -> List[str]:
    urls: List[str] = [target_url]
    base = target_url.rstrip("/")
    for hint in LOG_PATH_HINTS:
        cand = f"{base}{hint}"
        if same_origin(cand, target_url) and cand not in urls:
            urls.append(cand)
        if len(urls) >= limit:
            return urls

    dpath = project_root / "15-sensitive-data" / "discovery" / "discovery.yaml"
    if not dpath.exists():
        return urls
    try:
        data = load_yaml(dpath)
    except Exception:
        return urls
    if not isinstance(data, dict):
        return urls

    idx = data.get("surface_index") if isinstance(data.get("surface_index"), dict) else {}
    for bucket in ("export_candidates", "api_endpoints", "discovered_urls"):
        for raw in idx.get(bucket) or []:
            u = str(raw or "").strip()
            if u and same_origin(u, target_url) and u not in urls:
                urls.append(u)
            if len(urls) >= limit:
                return urls
    return urls


def _scan_logs(text: str, url: str) -> Dict[str, Any]:
    signals: List[str] = []
    counts: Dict[str, int] = {}
    url_lower = (url or "").lower()
    if any(h in url_lower for h in ("/log", "/debug", "/trace", "elmah", "logfile", "heapdump")):
        signals.append("log_or_debug_path_candidate")

    for label, pat in LEAK_PATTERNS:
        matches = pat.findall(text or "")
        if matches:
            counts[label] = len(matches)
            signals.append(f"leak_signal_{label}")

    return {
        "counts": counts,
        "signals": sorted(set(signals)),
        "body_sha256": sha256_text(text or ""),
    }


def _audit_logs_endpoint(session: Any, url: str, target_url: str, timeout: int) -> Dict[str, Any]:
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
            "url": url,
            "fetch": fetched,
            "requires_review": False,
            "automatic_finding": False,
        }

    http_status = int(fetched.get("http_status") or 0)
    scanned = _scan_logs(str(fetched.get("text") or ""), url)
    signals = list(scanned["signals"])
    if http_status in (200, 206) and "log_or_debug_path_candidate" in signals:
        signals.append("accessible_log_or_debug_endpoint")
    if http_status >= 500 and scanned["counts"]:
        signals.append("verbose_5xx_error_response")

    return {
        "status": "completed",
        "url": url,
        "http_status": http_status,
        "content_type": fetched.get("content_type", ""),
        "leak_counts": scanned["counts"],
        "body_sha256": scanned["body_sha256"],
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
    print(f"[PASS] 15-006 init selesai: {ap}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    _, root, pid = active_project()
    target = resolve_target_url(root, args.target)
    spath, records = load_session_records(root, pid, target, session_id=args.session_id)

    endpoints = _targets_from_discovery(root, target, limit=args.limit) if args.from_discovery else [target]
    http = build_http_session(records, target)
    audited = [_audit_logs_endpoint(http, url, target, timeout=args.timeout) for url in endpoints]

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
    print(f"[PASS] 15-006 selesai ({len(audited)} target) -> {ap} | {ep}")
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

    endpoints = _targets_from_discovery(root, target, limit=args.limit) if args.from_discovery else [target]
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
            if nav.get("status") != "completed":
                audited.append(
                    {
                        "status": nav.get("status") or "browser_error",
                        "url": url,
                        "requires_review": False,
                        "automatic_finding": False,
                    }
                )
                continue
            body_txt = ""
            try:
                body_txt = (page.locator("body").inner_text(timeout=5000) or "")[:32000]
            except Exception:
                body_txt = ""
            final_url = str(nav.get("final_url") or url)
            scanned = _scan_logs(body_txt, final_url)
            audited.append(
                {
                    "status": "completed",
                    "url": url,
                    "final_url": final_url,
                    "http_status": nav.get("http_status"),
                    "leak_counts": scanned["counts"],
                    "body_sha256": scanned["body_sha256"],
                    "signals": scanned["signals"],
                    "requires_review": bool(scanned["signals"]),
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
    print(f"[PASS] 15-006 browser-run selesai ({len(audited)} target) -> {ap} | {ep}")
    return 0


def cmd_show(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    try:
        ap, data = load_module_artifact(root, MODULE_SLUG)
    except FileNotFoundError:
        print("[INFO] Artifact 15-006 belum ada.")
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
    print(f"[PASS] 15-006 verify OK -> {ap}")
    return 0


def cmd_remove(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    removed, mdir = remove_module_outputs(root, MODULE_SLUG)
    print(f"[PASS] Dihapus: {mdir}" if removed else "[INFO] Direktori 15-006 belum ada.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="BrebesKab-CSIRT-Tools 15-006 Logs & Debug Audit")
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
    p_run.add_argument("--limit", type=int, default=25)
    p_run.add_argument("--from-discovery", action="store_true")
    p_run.set_defaults(func=cmd_run)

    p_br = sub.add_parser("browser-run")
    p_br.add_argument("--target", default=None)
    p_br.add_argument("--session-id", default=None)
    p_br.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    p_br.add_argument("--limit", type=int, default=25)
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
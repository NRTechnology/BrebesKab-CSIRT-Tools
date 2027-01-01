#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Checklist 14-003 URL Parser & Normalization Signals.

Read-only/controlled audit of URL parser and normalization consistency on
same-origin endpoints and candidate parameters from `14-001`/`14-002` using
Phase 06 session (fallback Phase 07). Evaluates non-exploit URL syntax
variants (userinfo `@`, backslash `\\`, fragment `#`, port/scheme casing,
dot-segment normalization) locally and against same-origin endpoints.
Artifacts are stored under `<project_root>/14-ssrf/urlparse`.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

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

SCRIPT_NAME = "urlparse.py"
SCRIPT_VERSION = "1.0.0"
CHECKLIST_ID = "14-003"
MODULE_SLUG = "urlparse"


def _targets_from_prior(project_root: Path, target_url: str, limit: int = 20) -> List[Dict[str, Any]]:
    seen: set[tuple[str, str]] = set()
    out: List[Dict[str, Any]] = []

    for slug, bucket in (("params", "records"), ("discovery", "candidate_params")):
        p = project_root / "14-ssrf" / slug / f"{slug}.yaml"
        if not p.exists():
            continue
        try:
            data = load_yaml(p)
        except Exception:
            continue
        if not isinstance(data, dict):
            continue

        source_items: List[Any] = []
        if slug == "params":
            source_items = data.get("records") or []
        else:
            idx = data.get("surface_index") if isinstance(data.get("surface_index"), dict) else {}
            source_items = idx.get("candidate_params") or []

        for item in source_items:
            if not isinstance(item, dict):
                continue
            url = str(item.get("url") or target_url).strip()
            name = str(item.get("name") or "").strip()
            if not url or not same_origin(url, target_url):
                continue
            key = (url, name.lower())
            if key in seen:
                continue
            seen.add(key)
            out.append({"url": url, "param": name, "source": slug})
            if len(out) >= limit:
                return out

    if not out:
        out.append({"url": target_url, "param": "", "source": "target"})
    return out


def _synthetic_variants(target_url: str) -> List[Tuple[str, str]]:
    parsed = urlparse(target_url)
    host = parsed.hostname or "example.invalid"
    scheme = (parsed.scheme or "https").lower()
    base = f"{scheme}://{host}"
    return [
        ("userinfo_at", f"{base}@{host}/"),
        ("backslash_sep", f"{base}\\{host}/"),
        ("dot_segment", f"{base}/./../{host}/"),
        ("case_scheme", f"{scheme.upper()}://{host.upper()}/"),
        ("fragment_trap", f"{base}/#{host}"),
    ]


def _audit_urlparse_item(session: Any, item: Dict[str, Any], target_url: str, timeout: int) -> Dict[str, Any]:
    url = str(item.get("url") or target_url)
    param = str(item.get("param") or "")

    if not same_origin(url, target_url):
        return {
            "status": "skipped",
            "reason": "cross_origin_blocked",
            "url": url,
            "param": param,
            "requires_review": False,
            "automatic_finding": False,
        }

    baseline = fetch_same_origin_text(session, url, target_url, timeout=timeout, allow_redirects=False)
    signals: List[str] = []
    variant_checks: List[Dict[str, Any]] = []

    for label, sample_val in _synthetic_variants(target_url):
        p = urlparse(sample_val)
        variant_checks.append(
            {
                "variant": label,
                "sample": sample_val,
                "parsed_scheme": p.scheme,
                "parsed_hostname": p.hostname or "",
                "parsed_port": p.port,
            }
        )

    parsed = urlparse(url)
    query_pairs = parse_qsl(parsed.query, keep_blank_values=True)
    if param and any(k == param for k, _ in query_pairs):
        mutated_query = urlencode([(k, ("/./profile" if k == param else v)) for k, v in query_pairs])
        probe_url = urlunparse(parsed._replace(query=mutated_query))
        probe_res = fetch_same_origin_text(session, probe_url, target_url, timeout=timeout, allow_redirects=False)
        if probe_res.get("status") == "completed":
            if probe_res.get("http_status") != baseline.get("http_status"):
                signals.append("param_normalization_status_delta")
            if str(probe_res.get("location") or "") != str(baseline.get("location") or ""):
                signals.append("param_normalization_location_delta")
    else:
        probe_res = {"status": "skipped", "reason": "no_query_param_target"}

    return {
        "status": str(baseline.get("status") or "completed"),
        "url": url,
        "param": param,
        "source": item.get("source", "target"),
        "baseline_http_status": baseline.get("http_status"),
        "baseline_location": baseline.get("location", ""),
        "variant_checks": variant_checks,
        "query_probe": {k: v for k, v in probe_res.items() if k != "text"},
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
    print(f"[PASS] 14-003 init selesai: {ap}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    _, root, pid = active_project()
    target = resolve_target_url(root, args.target)
    spath, records = load_session_records(root, pid, target, session_id=args.session_id)

    items = _targets_from_prior(root, target, limit=args.limit) if args.from_discovery else [
        {"url": target, "param": "", "source": "target"}
    ]
    http = build_http_session(records, target)
    audited = [_audit_urlparse_item(http, item, target, timeout=args.timeout) for item in items]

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
    print(f"[PASS] 14-003 selesai ({len(audited)} item) -> {ap} | {ep}")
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
        audited.append(
            {
                "status": nav.get("status") or "completed",
                "url": target,
                "final_url": nav.get("final_url") or target,
                "variant_checks": [
                    {"variant": k, "sample": v} for k, v in _synthetic_variants(target)
                ],
                "signals": [],
                "requires_review": False,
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
    print(f"[PASS] 14-003 browser-run selesai ({len(audited)} item) -> {ap} | {ep}")
    return 0


def cmd_show(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    try:
        ap, data = load_module_artifact(root, MODULE_SLUG)
    except FileNotFoundError:
        print("[INFO] Artifact 14-003 belum ada.")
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
    print(f"[PASS] 14-003 verify OK -> {ap}")
    return 0


def cmd_remove(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    removed, mdir = remove_module_outputs(root, MODULE_SLUG)
    print(f"[PASS] Dihapus: {mdir}" if removed else "[INFO] Direktori 14-003 belum ada.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="BrebesKab-CSIRT-Tools 14-003 SSRF URL Parse Audit")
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
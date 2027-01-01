#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Checklist 12-005 Custom Header & Request Content-Type Posture.

Passive/controlled audit of CSRF-relevant request/response header posture:
- Form `enctype` signals (`application/x-www-form-urlencoded`, `multipart/form-data`,
  `text/plain`) from `12-001` (`discovery.yaml`) or live HTML snapshots
- Inline/external script hints for custom anti-CSRF headers (`X-CSRF-Token`,
  `X-XSRF-Token`, `X-Requested-With`) and `fetch`/`axios` usage
- HTTP response headers (`X-Content-Type-Options`, `Referrer-Policy`, `Cache-Control`,
  `Vary`) on same-origin endpoints using Phase 06 session (fallback Phase 07)
Artifacts are stored under `<project_root>/12-csrf/header`.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

try:
    from csrf.core import (
        DEFAULT_MAX_BODY,
        DEFAULT_TIMEOUT,
        CoreError,
        active_project,
        artifact_path,
        build_http_session,
        evidence_path,
        fetch_same_origin_text,
        load_session_records,
        load_yaml,
        redact_headers,
        resolve_target_url,
        same_origin,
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
        DEFAULT_MAX_BODY,
        DEFAULT_TIMEOUT,
        CoreError,
        active_project,
        artifact_path,
        build_http_session,
        evidence_path,
        fetch_same_origin_text,
        load_session_records,
        load_yaml,
        redact_headers,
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
        collect_csrf_snapshot,
        inject_session_cookies,
        is_playwright_available,
        open_page,
    )

SCRIPT_NAME = "header.py"
SCRIPT_VERSION = "1.0.0"
CHECKLIST_ID = "12-005"
MODULE_SLUG = "header"

MUTATION_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

CUSTOM_HEADER_PATTERNS: List[Tuple[str, str]] = [
    ("x_csrf_token", r"x-csrf-token"),
    ("x_xsrf_token", r"x-xsrf-token"),
    ("x_requested_with", r"x-requested-with"),
    ("csrf_header_meta", r"csrf-token|csrf-header"),
]

AJAX_PATTERNS: List[Tuple[str, str]] = [
    ("fetch_api", r"\bfetch\s*\("),
    ("axios_call", r"\baxios\b"),
    ("xhr_call", r"\bXMLHttpRequest\b"),
]


def _header_lookup(headers: Dict[str, Any], name: str) -> str:
    want = name.lower()
    for k, v in (headers or {}).items():
        if str(k).lower() == want:
            return str(v or "")
    return ""


def audit_response_headers(url: str, headers: Dict[str, Any]) -> Dict[str, Any]:
    """Audit CSRF-relevant HTTP response headers."""
    xcto = _header_lookup(headers, "X-Content-Type-Options").strip()
    ref_pol = _header_lookup(headers, "Referrer-Policy").strip()
    cache_ctl = _header_lookup(headers, "Cache-Control").strip()
    vary = _header_lookup(headers, "Vary").strip()

    signals: List[str] = []
    if not xcto:
        signals.append("missing_x_content_type_options")
    if not ref_pol:
        signals.append("missing_referrer_policy")
    if "origin" not in vary.lower():
        signals.append("vary_missing_origin")

    return {
        "status": "completed",
        "kind": "response_headers",
        "url": url,
        "headers": {
            "x_content_type_options": xcto,
            "referrer_policy": ref_pol,
            "cache_control": cache_ctl,
            "vary": vary,
        },
        "raw_redacted_headers": redact_headers(headers),
        "signals": signals,
        "requires_review": bool("missing_x_content_type_options" in signals and "missing_referrer_policy" in signals),
        "automatic_finding": False,
    }


def audit_form_enctype_and_scripts(
    *,
    page_url: str,
    target_url: str,
    forms: List[Dict[str, Any]],
    scripts: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Audit form enctype and script hints for custom anti-CSRF headers."""
    script_corpus = "\n".join(
        str(s.get("inline_sample") or "")
        for s in (scripts or [])
        if isinstance(s, dict) and str(s.get("inline_sample") or "")
    )
    detected_headers = [lbl for lbl, pat in CUSTOM_HEADER_PATTERNS if re.search(pat, script_corpus, flags=re.IGNORECASE)]
    detected_ajax = [lbl for lbl, pat in AJAX_PATTERNS if re.search(pat, script_corpus, flags=re.IGNORECASE)]

    out: List[Dict[str, Any]] = []
    for idx, form in enumerate(forms or []):
        if not isinstance(form, dict):
            continue
        method = str(form.get("method") or "GET").upper()
        if method not in MUTATION_METHODS:
            continue
        action_url = str(form.get("action_url") or page_url)
        enctype = str(form.get("enctype") or "application/x-www-form-urlencoded").lower()
        is_simple_enctype = enctype in {
            "application/x-www-form-urlencoded",
            "multipart/form-data",
            "text/plain",
        }
        signals: List[str] = []
        if enctype == "text/plain":
            signals.append("text_plain_enctype")
        if is_simple_enctype and not detected_headers:
            signals.append("simple_form_enctype_without_custom_header_hint")

        out.append(
            {
                "status": "completed",
                "kind": "mutation_form_header_posture",
                "page_url": page_url,
                "form_index": int(form.get("index", idx)),
                "action_url": action_url,
                "same_origin_action": same_origin(action_url, target_url),
                "method": method,
                "enctype": enctype,
                "simple_form_enctype": is_simple_enctype,
                "custom_header_hints": detected_headers,
                "ajax_hints": detected_ajax,
                "script_corpus_sha256": sha256_text(script_corpus)[:16] if script_corpus else "",
                "signals": signals,
                "requires_review": bool(is_simple_enctype and not detected_headers),
                "automatic_finding": False,
            }
        )
    return out


def _records_from_discovery(project_root: Path, target_url: str) -> List[Dict[str, Any]]:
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
        page_url = str(rec.get("url") or target_url)
        fetch = rec.get("fetch") if isinstance(rec.get("fetch"), dict) else {}
        nav = rec.get("navigation") if isinstance(rec.get("navigation"), dict) else {}
        hdrs = fetch.get("headers") or nav.get("headers") or {}
        if isinstance(hdrs, dict) and hdrs:
            out.append(audit_response_headers(page_url, hdrs))
        forms = rec.get("forms") or []
        scripts = rec.get("scripts") or []
        if forms or scripts:
            out.extend(
                audit_form_enctype_and_scripts(
                    page_url=page_url,
                    target_url=target_url,
                    forms=forms if isinstance(forms, list) else [],
                    scripts=scripts if isinstance(scripts, list) else [],
                )
            )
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
    print(f"[PASS] 12-005 init selesai: {ap}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    _, root, pid = active_project()
    target = resolve_target_url(root, args.target)
    spath, records = load_session_records(root, pid, target, session_id=args.session_id)

    audited = _records_from_discovery(root, target) if args.from_discovery else []
    if not audited:
        http = build_http_session(records, target)
        fetched = fetch_same_origin_text(http, target, target, timeout=args.timeout, max_bytes=DEFAULT_MAX_BODY * 8)
        if fetched.get("status") != "completed":
            audited.append({"url": target, "status": fetched.get("status"), "fetch": fetched})
        else:
            final_url = str(fetched.get("url") or target)
            audited.append(audit_response_headers(final_url, fetched.get("headers") or {}))
            html = str(fetched.get("text") or "")
            scripts = [
                {"inline_sample": body}
                for body in re.findall(r"<script\b[^>]*>(.*?)</script>", html, flags=re.DOTALL | re.IGNORECASE)
                if body.strip()
            ]
            audited.extend(
                audit_form_enctype_and_scripts(
                    page_url=final_url,
                    target_url=target,
                    forms=[],
                    scripts=scripts,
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
    print(f"[PASS] 12-005 selesai ({len(audited)} item) -> {ap} | {ep}")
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
            final_url = str(snap.get("url") or nav.get("final_url") or target)
            audited.append(audit_response_headers(final_url, nav.get("headers") or {}))
            audited.extend(
                audit_form_enctype_and_scripts(
                    page_url=final_url,
                    target_url=target,
                    forms=snap.get("forms") or [],
                    scripts=snap.get("scripts") or [],
                )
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
    print(f"[PASS] 12-005 browser-run selesai ({len(audited)} item) -> {ap} | {ep}")
    return 0


def cmd_show(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    try:
        ap, data = load_module_artifact(root, MODULE_SLUG)
    except FileNotFoundError:
        print("[INFO] Artifact 12-005 belum ada.")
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
    print(f"[PASS] 12-005 verify OK -> {ap}")
    return 0


def cmd_remove(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    removed, mdir = remove_module_outputs(root, MODULE_SLUG)
    print(f"[PASS] Dihapus: {mdir}" if removed else "[INFO] Direktori 12-005 belum ada.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="BrebesKab-CSIRT-Tools 12-005 CSRF Header Audit")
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
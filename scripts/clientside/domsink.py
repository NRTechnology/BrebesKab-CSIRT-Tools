#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Checklist 11-002 DOM Sink & Source Audit.

Melakukan audit statis/pasif atas pola DOM sources dan sinks pada hasil
`11-001` (`discovery.yaml` / `discovery-evidence.json`) atau halaman
same-origin secara langsung (`run` / `browser-run`), lalu menyimpan
artefak YAML & evidence JSON di `11-client-side-security/domsink`.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

try:
    from clientside.core import (
        DEFAULT_MAX_BODY,
        DEFAULT_TIMEOUT,
        CoreError,
        active_project,
        artifact_path,
        build_http_session,
        evidence_path,
        fetch_same_origin_text,
        load_json,
        load_session_records,
        load_yaml,
        module_dir,
        resolve_target_url,
        same_origin,
        sha256_text,
    )
    from clientside.store import (
        build_artifact_payload,
        build_evidence_payload,
        load_module_artifact,
        remove_module_outputs,
        save_module_outputs,
        verify_module_outputs,
    )
    from clientside.web import (
        BrowserError,
        build_auth_headers,
        collect_page_snapshot,
        fetch_script_sources_same_origin,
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
        load_json,
        load_session_records,
        load_yaml,
        module_dir,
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
        collect_page_snapshot,
        fetch_script_sources_same_origin,
        inject_session_cookies,
        is_playwright_available,
        open_page,
    )

SCRIPT_NAME = "domsink.py"
SCRIPT_VERSION = "1.0.0"
CHECKLIST_ID = "11-002"
MODULE_SLUG = "domsink"

SOURCE_PATTERNS: List[Tuple[str, str]] = [
    ("location_search", r"\blocation\.search\b"),
    ("location_hash", r"\blocation\.hash\b"),
    ("location_href", r"\blocation\.href\b"),
    ("document_url", r"\bdocument\.(?:URL|documentURI|baseURI)\b"),
    ("window_name", r"\bwindow\.name\b"),
    ("postmessage_data", r"\b(?:event|e)\.data\b"),
]

SINK_PATTERNS: List[Tuple[str, str, str]] = [
    ("innerHTML", r"\.innerHTML\s*=", "high"),
    ("outerHTML", r"\.outerHTML\s*=", "high"),
    ("document_write", r"\bdocument\.(?:write|writeln)\s*\(", "high"),
    ("insertAdjacentHTML", r"\.insertAdjacentHTML\s*\(", "high"),
    ("eval_call", r"\beval\s*\(", "high"),
    ("function_ctor", r"\bnew\s+Function\s*\(", "high"),
    ("timer_string", r"\b(?:setTimeout|setInterval)\s*\(\s*['\"]", "medium"),
    ("script_src_assign", r"\.src\s*=", "medium"),
    ("location_assign", r"\blocation(?:\.href)?\s*=", "medium"),
]


def _discovery_artifact_path(project_root: Path) -> Path:
    return project_root / "11-client-side-security" / "discovery" / "discovery.yaml"


def _discovery_evidence_path(project_root: Path) -> Path:
    return project_root / "11-client-side-security" / "discovery" / "evidence" / "discovery-evidence.json"


def audit_source_text(origin_url: str, kind: str, text: str) -> Dict[str, Any]:
    """Audit pasif pola source/sink pada potongan JS/inline HTML."""
    sources_hit: List[str] = []
    for label, pat in SOURCE_PATTERNS:
        if re.search(pat, text):
            sources_hit.append(label)

    sink_hits: List[Dict[str, Any]] = []
    for label, pat, severity in SINK_PATTERNS:
        matches = list(re.finditer(pat, text))
        if matches:
            sink_hits.append(
                {
                    "sink": label,
                    "severity": severity,
                    "count": len(matches),
                }
            )

    has_source = len(sources_hit) > 0
    has_sink = len(sink_hits) > 0
    high_sink = any(item.get("severity") == "high" for item in sink_hits)
    requires_review = bool(has_sink and (has_source or high_sink))

    return {
        "origin": origin_url,
        "kind": kind,
        "length": len(text),
        "sha256": sha256_text(text),
        "sources_detected": sorted(set(sources_hit)),
        "sinks_detected": sink_hits,
        "source_to_sink_candidate": bool(has_source and has_sink),
        "requires_review": requires_review,
        "automatic_finding": False,
    }


def _records_from_discovery(project_root: Path, target_url: str) -> List[Dict[str, Any]]:
    dpath = _discovery_artifact_path(project_root)
    if not dpath.exists():
        return []
    data = load_yaml(dpath)
    if not isinstance(data, dict):
        return []

    items: List[Dict[str, Any]] = []
    for rec in data.get("records") or []:
        if not isinstance(rec, dict):
            continue
        page_url = str(rec.get("url") or target_url)
        snap = rec.get("snapshot") if isinstance(rec.get("snapshot"), dict) else {}
        for s in snap.get("scripts") or []:
            if not isinstance(s, dict):
                continue
            sample = str(s.get("inline_sample") or "")
            if sample:
                audit = audit_source_text(page_url, "inline_script", sample)
                items.append({"status": "completed", **audit})

    epath = _discovery_evidence_path(project_root)
    if epath.exists():
        try:
            ev = load_json(epath)
            for rec in (ev.get("records") or []) if isinstance(ev, dict) else []:
                if not isinstance(rec, dict):
                    continue
                for src in rec.get("script_sources") or []:
                    if isinstance(src, dict) and str(src.get("source") or ""):
                        s_url = str(src.get("url") or target_url)
                        if same_origin(s_url, target_url):
                            audit = audit_source_text(s_url, "external_script", str(src["source"]))
                            items.append({"status": "completed", **audit})
        except Exception:
            pass
    return items


def cmd_version(_: argparse.Namespace) -> int:
    print(f"BrebesKab-CSIRT-Tools {SCRIPT_NAME}")
    print(f"Version   : {SCRIPT_VERSION}")
    print(f"Checklist : {CHECKLIST_ID}")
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
    print(f"[PASS] 11-002 init selesai: {ap}")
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
            text = str(fetched.get("text") or "")
            scripts = re.findall(r"<script\b[^>]*>(.*?)</script>", text, flags=re.DOTALL | re.IGNORECASE)
            for idx, body in enumerate(scripts):
                if body.strip():
                    audited.append({"status": "completed", **audit_source_text(f"{target}#inline-{idx}", "inline_script", body)})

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
    print(f"[PASS] 11-002 selesai ({len(audited)} item) -> {ap} | {ep}")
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
            snap = collect_page_snapshot(page, target_url=target)
            for s in snap.get("scripts") or []:
                if isinstance(s, dict) and str(s.get("inline_sample") or ""):
                    audited.append({"status": "completed", **audit_source_text(target, "inline_script", str(s["inline_sample"]))})
            srcs = [
                str(s.get("src") or "")
                for s in (snap.get("scripts") or [])
                if isinstance(s, dict) and s.get("same_origin_target")
            ]
            for item in fetch_script_sources_same_origin(context, srcs, target, timeout_seconds=args.timeout, limit=args.script_limit):
                if item.get("status") == "completed" and str(item.get("source") or ""):
                    audited.append({"status": "completed", **audit_source_text(str(item.get("url") or target), "external_script", str(item["source"]))})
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
    print(f"[PASS] 11-002 browser-run selesai ({len(audited)} item) -> {ap} | {ep}")
    return 0


def cmd_show(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    try:
        ap, data = load_module_artifact(root, MODULE_SLUG)
    except FileNotFoundError:
        print("[INFO] Artifact 11-002 belum ada.")
        return 0
    res = data.get("results") or {}
    print(f"Checklist : {CHECKLIST_ID}\nStatus    : {res.get('status', '-')}\nChecked   : {res.get('targets_checked', 0)}\nReview    : {res.get('requires_review', 0)}\nArtifact  : {ap}")
    return 0


def cmd_verify(_: argparse.Namespace) -> int:
    _, root, pid = active_project()
    ok, errors = verify_module_outputs(project_root=root, project_id=pid, checklist_id=CHECKLIST_ID, slug=MODULE_SLUG, require_evidence=False)
    ap = artifact_path(root, MODULE_SLUG)
    ep = evidence_path(root, MODULE_SLUG)
    if ap.exists() and str((load_module_artifact(root, MODULE_SLUG)[1].get("results") or {}).get("status") or "") == "completed" and not ep.exists():
        errors.append(f"Evidence JSON wajib ada: {ep}")
        ok = False
    if not ok:
        for e in errors:
            print(f"[FAIL] {e}")
        return 1
    print(f"[PASS] 11-002 verify OK -> {ap}")
    return 0


def cmd_remove(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    removed, mdir = remove_module_outputs(root, MODULE_SLUG)
    print(f"[PASS] Dihapus: {mdir}" if removed else "[INFO] Direktori 11-002 belum ada.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="BrebesKab-CSIRT-Tools 11-002 DOM Sink Audit")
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
    p_br.add_argument("--script-limit", type=int, default=25)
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
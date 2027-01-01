#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Checklist 11-003 Open Redirect & URL Handling.

Mengaudit pola open redirect dan penanganan URL secara pasif/terkontrol
pada tautan/parameter hasil `11-001` (`discovery.yaml` / `discovery-evidence.json`)
atau halaman same-origin (`run` / `browser-run`), tanpa melakukan redirect
ke domain eksternal atau callback keluar. Artefak YAML & evidence JSON
disimpan di `11-client-side-security/redirect`.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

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
        inject_session_cookies,
        is_playwright_available,
        open_page,
    )

SCRIPT_NAME = "redirect.py"
SCRIPT_VERSION = "1.0.0"
CHECKLIST_ID = "11-003"
MODULE_SLUG = "redirect"

REDIRECT_PARAM_NAMES = {
    "next",
    "url",
    "redirect",
    "redirect_uri",
    "redirect_url",
    "return",
    "return_url",
    "returnurl",
    "returnto",
    "continue",
    "dest",
    "destination",
    "go",
    "target",
    "callback",
    "forward",
    "link",
}

REDIRECT_CODE_PATTERNS: List[Tuple[str, str, str]] = [
    ("location_assign", r"\b(?:window\.)?location(?:\.href)?\s*=", "medium"),
    ("location_replace", r"\b(?:window\.)?location\.(?:replace|assign)\s*\(", "medium"),
    ("window_open", r"\bwindow\.open\s*\(", "medium"),
    ("meta_refresh", r"<meta[^>]+http-equiv\s*=\s*['\"]?refresh['\"]?", "low"),
]


def _discovery_artifact_path(project_root: Path) -> Path:
    return project_root / "11-client-side-security" / "discovery" / "discovery.yaml"


def _discovery_evidence_path(project_root: Path) -> Path:
    return project_root / "11-client-side-security" / "discovery" / "evidence" / "discovery-evidence.json"


def inspect_url_candidate(href: str, target_url: str, source_page: str) -> Optional[Dict[str, Any]]:
    raw = str(href or "").strip()
    if not raw or raw.startswith("#") or raw.lower().startswith(("mailto:", "javascript:")):
        return None

    parsed = urlparse(raw)
    query = parse_qs(parsed.query, keep_blank_values=True)
    matched_params: List[Dict[str, str]] = []
    suspicious_value = False

    for k, vals in query.items():
        kl = k.lower()
        if kl in REDIRECT_PARAM_NAMES or any(tok in kl for tok in ("redirect", "return", "next", "url", "dest")):
            for v in vals:
                vl = v.strip()
                is_proto_rel = vl.startswith("//")
                is_external = vl.lower().startswith(("http://", "https://")) and not same_origin(vl, target_url)
                is_scheme_anom = vl.lower().startswith(("data:", "javascript:", "vbscript:"))
                if is_proto_rel or is_external or is_scheme_anom:
                    suspicious_value = True
                matched_params.append(
                    {
                        "param": k,
                        "value_sample": vl[:160],
                        "protocol_relative": is_proto_rel,
                        "external_target": is_external,
                        "scheme_anomaly": is_scheme_anom,
                    }
                )

    is_proto_rel_href = raw.startswith("//")
    is_external_href = bool(parsed.hostname) and not same_origin(raw, target_url)

    if not matched_params and not is_proto_rel_href:
        return None

    requires_review = bool(suspicious_value or is_proto_rel_href)
    return {
        "source_page": source_page,
        "href": raw[:300],
        "href_sha256": sha256_text(raw),
        "external_href": is_external_href,
        "protocol_relative_href": is_proto_rel_href,
        "matched_params": matched_params,
        "requires_review": requires_review,
        "automatic_finding": False,
    }


def inspect_script_redirect_patterns(origin_url: str, kind: str, text: str) -> List[Dict[str, Any]]:
    hits: List[Dict[str, Any]] = []
    for label, pat, severity in REDIRECT_CODE_PATTERNS:
        matches = list(re.finditer(pat, text, flags=re.IGNORECASE))
        if matches:
            hits.append(
                {
                    "origin": origin_url,
                    "kind": kind,
                    "pattern": label,
                    "severity": severity,
                    "count": len(matches),
                    "requires_review": severity in {"medium", "high"},
                    "automatic_finding": False,
                }
            )
    return hits


def _records_from_discovery(project_root: Path, target_url: str) -> List[Dict[str, Any]]:
    dpath = _discovery_artifact_path(project_root)
    if not dpath.exists():
        return []
    data = load_yaml(dpath)
    if not isinstance(data, dict):
        return []

    records: List[Dict[str, Any]] = []
    for rec in data.get("records") or []:
        if not isinstance(rec, dict):
            continue
        page_url = str(rec.get("url") or target_url)
        snap = rec.get("snapshot") if isinstance(rec.get("snapshot"), dict) else {}

        for link in snap.get("links") or []:
            if not isinstance(link, dict):
                continue
            cand = inspect_url_candidate(str(link.get("href") or ""), target_url, page_url)
            if cand:
                records.append({"status": "completed", "type": "link_candidate", **cand})

        for s in snap.get("scripts") or []:
            if not isinstance(s, dict):
                continue
            sample = str(s.get("inline_sample") or "")
            if sample:
                for h in inspect_script_redirect_patterns(page_url, "inline_script", sample):
                    records.append({"status": "completed", "type": "code_pattern", **h})

    epath = _discovery_evidence_path(project_root)
    if epath.exists():
        try:
            ev = load_json(epath)
            for rec in (ev.get("records") or []) if isinstance(ev, dict) else []:
                if not isinstance(rec, dict):
                    continue
                for src in rec.get("script_sources") or []:
                    if not isinstance(src, dict):
                        continue
                    s_url = str(src.get("url") or target_url)
                    text = str(src.get("source") or "")
                    if text and same_origin(s_url, target_url):
                        for h in inspect_script_redirect_patterns(s_url, "external_script", text):
                            records.append({"status": "completed", "type": "code_pattern", **h})
        except Exception:
            pass

    return records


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
    print(f"[PASS] 11-003 init selesai: {ap}")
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
            html = str(fetched.get("text") or "")
            for href in re.findall(r"""href\s*=\s*['"]([^'"]+)['"]""", html, flags=re.IGNORECASE):
                cand = inspect_url_candidate(href, target, target)
                if cand:
                    audited.append({"status": "completed", "type": "link_candidate", **cand})
            for idx, body in enumerate(re.findall(r"<script\b[^>]*>(.*?)</script>", html, flags=re.DOTALL | re.IGNORECASE)):
                if body.strip():
                    for h in inspect_script_redirect_patterns(f"{target}#inline-{idx}", "inline_script", body):
                        audited.append({"status": "completed", "type": "code_pattern", **h})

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
    print(f"[PASS] 11-003 selesai ({len(audited)} item) -> {ap} | {ep}")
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
            for link in snap.get("links") or []:
                if isinstance(link, dict):
                    cand = inspect_url_candidate(str(link.get("href") or ""), target, target)
                    if cand:
                        audited.append({"status": "completed", "type": "link_candidate", **cand})
            for s in snap.get("scripts") or []:
                if isinstance(s, dict) and str(s.get("inline_sample") or ""):
                    for h in inspect_script_redirect_patterns(target, "inline_script", str(s["inline_sample"])):
                        audited.append({"status": "completed", "type": "code_pattern", **h})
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
    print(f"[PASS] 11-003 browser-run selesai ({len(audited)} item) -> {ap} | {ep}")
    return 0


def cmd_show(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    try:
        ap, data = load_module_artifact(root, MODULE_SLUG)
    except FileNotFoundError:
        print("[INFO] Artifact 11-003 belum ada.")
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
    print(f"[PASS] 11-003 verify OK -> {ap}")
    return 0


def cmd_remove(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    removed, mdir = remove_module_outputs(root, MODULE_SLUG)
    print(f"[PASS] Dihapus: {mdir}" if removed else "[INFO] Direktori 11-003 belum ada.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="BrebesKab-CSIRT-Tools 11-003 Redirect Audit")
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
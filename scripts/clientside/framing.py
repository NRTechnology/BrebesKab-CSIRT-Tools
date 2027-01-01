#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Checklist 11-006 Tabnabbing & Framing / Isolation Signals.

Passive audit of framing headers (`X-Frame-Options`, CSP `frame-ancestors`),
cross-origin opener/embedder isolation headers (`Cross-Origin-Opener-Policy`,
`Cross-Origin-Embedder-Policy`, `Cross-Origin-Resource-Policy`), `<iframe>`/`<frame>`
attributes (`sandbox`, `referrerpolicy`), and `target="_blank"` tabnabbing
risks from 11-001 discovery artifacts or same-origin HTTP/browser snapshots.
Artifacts are stored under `11-client-side-security/framing`.
"""
from __future__ import annotations

import argparse
import re
import sys
from html.parser import HTMLParser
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
        load_session_records,
        load_yaml,
        normalize_url,
        resolve_target_url,
        same_origin,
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
        load_session_records,
        load_yaml,
        normalize_url,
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
        collect_page_snapshot,
        inject_session_cookies,
        is_playwright_available,
        open_page,
    )

SCRIPT_NAME = "framing.py"
SCRIPT_VERSION = "1.0.0"
CHECKLIST_ID = "11-006"
MODULE_SLUG = "framing"


class _FramingHTMLParser(HTMLParser):
    """Lightweight HTML parser for links and frames during HTTP mode."""

    def __init__(self, base_url: str, target_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.target_url = target_url
        self.links: List[Dict[str, Any]] = []
        self.frames: List[Dict[str, Any]] = []

    @staticmethod
    def _attrs(attrs: List[Tuple[str, Optional[str]]]) -> Dict[str, str]:
        return {str(k).lower(): str(v or "") for k, v in attrs if k}

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        a = self._attrs(attrs)
        if t == "a" and "href" in a:
            href_raw = a.get("href", "").strip()
            href = normalize_url(self.base_url, href_raw) if href_raw else ""
            self.links.append(
                {
                    "href_raw": href_raw,
                    "href": href,
                    "same_origin": same_origin(href, self.target_url) if href else False,
                    "target": a.get("target", ""),
                    "rel": a.get("rel", ""),
                }
            )
        elif t in {"iframe", "frame"}:
            src_raw = a.get("src", "").strip()
            src = normalize_url(self.base_url, src_raw) if src_raw else ""
            self.frames.append(
                {
                    "tag": t,
                    "src_raw": src_raw,
                    "src": src,
                    "same_origin": same_origin(src, self.target_url) if src else False,
                    "sandbox": a.get("sandbox", ""),
                    "referrerpolicy": a.get("referrerpolicy", ""),
                }
            )


def _header_lookup(headers: Dict[str, Any], name: str) -> str:
    want = name.lower()
    for k, v in (headers or {}).items():
        if str(k).lower() == want:
            return str(v or "")
    return ""


def audit_headers_and_elements(
    *,
    page_url: str,
    target_url: str,
    headers: Dict[str, Any],
    links: List[Dict[str, Any]],
    frames: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Passive review of framing/isolation headers, iframes, and tabnabbing links."""
    xfo = _header_lookup(headers, "X-Frame-Options").strip()
    csp = _header_lookup(headers, "Content-Security-Policy").strip()
    coop = _header_lookup(headers, "Cross-Origin-Opener-Policy").strip()
    coep = _header_lookup(headers, "Cross-Origin-Embedder-Policy").strip()
    corp = _header_lookup(headers, "Cross-Origin-Resource-Policy").strip()

    has_frame_ancestors = bool(re.search(r"\bframe-ancestors\b", csp, flags=re.IGNORECASE))
    framing_protected = bool(xfo or has_frame_ancestors)

    tabnabbing_links: List[Dict[str, Any]] = []
    for link in links or []:
        if not isinstance(link, dict):
            continue
        target = str(link.get("target") or "").strip().lower()
        if target != "_blank":
            continue
        href = str(link.get("href") or "").strip()
        rel_tokens = {tok.strip().lower() for tok in str(link.get("rel") or "").split() if tok.strip()}
        safe_opener = ("noopener" in rel_tokens) or ("noreferrer" in rel_tokens)
        is_external = bool(href) and not same_origin(href, target_url)
        if not safe_opener:
            tabnabbing_links.append(
                {
                    "href": href[:240],
                    "rel": str(link.get("rel") or ""),
                    "external": is_external,
                }
            )

    frame_findings: List[Dict[str, Any]] = []
    for fr in frames or []:
        if not isinstance(fr, dict):
            continue
        src = str(fr.get("src") or "").strip()
        sandbox = str(fr.get("sandbox") or "").strip()
        is_external = bool(src) and not same_origin(src, target_url)
        if is_external and not sandbox:
            frame_findings.append(
                {
                    "tag": str(fr.get("tag") or "iframe"),
                    "src": src[:240],
                    "sandbox_missing": True,
                }
            )

    has_external_tabnabbing = any(x.get("external") for x in tabnabbing_links)
    requires_review = bool(
        (not framing_protected)
        or has_external_tabnabbing
        or frame_findings
    )

    return {
        "status": "completed",
        "origin": page_url,
        "headers": {
            "x_frame_options": xfo,
            "csp_has_frame_ancestors": has_frame_ancestors,
            "coop": coop,
            "coep": coep,
            "corp": corp,
        },
        "framing_protected": framing_protected,
        "tabnabbing_links": tabnabbing_links,
        "tabnabbing_count": len(tabnabbing_links),
        "external_unsandboxed_frames": frame_findings,
        "requires_review": requires_review,
        "automatic_finding": False,
    }


def _records_from_discovery(project_root: Path, target_url: str) -> List[Dict[str, Any]]:
    dpath = project_root / "11-client-side-security" / "discovery" / "discovery.yaml"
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
        headers = fetch.get("headers") or nav.get("headers") or {}
        snap = rec.get("snapshot") if isinstance(rec.get("snapshot"), dict) else {}
        if headers or snap.get("links") or snap.get("frames"):
            out.append(
                audit_headers_and_elements(
                    page_url=page_url,
                    target_url=target_url,
                    headers=headers if isinstance(headers, dict) else {},
                    links=snap.get("links") or [],
                    frames=snap.get("frames") or [],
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
    print(f"[PASS] 11-006 init selesai: {ap}")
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
            parser = _FramingHTMLParser(str(fetched.get("url") or target), target)
            parser.feed(str(fetched.get("text") or ""))
            audited.append(
                audit_headers_and_elements(
                    page_url=str(fetched.get("url") or target),
                    target_url=target,
                    headers=fetched.get("headers") or {},
                    links=parser.links,
                    frames=parser.frames,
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
    print(f"[PASS] 11-006 selesai ({len(audited)} item) -> {ap} | {ep}")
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
            audited.append(
                audit_headers_and_elements(
                    page_url=str(snap.get("url") or target),
                    target_url=target,
                    headers=nav.get("headers") or {},
                    links=snap.get("links") or [],
                    frames=snap.get("frames") or [],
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
    print(f"[PASS] 11-006 browser-run selesai ({len(audited)} item) -> {ap} | {ep}")
    return 0


def cmd_show(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    try:
        ap, data = load_module_artifact(root, MODULE_SLUG)
    except FileNotFoundError:
        print("[INFO] Artifact 11-006 belum ada.")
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
    print(f"[PASS] 11-006 verify OK -> {ap}")
    return 0


def cmd_remove(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    removed, mdir = remove_module_outputs(root, MODULE_SLUG)
    print(f"[PASS] Dihapus: {mdir}" if removed else "[INFO] Direktori 11-006 belum ada.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="BrebesKab-CSIRT-Tools 11-006 Framing & Isolation Audit")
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
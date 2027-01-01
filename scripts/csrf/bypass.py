#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Checklist 12-007 Validation Consistency Signals.

Passive/controlled audit of CSRF validation-consistency signals (method
override headers/inputs, empty/static token metadata, same-site cookie
gaps, and safe read-only OPTIONS/GET header checks) derived from `12-001`
through `12-006` artifacts or same-origin snapshots using Phase 06 session
(fallback Phase 07). No mutating bypass/exploit requests are sent.
Artifacts are stored under `<project_root>/12-csrf/bypass`.
"""
from __future__ import annotations

import argparse
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests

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
        normalize_url,
        redact_headers,
        resolve_target_url,
        same_origin,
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
        normalize_url,
        redact_headers,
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
        collect_csrf_snapshot,
        inject_session_cookies,
        is_playwright_available,
        open_page,
    )

SCRIPT_NAME = "bypass.py"
SCRIPT_VERSION = "1.0.0"
CHECKLIST_ID = "12-007"
MODULE_SLUG = "bypass"

OVERRIDE_NAME_RE = re.compile(r"(_method|x-http-method-override|x-method-override)", flags=re.IGNORECASE)
OVERRIDE_VALUES = {"PUT", "PATCH", "DELETE"}


class _BypassHTMLParser(HTMLParser):
    """Lightweight HTML parser for method-override inputs in HTTP mode."""

    def __init__(self, base_url: str, target_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.target_url = target_url
        self.forms: List[Dict[str, Any]] = []
        self._current: Optional[Dict[str, Any]] = None

    @staticmethod
    def _attrs(attrs: List[Tuple[str, Optional[str]]]) -> Dict[str, str]:
        return {str(k).lower(): str(v or "") for k, v in attrs if k}

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        a = self._attrs(attrs)
        if t == "form":
            action_raw = a.get("action", "").strip()
            action_url = normalize_url(self.base_url, action_raw) if action_raw else self.base_url
            self._current = {
                "index": len(self.forms),
                "action_url": action_url,
                "same_origin_action": same_origin(action_url, self.target_url),
                "method": (a.get("method") or "GET").strip().upper(),
                "inputs": [],
            }
        elif t in {"input", "select"} and self._current is not None:
            name = a.get("name", "").strip()
            elem_id = a.get("id", "").strip()
            val = a.get("value", "").strip().upper()
            self._current["inputs"].append(
                {
                    "name": name,
                    "id": elem_id,
                    "value": val,
                    "looks_override": bool(OVERRIDE_NAME_RE.search(f"{name} {elem_id}")),
                }
            )

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self._current is not None:
            self.forms.append(self._current)
            self._current = None


def _load_yaml_safe(path: Path) -> Optional[Dict[str, Any]]:
    if not path.exists():
        return None
    try:
        data = load_yaml(path)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _collect_form_override_signals(page_url: str, target_url: str, forms: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    for idx, form in enumerate(forms or []):
        if not isinstance(form, dict):
            continue
        inputs = [x for x in (form.get("inputs") or []) if isinstance(x, dict)]
        overrides = [
            str(x.get("name") or x.get("id") or f"input-{i}")
            for i, x in enumerate(inputs)
            if x.get("looks_override") or OVERRIDE_NAME_RE.search(f"{x.get('name', '')} {x.get('id', '')}")
        ]
        if not overrides:
            continue
        action_url = str(form.get("action_url") or page_url)
        records.append(
            {
                "status": "completed",
                "kind": "method_override_input",
                "page_url": page_url,
                "form_index": int(form.get("index", idx)),
                "action_url": action_url,
                "same_origin_action": same_origin(action_url, target_url),
                "method": str(form.get("method") or "GET").upper(),
                "override_fields": overrides,
                "signals": ["method_override_field_present"],
                "requires_review": True,
                "automatic_finding": False,
            }
        )
    return records


def _collect_prior_signals(project_root: Path) -> List[Dict[str, Any]]:
    """Aggregate consistency signals from 12-001, 12-002, 12-004, and 12-006."""
    out: List[Dict[str, Any]] = []

    disc = _load_yaml_safe(project_root / "12-csrf" / "discovery" / "discovery.yaml")
    if disc:
        for rec in disc.get("records") or []:
            if not isinstance(rec, dict):
                continue
            page_url = str(rec.get("url") or "")
            forms = rec.get("forms") or []
            if isinstance(forms, list):
                out.extend(_collect_form_override_signals(page_url, str((disc.get("target") or {}).get("url") or ""), forms))

    tok = _load_yaml_safe(project_root / "12-csrf" / "token" / "token.yaml")
    if tok:
        for rec in tok.get("records") or []:
            if not isinstance(rec, dict):
                continue
            sigs = [s for s in (rec.get("signals") or []) if s in {"empty_token_value_length", "short_token_length_signal", "repeated_form_token_signature"}]
            if sigs:
                out.append(
                    {
                        "status": "completed",
                        "kind": "token_consistency_signal",
                        "page_url": str(rec.get("page_url") or ""),
                        "action_url": str(rec.get("action_url") or ""),
                        "signals": sigs,
                        "requires_review": True,
                        "automatic_finding": False,
                    }
                )

    orig = _load_yaml_safe(project_root / "12-csrf" / "origin" / "origin.yaml")
    if orig:
        for rec in orig.get("records") or []:
            if not isinstance(rec, dict):
                continue
            sigs = [str(s) for s in (rec.get("signals") or []) if s]
            if sigs:
                out.append(
                    {
                        "status": "completed",
                        "kind": "origin_consistency_signal",
                        "url": str(rec.get("url") or ""),
                        "signals": sigs,
                        "requires_review": True,
                        "automatic_finding": False,
                    }
                )

    return out


def _probe_safe_options(session: requests.Session, target_url: str, timeout: int) -> Dict[str, Any]:
    """Read-only OPTIONS probe for X-HTTP-Method-Override advertisement."""
    try:
        resp = session.options(
            target_url,
            headers={
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type,x-http-method-override",
            },
            timeout=timeout,
            allow_redirects=False,
        )
        rh = dict(resp.headers)
        allow_hdr = " ".join(
            str(rh.get(k) or "") for k in rh if str(k).lower() in {"allow", "access-control-allow-methods", "access-control-allow-headers"}
        )
        override_adv = bool(OVERRIDE_NAME_RE.search(allow_hdr))
        return {
            "status": "completed",
            "kind": "options_override_signal",
            "url": target_url,
            "http_status": resp.status_code,
            "headers": redact_headers(rh),
            "override_advertised": override_adv,
            "signals": ["override_header_advertised"] if override_adv else [],
            "requires_review": override_adv,
            "automatic_finding": False,
        }
    except requests.RequestException as exc:
        return {
            "status": "request_error",
            "kind": "options_override_signal",
            "url": target_url,
            "error": f"{type(exc).__name__}: {exc}",
            "requires_review": False,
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
    print(f"[PASS] 12-007 init selesai: {ap}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    _, root, pid = active_project()
    target = resolve_target_url(root, args.target)
    spath, records = load_session_records(root, pid, target, session_id=args.session_id)

    audited: List[Dict[str, Any]] = []
    if args.from_discovery:
        audited.extend(_collect_prior_signals(root))

    http = build_http_session(records, target)
    audited.append(_probe_safe_options(http, target, timeout=args.timeout))

    if not audited or all(r.get("kind") == "options_override_signal" for r in audited):
        fetched = fetch_same_origin_text(http, target, target, timeout=args.timeout, max_bytes=DEFAULT_MAX_BODY * 8)
        if fetched.get("status") == "completed":
            parser = _BypassHTMLParser(str(fetched.get("url") or target), target)
            parser.feed(str(fetched.get("text") or ""))
            audited.extend(_collect_form_override_signals(str(fetched.get("url") or target), target, parser.forms))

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
    print(f"[PASS] 12-007 selesai ({len(audited)} item) -> {ap} | {ep}")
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
            audited.extend(_collect_form_override_signals(str(snap.get("url") or target), target, snap.get("forms") or []))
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
    print(f"[PASS] 12-007 browser-run selesai ({len(audited)} item) -> {ap} | {ep}")
    return 0


def cmd_show(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    try:
        ap, data = load_module_artifact(root, MODULE_SLUG)
    except FileNotFoundError:
        print("[INFO] Artifact 12-007 belum ada.")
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
    print(f"[PASS] 12-007 verify OK -> {ap}")
    return 0


def cmd_remove(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    removed, mdir = remove_module_outputs(root, MODULE_SLUG)
    print(f"[PASS] Dihapus: {mdir}" if removed else "[INFO] Direktori 12-007 belum ada.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="BrebesKab-CSIRT-Tools 12-007 CSRF Bypass Signals")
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
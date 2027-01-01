#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Checklist 12-002 Anti-CSRF Token Presence & Posture Audit.

Mengaudit keberadaan, penempatan (form hidden input / meta tag / header hints),
panjang/kelengkapan metadata, serta potensi reuse/static token secara pasif
berdasarkan hasil `12-001` (`discovery.yaml` / `discovery-evidence.json`) atau
pengambilan langsung same-origin (`run` / `browser-run`) menggunakan sesi
terautentikasi Fase 06 (fallback Fase 07). Artefak YAML dan evidence JSON
disimpan di `<project_root>/12-csrf/token`.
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
        normalize_url,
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

SCRIPT_NAME = "token.py"
SCRIPT_VERSION = "1.0.0"
CHECKLIST_ID = "12-002"
MODULE_SLUG = "token"

MUTATION_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
CSRF_FIELD_RE = re.compile(
    r"(csrf|xsrf|token|nonce|authenticity|_token|requestverification)",
    flags=re.IGNORECASE,
)


class _TokenHTMLParser(HTMLParser):
    """Parser HTML ringan untuk mengekstrak form & meta token pada mode requests."""

    def __init__(self, base_url: str, target_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.target_url = target_url
        self.meta_tags: List[Dict[str, Any]] = []
        self.forms: List[Dict[str, Any]] = []
        self._current_form: Optional[Dict[str, Any]] = None

    @staticmethod
    def _attrs(attrs: List[Tuple[str, Optional[str]]]) -> Dict[str, str]:
        return {str(k).lower(): str(v or "") for k, v in attrs if k}

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        a = self._attrs(attrs)

        if t == "meta":
            name = a.get("name", "").strip()
            http_equiv = a.get("http-equiv", "").strip()
            content = a.get("content", "")
            if name or http_equiv:
                self.meta_tags.append(
                    {
                        "name": name,
                        "http_equiv": http_equiv,
                        "content_present": bool(content.strip()),
                        "content_length": len(content),
                        "looks_csrf_meta": bool(CSRF_FIELD_RE.search(f"{name} {http_equiv}")),
                    }
                )
            return

        if t == "form":
            action_raw = a.get("action", "").strip()
            action_url = normalize_url(self.base_url, action_raw) if action_raw else self.base_url
            method = (a.get("method") or "GET").strip().upper()
            enctype = (a.get("enctype") or "application/x-www-form-urlencoded").strip().lower()
            self._current_form = {
                "index": len(self.forms),
                "id": a.get("id", "").strip(),
                "name": a.get("name", "").strip(),
                "action_raw": action_raw,
                "action_url": action_url,
                "same_origin_action": same_origin(action_url, self.target_url),
                "method": method,
                "enctype": enctype,
                "inputs": [],
            }
            return

        if t in {"input", "select", "textarea", "button"} and self._current_form is not None:
            name = a.get("name", "").strip()
            elem_id = a.get("id", "").strip()
            itype = (a.get("type") or ("textarea" if t == "textarea" else "text")).strip().lower()
            val = a.get("value", "")
            self._current_form["inputs"].append(
                {
                    "tag": t,
                    "type": itype,
                    "name": name,
                    "id": elem_id,
                    "value_length": len(val),
                    "looks_csrf_field": bool(CSRF_FIELD_RE.search(f"{name} {elem_id}")),
                }
            )

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None


def audit_page_tokens(
    *,
    page_url: str,
    target_url: str,
    forms: List[Dict[str, Any]],
    meta_tags: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Audit postur anti-CSRF token pada seluruh form di satu halaman."""
    meta_tokens = [
        m
        for m in (meta_tags or [])
        if isinstance(m, dict) and (m.get("looks_csrf_meta") or CSRF_FIELD_RE.search(f"{m.get('name', '')} {m.get('http_equiv', '')}"))
    ]
    has_meta_token = any(bool(m.get("content_present")) for m in meta_tokens)

    records: List[Dict[str, Any]] = []
    seen_signatures: Dict[str, int] = {}

    for idx, form in enumerate(forms or []):
        if not isinstance(form, dict):
            continue
        method = str(form.get("method") or "GET").upper()
        action_url = str(form.get("action_url") or page_url)
        inputs = [x for x in (form.get("inputs") or []) if isinstance(x, dict)]

        token_inputs = [
            x
            for x in inputs
            if x.get("looks_csrf_field") or CSRF_FIELD_RE.search(f"{x.get('name', '')} {x.get('id', '')}")
        ]
        token_names = [
            str(x.get("name") or x.get("id") or f"input-{i}")
            for i, x in enumerate(token_inputs)
        ]
        hidden_tokens = [x for x in token_inputs if str(x.get("type") or "").lower() == "hidden"]
        max_len = max([int(x.get("value_length") or 0) for x in token_inputs], default=0)
        any_empty_value = any(int(x.get("value_length") or 0) == 0 for x in token_inputs)
        short_token_signal = bool(token_inputs and max_len > 0 and max_len < 16)

        sig = f"{method}|{action_url}|{','.join(sorted(token_names))}|{max_len}"
        seen_signatures[sig] = seen_signatures.get(sig, 0) + 1
        repeated_signature = seen_signatures[sig] > 1

        is_mutation = method in MUTATION_METHODS
        token_present = bool(token_inputs or has_meta_token)

        reasons: List[str] = []
        if is_mutation and not token_inputs:
            reasons.append("mutation_form_missing_input_token")
            if not has_meta_token:
                reasons.append("no_csrf_meta_token_fallback")
        if token_inputs and not hidden_tokens:
            reasons.append("token_not_hidden_input")
        if any_empty_value:
            reasons.append("empty_token_value_length")
        if short_token_signal:
            reasons.append("short_token_length_signal")
        if is_mutation and repeated_signature and token_inputs:
            reasons.append("repeated_form_token_signature")

        requires_review = bool(is_mutation and (not token_present or any_empty_value or short_token_signal))

        records.append(
            {
                "status": "completed",
                "page_url": page_url,
                "form_index": int(form.get("index", idx)),
                "action_url": action_url,
                "same_origin_action": same_origin(action_url, target_url),
                "method": method,
                "is_mutation": is_mutation,
                "token_input_count": len(token_inputs),
                "token_field_names": token_names,
                "hidden_token_count": len(hidden_tokens),
                "meta_csrf_present": has_meta_token,
                "max_token_length": max_len,
                "short_token_signal": short_token_signal,
                "repeated_signature_count": seen_signatures[sig],
                "token_signature_hash": sha256_text(sig)[:16],
                "signals": reasons,
                "requires_review": requires_review,
                "automatic_finding": False,
            }
        )

    return records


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
        forms = rec.get("forms") or []
        meta_tags = rec.get("meta_tags") or []
        if forms or meta_tags:
            out.extend(
                audit_page_tokens(
                    page_url=page_url,
                    target_url=target_url,
                    forms=forms if isinstance(forms, list) else [],
                    meta_tags=meta_tags if isinstance(meta_tags, list) else [],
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
    print(f"[PASS] 12-002 init selesai: {ap}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    _, root, pid = active_project()
    target = resolve_target_url(root, args.target)
    spath, records = load_session_records(root, pid, target, session_id=args.session_id)

    audited = _records_from_discovery(root, target) if args.from_discovery else []
    if not audited:
        http = build_http_session(records, target)
        fetched = fetch_same_origin_text(
            http, target, target, timeout=args.timeout, max_bytes=DEFAULT_MAX_BODY * 8
        )
        if fetched.get("status") != "completed":
            audited.append({"url": target, "status": fetched.get("status"), "fetch": fetched})
        else:
            final_url = str(fetched.get("url") or target)
            parser = _TokenHTMLParser(final_url, target)
            parser.feed(str(fetched.get("text") or ""))
            audited.extend(
                audit_page_tokens(
                    page_url=final_url,
                    target_url=target,
                    forms=parser.forms,
                    meta_tags=parser.meta_tags,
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
    print(f"[PASS] 12-002 selesai ({len(audited)} form) -> {ap} | {ep}")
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
            audited.extend(
                audit_page_tokens(
                    page_url=final_url,
                    target_url=target,
                    forms=snap.get("forms") or [],
                    meta_tags=snap.get("meta_tags") or [],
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
    print(f"[PASS] 12-002 browser-run selesai ({len(audited)} form) -> {ap} | {ep}")
    return 0


def cmd_show(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    try:
        ap, data = load_module_artifact(root, MODULE_SLUG)
    except FileNotFoundError:
        print("[INFO] Artifact 12-002 belum ada.")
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
    print(f"[PASS] 12-002 verify OK -> {ap}")
    return 0


def cmd_remove(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    removed, mdir = remove_module_outputs(root, MODULE_SLUG)
    print(f"[PASS] Dihapus: {mdir}" if removed else "[INFO] Direktori 12-002 belum ada.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="BrebesKab-CSIRT-Tools 12-002 CSRF Token Audit")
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
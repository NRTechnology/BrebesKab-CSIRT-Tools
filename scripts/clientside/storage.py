#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Checklist 11-005 Client Storage & Token Exposure.

Passive audit of client-side storage surfaces (`localStorage`,
`sessionStorage`, `document.cookie` names, and JS storage access patterns)
from 11-001 discovery artifacts or same-origin HTTP/browser snapshots.
Sensitive values are never persisted; artifacts are stored under
`11-client-side-security/storage`.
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

SCRIPT_NAME = "storage.py"
SCRIPT_VERSION = "1.0.0"
CHECKLIST_ID = "11-005"
MODULE_SLUG = "storage"

SENSITIVE_KEY_RE = re.compile(
    r"(token|jwt|auth|session|sess|secret|key|bearer|password|passwd|csrf|xsrf|api_key)",
    flags=re.IGNORECASE,
)

STORAGE_ACCESS_PATTERNS: List[Tuple[str, str]] = [
    ("localStorage_set", r"\blocalStorage\.(?:setItem|removeItem|clear)\s*\("),
    ("localStorage_get", r"\blocalStorage\.getItem\s*\("),
    ("sessionStorage_set", r"\bsessionStorage\.(?:setItem|removeItem|clear)\s*\("),
    ("sessionStorage_get", r"\bsessionStorage\.getItem\s*\("),
    ("document_cookie_write", r"\bdocument\.cookie\s*="),
    ("indexeddb_open", r"\bind(?:exed)?DB\.open\s*\("),
]


def _discovery_artifact_path(project_root: Path) -> Path:
    return project_root / "11-client-side-security" / "discovery" / "discovery.yaml"


def _discovery_evidence_path(project_root: Path) -> Path:
    return project_root / "11-client-side-security" / "discovery" / "evidence" / "discovery-evidence.json"


def _sanitize_key_entries(entries: Any, area: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not isinstance(entries, list):
        return out
    for item in entries:
        if not isinstance(item, dict):
            continue
        if "error" in item:
            out.append({"area": area, "error": str(item.get("error") or "")[:200]})
            continue
        key = str(item.get("key") or "").strip()
        if not key:
            continue
        sensitive = bool(item.get("looks_sensitive") or SENSITIVE_KEY_RE.search(key))
        out.append(
            {
                "area": area,
                "key_hash": sha256_text(key)[:16],
                "key_label": key if sensitive else "[NON_SENSITIVE_KEY]",
                "value_length": int(item.get("value_length") or 0),
                "looks_sensitive": sensitive,
            }
        )
    return out


def audit_snapshot_storage(page_url: str, snapshot: Dict[str, Any]) -> Dict[str, Any]:
    """Audit storage key metadata from a Playwright page snapshot without storing values."""
    local_keys = _sanitize_key_entries(snapshot.get("local_storage_keys"), "localStorage")
    session_keys = _sanitize_key_entries(snapshot.get("session_storage_keys"), "sessionStorage")
    cookie_names = [
        str(c).strip()
        for c in (snapshot.get("cookie_names") or [])
        if str(c).strip()
    ]
    sensitive_cookies = [c for c in cookie_names if SENSITIVE_KEY_RE.search(c)]
    sensitive_storage = [
        x for x in (local_keys + session_keys) if x.get("looks_sensitive") is True
    ]

    return {
        "status": "completed",
        "origin": page_url,
        "kind": "runtime_storage_snapshot",
        "local_storage_count": len(local_keys),
        "session_storage_count": len(session_keys),
        "cookie_count": len(cookie_names),
        "sensitive_storage_entries": sensitive_storage,
        "sensitive_cookie_names": sensitive_cookies,
        "requires_review": bool(sensitive_storage or sensitive_cookies),
        "automatic_finding": False,
    }


def audit_script_storage_patterns(origin_url: str, kind: str, text: str) -> List[Dict[str, Any]]:
    """Passive audit of storage write/read patterns in inline or external scripts."""
    hits: List[Dict[str, Any]] = []
    for label, pat in STORAGE_ACCESS_PATTERNS:
        matches = list(re.finditer(pat, text))
        if not matches:
            continue
        sensitive_ctx = bool(SENSITIVE_KEY_RE.search(text))
        is_write = label.endswith("_set") or label == "document_cookie_write"
        hits.append(
            {
                "status": "completed",
                "origin": origin_url,
                "kind": kind,
                "pattern": label,
                "count": len(matches),
                "sensitive_keyword_present": sensitive_ctx,
                "sha256": sha256_text(text),
                "requires_review": bool(is_write and sensitive_ctx),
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
        if "local_storage_keys" in snap or "session_storage_keys" in snap or "cookie_names" in snap:
            records.append(audit_snapshot_storage(page_url, snap))
        for s in snap.get("scripts") or []:
            if isinstance(s, dict) and str(s.get("inline_sample") or ""):
                records.extend(audit_script_storage_patterns(page_url, "inline_script", str(s["inline_sample"])))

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
                        records.extend(audit_script_storage_patterns(s_url, "external_script", text))
        except Exception:
            pass
    return records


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
    print(f"[PASS] 11-005 init selesai: {ap}")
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
            for idx, body in enumerate(re.findall(r"<script\b[^>]*>(.*?)</script>", html, flags=re.DOTALL | re.IGNORECASE)):
                if body.strip():
                    audited.extend(audit_script_storage_patterns(f"{target}#inline-{idx}", "inline_script", body))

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
    print(f"[PASS] 11-005 selesai ({len(audited)} item) -> {ap} | {ep}")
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
            audited.append(audit_snapshot_storage(target, snap))
            for s in snap.get("scripts") or []:
                if isinstance(s, dict) and str(s.get("inline_sample") or ""):
                    audited.extend(audit_script_storage_patterns(target, "inline_script", str(s["inline_sample"])))
            srcs = [
                str(s.get("src") or "")
                for s in (snap.get("scripts") or [])
                if isinstance(s, dict) and s.get("same_origin_target")
            ]
            for item in fetch_script_sources_same_origin(context, srcs, target, timeout_seconds=args.timeout, limit=args.script_limit):
                if item.get("status") == "completed" and str(item.get("source") or ""):
                    audited.extend(audit_script_storage_patterns(str(item.get("url") or target), "external_script", str(item["source"])))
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
    print(f"[PASS] 11-005 browser-run selesai ({len(audited)} item) -> {ap} | {ep}")
    return 0


def cmd_show(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    try:
        ap, data = load_module_artifact(root, MODULE_SLUG)
    except FileNotFoundError:
        print("[INFO] Artifact 11-005 belum ada.")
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
    print(f"[PASS] 11-005 verify OK -> {ap}")
    return 0


def cmd_remove(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    removed, mdir = remove_module_outputs(root, MODULE_SLUG)
    print(f"[PASS] Dihapus: {mdir}" if removed else "[INFO] Direktori 11-005 belum ada.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="BrebesKab-CSIRT-Tools 11-005 Storage Audit")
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
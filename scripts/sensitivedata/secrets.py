#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Checklist 15-003 Secrets, Keys & Token Exposure Audit.

Read-only/controlled audit of hardcoded secrets, API keys, JWTs, private
keys, and cloud credentials exposed in same-origin responses, scripts,
and `15-001` (`discovery.yaml`) artifacts using Phase 06 session (fallback
Phase 07). Stores only masked snippets (`mask_snippet`) and hashes—never
raw secrets. Does not send exploit payloads or external callbacks.
Artifacts are stored under `<project_root>/15-sensitive-data/secrets`.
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
        mask_snippet,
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
        mask_snippet,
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

SCRIPT_NAME = "secrets.py"
SCRIPT_VERSION = "1.0.0"
CHECKLIST_ID = "15-003"
MODULE_SLUG = "secrets"

SECRET_PATTERNS: List[tuple[str, re.Pattern[str]]] = [
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("jwt_like_token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("bearer_literal", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._-]{16,}\b")),
    ("api_key_assignment", re.compile(r"(?i)(?:api[_-]?key|secret[_-]?key|client[_-]?secret)\s*[:=]\s*['\"][A-Za-z0-9_\-./+]{12,}['\"]")),
]


def _targets_from_discovery(project_root: Path, target_url: str, limit: int = 25) -> List[str]:
    urls: List[str] = [target_url]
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
    for bucket in ("scripts", "api_endpoints", "discovered_urls"):
        for raw in idx.get(bucket) or []:
            u = str(raw or "").strip()
            if u and same_origin(u, target_url) and u not in urls:
                urls.append(u)
            if len(urls) >= limit:
                return urls
    return urls


def _scan_secrets_metadata(text: str) -> Dict[str, Any]:
    findings_meta: List[Dict[str, str]] = []
    signals: List[str] = []

    for label, pat in SECRET_PATTERNS:
        matches = pat.findall(text or "")
        if not matches:
            continue
        unique = sorted({str(m).strip() for m in matches if str(m).strip()})
        if not unique:
            continue
        signals.append(f"secret_signal_{label}")
        for m in unique[:10]:
            findings_meta.append(
                {
                    "kind": label,
                    "masked": mask_snippet(m),
                    "sha256_prefix": sha256_text(m)[:16],
                }
            )

    return {
        "matches": findings_meta,
        "signals": sorted(set(signals)),
    }


def _audit_secrets_endpoint(session: Any, url: str, target_url: str, timeout: int) -> Dict[str, Any]:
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

    scanned = _scan_secrets_metadata(str(fetched.get("text") or ""))
    signals = scanned["signals"]
    return {
        "status": "completed",
        "url": url,
        "http_status": fetched.get("http_status"),
        "content_type": fetched.get("content_type", ""),
        "secret_matches": scanned["matches"],
        "signals": signals,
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
    print(f"[PASS] 15-003 init selesai: {ap}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    _, root, pid = active_project()
    target = resolve_target_url(root, args.target)
    spath, records = load_session_records(root, pid, target, session_id=args.session_id)

    endpoints = _targets_from_discovery(root, target, limit=args.limit) if args.from_discovery else [target]
    http = build_http_session(records, target)
    audited = [_audit_secrets_endpoint(http, url, target, timeout=args.timeout) for url in endpoints]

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
    print(f"[PASS] 15-003 selesai ({len(audited)} target) -> {ap} | {ep}")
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
            body_txt = ""
            if nav.get("status") == "completed":
                try:
                    body_txt = (page.content() or "")[:32000]
                except Exception:
                    body_txt = ""
            scanned = _scan_secrets_metadata(body_txt)
            audited.append(
                {
                    "status": nav.get("status") or "completed",
                    "url": url,
                    "final_url": nav.get("final_url") or url,
                    "secret_matches": scanned["matches"],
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
    print(f"[PASS] 15-003 browser-run selesai ({len(audited)} target) -> {ap} | {ep}")
    return 0


def cmd_show(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    try:
        ap, data = load_module_artifact(root, MODULE_SLUG)
    except FileNotFoundError:
        print("[INFO] Artifact 15-003 belum ada.")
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
    print(f"[PASS] 15-003 verify OK -> {ap}")
    return 0


def cmd_remove(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    removed, mdir = remove_module_outputs(root, MODULE_SLUG)
    print(f"[PASS] Dihapus: {mdir}" if removed else "[INFO] Direktori 15-003 belum ada.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="BrebesKab-CSIRT-Tools 15-003 Secrets Audit")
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
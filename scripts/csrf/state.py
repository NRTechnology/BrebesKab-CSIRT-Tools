#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Checklist 12-006 State-Changing Flow Review.

Passive/read-only review of state-changing flows derived from `12-001`
(`discovery.yaml`), `12-002` (`token.yaml`), `12-003` (`cookie.yaml`), and
`12-005` (`header.yaml`), or direct same-origin snapshot inspection using
Phase 06 session (fallback Phase 07). Artifacts are written under
`<project_root>/12-csrf/state`.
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

SCRIPT_NAME = "state.py"
SCRIPT_VERSION = "1.0.0"
CHECKLIST_ID = "12-006"
MODULE_SLUG = "state"

MUTATION_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
CSRF_FIELD_RE = re.compile(
    r"(csrf|xsrf|token|nonce|authenticity|_token|requestverification)",
    flags=re.IGNORECASE,
)


class _StateHTMLParser(HTMLParser):
    """Lightweight HTML parser for state-changing form review in HTTP mode."""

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
                "enctype": (a.get("enctype") or "application/x-www-form-urlencoded").strip().lower(),
                "inputs": [],
            }
        elif t in {"input", "select", "textarea"} and self._current is not None:
            name = a.get("name", "").strip()
            elem_id = a.get("id", "").strip()
            self._current["inputs"].append(
                {
                    "tag": t,
                    "type": (a.get("type") or "text").strip().lower(),
                    "name": name,
                    "id": elem_id,
                    "looks_csrf_field": bool(CSRF_FIELD_RE.search(f"{name} {elem_id}")),
                }
            )

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self._current is not None:
            self.forms.append(self._current)
            self._current = None


def _load_optional_yaml(path: Path) -> Optional[Dict[str, Any]]:
    if not path.exists():
        return None
    try:
        data = load_yaml(path)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _cookie_posture_summary(project_root: Path) -> Tuple[bool, List[str]]:
    data = _load_optional_yaml(project_root / "12-csrf" / "cookie" / "cookie.yaml")
    if not data:
        return False, []
    weak_cookies: List[str] = []
    for rec in data.get("records") or []:
        if not isinstance(rec, dict):
            continue
        if rec.get("looks_session_cookie") and str(rec.get("same_site") or "") in {"Unspecified", "None"}:
            weak_cookies.append(str(rec.get("cookie_hash") or "cookie"))
    return bool(weak_cookies), weak_cookies


def _header_posture_summary(project_root: Path) -> Dict[str, List[str]]:
    data = _load_optional_yaml(project_root / "12-csrf" / "header" / "header.yaml")
    by_action: Dict[str, List[str]] = {}
    if not data:
        return by_action
    for rec in data.get("records") or []:
        if not isinstance(rec, dict):
            continue
        if rec.get("kind") == "mutation_form_header_posture":
            action = str(rec.get("action_url") or "")
            sigs = [str(s) for s in (rec.get("signals") or []) if s]
            if action and sigs:
                by_action[action] = sigs
    return by_action


def review_forms(
    *,
    page_url: str,
    target_url: str,
    forms: List[Dict[str, Any]],
    weak_session_cookie: bool,
    weak_cookie_hashes: List[str],
    header_signals_by_action: Dict[str, List[str]],
) -> List[Dict[str, Any]]:
    """Correlate mutation form token posture with cookie/header posture."""
    out: List[Dict[str, Any]] = []
    for idx, form in enumerate(forms or []):
        if not isinstance(form, dict):
            continue
        method = str(form.get("method") or "GET").upper()
        if method not in MUTATION_METHODS:
            continue
        action_url = str(form.get("action_url") or page_url)
        inputs = [x for x in (form.get("inputs") or []) if isinstance(x, dict)]
        csrf_fields = [
            str(x.get("name") or x.get("id") or f"input-{i}")
            for i, x in enumerate(inputs)
            if x.get("looks_csrf_field") or CSRF_FIELD_RE.search(f"{x.get('name', '')} {x.get('id', '')}")
        ]
        hdr_sigs = header_signals_by_action.get(action_url, [])

        factors: List[str] = []
        if not csrf_fields:
            factors.append("missing_form_token_field")
        if weak_session_cookie:
            factors.append("weak_session_cookie_samesite")
        if "simple_form_enctype_without_custom_header_hint" in hdr_sigs:
            factors.append("no_custom_header_hint")

        requires_review = bool((not csrf_fields) and (weak_session_cookie or not same_origin(action_url, target_url) or "simple_form_enctype_without_custom_header_hint" in hdr_sigs or not hdr_sigs))
        if not csrf_fields:
            requires_review = True

        out.append(
            {
                "status": "completed",
                "page_url": page_url,
                "form_index": int(form.get("index", idx)),
                "action_url": action_url,
                "same_origin_action": same_origin(action_url, target_url),
                "method": method,
                "enctype": str(form.get("enctype") or "application/x-www-form-urlencoded"),
                "has_csrf_field": bool(csrf_fields),
                "csrf_candidate_fields": csrf_fields,
                "weak_session_cookie_present": weak_session_cookie,
                "weak_cookie_hashes": weak_cookie_hashes,
                "header_signals": hdr_sigs,
                "risk_factors": factors,
                "requires_review": requires_review,
                "automatic_finding": False,
            }
        )
    return out


def _records_from_discovery(project_root: Path, target_url: str) -> List[Dict[str, Any]]:
    data = _load_optional_yaml(project_root / "12-csrf" / "discovery" / "discovery.yaml")
    if not data:
        return []
    weak_cookie, weak_hashes = _cookie_posture_summary(project_root)
    hdr_map = _header_posture_summary(project_root)

    out: List[Dict[str, Any]] = []
    for rec in data.get("records") or []:
        if not isinstance(rec, dict):
            continue
        page_url = str(rec.get("url") or target_url)
        forms = rec.get("forms") or []
        if isinstance(forms, list) and forms:
            out.extend(
                review_forms(
                    page_url=page_url,
                    target_url=target_url,
                    forms=forms,
                    weak_session_cookie=weak_cookie,
                    weak_cookie_hashes=weak_hashes,
                    header_signals_by_action=hdr_map,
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
    print(f"[PASS] 12-006 init selesai: {ap}")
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
            parser = _StateHTMLParser(final_url, target)
            parser.feed(str(fetched.get("text") or ""))
            weak_cookie, weak_hashes = _cookie_posture_summary(root)
            hdr_map = _header_posture_summary(root)
            audited.extend(
                review_forms(
                    page_url=final_url,
                    target_url=target,
                    forms=parser.forms,
                    weak_session_cookie=weak_cookie,
                    weak_cookie_hashes=weak_hashes,
                    header_signals_by_action=hdr_map,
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
    print(f"[PASS] 12-006 selesai ({len(audited)} flow) -> {ap} | {ep}")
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
            weak_cookie, weak_hashes = _cookie_posture_summary(root)
            hdr_map = _header_posture_summary(root)
            audited.extend(
                review_forms(
                    page_url=final_url,
                    target_url=target,
                    forms=snap.get("forms") or [],
                    weak_session_cookie=weak_cookie,
                    weak_cookie_hashes=weak_hashes,
                    header_signals_by_action=hdr_map,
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
    print(f"[PASS] 12-006 browser-run selesai ({len(audited)} flow) -> {ap} | {ep}")
    return 0


def cmd_show(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    try:
        ap, data = load_module_artifact(root, MODULE_SLUG)
    except FileNotFoundError:
        print("[INFO] Artifact 12-006 belum ada.")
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
    print(f"[PASS] 12-006 verify OK -> {ap}")
    return 0


def cmd_remove(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    removed, mdir = remove_module_outputs(root, MODULE_SLUG)
    print(f"[PASS] Dihapus: {mdir}" if removed else "[INFO] Direktori 12-006 belum ada.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="BrebesKab-CSIRT-Tools 12-006 CSRF State Review")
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
    sys.exit(main())#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Checklist 12-006 State-Changing Flow Review.

Passive/read-only review of state-changing flows derived from `12-001`
(`discovery.yaml`), `12-002` (`token.yaml`), `12-003` (`cookie.yaml`), and
`12-005` (`header.yaml`), or direct same-origin snapshot inspection using
Phase 06 session (fallback Phase 07). Artifacts are written under
`<project_root>/12-csrf/state`.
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

SCRIPT_NAME = "state.py"
SCRIPT_VERSION = "1.0.0"
CHECKLIST_ID = "12-006"
MODULE_SLUG = "state"

MUTATION_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
CSRF_FIELD_RE = re.compile(
    r"(csrf|xsrf|token|nonce|authenticity|_token|requestverification)",
    flags=re.IGNORECASE,
)


class _StateHTMLParser(HTMLParser):
    """Lightweight HTML parser for state-changing form review in HTTP mode."""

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
                "enctype": (a.get("enctype") or "application/x-www-form-urlencoded").strip().lower(),
                "inputs": [],
            }
        elif t in {"input", "select", "textarea"} and self._current is not None:
            name = a.get("name", "").strip()
            elem_id = a.get("id", "").strip()
            self._current["inputs"].append(
                {
                    "tag": t,
                    "type": (a.get("type") or "text").strip().lower(),
                    "name": name,
                    "id": elem_id,
                    "looks_csrf_field": bool(CSRF_FIELD_RE.search(f"{name} {elem_id}")),
                }
            )

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self._current is not None:
            self.forms.append(self._current)
            self._current = None


def _load_optional_yaml(path: Path) -> Optional[Dict[str, Any]]:
    if not path.exists():
        return None
    try:
        data = load_yaml(path)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _cookie_posture_summary(project_root: Path) -> Tuple[bool, List[str]]:
    data = _load_optional_yaml(project_root / "12-csrf" / "cookie" / "cookie.yaml")
    if not data:
        return False, []
    weak_cookies: List[str] = []
    for rec in data.get("records") or []:
        if not isinstance(rec, dict):
            continue
        if rec.get("looks_session_cookie") and str(rec.get("same_site") or "") in {"Unspecified", "None"}:
            weak_cookies.append(str(rec.get("cookie_hash") or "cookie"))
    return bool(weak_cookies), weak_cookies


def _header_posture_summary(project_root: Path) -> Dict[str, List[str]]:
    data = _load_optional_yaml(project_root / "12-csrf" / "header" / "header.yaml")
    by_action: Dict[str, List[str]] = {}
    if not data:
        return by_action
    for rec in data.get("records") or []:
        if not isinstance(rec, dict):
            continue
        if rec.get("kind") == "mutation_form_header_posture":
            action = str(rec.get("action_url") or "")
            sigs = [str(s) for s in (rec.get("signals") or []) if s]
            if action and sigs:
                by_action[action] = sigs
    return by_action


def review_forms(
    *,
    page_url: str,
    target_url: str,
    forms: List[Dict[str, Any]],
    weak_session_cookie: bool,
    weak_cookie_hashes: List[str],
    header_signals_by_action: Dict[str, List[str]],
) -> List[Dict[str, Any]]:
    """Correlate mutation form token posture with cookie/header posture."""
    out: List[Dict[str, Any]] = []
    for idx, form in enumerate(forms or []):
        if not isinstance(form, dict):
            continue
        method = str(form.get("method") or "GET").upper()
        if method not in MUTATION_METHODS:
            continue
        action_url = str(form.get("action_url") or page_url)
        inputs = [x for x in (form.get("inputs") or []) if isinstance(x, dict)]
        csrf_fields = [
            str(x.get("name") or x.get("id") or f"input-{i}")
            for i, x in enumerate(inputs)
            if x.get("looks_csrf_field") or CSRF_FIELD_RE.search(f"{x.get('name', '')} {x.get('id', '')}")
        ]
        hdr_sigs = header_signals_by_action.get(action_url, [])

        factors: List[str] = []
        if not csrf_fields:
            factors.append("missing_form_token_field")
        if weak_session_cookie:
            factors.append("weak_session_cookie_samesite")
        if "simple_form_enctype_without_custom_header_hint" in hdr_sigs:
            factors.append("no_custom_header_hint")

        requires_review = bool((not csrf_fields) and (weak_session_cookie or not same_origin(action_url, target_url) or "simple_form_enctype_without_custom_header_hint" in hdr_sigs or not hdr_sigs))
        if not csrf_fields:
            requires_review = True

        out.append(
            {
                "status": "completed",
                "page_url": page_url,
                "form_index": int(form.get("index", idx)),
                "action_url": action_url,
                "same_origin_action": same_origin(action_url, target_url),
                "method": method,
                "enctype": str(form.get("enctype") or "application/x-www-form-urlencoded"),
                "has_csrf_field": bool(csrf_fields),
                "csrf_candidate_fields": csrf_fields,
                "weak_session_cookie_present": weak_session_cookie,
                "weak_cookie_hashes": weak_cookie_hashes,
                "header_signals": hdr_sigs,
                "risk_factors": factors,
                "requires_review": requires_review,
                "automatic_finding": False,
            }
        )
    return out


def _records_from_discovery(project_root: Path, target_url: str) -> List[Dict[str, Any]]:
    data = _load_optional_yaml(project_root / "12-csrf" / "discovery" / "discovery.yaml")
    if not data:
        return []
    weak_cookie, weak_hashes = _cookie_posture_summary(project_root)
    hdr_map = _header_posture_summary(project_root)

    out: List[Dict[str, Any]] = []
    for rec in data.get("records") or []:
        if not isinstance(rec, dict):
            continue
        page_url = str(rec.get("url") or target_url)
        forms = rec.get("forms") or []
        if isinstance(forms, list) and forms:
            out.extend(
                review_forms(
                    page_url=page_url,
                    target_url=target_url,
                    forms=forms,
                    weak_session_cookie=weak_cookie,
                    weak_cookie_hashes=weak_hashes,
                    header_signals_by_action=hdr_map,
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
    print(f"[PASS] 12-006 init selesai: {ap}")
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
            parser = _StateHTMLParser(final_url, target)
            parser.feed(str(fetched.get("text") or ""))
            weak_cookie, weak_hashes = _cookie_posture_summary(root)
            hdr_map = _header_posture_summary(root)
            audited.extend(
                review_forms(
                    page_url=final_url,
                    target_url=target,
                    forms=parser.forms,
                    weak_session_cookie=weak_cookie,
                    weak_cookie_hashes=weak_hashes,
                    header_signals_by_action=hdr_map,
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
    print(f"[PASS] 12-006 selesai ({len(audited)} flow) -> {ap} | {ep}")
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
            weak_cookie, weak_hashes = _cookie_posture_summary(root)
            hdr_map = _header_posture_summary(root)
            audited.extend(
                review_forms(
                    page_url=final_url,
                    target_url=target,
                    forms=snap.get("forms") or [],
                    weak_session_cookie=weak_cookie,
                    weak_cookie_hashes=weak_hashes,
                    header_signals_by_action=hdr_map,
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
    print(f"[PASS] 12-006 browser-run selesai ({len(audited)} flow) -> {ap} | {ep}")
    return 0


def cmd_show(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    try:
        ap, data = load_module_artifact(root, MODULE_SLUG)
    except FileNotFoundError:
        print("[INFO] Artifact 12-006 belum ada.")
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
    print(f"[PASS] 12-006 verify OK -> {ap}")
    return 0


def cmd_remove(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    removed, mdir = remove_module_outputs(root, MODULE_SLUG)
    print(f"[PASS] Dihapus: {mdir}" if removed else "[INFO] Direktori 12-006 belum ada.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="BrebesKab-CSIRT-Tools 12-006 CSRF State Review")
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
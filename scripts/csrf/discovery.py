#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Checklist 12-001 CSRF Surface & Form Discovery.

Menggunakan sesi terautentikasi dari Fase 06 (fallback Fase 07) untuk masuk
ke halaman setelah login, menelusuri URL same-origin (crawl terbatas & aman),
serta menginventarisasi seluruh `<form>`, atribut `method`/`action`/`enctype`,
input kandidat anti-CSRF token, `<meta>` token, dan sinyal endpoint mutasi.
Artefak YAML dan evidence JSON disimpan di `<project_root>/12-csrf/discovery`.
"""
from __future__ import annotations

import argparse
import re
import sys
from collections import deque
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urldefrag, urljoin, urlparse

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
        resolve_session_path,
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
        resolve_session_path,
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

SCRIPT_NAME = "discovery.py"
SCRIPT_VERSION = "1.0.0"
CHECKLIST_ID = "12-001"
MODULE_SLUG = "discovery"

MUTATION_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
CSRF_FIELD_RE = re.compile(
    r"(csrf|xsrf|token|nonce|authenticity|_token|requestverification)",
    flags=re.IGNORECASE,
)
SKIP_EXT_RE = re.compile(
    r"\.(?:css|js|mjs|map|png|jpe?g|gif|webp|svg|ico|woff2?|ttf|eot|pdf|zip|mp4|mp3)(?:\?.*)?$",
    flags=re.IGNORECASE,
)


class _CSRFHTMLParser(HTMLParser):
    """Parser HTML ringan untuk mengekstrak form, input, meta, dan link same-origin."""

    def __init__(self, base_url: str, target_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.target_url = target_url
        self.title = ""
        self._in_title = False
        self.meta_tags: List[Dict[str, Any]] = []
        self.links: List[str] = []
        self.forms: List[Dict[str, Any]] = []
        self._current_form: Optional[Dict[str, Any]] = None

    @staticmethod
    def _attrs(attrs: List[Tuple[str, Optional[str]]]) -> Dict[str, str]:
        return {str(k).lower(): str(v or "") for k, v in attrs if k}

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        a = self._attrs(attrs)

        if t == "title":
            self._in_title = True
            return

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

        if t == "a" and "href" in a:
            href = normalize_url(self.base_url, a["href"])
            clean, _ = urldefrag(href)
            if clean and same_origin(clean, self.target_url) and not SKIP_EXT_RE.search(clean):
                self.links.append(clean)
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

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self._in_title = False
        elif t == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None


def _enrich_forms(page_url: str, forms: List[Dict[str, Any]], target_url: str) -> List[Dict[str, Any]]:
    enriched: List[Dict[str, Any]] = []
    for idx, form in enumerate(forms or []):
        if not isinstance(form, dict):
            continue
        method = str(form.get("method") or "GET").upper()
        action_url = str(form.get("action_url") or page_url)
        inputs = [x for x in (form.get("inputs") or []) if isinstance(x, dict)]
        csrf_inputs = [
            str(x.get("name") or x.get("id") or f"input-{i}")
            for i, x in enumerate(inputs)
            if x.get("looks_csrf_field") or CSRF_FIELD_RE.search(f"{x.get('name', '')} {x.get('id', '')}")
        ]
        is_mutation = method in MUTATION_METHODS
        missing_token = bool(is_mutation and not csrf_inputs)
        enriched.append(
            {
                "index": int(form.get("index", idx)),
                "page_url": page_url,
                "id": str(form.get("id") or ""),
                "name": str(form.get("name") or ""),
                "action_raw": str(form.get("action_raw") or ""),
                "action_url": action_url,
                "same_origin_action": same_origin(action_url, target_url),
                "method": method,
                "enctype": str(form.get("enctype") or "application/x-www-form-urlencoded"),
                "is_mutation": is_mutation,
                "input_count": len(inputs),
                "csrf_candidate_fields": csrf_inputs,
                "has_csrf_field": bool(csrf_inputs),
                "missing_csrf_token_signal": missing_token,
                "inputs": inputs,
                "requires_review": missing_token,
                "automatic_finding": False,
            }
        )
    return enriched


def _seed_urls_from_phase06(project_root: Path, target_url: str) -> List[str]:
    """Ambil URL post-login / seed dari session.yaml Fase 06 (fallback 07) jika tersedia."""
    spath = resolve_session_path(project_root)
    if not spath.exists():
        return []
    try:
        data = load_yaml(spath)
    except Exception:
        return []
    if not isinstance(data, dict):
        return []

    seeds: List[str] = []
    for rec in data.get("sessions") or []:
        if not isinstance(rec, dict):
            continue
        for key in ("post_login_url", "landing_url", "start_url", "current_url"):
            val = str(rec.get(key) or "").strip()
            if val:
                full = urljoin(target_url, val)
                if same_origin(full, target_url) and full not in seeds:
                    seeds.append(full)
        target_obj = rec.get("target")
        if isinstance(target_obj, dict):
            for key in ("url", "post_login_url", "dashboard_url"):
                val = str(target_obj.get(key) or "").strip()
                if val:
                    full = urljoin(target_url, val)
                    if same_origin(full, target_url) and full not in seeds:
                        seeds.append(full)
    return seeds


def _parse_extra_urls(target_url: str, raw_urls: Optional[str]) -> List[str]:
    if not raw_urls:
        return []
    out: List[str] = []
    for tok in raw_urls.split(","):
        cleaned = tok.strip()
        if not cleaned:
            continue
        full = cleaned if cleaned.startswith("http") else urljoin(target_url.rstrip("/") + "/", cleaned.lstrip("/"))
        clean, _ = urldefrag(full)
        if same_origin(clean, target_url) and clean not in out:
            out.append(clean)
    return out


def _build_surface_index(page_records: List[Dict[str, Any]], target_url: str) -> Dict[str, Any]:
    discovered_urls: List[str] = []
    mutation_forms: List[Dict[str, Any]] = []
    forms_without_token: List[Dict[str, Any]] = []
    csrf_meta_tags: List[Dict[str, Any]] = []
    total_forms = 0

    for rec in page_records:
        url = str(rec.get("url") or "").strip()
        if url and url not in discovered_urls:
            discovered_urls.append(url)
        for m in rec.get("meta_tags") or []:
            if isinstance(m, dict) and m.get("looks_csrf_meta"):
                csrf_meta_tags.append({"page_url": url, **m})
        for f in rec.get("forms") or []:
            if not isinstance(f, dict):
                continue
            total_forms += 1
            entry = {
                "page_url": url,
                "action_url": f.get("action_url"),
                "method": f.get("method"),
                "enctype": f.get("enctype"),
                "csrf_candidate_fields": f.get("csrf_candidate_fields") or [],
            }
            if f.get("is_mutation"):
                mutation_forms.append(entry)
                if f.get("missing_csrf_token_signal"):
                    forms_without_token.append(entry)

    return {
        "target_url": target_url,
        "urls_scanned": len(discovered_urls),
        "discovered_urls": discovered_urls,
        "total_forms": total_forms,
        "mutation_forms_count": len(mutation_forms),
        "mutation_forms": mutation_forms,
        "forms_without_token_count": len(forms_without_token),
        "forms_without_token": forms_without_token,
        "csrf_meta_tags": csrf_meta_tags,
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
        extra={
            "session_id": args.session_id or "",
            "session_records_available": len(records),
            "surface_index": {},
        },
        browser_simulator=False,
        session_path_used=spath,
    )
    ap, _ = save_module_outputs(project_root=root, slug=MODULE_SLUG, artifact=artifact)
    print(f"[PASS] 12-001 init selesai: {ap}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    _, root, pid = active_project()
    target = resolve_target_url(root, args.target)
    spath, records = load_session_records(root, pid, target, session_id=args.session_id)

    queue: deque[Tuple[str, int]] = deque()
    seen: Set[str] = set()
    seed_urls = [target, *_seed_urls_from_phase06(root, target), *_parse_extra_urls(target, args.urls)]
    for u in seed_urls:
        clean, _ = urldefrag(u)
        if clean and same_origin(clean, target) and clean not in seen:
            seen.add(clean)
            queue.append((clean, 0))

    http = build_http_session(records, target)
    page_records: List[Dict[str, Any]] = []

    while queue and len(page_records) < args.max_pages:
        url, depth = queue.popleft()
        fetched = fetch_same_origin_text(
            http, url, target, timeout=args.timeout, max_bytes=DEFAULT_MAX_BODY * 8
        )
        if fetched.get("status") != "completed":
            page_records.append(
                {
                    "url": url,
                    "depth": depth,
                    "status": fetched.get("status"),
                    "fetch": fetched,
                    "forms": [],
                    "meta_tags": [],
                    "requires_review": False,
                }
            )
            continue

        final_url = str(fetched.get("url") or url)
        parser = _CSRFHTMLParser(final_url, target)
        parser.feed(str(fetched.get("text") or ""))
        forms = _enrich_forms(final_url, parser.forms, target)

        if depth < args.max_depth:
            for link in parser.links:
                if link not in seen and len(seen) < args.max_pages * 4:
                    seen.add(link)
                    queue.append((link, depth + 1))

        page_records.append(
            {
                "url": final_url,
                "depth": depth,
                "status": "completed",
                "title": parser.title.strip(),
                "http_status": fetched.get("http_status"),
                "fetch": {k: v for k, v in fetched.items() if k != "text"},
                "meta_tags": parser.meta_tags,
                "forms": forms,
                "forms_count": len(forms),
                "discovered_links_count": len(parser.links),
                "html_sha256": sha256_text(str(fetched.get("text") or "")),
                "requires_review": any(f.get("requires_review") for f in forms),
            }
        )

    surface_index = _build_surface_index(page_records, target)
    artifact = build_artifact_payload(
        project_id=pid,
        project_root=root,
        checklist_id=CHECKLIST_ID,
        script_name=SCRIPT_NAME,
        script_version=SCRIPT_VERSION,
        target_url=target,
        status="completed",
        records=page_records,
        extra={
            "method": "requests",
            "session_id": args.session_id or "",
            "max_depth": args.max_depth,
            "max_pages": args.max_pages,
            "surface_index": surface_index,
        },
        browser_simulator=False,
        session_path_used=spath,
    )
    evidence = build_evidence_payload(
        project_id=pid,
        checklist_id=CHECKLIST_ID,
        target_url=target,
        method="requests",
        records=page_records,
        extra={"surface_index": surface_index},
    )
    ap, ep = save_module_outputs(project_root=root, slug=MODULE_SLUG, artifact=artifact, evidence=evidence)
    print(f"[PASS] 12-001 selesai ({surface_index['urls_scanned']} URL, {surface_index['total_forms']} form) -> {ap} | {ep}")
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

    queue: deque[Tuple[str, int]] = deque()
    seen: Set[str] = set()
    seed_urls = [target, *_seed_urls_from_phase06(root, target), *_parse_extra_urls(target, args.urls)]
    for u in seed_urls:
        clean, _ = urldefrag(u)
        if clean and same_origin(clean, target) and clean not in seen:
            seen.add(clean)
            queue.append((clean, 0))

    auth_headers = build_auth_headers(records)
    page_records: List[Dict[str, Any]] = []
    injected_cookies: List[str] = []

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=headless)
        context = browser.new_context(ignore_https_errors=args.ignore_https_errors)
        injected_cookies = inject_session_cookies(context, records, target)
        if auth_headers:
            context.set_extra_http_headers(auth_headers)
        page = context.new_page()

        while queue and len(page_records) < args.max_pages:
            url, depth = queue.popleft()
            nav = open_page(
                page=page,
                url=url,
                target_url=target,
                timeout_seconds=args.timeout,
                pause_on_challenge=not headless,
            )
            if nav.get("status") != "completed":
                page_records.append(
                    {
                        "url": url,
                        "depth": depth,
                        "status": nav.get("status"),
                        "navigation": nav,
                        "forms": [],
                        "meta_tags": [],
                        "requires_review": False,
                    }
                )
                continue

            snap = collect_csrf_snapshot(page, context=context, target_url=target)
            final_url = str(snap.get("url") or nav.get("final_url") or url)
            forms = _enrich_forms(final_url, snap.get("forms") or [], target)

            if depth < args.max_depth:
                try:
                    hrefs = page.evaluate(
                        """() => Array.from(document.querySelectorAll('a[href]')).map(a => a.href || '')"""
                    )
                except Exception:
                    hrefs = []
                for h in hrefs or []:
                    clean, _ = urldefrag(str(h or "").strip())
                    if (
                        clean
                        and same_origin(clean, target)
                        and not SKIP_EXT_RE.search(clean)
                        and clean not in seen
                        and len(seen) < args.max_pages * 4
                    ):
                        seen.add(clean)
                        queue.append((clean, depth + 1))

            page_records.append(
                {
                    "url": final_url,
                    "depth": depth,
                    "status": "completed",
                    "title": str(snap.get("title") or ""),
                    "http_status": nav.get("http_status"),
                    "navigation": nav,
                    "meta_tags": snap.get("meta_tags") or [],
                    "forms": forms,
                    "forms_count": len(forms),
                    "cookie_names": snap.get("cookie_names") or [],
                    "context_cookies": snap.get("context_cookies") or [],
                    "requires_review": any(f.get("requires_review") for f in forms),
                }
            )

        browser.close()

    surface_index = _build_surface_index(page_records, target)
    artifact = build_artifact_payload(
        project_id=pid,
        project_root=root,
        checklist_id=CHECKLIST_ID,
        script_name=SCRIPT_NAME,
        script_version=SCRIPT_VERSION,
        target_url=target,
        status="completed",
        records=page_records,
        extra={
            "method": "browser-simulator",
            "headless": headless,
            "session_id": args.session_id or "",
            "injected_cookies": injected_cookies,
            "max_depth": args.max_depth,
            "max_pages": args.max_pages,
            "surface_index": surface_index,
        },
        browser_simulator=True,
        session_path_used=spath,
    )
    evidence = build_evidence_payload(
        project_id=pid,
        checklist_id=CHECKLIST_ID,
        target_url=target,
        method="browser-simulator",
        records=page_records,
        extra={"surface_index": surface_index, "injected_cookies": injected_cookies},
    )
    ap, ep = save_module_outputs(project_root=root, slug=MODULE_SLUG, artifact=artifact, evidence=evidence)
    print(f"[PASS] 12-001 browser-run selesai ({surface_index['urls_scanned']} URL, {surface_index['total_forms']} form) -> {ap} | {ep}")
    return 0


def cmd_show(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    try:
        ap, data = load_module_artifact(root, MODULE_SLUG)
    except FileNotFoundError:
        print("[INFO] Artifact 12-001 belum ada.")
        return 0
    res = data.get("results") or {}
    idx = data.get("surface_index") or {}
    print(
        f"Checklist       : {CHECKLIST_ID}\n"
        f"Status          : {res.get('status', '-')}\n"
        f"URLs scanned    : {idx.get('urls_scanned', res.get('targets_checked', 0))}\n"
        f"Total forms     : {idx.get('total_forms', 0)}\n"
        f"Mutation forms  : {idx.get('mutation_forms_count', 0)}\n"
        f"No-token forms  : {idx.get('forms_without_token_count', 0)}\n"
        f"Artifact        : {ap}"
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
    print(f"[PASS] 12-001 verify OK -> {ap}")
    return 0


def cmd_remove(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    removed, mdir = remove_module_outputs(root, MODULE_SLUG)
    print(f"[PASS] Dihapus: {mdir}" if removed else "[INFO] Direktori 12-001 belum ada.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="BrebesKab-CSIRT-Tools 12-001 CSRF Discovery")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("version").set_defaults(func=cmd_version)

    p_init = sub.add_parser("init")
    p_init.add_argument("--target", default=None)
    p_init.add_argument("--session-id", default=None)
    p_init.set_defaults(func=cmd_init)

    p_run = sub.add_parser("run")
    p_run.add_argument("--target", default=None)
    p_run.add_argument("--urls", default=None, help="Comma-separated same-origin URLs/paths")
    p_run.add_argument("--session-id", default=None)
    p_run.add_argument("--max-depth", type=int, default=2)
    p_run.add_argument("--max-pages", type=int, default=30)
    p_run.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    p_run.set_defaults(func=cmd_run)

    p_br = sub.add_parser("browser-run")
    p_br.add_argument("--target", default=None)
    p_br.add_argument("--urls", default=None, help="Comma-separated same-origin URLs/paths")
    p_br.add_argument("--session-id", default=None)
    p_br.add_argument("--max-depth", type=int, default=2)
    p_br.add_argument("--max-pages", type=int, default=30)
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
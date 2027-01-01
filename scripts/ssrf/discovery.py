#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Checklist 14-001 SSRF Surface & Parameter Discovery.

Menggunakan sesi terautentikasi dari Fase 06 (fallback Fase 07) untuk masuk
ke halaman setelah login, menelusuri URL/endpoint same-origin (crawl terbatas
& aman), serta menginventarisasi permukaan SSRF: parameter query/form/input
berkandidat URL/host/redirect/webhook, tautan API, rantai redirect, dan
sinyal awal tanpa mengirim payload exploit atau callback eksternal.
Artefak YAML dan evidence JSON disimpan di `<project_root>/14-ssrf/discovery`.
"""
from __future__ import annotations

import argparse
import re
import sys
from collections import deque
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qs, urldefrag, urljoin, urlparse

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

try:
    from ssrf.core import (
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
        origin_of,
        resolve_session_path,
        resolve_target_url,
        same_origin,
        sha256_text,
    )
    from ssrf.store import (
        build_artifact_payload,
        build_evidence_payload,
        load_module_artifact,
        remove_module_outputs,
        save_module_outputs,
        verify_module_outputs,
    )
    from ssrf.web import (
        BrowserError,
        build_auth_headers,
        collect_ssrf_snapshot,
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
        origin_of,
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
        collect_ssrf_snapshot,
        inject_session_cookies,
        is_playwright_available,
        open_page,
    )

SCRIPT_NAME = "discovery.py"
SCRIPT_VERSION = "1.0.0"
CHECKLIST_ID = "14-001"
MODULE_SLUG = "discovery"

SKIP_EXT_RE = re.compile(
    r"\.(?:png|jpe?g|gif|webp|svg|ico|woff2?|ttf|eot|pdf|zip|mp4|mp3)(?:\?.*)?$",
    flags=re.IGNORECASE,
)
SSRF_PARAM_RE = re.compile(
    r"(?:^|[_-])(?:url|uri|link|src|href|dest|destination|redirect|next|return|callback|webhook|proxy|fetch|load|feed|endpoint|host|domain|target|path|file|img|image|avatar|icon)(?:$|[_-])",
    flags=re.IGNORECASE,
)
API_HINT_RE = re.compile(
    r"/(?:api|graphql|v\d+|proxy|fetch|webhook|export|import|preview|avatar|render|callback)(?:/|$|\?)",
    flags=re.IGNORECASE,
)


class _SSRFHTMLParser(HTMLParser):
    """Parser HTML ringan untuk mengekstrak link, form, input, dan parameter SSRF."""

    def __init__(self, base_url: str, target_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.target_url = target_url
        self.title = ""
        self._in_title = False
        self.links: List[str] = []
        self.forms: List[Dict[str, Any]] = []
        self._current_form: Optional[Dict[str, Any]] = None
        self.inputs: List[Dict[str, Any]] = []

    @staticmethod
    def _attrs(attrs: List[Tuple[str, Optional[str]]]) -> Dict[str, str]:
        return {str(k).lower(): str(v or "") for k, v in attrs if k}

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        a = self._attrs(attrs)

        if t == "title":
            self._in_title = True
            return

        if t == "a" and "href" in a:
            full = normalize_url(self.base_url, a["href"])
            clean, _ = urldefrag(full)
            if clean and same_origin(clean, self.target_url) and not SKIP_EXT_RE.search(clean):
                if clean not in self.links:
                    self.links.append(clean)
        elif t == "form":
            action_raw = a.get("action", "").strip()
            action_url = normalize_url(self.base_url, action_raw) if action_raw else self.base_url
            self._current_form = {
                "index": len(self.forms),
                "action_url": action_url,
                "same_origin_action": same_origin(action_url, self.target_url),
                "method": (a.get("method") or "GET").strip().upper(),
                "inputs": [],
            }
        elif t in {"input", "textarea", "select"}:
            item = {
                "tag": t,
                "type": (a.get("type") or "").strip().lower(),
                "name": a.get("name", "").strip(),
                "id": a.get("id", "").strip(),
                "placeholder": a.get("placeholder", "").strip(),
            }
            self.inputs.append(item)
            if self._current_form is not None:
                self._current_form["inputs"].append(item)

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


def _seed_urls_from_phase06(project_root: Path, target_url: str) -> List[str]:
    """Ambil URL post-login / landing dari session.yaml Fase 06 (fallback 07)."""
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


def _extract_candidate_params(url: str, inputs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    candidates: List[Dict[str, Any]] = []
    parsed = urlparse(url)
    query_params = parse_qs(parsed.query, keep_blank_values=True)

    for name, vals in query_params.items():
        sample = str(vals[0] if vals else "")
        looks_url = bool(SSRF_PARAM_RE.search(name) or re.match(r"^https?://", sample, flags=re.IGNORECASE))
        if looks_url:
            candidates.append(
                {
                    "location": "query",
                    "name": name,
                    "sample_value": sample[:120],
                    "url": url,
                }
            )

    for inp in inputs or []:
        if not isinstance(inp, dict):
            continue
        name = str(inp.get("name") or inp.get("id") or "").strip()
        itype = str(inp.get("type") or "").strip().lower()
        ph = str(inp.get("placeholder") or "").strip()
        if not name and itype != "url":
            continue
        if itype == "url" or SSRF_PARAM_RE.search(f"{name} {ph}"):
            candidates.append(
                {
                    "location": "form_input",
                    "name": name or f"input_{itype}",
                    "type": itype,
                    "url": url,
                }
            )

    return candidates


def _build_surface_index(page_records: List[Dict[str, Any]], target_url: str) -> Dict[str, Any]:
    discovered_urls: List[str] = []
    api_endpoints: List[str] = []
    candidate_params: List[Dict[str, Any]] = []
    redirect_hops: List[Dict[str, Any]] = []
    flagged_pages: List[Dict[str, Any]] = []

    for rec in page_records:
        url = str(rec.get("url") or "").strip()
        if url and same_origin(url, target_url) and url not in discovered_urls:
            discovered_urls.append(url)
            if API_HINT_RE.search(url) and url not in api_endpoints:
                api_endpoints.append(url)

        for link in rec.get("discovered_links") or []:
            ls = str(link or "").strip()
            if ls and same_origin(ls, target_url):
                if ls not in discovered_urls:
                    discovered_urls.append(ls)
                if API_HINT_RE.search(ls) and ls not in api_endpoints:
                    api_endpoints.append(ls)

        params = rec.get("candidate_params") or []
        if isinstance(params, list):
            for p in params:
                if isinstance(p, dict):
                    candidate_params.append(p)

        loc = str(rec.get("location") or "").strip()
        status_code = rec.get("http_status")
        if loc or (isinstance(status_code, int) and 300 <= status_code < 400):
            redirect_hops.append({"url": url, "http_status": status_code, "location": loc})

        sigs = [str(s) for s in (rec.get("signals") or []) if s]
        if sigs:
            flagged_pages.append({"url": url, "signals": sigs})

    return {
        "target_url": target_url,
        "target_origin": origin_of(target_url),
        "urls_scanned": len(page_records),
        "discovered_urls_count": len(discovered_urls),
        "discovered_urls": discovered_urls[:250],
        "api_endpoints_count": len(api_endpoints),
        "api_endpoints": api_endpoints[:150],
        "candidate_params_count": len(candidate_params),
        "candidate_params": candidate_params[:200],
        "redirect_hops_count": len(redirect_hops),
        "redirect_hops": redirect_hops[:100],
        "flagged_count": len(flagged_pages),
        "flagged_pages": flagged_pages,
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
    print(f"[PASS] 14-001 init selesai: {ap}")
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
            http,
            url,
            target,
            timeout=args.timeout,
            max_bytes=DEFAULT_MAX_BODY * 8,
            allow_redirects=False,
        )
        if fetched.get("status") != "completed":
            page_records.append(
                {
                    "url": url,
                    "depth": depth,
                    "status": fetched.get("status"),
                    "fetch": fetched,
                    "requires_review": False,
                }
            )
            continue

        final_url = str(fetched.get("url") or url)
        parser = _SSRFHTMLParser(final_url, target)
        parser.feed(str(fetched.get("text") or ""))

        cand_params = _extract_candidate_params(final_url, parser.inputs)
        loc = str(fetched.get("location") or "").strip()
        signals: List[str] = []
        if cand_params:
            signals.append("candidate_url_param_discovered")
        if loc and not same_origin(urljoin(final_url, loc), target):
            signals.append("cross_origin_redirect_location")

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
                "location": loc,
                "fetch": {k: v for k, v in fetched.items() if k != "text"},
                "forms": parser.forms[:50],
                "candidate_params": cand_params,
                "discovered_links": parser.links[:100],
                "signals": signals,
                "html_sha256": sha256_text(str(fetched.get("text") or "")),
                "requires_review": bool(signals),
                "automatic_finding": False,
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
    print(
        f"[PASS] 14-001 selesai ({surface_index['urls_scanned']} halaman, "
        f"{surface_index['candidate_params_count']} param kandidat) -> {ap} | {ep}"
    )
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
                        "requires_review": False,
                    }
                )
                continue

            snap = collect_ssrf_snapshot(page, target_url=target)
            final_url = str(snap.get("url") or nav.get("final_url") or url)
            cand_params = _extract_candidate_params(final_url, snap.get("inputs") or [])
            signals: List[str] = []
            if cand_params:
                signals.append("candidate_url_param_discovered")
            for hop in nav.get("redirect_chain") or []:
                if isinstance(hop, dict):
                    loc = str(hop.get("location") or "").strip()
                    if loc and not same_origin(urljoin(final_url, loc), target):
                        signals.append("cross_origin_redirect_location")

            if depth < args.max_depth:
                for link in snap.get("same_origin_links") or []:
                    clean, _ = urldefrag(str(link or "").strip())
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
                    "forms": snap.get("forms") or [],
                    "candidate_params": cand_params,
                    "discovered_links": snap.get("same_origin_links") or [],
                    "signals": sorted(set(signals)),
                    "requires_review": bool(signals),
                    "automatic_finding": False,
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
    print(
        f"[PASS] 14-001 browser-run selesai ({surface_index['urls_scanned']} halaman, "
        f"{surface_index['candidate_params_count']} param kandidat) -> {ap} | {ep}"
    )
    return 0


def cmd_show(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    try:
        ap, data = load_module_artifact(root, MODULE_SLUG)
    except FileNotFoundError:
        print("[INFO] Artifact 14-001 belum ada.")
        return 0
    res = data.get("results") or {}
    idx = data.get("surface_index") or {}
    print(
        f"Checklist       : {CHECKLIST_ID}\n"
        f"Status          : {res.get('status', '-')}\n"
        f"Pages scanned   : {idx.get('urls_scanned', res.get('targets_checked', 0))}\n"
        f"API endpoints   : {idx.get('api_endpoints_count', 0)}\n"
        f"Candidate params: {idx.get('candidate_params_count', 0)}\n"
        f"Flagged         : {idx.get('flagged_count', 0)}\n"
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
    print(f"[PASS] 14-001 verify OK -> {ap}")
    return 0


def cmd_remove(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    removed, mdir = remove_module_outputs(root, MODULE_SLUG)
    print(f"[PASS] Dihapus: {mdir}" if removed else "[INFO] Direktori 14-001 belum ada.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="BrebesKab-CSIRT-Tools 14-001 SSRF Discovery")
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
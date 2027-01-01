#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Checklist 13-001 CORS Surface & Endpoint Discovery.

Menggunakan sesi terautentikasi dari Fase 06 (fallback Fase 07) untuk masuk
ke halaman setelah login, menelusuri URL/endpoint same-origin (crawl terbatas
& aman), serta menginventarisasi permukaan CORS: header CORS pada dokumen
dan respons XHR/fetch teramati, tautan API/endpoint, serta sinyal wildcards
atau refleksi origin awal. Artefak YAML dan evidence JSON disimpan di
`<project_root>/13-cors/discovery`.
"""
from __future__ import annotations

import argparse
import re
import sys
from collections import deque
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urldefrag, urljoin

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

try:
    from cors.core import (
        DEFAULT_MAX_BODY,
        DEFAULT_TIMEOUT,
        CoreError,
        active_project,
        artifact_path,
        build_http_session,
        evidence_path,
        fetch_same_origin_text,
        header_lookup,
        load_session_records,
        load_yaml,
        normalize_url,
        origin_of,
        resolve_session_path,
        resolve_target_url,
        same_origin,
        sha256_text,
    )
    from cors.store import (
        build_artifact_payload,
        build_evidence_payload,
        load_module_artifact,
        remove_module_outputs,
        save_module_outputs,
        verify_module_outputs,
    )
    from cors.web import (
        BrowserError,
        build_auth_headers,
        collect_cors_snapshot,
        inject_session_cookies,
        is_playwright_available,
        open_page_cors,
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
        header_lookup,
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
        collect_cors_snapshot,
        inject_session_cookies,
        is_playwright_available,
        open_page_cors,
    )

SCRIPT_NAME = "discovery.py"
SCRIPT_VERSION = "1.0.0"
CHECKLIST_ID = "13-001"
MODULE_SLUG = "discovery"

SKIP_EXT_RE = re.compile(
    r"\.(?:png|jpe?g|gif|webp|svg|ico|woff2?|ttf|eot|pdf|zip|mp4|mp3)(?:\?.*)?$",
    flags=re.IGNORECASE,
)
API_HINT_RE = re.compile(r"/(?:api|graphql|v\d+|auth|oauth|oidc|webhook|rest|ajax|rpc)(?:/|$|\?)", flags=re.IGNORECASE)


class _CORSHTMLParser(HTMLParser):
    """Parser HTML ringan untuk mengekstrak link, script, form action, dan title."""

    def __init__(self, base_url: str, target_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.target_url = target_url
        self.title = ""
        self._in_title = False
        self.links: List[str] = []
        self.endpoints: List[str] = []

    @staticmethod
    def _attrs(attrs: List[Tuple[str, Optional[str]]]) -> Dict[str, str]:
        return {str(k).lower(): str(v or "") for k, v in attrs if k}

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        a = self._attrs(attrs)

        if t == "title":
            self._in_title = True
            return

        raw_ref = ""
        if t == "a" and "href" in a:
            raw_ref = a["href"]
        elif t == "script" and "src" in a:
            raw_ref = a["src"]
        elif t == "form" and "action" in a:
            raw_ref = a["action"]

        if not raw_ref:
            return

        full = normalize_url(self.base_url, raw_ref)
        clean, _ = urldefrag(full)
        if not clean or not same_origin(clean, self.target_url):
            return

        if clean not in self.endpoints:
            self.endpoints.append(clean)
        if t == "a" and not SKIP_EXT_RE.search(clean) and clean not in self.links:
            self.links.append(clean)

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self._in_title = False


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


def _cors_signals_from_headers(headers: Dict[str, Any]) -> Tuple[Dict[str, str], List[str], bool]:
    cors_hdrs = {
        "acao": header_lookup(headers, "Access-Control-Allow-Origin").strip(),
        "acac": header_lookup(headers, "Access-Control-Allow-Credentials").strip(),
        "acam": header_lookup(headers, "Access-Control-Allow-Methods").strip(),
        "acah": header_lookup(headers, "Access-Control-Allow-Headers").strip(),
        "acae": header_lookup(headers, "Access-Control-Expose-Headers").strip(),
        "vary": header_lookup(headers, "Vary").strip(),
    }
    signals: List[str] = []
    if cors_hdrs["acao"] == "*":
        signals.append("wildcard_acao")
    if cors_hdrs["acao"] == "*" and cors_hdrs["acac"].lower() == "true":
        signals.append("wildcard_acao_with_credentials")
    if cors_hdrs["acao"] and "origin" not in cors_hdrs["vary"].lower():
        signals.append("cors_missing_vary_origin")
    return cors_hdrs, signals, bool(signals)


def _build_surface_index(page_records: List[Dict[str, Any]], target_url: str) -> Dict[str, Any]:
    discovered_urls: List[str] = []
    api_endpoints: List[str] = []
    cors_enabled_endpoints: List[Dict[str, Any]] = []
    flagged_endpoints: List[Dict[str, Any]] = []

    for rec in page_records:
        url = str(rec.get("url") or "").strip()
        if url and url not in discovered_urls:
            discovered_urls.append(url)
            if API_HINT_RE.search(url) and url not in api_endpoints:
                api_endpoints.append(url)

        for ep in rec.get("discovered_endpoints") or []:
            ep_s = str(ep or "").strip()
            if ep_s and same_origin(ep_s, target_url):
                if ep_s not in discovered_urls:
                    discovered_urls.append(ep_s)
                if API_HINT_RE.search(ep_s) and ep_s not in api_endpoints:
                    api_endpoints.append(ep_s)

        cors_hdrs = rec.get("cors_headers") if isinstance(rec.get("cors_headers"), dict) else {}
        sigs = [str(s) for s in (rec.get("cors_signals") or []) if s]
        if any(cors_hdrs.values()):
            cors_enabled_endpoints.append({"url": url, "cors_headers": cors_hdrs, "signals": sigs})
        if sigs:
            flagged_endpoints.append({"url": url, "cors_headers": cors_hdrs, "signals": sigs})

        for obs in rec.get("observed_responses") or []:
            if not isinstance(obs, dict):
                continue
            obs_url = str(obs.get("url") or "").strip()
            if obs_url and same_origin(obs_url, target_url) and API_HINT_RE.search(obs_url) and obs_url not in api_endpoints:
                api_endpoints.append(obs_url)
            obs_cors = obs.get("cors_headers") if isinstance(obs.get("cors_headers"), dict) else {}
            if obs_cors:
                cors_enabled_endpoints.append(
                    {
                        "url": obs_url,
                        "source_page": url,
                        "method": obs.get("method", ""),
                        "cors_headers": obs_cors,
                    }
                )

    return {
        "target_url": target_url,
        "target_origin": origin_of(target_url),
        "urls_scanned": len(page_records),
        "discovered_urls_count": len(discovered_urls),
        "discovered_urls": discovered_urls[:250],
        "api_endpoints_count": len(api_endpoints),
        "api_endpoints": api_endpoints[:150],
        "cors_enabled_count": len(cors_enabled_endpoints),
        "flagged_count": len(flagged_endpoints),
        "flagged_endpoints": flagged_endpoints,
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
    print(f"[PASS] 13-001 init selesai: {ap}")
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
                    "requires_review": False,
                }
            )
            continue

        final_url = str(fetched.get("url") or url)
        parser = _CORSHTMLParser(final_url, target)
        parser.feed(str(fetched.get("text") or ""))

        hdrs = fetched.get("headers") if isinstance(fetched.get("headers"), dict) else {}
        cors_hdrs, sigs, needs_review = _cors_signals_from_headers(hdrs)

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
                "cors_headers": cors_hdrs,
                "cors_signals": sigs,
                "discovered_endpoints": parser.endpoints[:100],
                "html_sha256": sha256_text(str(fetched.get("text") or "")),
                "requires_review": needs_review,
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
    print(f"[PASS] 13-001 selesai ({surface_index['urls_scanned']} halaman, {surface_index['api_endpoints_count']} API) -> {ap} | {ep}")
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
            nav = open_page_cors(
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

            snap = collect_cors_snapshot(page, target_url=target)
            final_url = str(snap.get("url") or nav.get("final_url") or url)
            hdrs = nav.get("headers") if isinstance(nav.get("headers"), dict) else {}
            cors_hdrs, sigs, needs_review = _cors_signals_from_headers(hdrs)

            if depth < args.max_depth:
                for ep in snap.get("same_origin_endpoints") or []:
                    clean, _ = urldefrag(str(ep or "").strip())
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
                    "navigation": {k: v for k, v in nav.items() if k != "observed_responses"},
                    "observed_responses": nav.get("observed_responses") or [],
                    "cors_headers": cors_hdrs or (nav.get("cors_headers") or {}),
                    "cors_signals": sigs,
                    "discovered_endpoints": snap.get("same_origin_endpoints") or [],
                    "requires_review": needs_review,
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
    print(f"[PASS] 13-001 browser-run selesai ({surface_index['urls_scanned']} halaman, {surface_index['api_endpoints_count']} API) -> {ap} | {ep}")
    return 0


def cmd_show(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    try:
        ap, data = load_module_artifact(root, MODULE_SLUG)
    except FileNotFoundError:
        print("[INFO] Artifact 13-001 belum ada.")
        return 0
    res = data.get("results") or {}
    idx = data.get("surface_index") or {}
    print(
        f"Checklist       : {CHECKLIST_ID}\n"
        f"Status          : {res.get('status', '-')}\n"
        f"Pages scanned   : {idx.get('urls_scanned', res.get('targets_checked', 0))}\n"
        f"API endpoints   : {idx.get('api_endpoints_count', 0)}\n"
        f"CORS enabled    : {idx.get('cors_enabled_count', 0)}\n"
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
    print(f"[PASS] 13-001 verify OK -> {ap}")
    return 0


def cmd_remove(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    removed, mdir = remove_module_outputs(root, MODULE_SLUG)
    print(f"[PASS] Dihapus: {mdir}" if removed else "[INFO] Direktori 13-001 belum ada.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="BrebesKab-CSIRT-Tools 13-001 CORS Discovery")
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
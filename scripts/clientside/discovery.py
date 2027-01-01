#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Checklist 11-001 Client-Side Discovery.

Menginventarisasi permukaan client-side pada target same-origin (script
eksternal & inline, stylesheet, link, frame, kunci storage, serta hint JS
opsional) menggunakan mode HTTP terkontrol (`run`) atau Playwright Chromium
(`browser-run`), lalu menyimpan artefak YAML dan evidence JSON di
`<project_root>/11-client-side-security/discovery`.
"""
from __future__ import annotations

import argparse
import re
import sys
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

from pathlib import Path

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
        base_methodology,
        build_http_session,
        evidence_path,
        extract_js_hints,
        fetch_same_origin_text,
        load_session_records,
        module_dir,
        normalize_url,
        resolve_target_url,
        same_origin,
        sha256_text,
        utc_now,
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
        base_methodology,
        build_http_session,
        evidence_path,
        extract_js_hints,
        fetch_same_origin_text,
        load_session_records,
        module_dir,
        normalize_url,
        resolve_target_url,
        same_origin,
        sha256_text,
        utc_now,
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

SCRIPT_NAME = "discovery.py"
SCRIPT_VERSION = "1.0.0"
CHECKLIST_ID = "11-001"
MODULE_SLUG = "discovery"

LIBRARY_PATTERNS: List[Tuple[str, str]] = [
    ("jQuery", r"jquery(?:\.min)?\.js|jQuery\s+v?(\d+\.\d+\.\d+)"),
    ("React", r"react(?:-dom)?(?:\.production|\.development)?(?:\.min)?\.js"),
    ("Vue", r"vue(?:\.global)?(?:\.runtime)?(?:\.min)?\.js"),
    ("Angular", r"angular(?:\.min)?\.js|zone\.js"),
    ("Bootstrap", r"bootstrap(?:\.bundle)?(?:\.min)?\.(?:js|css)"),
    ("Axios", r"axios(?:\.min)?\.js"),
    ("Lodash", r"lodash(?:\.min)?\.js"),
    ("Leaflet", r"leaflet(?:\.js|\.css)"),
    ("Alpine.js", r"alpine(?:\.min)?\.js"),
]


class _HTMLInventoryParser(HTMLParser):
    """Parser HTML ringan untuk inventarisasi pasif saat mode requests."""

    def __init__(self, base_url: str, target_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.target_url = target_url
        self.title = ""
        self._in_title = False
        self._in_script = False
        self._script_attrs: Dict[str, str] = {}
        self._script_buf: List[str] = []
        self.scripts: List[Dict[str, Any]] = []
        self.stylesheets: List[Dict[str, Any]] = []
        self.links: List[Dict[str, Any]] = []
        self.frames: List[Dict[str, Any]] = []

    @staticmethod
    def _attrs(attrs: List[Tuple[str, Optional[str]]]) -> Dict[str, str]:
        return {str(k).lower(): str(v or "") for k, v in attrs if k}

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        a = self._attrs(attrs)

        if t == "title":
            self._in_title = True
            return

        if t == "script":
            src_raw = a.get("src", "").strip()
            src = normalize_url(self.base_url, src_raw) if src_raw else ""
            stype = (a.get("type") or "text/javascript").strip()
            self._script_attrs = {
                "src_raw": src_raw,
                "src": src,
                "same_origin": same_origin(src, self.target_url) if src else True,
                "type": stype,
                "async": "async" in a,
                "defer": "defer" in a,
                "module": stype.lower() == "module",
                "integrity": a.get("integrity", ""),
                "crossorigin": a.get("crossorigin", ""),
            }
            if src_raw:
                self.scripts.append(
                    {
                        "index": len(self.scripts),
                        **self._script_attrs,
                        "inline_length": 0,
                        "inline_sample": "",
                    }
                )
                self._script_attrs = {}
                self._in_script = False
            else:
                self._in_script = True
                self._script_buf = []
            return

        if t == "link":
            rel = a.get("rel", "").lower()
            if "stylesheet" in rel:
                href_raw = a.get("href", "").strip()
                href = normalize_url(self.base_url, href_raw) if href_raw else ""
                self.stylesheets.append(
                    {
                        "index": len(self.stylesheets),
                        "href_raw": href_raw,
                        "href": href,
                        "same_origin": same_origin(href, self.target_url) if href else True,
                        "integrity": a.get("integrity", ""),
                        "crossorigin": a.get("crossorigin", ""),
                    }
                )
            return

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
            return

        if t in {"iframe", "frame"}:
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

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data
        if self._in_script:
            self._script_buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self._in_title = False
        elif t == "script" and self._in_script:
            inline_text = "".join(self._script_buf)
            self.scripts.append(
                {
                    "index": len(self.scripts),
                    **self._script_attrs,
                    "inline_length": len(inline_text),
                    "inline_sample": inline_text[:DEFAULT_MAX_BODY],
                }
            )
            self._script_attrs = {}
            self._script_buf = []
            self._in_script = False


def detect_libraries(scripts: List[Dict[str, Any]], sources: List[str]) -> List[str]:
    corpus = "\n".join(
        [
            *(str(s.get("src") or "") for s in scripts if isinstance(s, dict)),
            *(str(s.get("inline_sample") or "") for s in scripts if isinstance(s, dict)),
            *sources,
        ]
    )
    found: List[str] = []
    for name, pattern in LIBRARY_PATTERNS:
        if re.search(pattern, corpus, flags=re.IGNORECASE):
            found.append(name)
    return sorted(set(found))


def parse_paths(target_url: str, raw_paths: Optional[str]) -> List[str]:
    if not raw_paths:
        return [target_url]
    urls: List[str] = [target_url]
    for token in raw_paths.split(","):
        cleaned = token.strip()
        if not cleaned:
            continue
        candidate = urljoin(target_url.rstrip("/") + "/", cleaned) if not cleaned.startswith("http") else cleaned
        if same_origin(candidate, target_url) and candidate not in urls:
            urls.append(candidate)
    return urls


def build_candidates_index(records: List[Dict[str, Any]], target_url: str) -> Dict[str, Any]:
    script_urls: set[str] = set()
    external_scripts: set[str] = set()
    stylesheet_urls: set[str] = set()
    same_origin_links: set[str] = set()
    frame_urls: set[str] = set()
    inline_samples: List[str] = []

    for rec in records:
        snap = rec.get("snapshot") if isinstance(rec.get("snapshot"), dict) else {}
        for s in snap.get("scripts") or []:
            if not isinstance(s, dict):
                continue
            src = str(s.get("src") or "").strip()
            if src:
                if same_origin(src, target_url):
                    script_urls.add(src)
                else:
                    external_scripts.add(src)
            sample = str(s.get("inline_sample") or "")
            if sample:
                inline_samples.append(sample)

        for css in snap.get("stylesheets") or []:
            if isinstance(css, dict):
                href = str(css.get("href") or "").strip()
                if href:
                    stylesheet_urls.add(href)

        for link in snap.get("links") or []:
            if isinstance(link, dict):
                href = str(link.get("href") or "").strip()
                if href and same_origin(href, target_url):
                    same_origin_links.add(href)

        for frame in snap.get("frames") or []:
            if isinstance(frame, dict):
                src = str(frame.get("src") or "").strip()
                if src:
                    frame_urls.add(src)

        for src_item in rec.get("script_sources") or []:
            if isinstance(src_item, dict) and str(src_item.get("status")) == "completed":
                text = str(src_item.get("source") or "")
                if text:
                    inline_samples.append(text[:DEFAULT_MAX_BODY])

    libraries = detect_libraries(
        [
            s
            for rec in records
            for s in ((rec.get("snapshot") or {}).get("scripts") or [])
            if isinstance(s, dict)
        ],
        inline_samples,
    )
    js_hints = extract_js_hints(inline_samples)

    return {
        "same_origin_scripts": sorted(script_urls),
        "external_scripts": sorted(external_scripts),
        "stylesheets": sorted(stylesheet_urls),
        "same_origin_links": sorted(same_origin_links),
        "frames": sorted(frame_urls),
        "detected_libraries": libraries,
        "js_hints": js_hints,
    }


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
        extra={
            "session_id": args.session_id or "",
            "session_records_available": len(records),
            "inventory": {},
        },
        browser_simulator=False,
        session_path_used=spath,
    )
    ap, _ = save_module_outputs(project_root=root, slug=MODULE_SLUG, artifact=artifact)
    print("[PASS] 11-001 Discovery init selesai.")
    print(f"[PASS] Project  : {pid}")
    print(f"[PASS] Target   : {target}")
    print(f"[PASS] Session  : {spath}")
    print(f"[PASS] Artifact : {ap}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    _, root, pid = active_project()
    target = resolve_target_url(root, args.target)
    spath, records = load_session_records(root, pid, target, session_id=args.session_id)
    urls = parse_paths(target, args.paths)

    http = build_http_session(records, target)
    page_records: List[Dict[str, Any]] = []
    script_urls_to_fetch: List[str] = []

    for url in urls:
        fetched = fetch_same_origin_text(http, url, target, timeout=args.timeout, max_bytes=DEFAULT_MAX_BODY * 8)
        if fetched.get("status") != "completed":
            page_records.append({"url": url, "status": fetched.get("status"), "fetch": fetched})
            continue

        parser = _HTMLInventoryParser(str(fetched.get("url") or url), target)
        parser.feed(str(fetched.get("text") or ""))

        for s in parser.scripts:
            src = str(s.get("src") or "")
            if src and same_origin(src, target) and src not in script_urls_to_fetch:
                script_urls_to_fetch.append(src)

        snap = {
            "url": fetched.get("url"),
            "title": parser.title.strip(),
            "scripts": parser.scripts,
            "stylesheets": parser.stylesheets,
            "links": parser.links,
            "frames": parser.frames,
            "html_sha256": sha256_text(str(fetched.get("text") or "")),
        }
        page_records.append(
            {
                "url": url,
                "status": "completed",
                "fetch": {k: v for k, v in fetched.items() if k != "text"},
                "snapshot": snap,
                "script_sources": [],
            }
        )

    # Ambil sampel script same-origin secara terbatas untuk deteksi library/hint.
    fetched_scripts: List[Dict[str, Any]] = []
    for s_url in script_urls_to_fetch[: args.script_limit]:
        s_res = fetch_same_origin_text(http, s_url, target, timeout=args.timeout, max_bytes=DEFAULT_MAX_BODY * 4)
        if s_res.get("status") == "completed":
            fetched_scripts.append(
                {
                    "url": s_url,
                    "status": "completed",
                    "sha256": s_res.get("sha256"),
                    "source": s_res.get("text", ""),
                }
            )
    if page_records and fetched_scripts:
        page_records[0]["script_sources"] = [
            {k: v for k, v in item.items() if k != "source"} for item in fetched_scripts
        ]

    inventory = build_candidates_index(
        [
            {
                **rec,
                "script_sources": fetched_scripts if idx == 0 else [],
            }
            for idx, rec in enumerate(page_records)
        ],
        target,
    )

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
            "inventory": inventory,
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
        extra={"inventory": inventory},
    )
    ap, ep = save_module_outputs(project_root=root, slug=MODULE_SLUG, artifact=artifact, evidence=evidence)
    print("[PASS] 11-001 Discovery (requests) selesai.")
    print(f"[PASS] Pages checked    : {len(page_records)}")
    print(f"[PASS] Same-origin JS   : {len(inventory['same_origin_scripts'])}")
    print(f"[PASS] External JS      : {len(inventory['external_scripts'])}")
    print(f"[PASS] Libraries        : {', '.join(inventory['detected_libraries']) or '-'}")
    print(f"[PASS] Artifact         : {ap}")
    print(f"[PASS] Evidence         : {ep}")
    return 0


def cmd_browser_run(args: argparse.Namespace) -> int:
    if not is_playwright_available():
        raise BrowserError(
            "Playwright belum terpasang. Jalankan: pip install playwright lalu playwright install chromium"
        )
    from playwright.sync_api import sync_playwright

    _, root, pid = active_project()
    target = resolve_target_url(root, args.target)
    spath, records = load_session_records(root, pid, target, session_id=args.session_id)
    urls = parse_paths(target, args.paths)
    headless = False if args.headed else bool(args.headless)
    if not args.headed and not args.headless:
        headless = False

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

        for url in urls:
            nav = open_page(
                page=page,
                url=url,
                target_url=target,
                timeout_seconds=args.timeout,
                pause_on_challenge=not headless,
            )
            if nav.get("status") != "completed":
                page_records.append({"url": url, "status": nav.get("status"), "navigation": nav})
                continue

            snap = collect_page_snapshot(page, target_url=target)
            same_origin_srcs = [
                str(s.get("src") or "")
                for s in (snap.get("scripts") or [])
                if isinstance(s, dict) and s.get("same_origin_target")
            ]
            fetched_scripts = fetch_script_sources_same_origin(
                context=context,
                script_urls=same_origin_srcs,
                target_url=target,
                timeout_seconds=args.timeout,
                limit=args.script_limit,
            )
            page_records.append(
                {
                    "url": url,
                    "status": "completed",
                    "navigation": nav,
                    "snapshot": snap,
                    "script_sources": [
                        {k: v for k, v in item.items() if k != "source"} for item in fetched_scripts
                    ],
                }
            )
            if page_records[-1].get("snapshot"):
                page_records[-1]["_sources_for_hints"] = [
                    str(item.get("source") or "") for item in fetched_scripts if item.get("source")
                ]

        browser.close()

    # Gabungkan sumber JS untuk inventory tanpa menyimpan raw source besar di record utama.
    enriched: List[Dict[str, Any]] = []
    for rec in page_records:
        raw_sources = rec.pop("_sources_for_hints", [])
        copy_rec = dict(rec)
        if raw_sources:
            copy_rec["script_sources"] = [{"source": s, "status": "completed"} for s in raw_sources]
        enriched.append(copy_rec)

    inventory = build_candidates_index(enriched, target)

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
            "inventory": inventory,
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
        extra={"inventory": inventory, "injected_cookies": injected_cookies},
    )
    ap, ep = save_module_outputs(project_root=root, slug=MODULE_SLUG, artifact=artifact, evidence=evidence)
    print("[PASS] 11-001 Discovery (browser) selesai.")
    print(f"[PASS] Pages checked    : {len(page_records)}")
    print(f"[PASS] Same-origin JS   : {len(inventory['same_origin_scripts'])}")
    print(f"[PASS] External JS      : {len(inventory['external_scripts'])}")
    print(f"[PASS] Libraries        : {', '.join(inventory['detected_libraries']) or '-'}")
    print(f"[PASS] Artifact         : {ap}")
    print(f"[PASS] Evidence         : {ep}")
    return 0


def cmd_show(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    try:
        ap, data = load_module_artifact(root, MODULE_SLUG)
    except FileNotFoundError:
        print("[INFO] Artifact 11-001 belum ada.")
        return 0
    inv = data.get("inventory") or {}
    res = data.get("results") or {}
    print(f"Checklist        : {CHECKLIST_ID}")
    print(f"Status           : {res.get('status', '-')}")
    print(f"Pages checked    : {res.get('targets_checked', 0)}")
    print(f"Same-origin JS   : {len(inv.get('same_origin_scripts') or [])}")
    print(f"External JS      : {len(inv.get('external_scripts') or [])}")
    print(f"Libraries        : {', '.join(inv.get('detected_libraries') or []) or '-'}")
    print(f"Artifact         : {ap}")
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
    if ap.exists():
        data = load_module_artifact(root, MODULE_SLUG)[1]
        status = str((data.get("results") or {}).get("status") or "")
        if status == "completed" and not ep.exists():
            errors.append(f"Evidence JSON wajib ada untuk status completed: {ep}")
            ok = False
    if not ok:
        print("[FAIL] 11-001 Discovery tidak memenuhi verify.")
        for err in errors:
            print(f"[FAIL] {err}")
        return 1
    print("[PASS] 11-001 Discovery memenuhi verify.")
    print(f"[PASS] Project  : {pid}")
    print(f"[PASS] Artifact : {ap}")
    print(f"[PASS] Evidence : {ep}")
    return 0


def cmd_remove(_: argparse.Namespace) -> int:
    _, root, _ = active_project()
    removed, mdir = remove_module_outputs(root, MODULE_SLUG)
    if not removed:
        print("[INFO] Direktori 11-001 belum ada.")
        return 0
    print(f"[PASS] Dihapus: {mdir}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="BrebesKab-CSIRT-Tools 11-001 Discovery")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("version").set_defaults(func=cmd_version)

    p_init = sub.add_parser("init")
    p_init.add_argument("--target", default=None)
    p_init.add_argument("--session-id", default=None)
    p_init.set_defaults(func=cmd_init)

    p_run = sub.add_parser("run")
    p_run.add_argument("--target", default=None)
    p_run.add_argument("--paths", default=None, help="Comma-separated same-origin paths")
    p_run.add_argument("--session-id", default=None)
    p_run.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    p_run.add_argument("--script-limit", type=int, default=25)
    p_run.set_defaults(func=cmd_run)

    p_br = sub.add_parser("browser-run")
    p_br.add_argument("--target", default=None)
    p_br.add_argument("--paths", default=None, help="Comma-separated same-origin paths")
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
        print("[FAIL] Dibatalkan oleh pengguna.")
        return 130
    except (CoreError, BrowserError, FileNotFoundError, ValueError) as exc:
        print(f"[FAIL] {exc}")
        return 1
    except Exception as exc:
        print(f"[FAIL] {type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
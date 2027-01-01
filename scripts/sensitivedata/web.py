#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Fase 15 Sensitive Data browser helper.

Wrapper Playwright Chromium untuk observasi pasif data sensitif pada
halaman terautentikasi same-origin (sesi Fase 06 dengan fallback Fase 07):
injeksi cookie/header sesi, jeda manual challenge (Turnstile/CAPTCHA),
pembatasan navigasi ke same-origin, serta pengambilan metadata storage
(`localStorage` & `sessionStorage` keys saja, tanpa nilai mentah), meta tag,
script src, dan hash HTML tanpa exploit atau callback eksternal.
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import urljoin, urlparse

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

try:
    from sensitivedata.core import (
        DEFAULT_MAX_BODY,
        DEFAULT_TIMEOUT,
        USER_AGENT,
        origin_of,
        redact_headers,
        same_origin,
        sha256_text,
    )
except ImportError:
    from core import (  # type: ignore[no-redef]
        DEFAULT_MAX_BODY,
        DEFAULT_TIMEOUT,
        USER_AGENT,
        origin_of,
        redact_headers,
        same_origin,
        sha256_text,
    )

WEB_SCRIPT_NAME = "web.py"
WEB_VERSION = "1.0.0"

CHALLENGE_MARKERS = (
    "turnstile",
    "cloudflare",
    "verify you are human",
    "verify that you are human",
    "checking your browser",
    "captcha",
    "recaptcha",
    "hcaptcha",
    "human verification",
    "security verification",
)


class BrowserError(RuntimeError):
    """Kesalahan saat menjalankan observasi browser Playwright."""


def is_playwright_available() -> bool:
    try:
        from playwright.sync_api import sync_playwright  # noqa: F401

        return True
    except ImportError:
        return False


def build_auth_headers(records: List[Dict[str, str]]) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    for rec in records:
        rtype = str(rec.get("type") or "").lower()
        if rtype in {"header", "authorization", "bearer"}:
            name = str(rec.get("header_name") or "Authorization").strip() or "Authorization"
            headers[name] = str(rec.get("value") or "")
    return headers


def inject_session_cookies(
    context: Any,
    records: List[Dict[str, str]],
    target_url: str,
) -> List[str]:
    hostname = (urlparse(target_url).hostname or "").lower()
    is_https = str(target_url or "").lower().startswith("https://")
    injected: List[str] = []

    for rec in records:
        if str(rec.get("type") or "").lower() != "cookie":
            continue
        name = str(rec.get("name") or "").strip()
        value = str(rec.get("value") or "")
        if not name:
            continue
        cookie_payload = {
            "name": name,
            "value": value,
            "domain": hostname,
            "path": str(rec.get("path") or "/"),
            "secure": is_https,
        }
        try:
            context.add_cookies([cookie_payload])
            injected.append(name)
        except Exception as exc:
            print(f"[WEB] Cookie {name} gagal dipasang: {exc}", flush=True)

    return injected


def visible_text(page: Any, limit: int = DEFAULT_MAX_BODY) -> str:
    try:
        return (page.locator("body").inner_text(timeout=5000) or "")[:limit]
    except Exception:
        try:
            return (page.content() or "")[:limit]
        except Exception:
            return ""


def challenge_detected(page: Any) -> bool:
    text = visible_text(page).lower()
    return any(marker in text for marker in CHALLENGE_MARKERS)


def pause_for_human(page: Any, timeout_seconds: int = 90) -> bool:
    print("\n[HUMAN] Challenge/CAPTCHA terdeteksi pada browser.", flush=True)
    print("[HUMAN] Selesaikan secara manual di jendela Chromium, lalu tekan ENTER.", flush=True)
    print(f"[HUMAN] Batas tunggu referensi: {timeout_seconds} detik.", flush=True)
    try:
        input()
    except EOFError:
        return False
    return not challenge_detected(page)


def open_page(
    page: Any,
    url: str,
    target_url: str,
    timeout_seconds: int = DEFAULT_TIMEOUT,
    wait_until: str = "domcontentloaded",
    pause_on_challenge: bool = True,
) -> Dict[str, Any]:
    """Buka halaman same-origin dan catat status, redirect chain, serta header teredaksi."""
    if not same_origin(url, target_url):
        return {
            "status": "skipped",
            "reason": "cross_origin_blocked",
            "url": url,
        }

    redirect_chain: List[Dict[str, Any]] = []
    doc_headers: Dict[str, str] = {}
    doc_status: Any = None

    def _on_response(resp: Any) -> None:
        nonlocal doc_headers, doc_status
        try:
            req = resp.request
            if str(getattr(req, "resource_type", "") or "") == "document":
                doc_status = resp.status
                doc_headers = redact_headers(dict(resp.headers or {}))
                if 300 <= int(resp.status) < 400:
                    redirect_chain.append(
                        {
                            "url": str(resp.url or ""),
                            "status": resp.status,
                            "location": str((resp.headers or {}).get("location") or ""),
                        }
                    )
        except Exception:
            pass

    page.on("response", _on_response)
    try:
        resp = page.goto(url, wait_until=wait_until, timeout=timeout_seconds * 1000)
        if resp is not None and not doc_headers:
            try:
                doc_status = resp.status
                doc_headers = redact_headers(dict(resp.headers or {}))
            except Exception:
                pass
    except Exception as exc:
        page.remove_listener("response", _on_response)
        return {
            "status": "browser_error",
            "url": url,
            "error": f"{type(exc).__name__}: {exc}",
        }
    finally:
        try:
            page.remove_listener("response", _on_response)
        except Exception:
            pass

    if challenge_detected(page):
        if pause_on_challenge and pause_for_human(page, max(30, timeout_seconds * 3)):
            page.wait_for_timeout(1000)
        else:
            return {
                "status": "human_interaction_not_completed",
                "url": page.url,
                "reason": "challenge_remained_active",
            }

    try:
        page.wait_for_timeout(1000)
    except Exception:
        pass

    return {
        "status": "completed",
        "requested_url": url,
        "final_url": page.url,
        "origin": origin_of(page.url) or origin_of(target_url),
        "http_status": doc_status,
        "headers": doc_headers,
        "redirect_chain": redirect_chain,
    }


def collect_sensitive_snapshot(
    page: Any,
    target_url: str,
    max_html_chars: int = DEFAULT_MAX_BODY,
) -> Dict[str, Any]:
    """Kumpulkan metadata DOM & storage (hanya nama key, tanpa nilai mentah)."""
    raw = page.evaluate(
        """() => {
            const norm = (u) => {
                try { return new URL(u, window.location.href).href; }
                catch (_) { return String(u || ''); }
            };

            const links = Array.from(document.querySelectorAll('a[href]')).map((a) =>
                norm(a.getAttribute('href') || '')
            );
            const scripts = Array.from(document.querySelectorAll('script[src]')).map((s) =>
                norm(s.getAttribute('src') || '')
            );
            const metas = Array.from(document.querySelectorAll('meta')).map((m) => ({
                name: (m.getAttribute('name') || m.getAttribute('http-equiv') || '').toLowerCase(),
                content_len: String(m.getAttribute('content') || '').length,
            }));

            const lsKeys = [];
            try {
                for (let i = 0; i < window.localStorage.length; i++) {
                    lsKeys.push(String(window.localStorage.key(i) || ''));
                }
            } catch (_) {}

            const ssKeys = [];
            try {
                for (let i = 0; i < window.sessionStorage.length; i++) {
                    ssKeys.push(String(window.sessionStorage.key(i) || ''));
                }
            } catch (_) {}

            return {
                url: window.location.href,
                origin: window.location.origin,
                title: document.title || '',
                links,
                scripts,
                metas,
                local_storage_keys: lsKeys,
                session_storage_keys: ssKeys,
            };
        }"""
    )

    html_sample = ""
    try:
        html_sample = (page.content() or "")[:max_html_chars]
    except Exception:
        html_sample = ""

    same_origin_links: List[str] = []
    for href in raw.get("links") or []:
        u = str(href or "").strip()
        if u and same_origin(u, target_url) and u not in same_origin_links:
            same_origin_links.append(u)

    return {
        "url": str(raw.get("url") or target_url),
        "origin": str(raw.get("origin") or origin_of(target_url)),
        "title": str(raw.get("title") or ""),
        "same_origin_links": same_origin_links[:200],
        "scripts": (raw.get("scripts") or [])[:100],
        "metas": (raw.get("metas") or [])[:100],
        "local_storage_keys": (raw.get("local_storage_keys") or [])[:200],
        "session_storage_keys": (raw.get("session_storage_keys") or [])[:200],
        "html_sample_sha256": sha256_text(html_sample),
    }


def run_browser_sensitive_session(
    *,
    urls: List[str],
    target_url: str,
    session_records: List[Dict[str, str]],
    headless: bool = True,
    timeout_seconds: int = DEFAULT_TIMEOUT,
    ignore_https_errors: bool = False,
) -> Dict[str, Any]:
    """Jalankan sesi Playwright Chromium untuk mengoleksi snapshot data sensitif same-origin."""
    if not is_playwright_available():
        raise BrowserError(
            "Playwright belum terpasang. Jalankan: pip install playwright lalu playwright install chromium"
        )

    from playwright.sync_api import sync_playwright

    auth_headers = build_auth_headers(session_records)
    injected_cookies: List[str] = []
    pages: List[Dict[str, Any]] = []

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=headless)
        context = browser.new_context(
            user_agent=USER_AGENT,
            ignore_https_errors=ignore_https_errors,
        )
        injected_cookies = inject_session_cookies(context, session_records, target_url)
        if auth_headers:
            context.set_extra_http_headers(auth_headers)

        page = context.new_page()
        for raw_url in urls:
            abs_url = urljoin(target_url, str(raw_url or "").strip())
            nav = open_page(
                page=page,
                url=abs_url,
                target_url=target_url,
                timeout_seconds=timeout_seconds,
                pause_on_challenge=not headless,
            )
            if nav.get("status") != "completed":
                pages.append({"url": abs_url, "navigation": nav})
                continue
            snap = collect_sensitive_snapshot(page, target_url=target_url)
            pages.append({"url": abs_url, "navigation": nav, "snapshot": snap})

        browser.close()

    return {
        "headless": headless,
        "injected_cookies": injected_cookies,
        "auth_headers_applied": sorted(auth_headers.keys()),
        "pages": pages,
    }
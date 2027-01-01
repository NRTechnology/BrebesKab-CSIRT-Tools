#!/usr/bin/env python3
"""BrebesKab-CSIRT-Tools - Fase 11 Client-Side Security browser helper.

Menyediakan wrapper Playwright Chromium untuk observasi client-side yang
aman dan terkontrol: injeksi sesi (cookie/header), deteksi/jeda manual
challenge (Turnstile/CAPTCHA), pengumpulan snapshot DOM/script/storage,
serta pengambilan sumber JS same-origin tanpa mengeksekusi payload exploit.
"""
from __future__ import annotations

import sys
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

SCRIPTS_DIR = Path(__file__).resolve().parents[1] if "Path" in globals() else None
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

try:
    from clientside.core import (
        DEFAULT_MAX_BODY,
        DEFAULT_TIMEOUT,
        USER_AGENT,
        CoreError,
        redact_headers,
        same_origin,
        sha256_text,
    )
except ImportError:
    from core import (  # type: ignore[no-redef]
        DEFAULT_MAX_BODY,
        DEFAULT_TIMEOUT,
        USER_AGENT,
        CoreError,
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
    if not same_origin(url, target_url):
        return {
            "status": "skipped",
            "reason": "cross_origin_blocked",
            "url": url,
        }

    response_meta: Dict[str, Any] = {}

    def _on_response(resp: Any) -> None:
        try:
            if resp.url == url or resp.request.resource_type == "document":
                response_meta["status"] = resp.status
                response_meta["headers"] = redact_headers(dict(resp.headers))
        except Exception:
            pass

    page.on("response", _on_response)
    try:
        resp = page.goto(url, wait_until=wait_until, timeout=timeout_seconds * 1000)
        if resp is not None and not response_meta:
            try:
                response_meta["status"] = resp.status
                response_meta["headers"] = redact_headers(dict(resp.headers))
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
        page.wait_for_timeout(1200)
    except Exception:
        pass

    return {
        "status": "completed",
        "requested_url": url,
        "final_url": page.url,
        "http_status": response_meta.get("status"),
        "headers": response_meta.get("headers", {}),
    }


def collect_page_snapshot(
    page: Any,
    target_url: str,
    max_inline_script_chars: int = DEFAULT_MAX_BODY,
) -> Dict[str, Any]:
    """Kumpulkan metadata DOM, script, link, frame, dan storage secara read-only."""
    raw = page.evaluate(
        """({maxInline}) => {
            const origin = window.location.origin;
            const norm = (u) => {
                try { return new URL(u, window.location.href).href; }
                catch (_) { return String(u || ''); }
            };

            const scripts = Array.from(document.querySelectorAll('script')).map((el, idx) => {
                const srcRaw = el.getAttribute('src') || '';
                const src = srcRaw ? norm(srcRaw) : '';
                const inlineText = srcRaw ? '' : (el.textContent || '');
                return {
                    index: idx,
                    src_raw: srcRaw,
                    src: src,
                    same_origin: src ? (new URL(src).origin === origin) : true,
                    type: (el.getAttribute('type') || 'text/javascript').trim(),
                    async: Boolean(el.async),
                    defer: Boolean(el.defer),
                    module: (el.getAttribute('type') || '').toLowerCase() === 'module',
                    integrity: el.getAttribute('integrity') || '',
                    crossorigin: el.getAttribute('crossorigin') || '',
                    inline_length: inlineText.length,
                    inline_sample: inlineText.slice(0, maxInline),
                };
            });

            const stylesheets = Array.from(document.querySelectorAll('link[rel~="stylesheet"]')).map((el, idx) => {
                const hrefRaw = el.getAttribute('href') || '';
                const href = hrefRaw ? norm(hrefRaw) : '';
                return {
                    index: idx,
                    href_raw: hrefRaw,
                    href: href,
                    same_origin: href ? (new URL(href).origin === origin) : true,
                    integrity: el.getAttribute('integrity') || '',
                    crossorigin: el.getAttribute('crossorigin') || '',
                };
            });

            const links = Array.from(document.querySelectorAll('a[href]')).map((el) => {
                const hrefRaw = el.getAttribute('href') || '';
                const href = hrefRaw ? norm(hrefRaw) : '';
                return {
                    href_raw: hrefRaw,
                    href: href,
                    target: el.getAttribute('target') || '',
                    rel: el.getAttribute('rel') || '',
                    text: (el.innerText || '').trim().slice(0, 120),
                };
            });

            const frames = Array.from(document.querySelectorAll('iframe, frame')).map((el) => {
                const srcRaw = el.getAttribute('src') || '';
                return {
                    tag: el.tagName.toLowerCase(),
                    src_raw: srcRaw,
                    src: srcRaw ? norm(srcRaw) : '',
                    sandbox: el.getAttribute('sandbox') || '',
                    referrerpolicy: el.getAttribute('referrerpolicy') || '',
                };
            });

            const readStorage = (storage) => {
                const out = [];
                try {
                    for (let i = 0; i < storage.length; i++) {
                        const k = storage.key(i);
                        const v = storage.getItem(k) || '';
                        out.push({
                            key: k,
                            value_length: v.length,
                            looks_sensitive: /(token|jwt|auth|session|secret|key|bearer|password)/i.test(k),
                        });
                    }
                } catch (err) {
                    out.push({error: String(err)});
                }
                return out;
            };

            return {
                url: window.location.href,
                origin: origin,
                title: document.title || '',
                html_length: (document.documentElement && document.documentElement.outerHTML || '').length,
                scripts,
                stylesheets,
                links,
                frames,
                local_storage_keys: readStorage(window.localStorage),
                session_storage_keys: readStorage(window.sessionStorage),
                cookie_names: (document.cookie || '')
                    .split(';')
                    .map((p) => p.trim().split('=')[0])
                    .filter(Boolean),
            };
        }""",
        {"maxInline": max_inline_script_chars},
    )

    # Tandai same-origin vs target_url secara eksplisit di Python.
    for s in raw.get("scripts") or []:
        if isinstance(s, dict) and s.get("src"):
            s["same_origin_target"] = same_origin(str(s["src"]), target_url)
    for css in raw.get("stylesheets") or []:
        if isinstance(css, dict) and css.get("href"):
            css["same_origin_target"] = same_origin(str(css["href"]), target_url)

    html_sample = ""
    try:
        html_sample = (page.content() or "")[:max_inline_script_chars]
    except Exception:
        html_sample = ""

    raw["html_sample_sha256"] = sha256_text(html_sample)
    return raw


def fetch_script_sources_same_origin(
    context: Any,
    script_urls: List[str],
    target_url: str,
    timeout_seconds: int = DEFAULT_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_BODY * 4,
    limit: int = 25,
) -> List[Dict[str, Any]]:
    """Ambil isi script same-origin via Playwright request context (tanpa eksekusi)."""
    results: List[Dict[str, Any]] = []
    seen = set()

    for raw_url in script_urls:
        url = str(raw_url or "").strip()
        if not url or url in seen:
            continue
        seen.add(url)

        if not same_origin(url, target_url):
            results.append({"url": url, "status": "skipped", "reason": "cross_origin"})
            continue

        if len(results) >= limit:
            break

        try:
            resp = context.request.get(
                url,
                timeout=timeout_seconds * 1000,
                fail_on_status_code=False,
            )
            body = resp.body()
            sliced = body[:max_bytes]
            text = sliced.decode("utf-8", errors="replace")
            results.append(
                {
                    "url": url,
                    "status": "completed",
                    "http_status": resp.status,
                    "content_type": resp.headers.get("content-type", ""),
                    "bytes_read": len(sliced),
                    "truncated": len(body) > max_bytes,
                    "sha256": sha256_text(text),
                    "source": text,
                }
            )
        except Exception as exc:
            results.append(
                {
                    "url": url,
                    "status": "request_error",
                    "error": f"{type(exc).__name__}: {exc}",
                }
            )

    return results


def run_browser_session(
    *,
    urls: List[str],
    target_url: str,
    session_records: List[Dict[str, str]],
    headless: bool = True,
    timeout_seconds: int = DEFAULT_TIMEOUT,
    ignore_https_errors: bool = False,
    fetch_scripts: bool = True,
    script_limit: int = 25,
) -> Dict[str, Any]:
    """Jalankan sesi Playwright Chromium untuk mengoleksi snapshot beberapa URL same-origin."""
    if not is_playwright_available():
        raise BrowserError(
            "Playwright belum terpasang. Jalankan: pip install playwright lalu playwright install chromium"
        )

    from playwright.sync_api import sync_playwright

    auth_headers = build_auth_headers(session_records)
    snapshots: List[Dict[str, Any]] = []
    injected_cookies: List[str] = []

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
                snapshots.append({"url": abs_url, "navigation": nav})
                continue

            snap = collect_page_snapshot(page, target_url=target_url)
            script_sources: List[Dict[str, Any]] = []
            if fetch_scripts:
                same_origin_srcs = [
                    s.get("src", "")
                    for s in (snap.get("scripts") or [])
                    if isinstance(s, dict) and s.get("same_origin_target")
                ]
                script_sources = fetch_script_sources_same_origin(
                    context=context,
                    script_urls=same_origin_srcs,
                    target_url=target_url,
                    timeout_seconds=timeout_seconds,
                    limit=script_limit,
                )

            snapshots.append(
                {
                    "url": abs_url,
                    "navigation": nav,
                    "snapshot": snap,
                    "script_sources": script_sources,
                }
            )

        browser.close()

    return {
        "headless": headless,
        "injected_cookies": injected_cookies,
        "auth_headers_applied": sorted(auth_headers.keys()),
        "pages": snapshots,
    }
#!/usr/bin/env python3
"""Optional Gemini API advisory analyzer for BrebesKab-CSIRT-Tools."""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

DEFAULT_MODEL = "gemini-3.5-flash-lite"
FALLBACK_MODELS = (
    "gemini-3.5-flash-lite",
    "gemini-3.5-flash",
    "gemini-3-flash",
    "gemini-2.5-flash",
)

SECRET_PATTERNS = (
    re.compile(r"(?i)(authorization\s*:\s*)(bearer\s+|basic\s+)?[^\s,;]+"),
    re.compile(r"(?i)(cookie|set-cookie)(\s*[:=]\s*)[^\r\n]+"),
    re.compile(r"(?i)(api[_-]?key|token|secret|password)\s*[:=]\s*['\"]?[^'\"\s,;]+"),
    re.compile(r"AIza[0-9A-Za-z\-_]{20,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
)


def redact_text(text: str) -> str:
    out = text
    for pat in SECRET_PATTERNS:
        if pat.groups >= 2:
            out = pat.sub(r"\1\2[REDACTED]", out)
        elif pat.groups == 1:
            out = pat.sub(r"\1[REDACTED]", out)
        else:
            out = pat.sub("[REDACTED]", out)
    return out


def _redact_value(value: Any, max_str_len: int = 800) -> Any:
    if isinstance(value, str):
        return redact_text(value)[:max_str_len]
    if isinstance(value, list):
        return [_redact_value(x, max_str_len=max_str_len) for x in value[:50]]
    if isinstance(value, dict):
        return {str(k): _redact_value(v, max_str_len=max_str_len) for k, v in list(value.items())[:50]}
    return value


def _normalize_model_name(model: str) -> str:
    name = (model or "").strip()
    if name.startswith("models/"):
        name = name.split("/", 1)[1]
    return name or DEFAULT_MODEL


def _candidate_models(model: str) -> list[str]:
    primary = _normalize_model_name(model)
    ordered = [primary]
    for candidate in FALLBACK_MODELS:
        norm = _normalize_model_name(candidate)
        if norm not in ordered:
            ordered.append(norm)
    return ordered


def _extract_json_object(text: str) -> dict[str, Any]:
    cleaned = text.strip()
    fenced = re.match(r"^```(?:json)?\s*\r?\n(.*?)\r?\n```$", cleaned, re.DOTALL | re.IGNORECASE)
    if fenced:
        cleaned = fenced.group(1).strip()

    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start == -1 or end == -1 or end <= start:
            raise RuntimeError("Respons Gemini API bukan JSON objek yang valid.")
        parsed = json.loads(cleaned[start : end + 1])

    if not isinstance(parsed, dict):
        raise RuntimeError("Respons Gemini API harus berupa JSON objek.")
    return parsed


def build_compact_payload(
    evidence: dict[str, Any],
    checklists: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    max_items: int = 80,
) -> dict[str, Any]:
    aggregate = evidence.get("aggregate") if isinstance(evidence.get("aggregate"), dict) else {}
    compact_checklists = []
    for item in checklists:
        status = str(item.get("status") or "").lower()
        flagged = bool(item.get("finding")) or bool(item.get("requires_review"))
        if flagged or status not in {"completed", "complete", "passed", "pass"}:
            obs = redact_text(str(item.get("observation") or ""))[:600]
            compact_checklists.append({
                "id": item.get("checklist_id") or item.get("id"),
                "title": item.get("title") or item.get("name"),
                "status": item.get("status"),
                "finding": bool(item.get("finding")),
                "requires_review": bool(item.get("requires_review")),
                "observation": obs,
            })
        if len(compact_checklists) >= max_items:
            break

    redacted_findings = [_redact_value(item, max_str_len=600) for item in findings[:max_items]]
    project_obj = evidence.get("project") if isinstance(evidence.get("project"), dict) else {}

    return {
        "project_id": evidence.get("project_id") or project_obj.get("project_id"),
        "generated_at": evidence.get("generated_at"),
        "note": "Assessment currently up to Phase 09 (Input Validation); server under maintenance.",
        "high_level_counts": _redact_value(aggregate.get("high_level_counts", {}), max_str_len=300),
        "findings_count": len(findings),
        "findings": redacted_findings,
        "notable_checklists": compact_checklists,
    }


def _post_generate_content(
    model_name: str,
    prompt: str,
    api_key: str,
    timeout: int,
) -> dict[str, Any]:
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent?key={api_key}"
    body = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"responseMimeType": "application/json"},
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:500]
        raise RuntimeError(f"Gemini API HTTP {exc.code} ({model_name}): {detail}") from exc

    candidates = raw.get("candidates") or []
    parts = (((candidates[0] if candidates else {}).get("content") or {}).get("parts") or [])
    text = "".join(str(p.get("text") or "") for p in parts if isinstance(p, dict)).strip()
    if not text:
        raise RuntimeError(f"Respons Gemini API kosong ({model_name}).")
    result = _extract_json_object(text)
    result.setdefault("model_used", model_name)
    return result


def analyze_with_gemini(
    payload: dict[str, Any],
    *,
    model: str = DEFAULT_MODEL,
    api_key: str | None = None,
    timeout: int = 60,
) -> dict[str, Any]:
    key = (api_key or os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY") or "").strip()
    if not key:
        raise RuntimeError("GEMINI_API_KEY / GOOGLE_API_KEY tidak ditemukan di environment.")

    prompt = (
        "Anda adalah analis keamanan CSIRT. Analisis ringkasan evidence uji penetrasi berikut "
        "(bersifat advisory; jangan mengubah status temuan/checklist). "
        "Kembalikan JSON valid dengan kunci: executive_brief, coverage_gaps, "
        "prioritized_actions (list objek: id, title, priority, checklist_ids, rationale, validation_steps), "
        "retest_after_maintenance.\n\n"
        + json.dumps(payload, ensure_ascii=False)
    )

    last_error: RuntimeError | None = None
    for candidate in _candidate_models(model):
        try:
            return _post_generate_content(candidate, prompt, key, timeout)
        except RuntimeError as exc:
            last_error = exc
            if "HTTP 404" in str(exc):
                continue
            raise

    assert last_error is not None
    raise last_error


def save_analysis(path: Path, analysis: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(analysis, ensure_ascii=False, indent=2) + "\n"
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(rendered)
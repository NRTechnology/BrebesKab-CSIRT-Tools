#!/usr/bin/env python3
"""
BrebesKab-CSIRT-Tools
Deterministic Cross-Phase Form Data Generator

Purpose
-------
Generate deterministic, policy-aware form values for HTML/DOM fields using:
1. Actual DOM options / preserved hidden tokens (highest priority).
2. Passive validation hints extracted by js_validation_extractor.py.
3. Input-type and semantic field-name generators (email, phone, nik, npwp,
   url, number, date, textarea, password, checkbox, radio, select, etc.).
4. Safe fallbacks when regex hints are too complex to invert reliably.

Design notes
------------
- Stdlib-only (hashlib, json, random, re, dataclasses, datetime).
- Compatible with scripts/js_validation_extractor.py (FieldSpec, ValidationHint).
- Profiles: "valid", "boundary", "invalid".
- Safe by default via FormPolicy (preserve hidden tokens, skip disabled/readonly,
  disallow file values unless explicitly enabled by caller).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import random
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union


GENERATOR_VERSION = "1.0.0"

SUPPORTED_PROFILES = {"valid", "boundary", "invalid"}

# Common hidden/control field names that should be preserved by default.
CSRF_HIDDEN_NAME_RE = re.compile(
    r"(?i)(?:csrf|xsrf|_token|authenticity_token|nonce|requestverificationtoken|__viewstate)"
)

# Simple regex patterns that can be satisfied safely without external libraries.
EXACT_DIGITS_RE = re.compile(r"^\^?(?:\\d|\[0-9\])\{(\d{1,3})\}\$?$")
RANGE_DIGITS_RE = re.compile(r"^\^?(?:\\d|\[0-9\])\{(\d{1,3}),(\d{1,3})\}\$?$")
PLUS_DIGITS_RE = re.compile(r"^\^?(?:\\d|\[0-9\])\+\$?$")
EXACT_ALPHA_RE = re.compile(r"^\^?\[A-Za-z\]\{(\d{1,3})\}\$?$")
EXACT_ALNUM_RE = re.compile(r"^\^?\[A-Za-z0-9\]\{(\d{1,3})\}\$?$")
RANGE_ALNUM_RE = re.compile(r"^\^?\[A-Za-z0-9\]\{(\d{1,3}),(\d{1,3})\}\$?$")


@dataclass
class FormPolicy:
    """Safety and priority policy applied when generating form values."""

    preserve_hidden_tokens: bool = True
    skip_disabled: bool = True
    skip_readonly: bool = True
    allow_file_values: bool = False
    min_hint_confidence: float = 0.55
    prefer_dom_options: bool = True
    include_optional_fields: bool = True
    respect_default_value: bool = False


@dataclass
class GeneratedValue:
    """Generated value with audit metadata for evidence logging."""

    name: str
    value: Any
    input_type: str
    profile: str
    source: str  # option | js_hint | type_generator | preserved | skipped | fallback | override
    confidence: float = 1.0
    skipped: bool = False
    reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class _NormalizedField:
    name: str
    input_type: str = "text"
    required: bool = False
    disabled: bool = False
    readonly: bool = False
    pattern: Optional[str] = None
    min_value: Optional[float] = None
    max_value: Optional[float] = None
    step: Optional[float] = None
    min_length: Optional[int] = None
    max_length: Optional[int] = None
    accept: str = ""
    default_value: Optional[str] = None
    options: List[str] = field(default_factory=list)


@dataclass
class _NormalizedHint:
    field_name: str
    regex_patterns: List[str] = field(default_factory=list)
    enum_values: List[str] = field(default_factory=list)
    min_length: Optional[int] = None
    max_length: Optional[int] = None
    min_value: Optional[float] = None
    max_value: Optional[float] = None
    step: Optional[float] = None
    format_hint: Optional[str] = None
    required: Optional[bool] = None
    confidence: float = 0.0


def _to_field(raw: Any) -> _NormalizedField:
    if isinstance(raw, dict):
        return _NormalizedField(
            name=str(raw.get("name") or "").strip(),
            input_type=str(raw.get("input_type") or raw.get("type") or "text").lower().strip(),
            required=bool(raw.get("required", False)),
            disabled=bool(raw.get("disabled", False)),
            readonly=bool(raw.get("readonly", False)),
            pattern=raw.get("pattern") or None,
            min_value=_opt_float(raw.get("min_value", raw.get("min"))),
            max_value=_opt_float(raw.get("max_value", raw.get("max"))),
            step=_opt_float(raw.get("step")),
            min_length=_opt_int(raw.get("min_length", raw.get("minlength"))),
            max_length=_opt_int(raw.get("max_length", raw.get("maxlength"))),
            accept=str(raw.get("accept") or ""),
            default_value=raw.get("default_value", raw.get("value")),
            options=[str(x) for x in (raw.get("options") or []) if str(x).strip() != ""],
        )
    # Dataclass or object compatible with js_validation_extractor.FieldSpec
    return _NormalizedField(
        name=str(getattr(raw, "name", "") or "").strip(),
        input_type=str(getattr(raw, "input_type", "text") or "text").lower().strip(),
        required=bool(getattr(raw, "required", False)),
        disabled=bool(getattr(raw, "disabled", False)),
        readonly=bool(getattr(raw, "readonly", False)),
        pattern=getattr(raw, "pattern", None) or None,
        min_value=_opt_float(getattr(raw, "min_value", None)),
        max_value=_opt_float(getattr(raw, "max_value", None)),
        step=_opt_float(getattr(raw, "step", None)),
        min_length=_opt_int(getattr(raw, "min_length", None)),
        max_length=_opt_int(getattr(raw, "max_length", None)),
        accept=str(getattr(raw, "accept", "") or ""),
        default_value=getattr(raw, "default_value", None),
        options=[str(x) for x in (getattr(raw, "options", None) or []) if str(x).strip() != ""],
    )


def _to_hint(raw: Any) -> Optional[_NormalizedHint]:
    if raw is None:
        return None
    if isinstance(raw, dict):
        return _NormalizedHint(
            field_name=str(raw.get("field_name") or "").strip(),
            regex_patterns=[str(x) for x in (raw.get("regex_patterns") or []) if x],
            enum_values=[str(x) for x in (raw.get("enum_values") or []) if str(x).strip() != ""],
            min_length=_opt_int(raw.get("min_length")),
            max_length=_opt_int(raw.get("max_length")),
            min_value=_opt_float(raw.get("min_value")),
            max_value=_opt_float(raw.get("max_value")),
            step=_opt_float(raw.get("step")),
            format_hint=raw.get("format_hint") or None,
            required=raw.get("required"),
            confidence=float(raw.get("confidence", 0.0) or 0.0),
        )
    return _NormalizedHint(
        field_name=str(getattr(raw, "field_name", "") or "").strip(),
        regex_patterns=[str(x) for x in (getattr(raw, "regex_patterns", None) or []) if x],
        enum_values=[str(x) for x in (getattr(raw, "enum_values", None) or []) if str(x).strip() != ""],
        min_length=_opt_int(getattr(raw, "min_length", None)),
        max_length=_opt_int(getattr(raw, "max_length", None)),
        min_value=_opt_float(getattr(raw, "min_value", None)),
        max_value=_opt_float(getattr(raw, "max_value", None)),
        step=_opt_float(getattr(raw, "step", None)),
        format_hint=getattr(raw, "format_hint", None) or None,
        required=getattr(raw, "required", None),
        confidence=float(getattr(raw, "confidence", 0.0) or 0.0),
    )


def _opt_int(val: Any) -> Optional[int]:
    if val is None or val == "":
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def _opt_float(val: Any) -> Optional[float]:
    if val is None or val == "":
        return None
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


def _make_rng(seed_key: str) -> random.Random:
    digest = hashlib.sha256(seed_key.encode("utf-8", errors="replace")).hexdigest()
    return random.Random(int(digest[:16], 16))


def _clamp_string(text: str, min_len: Optional[int], max_len: Optional[int], pad_char: str = "x") -> str:
    out = text
    if max_len is not None and max_len >= 0:
        out = out[:max_len]
    if min_len is not None and min_len > len(out):
        needed = min_len - len(out)
        out = out + (pad_char * needed)
        if max_len is not None and max_len >= 0:
            out = out[:max_len]
    return out


def _numeric_value(
    rng: random.Random,
    min_val: Optional[float],
    max_val: Optional[float],
    step: Optional[float],
    profile: str,
) -> Union[int, float]:
    lo = 1.0 if min_val is None else float(min_val)
    hi = (lo + 100.0) if max_val is None else float(max_val)
    if hi < lo:
        hi = lo

    if profile == "invalid":
        if min_val is not None:
            raw = min_val - (step if step and step > 0 else 1.0)
        elif max_val is not None:
            raw = max_val + (step if step and step > 0 else 1.0)
        else:
            raw = -999999.0
    elif profile == "boundary":
        raw = hi if rng.random() > 0.5 else lo
    else:
        if step and step > 0:
            steps = max(0, int(math.floor((hi - lo) / step)))
            pick = rng.randint(0, steps) if steps > 0 else 0
            raw = lo + pick * step
        else:
            raw = rng.uniform(lo, hi)

    is_int = (step is None or float(step).is_integer()) and lo.is_integer() and hi.is_integer()
    if is_int:
        return int(round(raw))
    return round(raw, 2)


def _try_generate_from_regex(
    pattern: str,
    rng: random.Random,
    min_len: Optional[int],
    max_len: Optional[int],
) -> Optional[str]:
    p = (pattern or "").strip()
    if not p:
        return None

    m = EXACT_DIGITS_RE.match(p)
    if m:
        n = int(m.group(1))
        return "".join(str(rng.randint(0, 9)) for _ in range(n))

    m = RANGE_DIGITS_RE.match(p)
    if m:
        lo, hi = int(m.group(1)), int(m.group(2))
        target = max(lo, min(hi, min_len or lo))
        if max_len is not None:
            target = min(target, max_len)
        return "".join(str(rng.randint(0, 9)) for _ in range(max(1, target)))

    if PLUS_DIGITS_RE.match(p):
        target = min_len if (min_len and min_len > 0) else 6
        if max_len is not None:
            target = min(target, max_len)
        return "".join(str(rng.randint(0, 9)) for _ in range(max(1, target)))

    m = EXACT_ALPHA_RE.match(p)
    if m:
        n = int(m.group(1))
        alphabet = "abcdefghijklmnopqrstuvwxyz"
        return "".join(rng.choice(alphabet) for _ in range(n))

    m = EXACT_ALNUM_RE.match(p)
    if m:
        n = int(m.group(1))
        alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
        return "".join(rng.choice(alphabet) for _ in range(n))

    m = RANGE_ALNUM_RE.match(p)
    if m:
        lo, hi = int(m.group(1)), int(m.group(2))
        target = max(lo, min(hi, min_len or lo))
        if max_len is not None:
            target = min(target, max_len)
        alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
        return "".join(rng.choice(alphabet) for _ in range(max(1, target)))

    return None


def _generate_by_format(
    fmt: str,
    rng: random.Random,
    profile: str,
    min_len: Optional[int],
    max_len: Optional[int],
) -> str:
    tag = rng.randint(1000, 9999)

    if profile == "invalid":
        invalid_map = {
            "email": "not-an-email",
            "phone": "abc-phone",
            "url": "ht!tp://invalid",
            "nik": "12345",
            "npwp": "123",
            "postal_code": "ABCDE",
            "date": "2027-13-45",
            "datetime": "2027-99-99T99:99",
            "month": "2027-13",
            "time": "25:99",
            "uuid": "not-a-uuid",
            "number": "not-a-number",
            "password": "a",
        }
        return invalid_map.get(fmt, "")

    if fmt == "email":
        base = f"uji{tag}@example.test"
        return _clamp_string(base, min_len, max_len, "a")
    if fmt == "phone":
        digits = f"0812{rng.randint(10000000, 99999999)}"
        return _clamp_string(digits, min_len, max_len, "0")
    if fmt == "url":
        base = f"https://example.test/item/{tag}"
        return _clamp_string(base, min_len, max_len, "a")
    if fmt == "nik":
        return "3329" + "".join(str(rng.randint(0, 9)) for _ in range(12))
    if fmt == "npwp":
        return "".join(str(rng.randint(0, 9)) for _ in range(15))
    if fmt == "postal_code":
        return "52212"
    if fmt == "date":
        return f"2027-01-{rng.randint(10, 28):02d}"
    if fmt == "datetime":
        return f"2027-01-{rng.randint(10, 28):02d}T{rng.randint(8, 17):02d}:30"
    if fmt == "month":
        return "2027-01"
    if fmt == "time":
        return f"{rng.randint(8, 17):02d}:15"
    if fmt == "uuid":
        return f"{rng.getrandbits(32):08x}-{rng.getrandbits(16):04x}-4{rng.getrandbits(12):03x}-8{rng.getrandbits(12):03x}-{rng.getrandbits(48):012x}"
    if fmt == "password":
        base = f"Uji!{tag}Aa"
        return _clamp_string(base, max(min_len or 0, 8), max_len, "1")
    if fmt == "search":
        base = f"bphtb {tag}"
        return _clamp_string(base, min_len, max_len, "a")
    if fmt == "number":
        return str(rng.randint(1, 100))

    base = f"uji_{tag}"
    return _clamp_string(base, min_len, max_len, "x")


def _infer_format_fallback(spec: _NormalizedField, hint: Optional[_NormalizedHint]) -> Optional[str]:
    if hint and hint.format_hint:
        return hint.format_hint
    type_map = {
        "email": "email",
        "tel": "phone",
        "url": "url",
        "number": "number",
        "range": "number",
        "date": "date",
        "datetime-local": "datetime",
        "month": "month",
        "time": "time",
        "search": "search",
        "password": "password",
    }
    if spec.input_type in type_map:
        return type_map[spec.input_type]
    name_l = spec.name.lower()
    if "email" in name_l or "surel" in name_l:
        return "email"
    if any(k in name_l for k in ("phone", "telp", "telepon", "handphone", "whatsapp")):
        return "phone"
    if "nik" in name_l or "ktp" in name_l:
        return "nik"
    if "npwp" in name_l:
        return "npwp"
    if "kode_pos" in name_l or "postal" in name_l or "zip" in name_l:
        return "postal_code"
    if "url" in name_l or "website" in name_l:
        return "url"
    if "tanggal" in name_l or "tgl" in name_l or name_l.endswith("_date"):
        return "date"
    return None


def generate_field_value(
    field_spec: Any,
    hint: Any = None,
    profile: str = "valid",
    seed_key: str = "",
    policy: Optional[FormPolicy] = None,
    override: Any = None,
) -> GeneratedValue:
    """Generate a single deterministic value honoring FormPolicy and priority rules."""
    prof = (profile or "valid").lower().strip()
    if prof not in SUPPORTED_PROFILES:
        raise ValueError(f"Profile tidak didukung: {profile!r}. Pilih dari {sorted(SUPPORTED_PROFILES)}.")

    pol = policy or FormPolicy()
    spec = _to_field(field_spec)
    norm_hint = _to_hint(hint)

    # 1. Explicit caller override always wins.
    if override is not None:
        return GeneratedValue(
            name=spec.name,
            value=override,
            input_type=spec.input_type,
            profile=prof,
            source="override",
            confidence=1.0,
        )

    # 2. Safety & control-field exclusions.
    if pol.skip_disabled and spec.disabled:
        return GeneratedValue(spec.name, None, spec.input_type, prof, "skipped", 1.0, True, "disabled_field")
    if pol.skip_readonly and spec.readonly:
        return GeneratedValue(spec.name, None, spec.input_type, prof, "skipped", 1.0, True, "readonly_field")
    if spec.input_type in {"submit", "button", "reset", "image"}:
        return GeneratedValue(spec.name, None, spec.input_type, prof, "skipped", 1.0, True, "non_data_control")

    if spec.input_type == "file" and not pol.allow_file_values:
        return GeneratedValue(spec.name, None, spec.input_type, prof, "skipped", 1.0, True, "file_upload_disallowed_by_policy")

    if spec.input_type == "hidden":
        if pol.preserve_hidden_tokens and (
            spec.default_value is not None or CSRF_HIDDEN_NAME_RE.search(spec.name or "")
        ):
            return GeneratedValue(
                name=spec.name,
                value=spec.default_value if spec.default_value is not None else "",
                input_type="hidden",
                profile=prof,
                source="preserved",
                confidence=1.0,
                reason="hidden_token_preserved",
            )

    if pol.respect_default_value and spec.default_value not in (None, "") and prof == "valid":
        return GeneratedValue(spec.name, spec.default_value, spec.input_type, prof, "preserved", 1.0, reason="default_value")

    rng = _make_rng(f"{seed_key}:{spec.name}:{prof}")

    use_hint = norm_hint is not None and norm_hint.confidence >= pol.min_hint_confidence
    min_len = spec.min_length
    max_len = spec.max_length
    min_val = spec.min_value
    max_val = spec.max_value
    step_val = spec.step

    if use_hint and norm_hint is not None:
        if norm_hint.min_length is not None:
            min_len = norm_hint.min_length if min_len is None else max(min_len, norm_hint.min_length)
        if norm_hint.max_length is not None:
            max_len = norm_hint.max_length if max_len is None else min(max_len, norm_hint.max_length)
        if norm_hint.min_value is not None:
            min_val = norm_hint.min_value if min_val is None else max(min_val, norm_hint.min_value)
        if norm_hint.max_value is not None:
            max_val = norm_hint.max_value if max_val is None else min(max_val, norm_hint.max_value)
        if norm_hint.step is not None and step_val is None:
            step_val = norm_hint.step

    # 3. DOM <select> / option priority.
    if spec.input_type in {"select", "select-multiple"}:
        if spec.options:
            if prof == "invalid":
                return GeneratedValue(spec.name, "__INVALID_OPTION__", spec.input_type, prof, "type_generator", 0.9)
            chosen = spec.options[0] if prof == "boundary" else rng.choice(spec.options)
            val: Any = [chosen] if spec.input_type == "select-multiple" else chosen
            return GeneratedValue(spec.name, val, spec.input_type, prof, "option", 1.0)
        if use_hint and norm_hint and norm_hint.enum_values:
            chosen = norm_hint.enum_values[0] if prof == "boundary" else rng.choice(norm_hint.enum_values)
            val = [chosen] if spec.input_type == "select-multiple" else chosen
            return GeneratedValue(spec.name, val, spec.input_type, prof, "js_hint", norm_hint.confidence)

    # 4. Checkbox / radio handling.
    if spec.input_type == "checkbox":
        if prof == "invalid" and spec.required:
            return GeneratedValue(spec.name, False, spec.input_type, prof, "type_generator", 0.9)
        return GeneratedValue(spec.name, spec.default_value or "on", spec.input_type, prof, "type_generator", 0.95)

    if spec.input_type == "radio":
        if spec.options:
            chosen = spec.options[0] if prof == "boundary" else rng.choice(spec.options)
            return GeneratedValue(spec.name, chosen, spec.input_type, prof, "option", 1.0)
        return GeneratedValue(spec.name, spec.default_value or "on", spec.input_type, prof, "type_generator", 0.9)

    # 5. Numeric inputs.
    if spec.input_type in {"number", "range"}:
        num = _numeric_value(rng, min_val, max_val, step_val, prof)
        return GeneratedValue(spec.name, num, spec.input_type, prof, "type_generator", 0.95)

    # 6. JS enum hints for non-select fields.
    if use_hint and norm_hint and norm_hint.enum_values and prof != "invalid":
        chosen = norm_hint.enum_values[0] if prof == "boundary" else rng.choice(norm_hint.enum_values)
        return GeneratedValue(spec.name, chosen, spec.input_type, prof, "js_hint", norm_hint.confidence)

    # 7. Regex hint / DOM pattern solver (valid & boundary).
    if prof in {"valid", "boundary"}:
        patterns: List[Tuple[str, str, float]] = []
        if spec.pattern:
            patterns.append((spec.pattern, "dom_pattern", 0.95))
        if use_hint and norm_hint:
            for rx in norm_hint.regex_patterns:
                patterns.append((rx, "js_hint", norm_hint.confidence))
        for rx, src, conf in patterns:
            generated = _try_generate_from_regex(rx, rng, min_len, max_len)
            if generated is not None:
                return GeneratedValue(spec.name, generated, spec.input_type, prof, src, conf)

    # 8. Format / input-type generator.
    fmt = _infer_format_fallback(spec, norm_hint if use_hint else None)
    if fmt:
        val_str = _generate_by_format(fmt, rng, prof, min_len, max_len)
        if prof == "boundary" and max_len is not None and fmt not in {"nik", "npwp", "date", "datetime", "month", "time"}:
            val_str = _clamp_string(val_str, max_len, max_len, "a")
        src = "js_hint" if (use_hint and norm_hint and norm_hint.format_hint == fmt) else "type_generator"
        conf = norm_hint.confidence if (src == "js_hint" and norm_hint) else 0.85
        return GeneratedValue(spec.name, val_str, spec.input_type, prof, src, conf)

    # 9. Generic text / textarea fallback.
    if prof == "invalid":
        if max_len is not None and max_len < 500:
            return GeneratedValue(spec.name, "X" * (max_len + 5), spec.input_type, prof, "fallback", 0.7, reason="exceeds_max_length")
        return GeneratedValue(spec.name, "", spec.input_type, prof, "fallback", 0.6, reason="empty_invalid")

    if prof == "boundary":
        target = max_len if (max_len is not None and max_len > 0) else (min_len or 1)
        target = min(target, 256)
        return GeneratedValue(spec.name, "A" * target, spec.input_type, prof, "fallback", 0.75, reason="boundary_length")

    base = f"uji_{rng.randint(1000, 9999)}" if spec.input_type != "textarea" else f"Catatan uji {rng.randint(1000, 9999)}."
    val_str = _clamp_string(base, min_len, max_len, "x")
    return GeneratedValue(spec.name, val_str, spec.input_type, prof, "fallback", 0.65)


def generate_form_values(
    fields: Iterable[Any],
    hints: Optional[Dict[str, Any]] = None,
    profile: str = "valid",
    seed_key: str = "default",
    policy: Optional[FormPolicy] = None,
    overrides: Optional[Dict[str, Any]] = None,
) -> Dict[str, GeneratedValue]:
    """Generate values for all fields in a form and return audit-ready results."""
    pol = policy or FormPolicy()
    hint_map = hints or {}
    ovr_map = overrides or {}
    results: Dict[str, GeneratedValue] = {}

    for raw in fields:
        spec = _to_field(raw)
        if not spec.name:
            continue
        if not pol.include_optional_fields and not spec.required and spec.input_type != "hidden":
            results[spec.name] = GeneratedValue(
                spec.name, None, spec.input_type, profile, "skipped", 1.0, True, "optional_field_skipped"
            )
            continue
        hint_obj = hint_map.get(spec.name)
        ovr_val = ovr_map.get(spec.name)
        results[spec.name] = generate_field_value(
            spec,
            hint=hint_obj,
            profile=profile,
            seed_key=seed_key,
            policy=pol,
            override=ovr_val,
        )
    return results


def to_payload_dict(generated: Dict[str, GeneratedValue]) -> Dict[str, Any]:
    """Return a clean dict of non-skipped field values ready for requests/Playwright."""
    return {name: item.value for name, item in generated.items() if not item.skipped}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Deterministic form data generator consuming js_validation_extractor.py JSON reports."
    )
    parser.add_argument(
        "report_json",
        help="Path ke file JSON hasil dari js_validation_extractor.py.",
    )
    parser.add_argument(
        "--profile",
        choices=sorted(SUPPORTED_PROFILES),
        default="valid",
        help="Profil nilai uji (valid, boundary, invalid).",
    )
    parser.add_argument(
        "--seed",
        default="PENTEST-2026-004",
        help="Seed deterministik per project/form.",
    )
    parser.add_argument(
        "--min-confidence",
        type=float,
        default=0.55,
        help="Batas minimum confidence untuk memakai hint JS.",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Simpan output JSON ke file (default: stdout).",
    )
    parser.add_argument(
        "--payload-only",
        action="store_true",
        help="Cetak hanya pasangan field:value (tanpa metadata audit).",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    data = json.loads(Path(args.report_json).read_text(encoding="utf-8"))
    fields = data.get("fields") or []
    hints = data.get("hints") or {}

    policy = FormPolicy(min_hint_confidence=args.min_confidence)
    generated = generate_form_values(
        fields=fields,
        hints=hints,
        profile=args.profile,
        seed_key=args.seed,
        policy=policy,
    )

    if args.payload_only:
        out_obj: Any = to_payload_dict(generated)
    else:
        out_obj = {
            "generator_version": GENERATOR_VERSION,
            "profile": args.profile,
            "seed": args.seed,
            "payload": to_payload_dict(generated),
            "audit": {k: v.to_dict() for k, v in generated.items()},
        }

    rendered = json.dumps(out_obj, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8", newline="\n")
        print(f"[PASS] Saved generated form data: {out_path}")
    else:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

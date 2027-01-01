#!/usr/bin/env python3
"""
BrebesKab-CSIRT-Tools
Passive JavaScript & HTML Form Validation Extractor

Purpose
-------
Extract passive validation hints (regex patterns, min/max lengths, numeric
bounds, format hints, enum values, field mappings, and form metadata) from
inline HTML, <script> blocks, and JavaScript sources without executing any
active payload or mutating target state.

Design notes
------------
- Stdlib-only (re, json, hashlib, html.parser, dataclasses).
- ReDoS-safe pattern inspection: rejects nested quantifiers / overly complex
  regexes before compiling or returning them.
- Confidence scoring & source attribution so consumers (such as
  form_testdata_generator.py or Phase 09 scripts) can apply policy rules.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple


EXTRACTOR_VERSION = "1.0.0"

# Guardrails against ReDoS / catastrophic backtracking in extracted regex hints.
MAX_PATTERN_LENGTH = 240
NESTED_QUANTIFIER_RE = re.compile(
    r"(?:\((?:\?:|\!|\=|<=|<!)?[^()]*[+*?{][^()]*\)[+*?{]|(?:[+*?]|\{\d*,?\d*\})[+*?])"
)
BACKREFERENCE_RE = re.compile(r"\\[1-9]\d*")

INPUT_TYPE_FORMAT_MAP: Dict[str, str] = {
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

KEYWORD_FORMAT_RULES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("email", re.compile(r"(?i)(?:e[-_]?mail|email_address|surel)")),
    ("phone", re.compile(r"(?i)(?:phone|mobile|handphone|hp|telp|telepon|wa|whatsapp)")),
    ("url", re.compile(r"(?i)(?:url|website|homepage|link|endpoint|callback)")),
    ("nik", re.compile(r"(?i)(?:^|[_-])nik(?:$|[_-])|no_ktp|ktp")),
    ("npwp", re.compile(r"(?i)(?:^|[_-])npwp(?:$|[_-])")),
    ("postal_code", re.compile(r"(?i)(?:kode_pos|postal|zip_code|zip)")),
    ("date", re.compile(r"(?i)(?:tanggal|tgl|birth_date|dob|_date$)")),
    ("uuid", re.compile(r"(?i)(?:uuid|guid)")),
)

# Passive JS validation patterns (ordered from most specific to broader).
PATTERN_RULES: Tuple[Tuple[str, re.Pattern[str], float], ...] = (
    (
        "attr_rule_field_map",
        re.compile(
            r"""(?isx)
            (?:rules|validators|validationRules|schema|fields)\s*[:=]\s*\{
                (?P<body>[^{}]{1,4000})
            \}
            """
        ),
        0.72,
    ),
    (
        "field_regex_map",
        re.compile(
            r"""(?isx)
            (?:
                ["']?(?P<field>[A-Za-z0-9_.-]{1,80})["']?\s*[:=]\s*
                \{[^{}]{0,600}?(?:pattern|regex|regexp)\s*[:=]\s*
                (?P<regex>/[^/\r\n]{1,240}/[gimsuy]*|["'][^"']{1,240}["'])
            )
            """
        ),
        0.82,
    ),
    (
        "jquery_validate_rule",
        re.compile(
            r"""(?isx)
            ["']?(?P<field>[A-Za-z0-9_.-]{1,80})["']?\s*:\s*\{
                (?P<rules>[^{}]{1,900})
            \}
            """
        ),
        0.75,
    ),
    (
        "set_custom_validity_hint",
        re.compile(
            r"""(?isx)
            (?:getElementById\s*\(\s*["'](?P<id>[^"']+)["']\s*\)|
                querySelector\s*\(\s*["']\[name=["']?(?P<name>[A-Za-z0-9_.-]+)["']?\]\s*["']\s*\))
            [^\n;]{0,240}?
            (?:pattern|maxLength|minLength|checkValidity|setCustomValidity)
            """
        ),
        0.65,
    ),
)

ENUM_ARRAY_RE = re.compile(
    r"""(?isx)
    (?:
        (?:const|let|var)\s+(?P<var>[A-Za-z0-9_]*(?:options|choices|statuses|types|allowed|enums|roles|categories)[A-Za-z0-9_]*)\s*=
        |
        ["']?(?P<field>[A-Za-z0-9_.-]{1,64})["']?\s*[:=]\s*
        (?:enum|allowedValues|options|choices|values)\s*[:=]
    )
    \s*\[(?P<items>[^\]]{1,2000})\]
    """
)

STRING_LITERAL_RE = re.compile(r"""["']([^"'\r\n]{1,120})["']""")

FORMAT_TEST_RE = re.compile(
    r"""(?isx)
    (?P<var>[A-Za-z0-9_.-]{1,64})
    [^\n;]{0,160}?
    (?:\.test\s*\(|new\s+RegExp\s*\(|match\s*\()
    \s*(?P<expr>/[^/\r\n]{1,240}/[gimsuy]*|["'][^"']{1,240}["'])
    """
)

MIN_MAX_LEN_RE = re.compile(
    r"""(?isx)
    (?:minlength|min_length|minLength)\s*[:=]\s*["']?(?P<min>\d{1,5})["']?
    |
    (?:maxlength|max_length|maxLength)\s*[:=]\s*["']?(?P<max>\d{1,5})["']?
    """
)

NUMERIC_BOUNDS_RE = re.compile(
    r"""(?isx)
    (?:
        \bmin\s*[:=]\s*["']?(?P<min>-?\d+(?:\.\d+)?)["']?
        |
        \bmax\s*[:=]\s*["']?(?P<max>-?\d+(?:\.\d+)?)["']?
        |
        \bstep\s*[:=]\s*["']?(?P<step>\d+(?:\.\d+)?)["']?
    )
    """
)

PAYLOAD_KEYS_RE = re.compile(
    r"""(?isx)
    (?:fetch|axios\.(?:post|put|patch|request)|\$\.(?:post|ajax)|XMLHttpRequest)
    [^;]{0,800}?
    \{(?P<obj>[^{}]{1,1500})\}
    """
)

OBJECT_KEY_RE = re.compile(r"""["']?([A-Za-z0-9_.-]{1,64})["']?\s*:""")


@dataclass
class FieldSpec:
    """Normalized HTML/DOM form field specification."""

    name: str
    input_type: str = "text"
    field_id: str = ""
    form_id: str = ""
    form_action: str = ""
    form_method: str = "GET"
    required: bool = False
    disabled: bool = False
    readonly: bool = False
    placeholder: str = ""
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
class ValidationHint:
    """Aggregated passive validation hints for a single field."""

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
    sources: List[str] = field(default_factory=list)
    confidence: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ExtractionReport:
    """Full output of passive HTML/JS validation extraction."""

    extractor_version: str
    source_count: int
    source_hashes: List[str]
    forms: List[Dict[str, Any]]
    fields: List[Dict[str, Any]]
    hints: Dict[str, Dict[str, Any]]
    warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class _FormHTMLParser(HTMLParser):
    """Stdlib HTML parser that extracts forms, inputs, selects, and inline scripts."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: List[Dict[str, Any]] = []
        self.fields: List[FieldSpec] = []
        self.inline_scripts: List[str] = []
        self.script_srcs: List[str] = []

        self._current_form: Optional[Dict[str, Any]] = None
        self._current_select: Optional[FieldSpec] = None
        self._in_script: bool = False
        self._script_buf: List[str] = []
        self._in_textarea: bool = False
        self._textarea_field: Optional[FieldSpec] = None
        self._textarea_buf: List[str] = []

    @staticmethod
    def _attrs_dict(attrs: List[Tuple[str, Optional[str]]]) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for key, val in attrs:
            if key:
                out[key.lower()] = "" if val is None else str(val)
        return out

    @staticmethod
    def _parse_float(raw: str) -> Optional[float]:
        if not raw:
            return None
        try:
            return float(raw.strip())
        except ValueError:
            return None

    @staticmethod
    def _parse_int(raw: str) -> Optional[int]:
        if not raw:
            return None
        try:
            return int(raw.strip())
        except ValueError:
            return None

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag_l = tag.lower()
        data = self._attrs_dict(attrs)

        if tag_l == "script":
            self._in_script = True
            self._script_buf = []
            src = data.get("src", "").strip()
            if src:
                self.script_srcs.append(src)
            return

        if tag_l == "form":
            form_record = {
                "id": data.get("id", ""),
                "name": data.get("name", ""),
                "action": data.get("action", ""),
                "method": (data.get("method") or "GET").upper(),
                "enctype": (data.get("enctype") or "").lower(),
                "fields": [],
            }
            self.forms.append(form_record)
            self._current_form = form_record
            return

        form_id = (self._current_form or {}).get("id", "")
        form_action = (self._current_form or {}).get("action", "")
        form_method = (self._current_form or {}).get("method", "GET")

        if tag_l == "input":
            name = data.get("name") or data.get("id") or ""
            input_type = (data.get("type") or "text").lower().strip()
            spec = FieldSpec(
                name=name,
                input_type=input_type,
                field_id=data.get("id", ""),
                form_id=form_id,
                form_action=form_action,
                form_method=form_method,
                required="required" in data,
                disabled="disabled" in data,
                readonly="readonly" in data,
                placeholder=data.get("placeholder", ""),
                pattern=data.get("pattern") or None,
                min_value=self._parse_float(data.get("min", "")),
                max_value=self._parse_float(data.get("max", "")),
                step=self._parse_float(data.get("step", "")),
                min_length=self._parse_int(data.get("minlength", "")),
                max_length=self._parse_int(data.get("maxlength", "")),
                accept=data.get("accept", ""),
                default_value=data.get("value") if "value" in data else None,
            )
            self._register_field(spec)
            return

        if tag_l == "select":
            name = data.get("name") or data.get("id") or ""
            spec = FieldSpec(
                name=name,
                input_type="select-multiple" if "multiple" in data else "select",
                field_id=data.get("id", ""),
                form_id=form_id,
                form_action=form_action,
                form_method=form_method,
                required="required" in data,
                disabled="disabled" in data,
                readonly="readonly" in data,
            )
            self._register_field(spec)
            self._current_select = spec
            return

        if tag_l == "option" and self._current_select is not None:
            if "disabled" in data:
                return
            val = data.get("value")
            if val is not None and val.strip() != "":
                self._current_select.options.append(val.strip())
                if "selected" in data and self._current_select.default_value is None:
                    self._current_select.default_value = val.strip()
            return

        if tag_l == "textarea":
            name = data.get("name") or data.get("id") or ""
            spec = FieldSpec(
                name=name,
                input_type="textarea",
                field_id=data.get("id", ""),
                form_id=form_id,
                form_action=form_action,
                form_method=form_method,
                required="required" in data,
                disabled="disabled" in data,
                readonly="readonly" in data,
                placeholder=data.get("placeholder", ""),
                min_length=self._parse_int(data.get("minlength", "")),
                max_length=self._parse_int(data.get("maxlength", "")),
            )
            self._register_field(spec)
            self._in_textarea = True
            self._textarea_field = spec
            self._textarea_buf = []

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._script_buf.append(data)
        if self._in_textarea:
            self._textarea_buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l == "script" and self._in_script:
            content = "".join(self._script_buf).strip()
            if content:
                self.inline_scripts.append(content)
            self._in_script = False
            self._script_buf = []
        elif tag_l == "select":
            self._current_select = None
        elif tag_l == "textarea" and self._in_textarea:
            if self._textarea_field is not None:
                text = "".join(self._textarea_buf).strip()
                if text and self._textarea_field.default_value is None:
                    self._textarea_field.default_value = text
            self._in_textarea = False
            self._textarea_field = None
            self._textarea_buf = []
        elif tag_l == "form":
            self._current_form = None

    def _register_field(self, spec: FieldSpec) -> None:
        self.fields.append(spec)
        if self._current_form is not None:
            self._current_form["fields"].append(spec.name)


def is_safe_regex_pattern(pattern: str) -> bool:
    """Reject empty, oversized, or ReDoS-prone regex patterns."""
    cleaned = (pattern or "").strip()
    if not cleaned or len(cleaned) > MAX_PATTERN_LENGTH:
        return False
    if NESTED_QUANTIFIER_RE.search(cleaned) or BACKREFERENCE_RE.search(cleaned):
        return False
    try:
        re.compile(cleaned)
        return True
    except re.error:
        return False


def _normalize_regex_token(raw: str) -> Optional[str]:
    token = (raw or "").strip()
    if not token:
        return None
    if token.startswith("/") and token.rfind("/") > 0:
        last_slash = token.rfind("/")
        body = token[1:last_slash]
        return body if is_safe_regex_pattern(body) else None
    if len(token) >= 2 and token[0] == token[-1] and token[0] in {"'", '"'}:
        body = token[1:-1]
        return body if is_safe_regex_pattern(body) else None
    return token if is_safe_regex_pattern(token) else None


def _infer_format_from_name(name: str, input_type: str = "text") -> Optional[str]:
    type_key = (input_type or "").lower().strip()
    if type_key in INPUT_TYPE_FORMAT_MAP:
        return INPUT_TYPE_FORMAT_MAP[type_key]
    for fmt, rx in KEYWORD_FORMAT_RULES:
        if rx.search(name or ""):
            return fmt
    return None


def _infer_format_from_regex(pattern: str) -> Optional[str]:
    p = (pattern or "").lower()
    if "@" in p or "email" in p:
        return "email"
    if "https?" in p or "://" in p:
        return "url"
    if "d{16}" in p or "nik" in p:
        return "nik"
    if "d{15}" in p or "npwp" in p:
        return "npwp"
    if "d{4}-d{2}-d{2}" in p:
        return "date"
    if "d{5}" in p and ("zip" in p or "pos" in p):
        return "postal_code"
    if p in {"^[0-9]+$", r"^\d+$", r"\d+"}:
        return "number"
    return None


def _extract_enums_from_array_text(raw_items: str) -> List[str]:
    values: List[str] = []
    seen = set()
    for match in STRING_LITERAL_RE.finditer(raw_items):
        val = match.group(1).strip()
        if not val or len(val) > 80:
            continue
        if val not in seen:
            seen.add(val)
            values.append(val)
        if len(values) >= 25:
            break
    return values


def _merge_hint(
    hints: Dict[str, ValidationHint],
    field_name: str,
    *,
    regex_pattern: Optional[str] = None,
    enum_values: Optional[Sequence[str]] = None,
    min_length: Optional[int] = None,
    max_length: Optional[int] = None,
    min_value: Optional[float] = None,
    max_value: Optional[float] = None,
    step: Optional[float] = None,
    format_hint: Optional[str] = None,
    required: Optional[bool] = None,
    source: str,
    confidence: float,
) -> None:
    key = (field_name or "").strip()
    if not key:
        return

    hint = hints.get(key)
    if hint is None:
        hint = ValidationHint(field_name=key)
        hints[key] = hint

    if regex_pattern and is_safe_regex_pattern(regex_pattern):
        if regex_pattern not in hint.regex_patterns:
            hint.regex_patterns.append(regex_pattern)

    if enum_values:
        existing = set(hint.enum_values)
        for val in enum_values:
            if val not in existing:
                existing.add(val)
                hint.enum_values.append(val)

    if min_length is not None:
        hint.min_length = min_length if hint.min_length is None else max(hint.min_length, min_length)
    if max_length is not None:
        hint.max_length = max_length if hint.max_length is None else min(hint.max_length, max_length)
    if min_value is not None:
        hint.min_value = min_value if hint.min_value is None else max(hint.min_value, min_value)
    if max_value is not None:
        hint.max_value = max_value if hint.max_value is None else min(hint.max_value, max_value)
    if step is not None and hint.step is None:
        hint.step = step
    if format_hint and not hint.format_hint:
        hint.format_hint = format_hint
    if required is not None and hint.required is None:
        hint.required = required

    if source not in hint.sources:
        hint.sources.append(source)

    clamped = max(0.0, min(1.0, confidence))
    if hint.confidence == 0.0:
        hint.confidence = clamped
    else:
        hint.confidence = round(min(1.0, max(hint.confidence, clamped) + 0.05 * clamped), 3)


def extract_validation_from_sources(
    sources: Iterable[str],
    warnings: Optional[List[str]] = None,
) -> ExtractionReport:
    """Extract form specs and passive JS validation hints from HTML/JS strings."""
    warn_list = warnings if warnings is not None else []
    parser = _FormHTMLParser()
    hints: Dict[str, ValidationHint] = {}
    source_hashes: List[str] = []
    source_count = 0

    for raw_source in sources:
        if not isinstance(raw_source, str) or not raw_source.strip():
            continue
        source_count += 1
        source_hashes.append(hashlib.sha256(raw_source.encode("utf-8", errors="replace")).hexdigest())

        try:
            parser.feed(raw_source)
        except Exception as exc:
            warn_list.append(f"html_parse_warning:{type(exc).__name__}:{exc}")

        js_chunks: List[str] = [raw_source]
        js_chunks.extend(parser.inline_scripts)

        for chunk in js_chunks:
            _extract_js_rules_into_hints(chunk, hints, warn_list)

    for spec in parser.fields:
        if not spec.name:
            continue
        fmt = spec.pattern and _infer_format_from_regex(spec.pattern)
        fmt = fmt or _infer_format_from_name(spec.name, spec.input_type)
        _merge_hint(
            hints,
            spec.name,
            regex_pattern=spec.pattern,
            enum_values=spec.options if spec.options else None,
            min_length=spec.min_length,
            max_length=spec.max_length,
            min_value=spec.min_value,
            max_value=spec.max_value,
            step=spec.step,
            format_hint=fmt,
            required=spec.required if spec.required else None,
            source="dom_attribute",
            confidence=0.90 if spec.options or spec.pattern else 0.65,
        )

    return ExtractionReport(
        extractor_version=EXTRACTOR_VERSION,
        source_count=source_count,
        source_hashes=source_hashes,
        forms=parser.forms,
        fields=[asdict(f) for f in parser.fields],
        hints={k: v.to_dict() for k, v in sorted(hints.items())},
        warnings=warn_list,
    )


def _extract_js_rules_into_hints(
    js_text: str,
    hints: Dict[str, ValidationHint],
    warnings: List[str],
) -> None:
    for rule_name, regex, base_conf in PATTERN_RULES:
        for m in regex.finditer(js_text):
            groups = m.groupdict()
            field_name = (groups.get("field") or groups.get("id") or groups.get("name") or "").strip()
            if not field_name:
                continue

            raw_regex = groups.get("regex") or ""
            norm_regex = _normalize_regex_token(raw_regex) if raw_regex else None
            if raw_regex and norm_regex is None:
                warnings.append(f"skipped_unsafe_regex:{field_name}")

            rules_blob = groups.get("rules") or groups.get("body") or ""
            min_len, max_len = _extract_lengths(rules_blob)
            min_val, max_val, step_val = _extract_numeric_bounds(rules_blob)
            fmt = _infer_format_from_regex(norm_regex or "") or _infer_format_from_name(field_name)

            required: Optional[bool] = None
            if re.search(r"(?i)\brequired\s*[:=]\s*(?:true|1)", rules_blob):
                required = True

            _merge_hint(
                hints,
                field_name,
                regex_pattern=norm_regex,
                min_length=min_len,
                max_length=max_len,
                min_value=min_val,
                max_value=max_val,
                step=step_val,
                format_hint=fmt,
                required=required,
                source=f"js:{rule_name}",
                confidence=base_conf,
            )

    for m in ENUM_ARRAY_RE.finditer(js_text):
        field_name = (m.group("field") or m.group("var") or "").strip()
        if not field_name:
            continue
        enums = _extract_enums_from_array_text(m.group("items") or "")
        if enums:
            _merge_hint(
                hints,
                field_name,
                enum_values=enums,
                source="js:enum_array",
                confidence=0.70,
            )

    for m in FORMAT_TEST_RE.finditer(js_text):
        field_name = (m.group("var") or "").strip()
        norm_regex = _normalize_regex_token(m.group("expr") or "")
        if field_name and norm_regex:
            fmt = _infer_format_from_regex(norm_regex) or _infer_format_from_name(field_name)
            _merge_hint(
                hints,
                field_name,
                regex_pattern=norm_regex,
                format_hint=fmt,
                source="js:regex_test",
                confidence=0.60,
            )

    for m in PAYLOAD_KEYS_RE.finditer(js_text):
        obj_text = m.group("obj") or ""
        for km in OBJECT_KEY_RE.finditer(obj_text):
            key = km.group(1).strip()
            fmt = _infer_format_from_name(key)
            if fmt:
                _merge_hint(
                    hints,
                    key,
                    format_hint=fmt,
                    source="js:payload_key",
                    confidence=0.45,
                )


def _extract_lengths(blob: str) -> Tuple[Optional[int], Optional[int]]:
    min_len: Optional[int] = None
    max_len: Optional[int] = None
    for m in MIN_MAX_LEN_RE.finditer(blob):
        if m.group("min"):
            val = int(m.group("min"))
            min_len = val if min_len is None else max(min_len, val)
        if m.group("max"):
            val = int(m.group("max"))
            max_len = val if max_len is None else min(max_len, val)
    return min_len, max_len


def _extract_numeric_bounds(blob: str) -> Tuple[Optional[float], Optional[float], Optional[float]]:
    min_val: Optional[float] = None
    max_val: Optional[float] = None
    step_val: Optional[float] = None
    for m in NUMERIC_BOUNDS_RE.finditer(blob):
        if m.group("min"):
            val = float(m.group("min"))
            min_val = val if min_val is None else max(min_val, val)
        if m.group("max"):
            val = float(m.group("max"))
            max_val = val if max_val is None else min(max_val, val)
        if m.group("step") and step_val is None:
            step_val = float(m.group("step"))
    return min_val, max_val, step_val


def extract_from_files(paths: Iterable[Path]) -> ExtractionReport:
    sources: List[str] = []
    warnings: List[str] = []
    for p in paths:
        path = Path(p)
        if not path.exists() or not path.is_file():
            warnings.append(f"missing_file:{path}")
            continue
        sources.append(path.read_text(encoding="utf-8", errors="replace"))
    return extract_validation_from_sources(sources, warnings=warnings)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Passive HTML/JS form validation extractor for BrebesKab-CSIRT-Tools."
    )
    parser.add_argument(
        "files",
        nargs="+",
        help="Path ke file HTML/JS yang akan diekstrak secara pasif.",
    )
    parser.add_argument(
        "--output",
        type=str,
        default=None,
        help="Simpan laporan JSON ke path tertentu (default: stdout).",
    )
    parser.add_argument(
        "--min-confidence",
        type=float,
        default=0.0,
        help="Filter hint berdasarkan confidence minimum (0.0 - 1.0).",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    report = extract_from_files(Path(p) for p in args.files)
    payload = report.to_dict()

    if args.min_confidence > 0.0:
        payload["hints"] = {
            k: v
            for k, v in payload["hints"].items()
            if float(v.get("confidence", 0.0)) >= args.min_confidence
        }

    rendered = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8", newline="\n")
        print(f"[PASS] Saved extraction report: {out_path}")
    else:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

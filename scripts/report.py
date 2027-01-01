#!/usr/bin/env python3
"""
BrebesKab-CSIRT-Tools — Deterministic Penetration Test Report Generator

Generates:
    <project_root>/23-final-sign-off/penetration-test-report.docx
    <project_root>/23-final-sign-off/gemini-analysis.json (optional, when --gemini-analyze is set)

Template:
    <repo_root>/reports/templates/template.docx

Template tags:
    {{BODYREPORT}}       → isi laporan utama
    {{LAMPIRANREPORT}}   → isi seluruh lampiran

Primary inputs:
    .runtime/active-project.yaml
    <project_root>/23-final-sign-off/evidence.json
    <project_root>/23-final-sign-off/evidence.yaml   (fallback)
    <project_root>/23-final-sign-off/report-prompt.md
    <project_root>/23-final-sign-off/chatgpt-recommendation.yaml (optional)

Design principles:
- Evidence is the source of truth.
- This script never changes finding/checklist status in evidence.
- ChatGPT recommendations and Gemini advisory analysis are optional review material.
- Recommendations are validated before inclusion.
- Missing recommendation file or Gemini API failure does not prevent report generation.
- Dates/statuses are not invented from the report generation timestamp.
- The report is deterministic and suitable for repeatable generation.

Requirements:
    Python 3.10+
    PyYAML
    python-docx
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError:
    print("[ERROR] PyYAML is required. Install with: pip install pyyaml")
    raise SystemExit(2)

try:
    from docx import Document
    from docx.enum.style import WD_STYLE_TYPE
    from docx.enum.table import WD_CELL_VERTICAL_ALIGNMENT, WD_TABLE_ALIGNMENT
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Inches, Pt, RGBColor
except ImportError:
    print("[ERROR] python-docx is required. Install with: pip install pyyaml python-docx")
    raise SystemExit(2)


SCRIPT_VERSION = "1.5.0"

ACTIVE_PROJECT_RELATIVE = Path(".runtime") / "active-project.yaml"
FINAL_DIRNAME = "23-final-sign-off"

EVIDENCE_JSON = "evidence.json"
EVIDENCE_YAML = "evidence.yaml"
REPORT_PROMPT = "report-prompt.md"
RECOMMENDATION_FILE = "chatgpt-recommendation.yaml"
GEMINI_ANALYSIS_FILE = "gemini-analysis.json"
OUTPUT_DOCX = "penetration-test-report.docx"
TEMPLATE_RELATIVE = Path("reports") / "templates" / "template.docx"
BODYREPORT_TAG = "{{BODYREPORT}}"
LAMPIRANREPORT_TAG = "{{LAMPIRANREPORT}}"

RECOMMENDATION_SCHEMA = "brebeskab-csirt-chatgpt-recommendation/v1"

VALID_PRIORITIES = {"Critical", "High", "Medium", "Low", "Informational"}
VALID_RECOMMENDATION_TYPES = {"finding", "hardening", "review", "observation", "process"}
VALID_RECOMMENDATION_STATUSES = {
    "recommended",
    "requires_validation",
    "informational",
    "accepted",
    "completed",
}

TABLE_FONT_SIZE = 8
BODY_FONT_SIZE = 9.5
SMALL_FONT_SIZE = 8
TITLE_FONT_SIZE = 25
H1_FONT_SIZE = 17
H2_FONT_SIZE = 13
H3_FONT_SIZE = 11

MARGIN_TOP = 0.72
MARGIN_BOTTOM = 0.65
MARGIN_LEFT = 0.72
MARGIN_RIGHT = 0.72


# ---------------------------------------------------------------------------
# Gemini advisor integration
# ---------------------------------------------------------------------------

def _load_gemini_advisor() -> Any:
    scripts_dir = Path(__file__).resolve().parent
    if str(scripts_dir) not in sys.path:
        sys.path.insert(0, str(scripts_dir))
    try:
        import gemini_advisor  # type: ignore[import-not-found]
        return gemini_advisor
    except ImportError:
        return None


def _default_gemini_model(advisor: Any) -> str:
    if advisor is not None:
        val = getattr(advisor, "DEFAULT_MODEL", None)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return "gemini-2.5-flash"


# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------

def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def safe_text(value: Any, default: str = "—") -> str:
    if value is None:
        return default
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    text = str(value).strip()
    return text if text else default


def clean_multiline(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, list):
        return "\n".join(safe_text(x, "") for x in value if safe_text(x, ""))
    if isinstance(value, dict):
        return json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True)
    return str(value).strip()


def truncate_with_marker(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[:limit].rstrip() + " … [truncated]"


def first_nonempty(*values: Any, default: str = "—") -> str:
    for value in values:
        if value is None:
            continue
        text = safe_text(value, "")
        if text:
            return text
    return default


def normalize_relpath(value: Any) -> str:
    if value is None:
        return ""
    return str(value).replace("\\", "/").lstrip("./")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def load_yaml(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8-sig") as fh:
        data = yaml.safe_load(fh)
    return data if isinstance(data, dict) else {}


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8-sig") as fh:
        return json.load(fh)


def deep_get(data: Any, *paths: str, default: Any = None) -> Any:
    for path in paths:
        current = data
        ok = True
        for part in path.split("."):
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                ok = False
                break
        if ok and current not in (None, "", [], {}):
            return current
    return default


def listify(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def ensure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)


# ---------------------------------------------------------------------------
# Active project
# ---------------------------------------------------------------------------

def find_repo_root(start: Path) -> Path:
    start = start.resolve()
    for candidate in [start] + list(start.parents):
        if (candidate / ACTIVE_PROJECT_RELATIVE).is_file():
            return candidate
    return start


def load_active_project(repo_root: Path) -> dict[str, Any]:
    path = repo_root / ACTIVE_PROJECT_RELATIVE
    if not path.is_file():
        raise FileNotFoundError(f"Active project file not found: {path}")

    data = load_yaml(path)
    if not data:
        raise ValueError(f"Active project file is empty: {path}")

    project = data.get("project")
    nested = project if isinstance(project, dict) else {}

    project_id = first_nonempty(
        data.get("project_id"),
        data.get("id"),
        nested.get("project_id"),
        nested.get("id"),
        default="",
    )

    project_path = first_nonempty(
        data.get("project_path"),
        data.get("path"),
        data.get("root"),
        data.get("project_root"),
        nested.get("project_path"),
        nested.get("path"),
        nested.get("root"),
        nested.get("project_root"),
        default="",
    )

    return {
        "path": path,
        "raw": data,
        "project_id": project_id,
        "project_path": project_path,
    }


def resolve_project_root(
    repo_root: Path,
    active: dict[str, Any],
    explicit_project_root: str | None = None,
) -> Path:
    if explicit_project_root:
        candidate = Path(explicit_project_root).expanduser()
        if not candidate.is_absolute():
            candidate = repo_root / candidate
        return candidate.resolve()

    project_path = active.get("project_path", "")
    if project_path:
        candidate = Path(project_path).expanduser()
        if not candidate.is_absolute():
            candidate = repo_root / candidate
        return candidate.resolve()

    project_id = active.get("project_id", "")
    if project_id:
        return (repo_root / "projects" / project_id).resolve()

    raise ValueError("active-project.yaml must contain project_id or project_path.")


# ---------------------------------------------------------------------------
# Evidence loading / normalization
# ---------------------------------------------------------------------------

def load_evidence(project_root: Path) -> tuple[dict[str, Any], Path]:
    final_dir = project_root / FINAL_DIRNAME
    json_path = final_dir / EVIDENCE_JSON
    yaml_path = final_dir / EVIDENCE_YAML

    if json_path.is_file():
        data = load_json(json_path)
        if not isinstance(data, dict):
            raise ValueError(f"Evidence JSON is not an object: {json_path}")
        return data, json_path

    if yaml_path.is_file():
        data = load_yaml(yaml_path)
        if not isinstance(data, dict):
            raise ValueError(f"Evidence YAML is not an object: {yaml_path}")
        return data, yaml_path

    raise FileNotFoundError(f"Neither {json_path} nor {yaml_path} exists.")


def _bool_any(values: Any) -> bool:
    return any(
        value is True or str(value).strip().lower() == "true"
        for value in listify(values)
    )


def _first_status(values: Any) -> str:
    vals = [str(x).strip() for x in listify(values) if str(x).strip()]
    if not vals:
        return "—"
    preferred = (
        "completed", "complete", "passed", "pass", "closed",
        "partial", "incomplete", "in-progress", "in_progress",
        "failed", "review", "requires_review",
    )
    lowered = {x.lower(): x for x in vals}
    for wanted in preferred:
        if wanted in lowered:
            return lowered[wanted]
    return vals[0]


def _first_assessment_result(values: Any) -> Any:
    vals = [x for x in listify(values) if x not in (None, "", [])]
    if not vals:
        return ""
    for value in vals:
        if isinstance(value, dict):
            return value
    return vals[0]


_CHECKLIST_DEF_CACHE: dict[str, dict[str, dict[str, str]]] = {}


def load_checklist_definition_map(
    project_root: Path | None, evidence: dict[str, Any] | None = None
) -> dict[str, dict[str, str]]:
    cache_key = str(project_root.resolve()) if project_root is not None else "__no_root__"
    if project_root is not None and cache_key in _CHECKLIST_DEF_CACHE:
        return _CHECKLIST_DEF_CACHE[cache_key]

    data_sources: list[tuple[str, dict[str, Any]]] = []
    excluded_parts = {
        ".git", ".runtime", "evidence", "scans", "20-evidence-validation",
        "21-finding-review", "22-retest", "23-final-sign-off",
        "report", "findings", "retest", "scoring", "timeline",
    }

    if project_root is not None:
        candidates = [project_root / "checklist.yaml"]
        prep_dir = project_root / "01-preparation"
        if prep_dir.is_dir():
            for candidate in sorted(prep_dir.rglob("*checklist*.yaml")) + sorted(prep_dir.rglob("*checklist*.yml")):
                if candidate not in candidates:
                    candidates.append(candidate)
        if project_root.is_dir():
            for pattern in ("*.yaml", "*.yml"):
                for candidate in sorted(project_root.glob(pattern)):
                    if candidate not in candidates:
                        candidates.append(candidate)
                for candidate in sorted(project_root.rglob(pattern)):
                    try:
                        rel_parts = {p.lower() for p in candidate.relative_to(project_root).parts[:-1]}
                    except ValueError:
                        continue
                    if rel_parts & excluded_parts:
                        continue
                    if "checklist" not in candidate.name.lower() and candidate.parent != project_root:
                        continue
                    if candidate not in candidates:
                        candidates.append(candidate)

        for candidate in candidates:
            if not candidate.is_file():
                continue
            try:
                parsed = load_yaml(candidate)
            except Exception:
                continue
            if isinstance(parsed, dict):
                data_sources.append((str(candidate), parsed))

    if isinstance(evidence, dict):
        project_metadata = evidence.get("project_metadata")
        if isinstance(project_metadata, dict):
            embedded = project_metadata.get("checklist.yaml") or project_metadata.get("checklist")
            if isinstance(embedded, dict):
                data_sources.append(("evidence.project_metadata.checklist.yaml", embedded))

    result: dict[str, dict[str, str]] = {}
    if not data_sources:
        return result

    id_pattern = re.compile(r"^\d{1,2}-\d{3}$")
    title_keys = ("name", "title", "checklist_name", "label", "display_name")
    aspect_keys = (
        "objective", "purpose", "description", "test_objective",
        "testing_objective", "what_to_test", "test_scope", "scope",
        "verification", "verification_steps", "test_steps", "checks",
        "test", "assessment", "summary", "details",
    )

    def scalar_text(value: Any) -> str:
        if value is None or isinstance(value, (dict, list)):
            return ""
        return str(value).strip()

    def text_value(value: Any) -> str:
        if value is None:
            return ""
        if isinstance(value, str):
            return value.strip()
        if isinstance(value, (int, float, bool)):
            return str(value)
        if isinstance(value, list):
            parts = [text_value(x) for x in value]
            return "; ".join(x for x in parts if x)
        if isinstance(value, dict):
            parts = []
            for key in aspect_keys:
                if key in value:
                    item = text_value(value[key])
                    if item and item not in parts:
                        parts.append(item)
            return "; ".join(parts)
        return str(value).strip()

    def walk(value: Any, parent_key: str = "") -> None:
        if isinstance(value, dict):
            key_id = parent_key if id_pattern.fullmatch(str(parent_key)) else ""
            field_id = first_nonempty(
                value.get("id"), value.get("checklist_id"),
                value.get("checklistId"), value.get("check_id"),
                default="",
            )
            cid = str(field_id) if id_pattern.fullmatch(str(field_id)) else key_id

            title = ""
            for key in title_keys:
                candidate = scalar_text(value.get(key))
                if candidate:
                    title = candidate
                    break

            aspect_parts = []
            for key in aspect_keys:
                if key in value:
                    candidate = text_value(value.get(key))
                    if candidate and candidate not in aspect_parts:
                        aspect_parts.append(candidate)
            aspect = "; ".join(aspect_parts)

            if cid:
                current = result.setdefault(cid, {})
                if title and (not current.get("title") or current["title"] == cid):
                    current["title"] = title
                if aspect and not current.get("aspect"):
                    current["aspect"] = aspect

            for key, child in value.items():
                walk(child, str(key))
        elif isinstance(value, list):
            for child in value:
                walk(child, parent_key)

    for _source_name, source_data in data_sources:
        walk(source_data)

    if project_root is not None:
        _CHECKLIST_DEF_CACHE[cache_key] = result
    return result


def _normalize_checklist_record(
    record: dict[str, Any],
    title_map: dict[str, str],
    definition_map: dict[str, dict[str, str]] | None = None,
) -> dict[str, Any]:
    cid = first_nonempty(record.get("checklist_id"), record.get("id"), default="")
    statuses = listify(record.get("statuses"))
    assessment_results = listify(record.get("assessment_results"))
    findings = listify(record.get("findings"))
    reviews = listify(record.get("requires_review"))
    metrics = record.get("metrics")
    if not isinstance(metrics, dict):
        metrics = {}

    result = _first_assessment_result(assessment_results)
    if isinstance(result, dict):
        observation = json.dumps(result, ensure_ascii=False, sort_keys=True)
    else:
        observation = safe_text(result, "")

    definition_map = definition_map or {}
    definition = definition_map.get(cid, {})
    record_title = first_nonempty(record.get("title"), record.get("name"), record.get("checklist"), default="")
    is_generic_title = bool(re.fullmatch(r"(Daftar Periksa|Checklist)\s+\d{1,2}-\d{3}", record_title, re.I))
    title = first_nonempty(
        definition.get("title") if is_generic_title or not record_title else record_title,
        title_map.get(cid),
        definition.get("title"),
        record_title,
        default=f"Daftar Periksa {cid}",
    )
    aspect = first_nonempty(
        record.get("aspect"), record.get("objective"), record.get("purpose"),
        record.get("test_objective"), record.get("testing_objective"),
        record.get("what_to_test"), record.get("test_scope"), record.get("description"),
        record.get("verification"), record.get("test_steps"), record.get("checks"),
        definition.get("aspect"),
        default="",
    )

    normalized = dict(record)
    normalized.update({
        "id": cid,
        "checklist_id": cid,
        "title": title,
        "scope_description": aspect,
        "name": first_nonempty(record.get("name"), title_map.get(cid), default=f"Checklist {cid}"),
        "status": _first_status(statuses),
        "assessment_result": result,
        "observation": observation,
        "finding": _bool_any(findings),
        "requires_review": _bool_any(reviews),
        "metrics": metrics,
    })
    return normalized


def extract_checklists(
    evidence: dict[str, Any],
    project_root: Path | None = None,
) -> list[dict[str, Any]]:
    definition_map = load_checklist_definition_map(project_root, evidence=evidence)
    title_map = {
        cid: details["title"]
        for cid, details in definition_map.items()
        if details.get("title")
    }

    aggregate = evidence.get("aggregate")
    if isinstance(aggregate, dict):
        candidate = aggregate.get("checklists")
        if isinstance(candidate, dict):
            records = []
            for key, value in candidate.items():
                if isinstance(value, dict):
                    item = dict(value)
                    item.setdefault("checklist_id", key)
                    records.append(_normalize_checklist_record(item, title_map, definition_map))
            if records:
                return records
        elif isinstance(candidate, list):
            return [_normalize_checklist_record(x, title_map, definition_map) for x in candidate if isinstance(x, dict)]

    candidates = [
        evidence.get("checklists"),
        evidence.get("checklist"),
        deep_get(evidence, "assessment.checklists"),
        deep_get(evidence, "results.checklists"),
        deep_get(evidence, "data.checklists"),
    ]
    for candidate in candidates:
        if isinstance(candidate, list):
            return [_normalize_checklist_record(x, title_map, definition_map) for x in candidate if isinstance(x, dict)]
        if isinstance(candidate, dict):
            result = []
            for key, value in candidate.items():
                if isinstance(value, dict):
                    item = dict(value)
                    item.setdefault("checklist_id", key)
                    result.append(_normalize_checklist_record(item, title_map, definition_map))
            if result:
                return result
    return []


def extract_source_files(evidence: dict[str, Any]) -> list[dict[str, Any]]:
    for path in ("source_files", "sources", "evidence_index", "files", "source_inventory"):
        candidate = evidence.get(path)
        if isinstance(candidate, list):
            return [x for x in candidate if isinstance(x, dict)]
        if isinstance(candidate, dict):
            result: list[dict[str, Any]] = []
            for key, value in candidate.items():
                if isinstance(value, dict):
                    item = dict(value)
                    item.setdefault("path", key)
                    result.append(item)
                else:
                    result.append({"path": key, "value": value})
            if result:
                return result
    return []


def extract_findings(evidence: dict[str, Any]) -> list[dict[str, Any]]:
    aggregate = evidence.get("aggregate")
    candidates = []
    if isinstance(aggregate, dict):
        candidates.append(aggregate.get("findings"))
    candidates.extend([
        evidence.get("findings"),
        evidence.get("confirmed_findings"),
        evidence.get("security_findings"),
    ])
    for candidate in candidates:
        if isinstance(candidate, list):
            return [x for x in candidate if isinstance(x, dict)]
        if isinstance(candidate, dict):
            result = []
            for key, value in candidate.items():
                if isinstance(value, dict):
                    item = dict(value)
                    item.setdefault("id", key)
                    result.append(item)
                elif value:
                    result.append({"id": key, "detail": value})
            if result:
                return result
    return []


def extract_project_metadata(
    evidence: dict[str, Any],
    active: dict[str, Any],
    project_root: Path | None = None,
) -> dict[str, Any]:
    project = evidence.get("project") if isinstance(evidence.get("project"), dict) else {}
    metadata = evidence.get("project_metadata") if isinstance(evidence.get("project_metadata"), dict) else {}
    assessment = metadata.get("assessment.yaml") if isinstance(metadata.get("assessment.yaml"), dict) else {}
    target_file = metadata.get("target.yaml") if isinstance(metadata.get("target.yaml"), dict) else {}
    target = target_file.get("target") if isinstance(target_file.get("target"), dict) else {}

    scope_data = (
        metadata.get("scope.yaml")
        or metadata.get("scope")
        or deep_get(evidence, "scope", "assessment.scope", "project.scope")
    )
    roe_data = (
        metadata.get("rules-of-engagement.yaml")
        or metadata.get("roe.yaml")
        or metadata.get("rules_of_engagement")
        or deep_get(evidence, "rules_of_engagement", "roe", "assessment.roe")
    )

    if project_root is not None:
        if not scope_data:
            for candidate in (
                project_root / "scope.yaml",
                project_root / "01-preparation" / "scope" / "scope.yaml",
                project_root / "scope" / "scope.yaml",
            ):
                if candidate.is_file():
                    try:
                        scope_data = load_yaml(candidate)
                        break
                    except Exception:
                        continue
        if not roe_data:
            roe_candidates = [
                project_root / "rules-of-engagement.yaml",
                project_root / "roe.yaml",
                project_root / "01-preparation" / "rules-of-engagement.yaml",
                project_root / "01-preparation" / "roe.yaml",
            ]
            prep_dir = project_root / "01-preparation"
            if prep_dir.is_dir():
                roe_candidates.extend(sorted(prep_dir.rglob("*rules*engagement*.yaml")))
                roe_candidates.extend(sorted(prep_dir.rglob("*roe*.yaml")))
            seen: set[Path] = set()
            for candidate in roe_candidates:
                if candidate in seen:
                    continue
                seen.add(candidate)
                if candidate.is_file():
                    try:
                        roe_data = load_yaml(candidate)
                        break
                    except Exception:
                        continue

    return {
        "project_id": first_nonempty(assessment.get("project_id"), project.get("project_id"), active.get("project_id"), default="—"),
        "application": first_nonempty(assessment.get("application"), target.get("application"), default="—"),
        "target": first_nonempty(assessment.get("target"), target.get("target_url"), target.get("target"), default="—"),
        "tester": first_nonempty(assessment.get("tester"), default="—"),
        "reviewer": first_nonempty(assessment.get("reviewer"), default="—"),
        "environment": first_nonempty(assessment.get("environment"), target.get("environment"), default="—"),
        "assessment_type": first_nonempty(assessment.get("assessment_type"), target.get("assessment_type"), default="—"),
        "assessment_status": first_nonempty(assessment.get("status"), default="—"),
        "created_at": assessment.get("created_at"),
        "started_at": assessment.get("started_at"),
        "completed_at": assessment.get("completed_at"),
        "generated_at": first_nonempty(evidence.get("generated_at"), default="—"),
        "scope": scope_data,
        "roe": roe_data,
    }


def extract_metrics(
    evidence: dict[str, Any],
    checklists: list[dict[str, Any]],
    source_files: list[dict[str, Any]],
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    aggregate = evidence.get("aggregate") if isinstance(evidence.get("aggregate"), dict) else {}
    counts = aggregate.get("high_level_counts") if isinstance(aggregate.get("high_level_counts"), dict) else {}

    statuses = [checklist_status(x).strip().lower() for x in checklists]
    completed_statuses = {"completed", "complete", "passed", "pass", "closed"}
    incomplete_statuses = {"incomplete", "partial", "in-progress", "in_progress"}

    computed: dict[str, Any] = {
        "source_files": len(source_files),
        "checklists": len(checklists),
        "executed": sum(s in completed_statuses or s == "partial" for s in statuses),
        "partial": statuses.count("partial"),
        "completed": sum(s in completed_statuses for s in statuses),
        "incomplete": sum(s in incomplete_statuses for s in statuses),
        "findings": len(findings),
        "checklists_with_finding": sum(checklist_finding(x) for x in checklists),
        "checklists_with_review_flag": sum(checklist_review(x) for x in checklists),
        "review": sum(
            checklist_review(x) or checklist_status(x).strip().lower() in {"review", "requires_review", "partial", "incomplete"}
            for x in checklists
        ),
        "parse_errors": len(aggregate.get("parse_errors", [])) if isinstance(aggregate.get("parse_errors", []), list) else 0,
    }

    fallback_map = {
        "source_files": "file_count",
        "checklists": "checklist_count",
        "executed": "executed_checklists",
        "partial": "partial_checklists",
        "completed": "completed_checklists",
        "incomplete": "incomplete_checklists",
        "checklists_with_finding": "checklists_with_finding_true",
        "checklists_with_review_flag": "checklists_with_review_true",
    }
    for key, agg_key in fallback_map.items():
        if computed[key] == 0 and not source_files and key == "source_files" and counts.get(agg_key) is not None:
            computed[key] = counts[agg_key]
        elif computed[key] == 0 and not checklists and key in {
            "checklists", "executed", "partial", "completed", "incomplete", "checklists_with_finding", "review"
        } and counts.get(agg_key) is not None:
            computed[key] = counts[agg_key]

    computed["aggregate_counts"] = counts
    return computed


def resolve_evidence_ref(project_root: Path, ref: str, source_files: list[dict[str, Any]]) -> bool:
    normalized = normalize_relpath(ref)
    if not normalized:
        return False
    inventory = {
        normalize_relpath(first_nonempty(item.get("path"), item.get("relative_path"), item.get("file"), default=""))
        for item in source_files
        if isinstance(item, dict)
    }
    if normalized in inventory:
        return True
    return (project_root / normalized).is_file()


def validate_recommendations(
    data: dict[str, Any],
    project_id: str,
    checklists: list[dict[str, Any]],
    source_files: list[dict[str, Any]],
    project_root: Path | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    errors: list[str] = []
    if data.get("schema") != RECOMMENDATION_SCHEMA:
        errors.append(f"schema must be {RECOMMENDATION_SCHEMA!r}, got {data.get('schema')!r}")

    rec_project_id = deep_get(data, "project.project_id")
    if rec_project_id != project_id:
        errors.append(f"project.project_id mismatch: evidence={project_id!r}, recommendation={rec_project_id!r}")

    recommendations = data.get("recommendations")
    if not isinstance(recommendations, list):
        errors.append("recommendations must be a list.")
        return [], errors

    valid_checklist_ids = {
        first_nonempty(item.get("checklist_id"), item.get("id"), default="")
        for item in checklists
    } - {""}
    inventory = {
        normalize_relpath(first_nonempty(x.get("path"), x.get("relative_path"), x.get("file"), default=""))
        for x in source_files
        if isinstance(x, dict)
    }

    seen_ids: set[str] = set()
    valid: list[dict[str, Any]] = []
    required = {
        "id", "title", "category", "priority", "checklist_ids", "type",
        "status", "evidence_refs", "observation", "recommendation",
        "rationale", "requires_manual_validation",
    }

    for index, rec in enumerate(recommendations, start=1):
        if not isinstance(rec, dict):
            errors.append(f"recommendations[{index}] is not an object.")
            continue
        missing = sorted(required - set(rec.keys()))
        if missing:
            errors.append(f"recommendations[{index}] missing fields: {', '.join(missing)}")
            continue

        rid = safe_text(rec.get("id"), "")
        if not rid:
            errors.append(f"recommendations[{index}] has empty id.")
        elif rid in seen_ids:
            errors.append(f"duplicate recommendation id: {rid}")
        else:
            seen_ids.add(rid)

        if safe_text(rec.get("priority"), "") not in VALID_PRIORITIES:
            errors.append(f"{rid}: invalid priority {rec.get('priority')!r}")
        if safe_text(rec.get("type"), "") not in VALID_RECOMMENDATION_TYPES:
            errors.append(f"{rid}: invalid type {rec.get('type')!r}")
        if safe_text(rec.get("status"), "") not in VALID_RECOMMENDATION_STATUSES:
            errors.append(f"{rid}: invalid status {rec.get('status')!r}")

        checklist_ids = rec.get("checklist_ids")
        if not isinstance(checklist_ids, list) or not checklist_ids:
            errors.append(f"{rid}: checklist_ids must be a non-empty list.")
        else:
            for cid in checklist_ids:
                if str(cid) not in valid_checklist_ids:
                    errors.append(f"{rid}: checklist id {cid!r} not found in evidence.")

        evidence_refs = rec.get("evidence_refs")
        if not isinstance(evidence_refs, list) or not evidence_refs:
            errors.append(f"{rid}: evidence_refs must be a non-empty list.")
        else:
            for ref in evidence_refs:
                if not resolve_evidence_ref(project_root or Path("."), str(ref), source_files):
                    if normalize_relpath(ref) not in inventory:
                        errors.append(f"{rid}: evidence ref not found in source inventory: {ref}")

        if not isinstance(rec.get("requires_manual_validation"), bool):
            errors.append(f"{rid}: requires_manual_validation must be boolean.")

        valid.append(rec)

    if errors:
        return [], errors
    return valid, []


def load_optional_recommendations(
    project_root: Path,
    project_id: str,
    checklists: list[dict[str, Any]],
    source_files: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[str], Path | None]:
    path = project_root / FINAL_DIRNAME / RECOMMENDATION_FILE
    if not path.is_file():
        return [], [], None
    try:
        data = load_yaml(path)
    except Exception as exc:
        return [], [f"Cannot parse recommendation file: {exc}"], path
    recs, errors = validate_recommendations(data, project_id, checklists, source_files, project_root)
    return recs, errors, path


# ---------------------------------------------------------------------------
# Word helpers
# ---------------------------------------------------------------------------

def set_cell_shading(cell, fill: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = tc_pr.find(qn("w:shd"))
    if shd is None:
        shd = OxmlElement("w:shd")
        tc_pr.append(shd)
    shd.set(qn("w:fill"), fill)


def set_cell_margins(cell, top=80, start=80, bottom=80, end=80) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    tc_mar = tc_pr.first_child_found_in("w:tcMar")
    if tc_mar is None:
        tc_mar = OxmlElement("w:tcMar")
        tc_pr.append(tc_mar)
    for margin, value in (("top", top), ("start", start), ("bottom", bottom), ("end", end)):
        node = tc_mar.find(qn(f"w:{margin}"))
        if node is None:
            node = OxmlElement(f"w:{margin}")
            tc_mar.append(node)
        node.set(qn("w:w"), str(value))
        node.set(qn("w:type"), "dxa")


def set_repeat_table_header(row) -> None:
    tr_pr = row._tr.get_or_add_trPr()
    tbl_header = OxmlElement("w:tblHeader")
    tbl_header.set(qn("w:val"), "true")
    tr_pr.append(tbl_header)


def set_keep_with_next(paragraph) -> None:
    p_pr = paragraph._p.get_or_add_pPr()
    p_pr.append(OxmlElement("w:keepNext"))


def add_field(run, field: str) -> None:
    fld_char1 = OxmlElement("w:fldChar")
    fld_char1.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = field
    fld_char2 = OxmlElement("w:fldChar")
    fld_char2.set(qn("w:fldCharType"), "end")
    run._r.append(fld_char1)
    run._r.append(instr)
    run._r.append(fld_char2)


def set_run_font(run, size: float | None = None, bold=False, italic=False):
    run.font.name = "Aptos"
    r_pr = run._element.get_or_add_rPr()
    r_fonts = r_pr.find(qn("w:rFonts"))
    if r_fonts is None:
        r_fonts = OxmlElement("w:rFonts")
        r_pr.insert(0, r_fonts)
    r_fonts.set(qn("w:eastAsia"), "Aptos")
    if size:
        run.font.size = Pt(size)
    run.bold = bold
    run.italic = italic


def style_document(doc: Document) -> None:
    section = doc.sections[0]
    section.top_margin = Inches(MARGIN_TOP)
    section.bottom_margin = Inches(MARGIN_BOTTOM)
    section.left_margin = Inches(MARGIN_LEFT)
    section.right_margin = Inches(MARGIN_RIGHT)

    styles = doc.styles
    normal = styles["Normal"]
    normal.font.name = "Aptos"
    normal.font.size = Pt(BODY_FONT_SIZE)
    normal.paragraph_format.space_after = Pt(5)
    normal.paragraph_format.line_spacing = 1.08

    for style_name, size, color, before, after in (
        ("Title", TITLE_FONT_SIZE, "1F2937", 0, 12),
        ("Heading 1", H1_FONT_SIZE, "17365D", 12, 7),
        ("Heading 2", H2_FONT_SIZE, "24527A", 9, 5),
        ("Heading 3", H3_FONT_SIZE, "365F91", 7, 4),
    ):
        if style_name in styles:
            style = styles[style_name]
            style.font.name = "Aptos Display"
            style.font.size = Pt(size)
            style.font.color.rgb = RGBColor.from_string(color)
            style.font.bold = True
            style.paragraph_format.space_before = Pt(before)
            style.paragraph_format.space_after = Pt(after)

    for name, base, size in (("Report Small", "Normal", SMALL_FONT_SIZE), ("Report Table", "Normal", TABLE_FONT_SIZE)):
        if name not in styles:
            style = styles.add_style(name, WD_STYLE_TYPE.PARAGRAPH)
            style.base_style = styles[base]
        else:
            style = styles[name]
        style.font.name = "Aptos"
        style.font.size = Pt(size)
        style.paragraph_format.space_after = Pt(2)

    footer = section.footer
    p = footer.paragraphs[0]
    if not p.text.strip():
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r = p.add_run("BrebesKab-CSIRT-Tools  •  Laporan Uji Penetrasi  •  Halaman ")
        set_run_font(r, 8)
        r2 = p.add_run()
        add_field(r2, "PAGE")
        set_run_font(r2, 8)


def add_title(doc: Document, text: str, subtitle: str | None = None):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(50)
    p.paragraph_format.space_after = Pt(15)
    r = p.add_run(text)
    set_run_font(r, TITLE_FONT_SIZE, bold=True)
    if subtitle:
        p2 = doc.add_paragraph()
        p2.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r2 = p2.add_run(subtitle)
        set_run_font(r2, 12, italic=True)


def add_label_value(doc: Document, label: str, value: Any):
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(2)
    r1 = p.add_run(f"{label}: ")
    set_run_font(r1, BODY_FONT_SIZE, bold=True)
    r2 = p.add_run(safe_text(value))
    set_run_font(r2, BODY_FONT_SIZE)


def add_bullet(doc: Document, text: str, level: int = 0):
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Inches(0.22 + (0.22 * level))
    p.paragraph_format.first_line_indent = Inches(-0.16)
    p.paragraph_format.space_after = Pt(2)
    r = p.add_run("• ")
    set_run_font(r, BODY_FONT_SIZE)
    r2 = p.add_run(text)
    set_run_font(r2, BODY_FONT_SIZE)
    return p


def add_numbered(doc: Document, text: str, number: int | None = None):
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Inches(0.22)
    p.paragraph_format.first_line_indent = Inches(-0.22)
    p.paragraph_format.space_after = Pt(2)
    prefix = f"{number}. " if number is not None else "• "
    r = p.add_run(prefix)
    set_run_font(r, BODY_FONT_SIZE)
    r2 = p.add_run(text)
    set_run_font(r2, BODY_FONT_SIZE)
    return p


def add_note_box(doc: Document, title: str, body: str, fill="EAF2F8"):
    table = doc.add_table(rows=1, cols=1)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    cell = table.cell(0, 0)
    set_cell_shading(cell, fill)
    set_cell_margins(cell, 130, 150, 130, 150)
    p = cell.paragraphs[0]
    r = p.add_run(title)
    set_run_font(r, 9, bold=True)
    p2 = cell.add_paragraph()
    r2 = p2.add_run(body)
    set_run_font(r2, 8.5)
    doc.add_paragraph().paragraph_format.space_after = Pt(0)


def add_table(
    doc: Document,
    headers: list[str],
    rows: list[list[Any]],
    widths: list[float] | None = None,
    header_fill="17365D",
    font_size=TABLE_FONT_SIZE,
):
    table = doc.add_table(rows=1, cols=len(headers))
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = True

    header = table.rows[0]
    set_repeat_table_header(header)
    for i, label in enumerate(headers):
        cell = header.cells[i]
        set_cell_shading(cell, header_fill)
        set_cell_margins(cell)
        cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
        p = cell.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_after = Pt(0)
        r = p.add_run(str(label))
        set_run_font(r, font_size, bold=True)
        r.font.color.rgb = RGBColor(255, 255, 255)

    for row_index, row in enumerate(rows):
        cells = table.add_row().cells
        for i, value in enumerate(row):
            cell = cells[i]
            set_cell_margins(cell)
            cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.TOP
            p = cell.paragraphs[0]
            p.paragraph_format.space_after = Pt(0)
            parts = safe_text(value).split("\n")
            for j, part in enumerate(parts):
                if j:
                    p.add_run().add_break()
                r = p.add_run(part)
                set_run_font(r, font_size)
            if row_index % 2 == 1:
                set_cell_shading(cell, "F6F8FA")

    if widths:
        for row in table.rows:
            for idx, width in enumerate(widths):
                if idx < len(row.cells):
                    row.cells[idx].width = Inches(width)

    doc.add_paragraph().paragraph_format.space_after = Pt(0)
    return table


def add_status_badge(paragraph, status: str):
    normalized = status.lower()
    mapping = {
        "completed": "2E7D32", "complete": "2E7D32", "pass": "2E7D32", "passed": "2E7D32",
        "incomplete": "C62828", "partial": "EF6C00", "review": "EF6C00",
        "requires_review": "EF6C00", "requires_validation": "EF6C00",
        "recommended": "1565C0", "informational": "546E7A",
    }
    fill = mapping.get(normalized, "607D8B")
    r = paragraph.add_run(f" {status} ")
    set_run_font(r, 8, bold=True)
    r.font.color.rgb = RGBColor(255, 255, 255)
    rpr = r._element.get_or_add_rPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:fill"), fill)
    rpr.append(shd)


# ---------------------------------------------------------------------------
# Evidence extraction for report sections
# ---------------------------------------------------------------------------

def checklist_id(item: dict[str, Any]) -> str:
    return first_nonempty(item.get("checklist_id"), item.get("id"), default="—")


def checklist_title(item: dict[str, Any]) -> str:
    return first_nonempty(item.get("title"), item.get("name"), item.get("checklist"), item.get("description"), default="—")


def checklist_status(item: dict[str, Any]) -> str:
    return first_nonempty(item.get("status"), item.get("assessment_status"), item.get("result"), default="—")


def checklist_review(item: dict[str, Any]) -> bool:
    value = item.get("requires_review")
    return value is True or str(value).lower() == "true"


def checklist_finding(item: dict[str, Any]) -> bool:
    value = item.get("finding")
    return value is True or str(value).lower() == "true"


def checklist_observation(item: dict[str, Any]) -> str:
    return first_nonempty(
        item.get("observation"), item.get("summary"),
        item.get("result_summary"), item.get("details"), item.get("assessment"),
        default="",
    )


def sort_checklists(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    def key(item):
        cid = checklist_id(item)
        nums = [int(x) for x in re.findall(r"\d+", cid)]
        return (nums, cid)
    return sorted(items, key=key)


def build_review_items(checklists: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        item for item in checklists
        if checklist_review(item) or checklist_status(item).lower() in {"review", "requires_review", "partial", "incomplete"}
    ]


def build_incomplete_items(checklists: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        item for item in checklists
        if checklist_status(item).lower() in {"incomplete", "partial", "in-progress", "in_progress"}
    ]


def recommendation_priority_counts(recs: list[dict[str, Any]]) -> Counter:
    return Counter(safe_text(x.get("priority")) for x in recs)


# ---------------------------------------------------------------------------
# Report sections
# ---------------------------------------------------------------------------

def add_cover(
    doc: Document,
    meta: dict[str, Any],
    evidence_path: Path,
    recommendation_path: Path | None,
    gemini_analysis: dict[str, Any] | None = None,
):
    add_title(doc, "LAPORAN UJI PENETRASI", "BrebesKab-CSIRT-Tools — Pengujian Berbasis Evidence")

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run(meta["application"])
    set_run_font(r, 18, bold=True)

    p2 = doc.add_paragraph()
    p2.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r2 = p2.add_run(meta["target"])
    set_run_font(r2, 11)

    ai_status = "Tidak disediakan"
    if recommendation_path and gemini_analysis:
        ai_status = "Disertakan (ChatGPT + Gemini Advisory)"
    elif recommendation_path:
        ai_status = "Disertakan (ChatGPT)"
    elif gemini_analysis:
        ai_status = "Disertakan (Gemini Advisory)"

    doc.add_paragraph()
    add_table(
        doc,
        ["Atribut Pengujian", "Nilai"],
        [
            ["ID Proyek", meta["project_id"]],
            ["Jenis Pengujian", meta["assessment_type"]],
            ["Lingkungan", meta["environment"]],
            ["Penguji", meta["tester"]],
            ["Peninjau", meta["reviewer"]],
            ["Evidence Dibuat", meta["generated_at"]],
            ["Sumber Evidence", evidence_path.name],
            ["Tinjauan Berbantuan AI", ai_status],
        ],
        widths=[2.0, 4.7],
    )

    add_note_box(
        doc,
        "Prinsip Penting Laporan",
        "Laporan ini dibuat berdasarkan evidence yang dikumpulkan. "
        "Tidak adanya temuan terkonfirmasi bukan berarti target dijamin aman. "
        "Item yang ditandai untuk ditinjau memerlukan validasi manusia sebelum kesimpulan keamanan akhir ditetapkan.",
    )

    p3 = doc.add_paragraph()
    p3.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p3.paragraph_format.space_before = Pt(35)
    r3 = p3.add_run("Dibuat oleh BrebesKab-CSIRT-Tools")
    set_run_font(r3, 9, italic=True)


def add_executive_summary(
    doc: Document,
    meta: dict[str, Any],
    metrics: dict[str, Any],
    checklists: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    recommendations: list[dict[str, Any]],
):
    doc.add_heading("1. Ringkasan Eksekutif", level=1)

    if findings:
        summary = (
            f"Evidence pengujian berisi {len(findings)} catatan temuan terkonfirmasi. "
            "Bagian temuan di bawah merupakan penyajian otoritatif atas catatan tersebut."
        )
    else:
        flagged = sum(checklist_finding(item) for item in checklists)
        if flagged:
            summary = (
                f"Tidak ditemukan record temuan terstruktur, tetapi {flagged} daftar periksa "
                "memiliki flag temuan. Status ini perlu direkonsiliasi secara manual; "
                "laporan tidak menyimpulkan bahwa tidak ada temuan."
            )
        else:
            summary = (
                "Tidak ada record temuan terstruktur pada paket evidence yang dibaca. "
                "Hal ini tidak menjamin target aman; periksa cakupan daftar periksa, item "
                "tinjauan manual, dan kelengkapan evidence sebelum menarik kesimpulan."
            )
    doc.add_paragraph(summary)

    p = doc.add_paragraph()
    p.add_run("Cakupan: ").bold = True
    p.add_run(
        f"{metrics['checklists']} daftar periksa; {metrics['completed']} selesai; "
        f"{metrics['incomplete']} belum lengkap; {metrics['review']} tinjauan/belum lengkap; "
        f"{metrics['findings']} catatan temuan; {metrics['parse_errors']} kesalahan parsing."
    )

    if recommendations:
        counts = recommendation_priority_counts(recommendations)
        priority_map = {
            "Critical": "Kritis",
            "High": "Tinggi",
            "Medium": "Sedang",
            "Low": "Rendah",
            "Informational": "Informasional",
        }
        priority_text = ", ".join(
            f"{priority_map[k]}: {counts[k]}"
            for k in ("Critical", "High", "Medium", "Low", "Informational")
            if counts.get(k)
        )
        p2 = doc.add_paragraph()
        p2.add_run("Tinjauan ahli: ").bold = True
        p2.add_run(
            f"{len(recommendations)} rekomendasi disediakan dalam berkas tinjauan ChatGPT opsional. "
            f"Distribusi prioritas: {priority_text or 'tidak ada'}."
        )

    add_note_box(
        doc,
        "Batas Interpretasi",
        "Evidence seperti respons HTTP 200, refleksi payload, unggahan yang diterima, versi yang terungkap, "
        "metode HTTP yang diterima, atau perilaku replay disajikan sebagai evidence yang teramati. "
        "Evidence tersebut tidak otomatis diklasifikasikan sebagai kerentanan kecuali evidence secara eksplisit "
        "mencatat temuan terkonfirmasi.",
        fill="FFF8E1",
    )


def _render_metadata_block(doc: Document, title: str, value: Any) -> None:
    if isinstance(value, dict) and value:
        doc.add_paragraph(title)
        for key, item in value.items():
            add_label_value(doc, str(key), clean_multiline(item) if isinstance(item, (dict, list)) else item)
    elif isinstance(value, list) and value:
        doc.add_paragraph(title)
        for item in value:
            add_bullet(doc, clean_multiline(item))
    elif value not in (None, ""):
        doc.add_paragraph(title)
        doc.add_paragraph(clean_multiline(value))


def add_scope_roe(doc: Document, meta: dict[str, Any], evidence: dict[str, Any]):
    doc.add_heading("2. Ruang Lingkup & Aturan Pelaksanaan Pengujian", level=1)
    add_label_value(doc, "ID Proyek", meta["project_id"])
    add_label_value(doc, "Aplikasi", meta["application"])
    add_label_value(doc, "Target", meta["target"])
    add_label_value(doc, "Jenis Pengujian", meta["assessment_type"])
    add_label_value(doc, "Lingkungan", meta["environment"])

    scope = meta.get("scope")
    roe = meta.get("roe")

    doc.add_heading("2.1 Ruang Lingkup Pengujian", level=2)
    if scope not in (None, "", {}, []):
        doc.add_paragraph(
            "Ruang lingkup di bawah disajikan dari metadata proyek yang tersedia. "
            "Batas target, host, port, protokol, endpoint, dan pengecualian harus "
            "ditafsirkan sesuai definisi yang tercatat pada metadata tersebut."
        )
        _render_metadata_block(doc, "Metadata scope proyek:", scope)
    else:
        add_note_box(
            doc,
            "Ruang lingkup belum terdokumentasi lengkap",
            "Metadata scope terstruktur tidak ditemukan dalam paket evidence yang dibaca. "
            "Generator tidak menetapkan host, port, protokol, endpoint, maupun pengecualian "
            "secara otomatis. Lengkapi bagian ini secara manual dari dokumen otorisasi atau "
            "konfigurasi scope proyek sebelum laporan disahkan.",
            fill="FFF8E1",
        )
        if meta.get("target") not in (None, "", "—"):
            add_label_value(doc, "Target yang tercatat (bukan pengganti scope lengkap)", meta["target"])

    doc.add_heading("2.2 Aturan Pelaksanaan Pengujian", level=2)
    if roe not in (None, "", {}, []):
        doc.add_paragraph("Aturan pelaksanaan berikut berasal dari metadata Rules of Engagement yang tersedia pada paket evidence.")
        _render_metadata_block(doc, "Metadata Rules of Engagement:", roe)
    else:
        add_note_box(
            doc,
            "Rules of Engagement belum terdokumentasi",
            "Paket evidence tidak menyediakan metadata Rules of Engagement yang dapat dibaca. "
            "Lengkapi bagian ini secara manual berdasarkan otorisasi dan kesepakatan pelaksanaan pengujian yang berlaku.",
            fill="FFF8E1",
        )


def add_methodology(doc: Document, evidence: dict[str, Any], checklists: list[dict[str, Any]]):
    doc.add_heading("3. Metodologi", level=1)
    methodology = deep_get(evidence, "methodology", "assessment.methodology", "method.methodology")
    if methodology:
        doc.add_paragraph(clean_multiline(methodology))
    else:
        doc.add_paragraph(
            "Rincian metodologi tidak tersedia sebagai metadata eksplisit pada paket evidence. "
            "Laporan ini menyajikan hasil berdasarkan record daftar periksa dan evidence yang tersedia."
        )

    doc.add_heading("Alur penyusunan laporan", level=2)
    steps = [
        "Memuat metadata proyek aktif dan paket evidence.",
        "Menormalisasi record daftar periksa, temuan, dan inventaris sumber.",
        "Memvalidasi rekomendasi eksternal jika berkas rekomendasi disediakan.",
        "Menyusun bagian laporan dan lampiran dari data yang berhasil dibaca.",
        "Mempertahankan status evidence dan menandai keterbatasan metadata yang tidak tersedia.",
    ]
    for index, step in enumerate(steps, start=1):
        add_numbered(doc, step, index)

    doc.add_heading("Prinsip Pengelolaan Evidence", level=2)
    doc.add_paragraph(
        "Generator laporan tidak menafsirkan ulang keluaran probe mentah menjadi temuan. "
        "Generator hanya melaporkan status dan observasi yang dicatat oleh pengumpul evidence. "
        "Rekomendasi tinjauan manual dipisahkan dari temuan terkonfirmasi."
    )


def checklist_scope_description(item: dict[str, Any]) -> str:
    aspect = first_nonempty(
        item.get("scope_description"), item.get("objective"), item.get("purpose"),
        item.get("test_objective"), item.get("testing_objective"), item.get("what_to_test"),
        item.get("test_scope"), item.get("description"), item.get("verification"),
        item.get("test_steps"), item.get("checks"), item.get("summary"),
        default="",
    )
    if aspect:
        return aspect
    title = checklist_title(item)
    if title and not re.fullmatch(r"(Daftar Periksa|Checklist)\s+\d{1,2}-\d{3}", title, re.I):
        return f"Nama daftar periksa tersedia: {title}. Namun, tujuan/aspek rinci tidak tersedia pada metadata yang dibaca."
    return "Definisi aspek/objek uji untuk daftar periksa ini tidak ditemukan pada checklist.yaml maupun record evidence."


def add_coverage(doc: Document, checklists: list[dict[str, Any]]):
    doc.add_heading("4. Cakupan Pengujian", level=1)
    doc.add_paragraph(
        "Tabel berikut menjelaskan aspek yang diuji berdasarkan definisi daftar periksa "
        "dan metadata evidence yang tersedia."
    )
    rows = [
        [
            checklist_id(item),
            checklist_title(item),
            checklist_scope_description(item),
            checklist_status(item),
            "Ya" if checklist_review(item) else "Tidak",
            "Ya" if checklist_finding(item) else "Tidak",
        ]
        for item in sort_checklists(checklists)
    ]
    if not rows:
        doc.add_paragraph("Tidak ada record daftar periksa dalam paket evidence.")
        return
    add_table(
        doc,
        ["ID", "Nama Daftar Periksa", "Aspek/Objek yang Diuji", "Status", "Tinjauan", "Temuan"],
        rows,
        widths=[0.58, 1.25, 3.15, 0.72, 0.55, 0.55],
        font_size=7,
    )


def add_detailed_results(doc: Document, checklists: list[dict[str, Any]]):
    doc.add_heading("5. Hasil Teknis Terperinci", level=1)
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in sort_checklists(checklists):
        cid = checklist_id(item)
        prefix = cid.split("-")[0] if "-" in cid else cid
        grouped[prefix].append(item)

    for prefix in sorted(grouped, key=lambda x: [int(n) for n in re.findall(r"\d+", x)] or [999]):
        doc.add_heading(f"Kelompok Daftar Periksa {prefix}", level=2)
        for item in grouped[prefix]:
            p = doc.add_paragraph()
            set_keep_with_next(p)
            r = p.add_run(f"{checklist_id(item)} — {checklist_title(item)}")
            set_run_font(r, H3_FONT_SIZE, bold=True)

            p2 = doc.add_paragraph()
            p2.add_run("Status: ").bold = True
            add_status_badge(p2, checklist_status(item))
            if checklist_review(item):
                p2.add_run("  Memerlukan tinjauan manual.")

            observation = checklist_observation(item)
            if observation:
                p3 = doc.add_paragraph()
                p3.add_run("Observasi: ").bold = True
                p3.add_run(observation)

            compact_fields = [
                f"{key}={safe_text(item[key])}"
                for key in (
                    "candidate_count", "tested", "tests", "probes", "accepted", "blocked",
                    "findings", "finding_count", "review", "requires_review",
                    "http_errors", "request_errors", "files_executed",
                )
                if key in item
            ]
            if compact_fields:
                p4 = doc.add_paragraph()
                r4 = p4.add_run("Metrik: " + "; ".join(compact_fields))
                set_run_font(r4, SMALL_FONT_SIZE, italic=True)


def add_findings(doc: Document, findings: list[dict[str, Any]]):
    doc.add_heading("6. Temuan", level=1)
    if not findings:
        add_note_box(
            doc,
            "Tidak Terdapat Temuan Terkonfirmasi yang Tercatat",
            "Paket evidence tidak berisi catatan temuan terkonfirmasi. "
            "Hal ini bukan berarti target dijamin aman; item tinjauan manual didokumentasikan secara terpisah.",
            fill="E8F5E9",
        )
        return

    for index, finding in enumerate(findings, start=1):
        title = first_nonempty(finding.get("title"), finding.get("name"), finding.get("finding"), default=f"Temuan {index}")
        doc.add_heading(f"{index}. {title}", level=2)
        add_label_value(doc, "ID", first_nonempty(finding.get("id"), finding.get("finding_id"), default=f"F-{index:03d}"))
        add_label_value(doc, "Severity", first_nonempty(finding.get("severity"), finding.get("priority"), default="—"))
        add_label_value(doc, "Status", first_nonempty(finding.get("status"), default="confirmed"))
        for label, keys in (
            ("Deskripsi", ("description", "observation", "summary")),
            ("Dampak", ("impact",)),
            ("Evidence", ("evidence", "evidence_refs")),
            ("Rekomendasi", ("recommendation", "remediation")),
        ):
            value = first_nonempty(*(finding.get(k) for k in keys), default="")
            if value:
                p = doc.add_paragraph()
                p.add_run(f"{label}: ").bold = True
                p.add_run(clean_multiline(value))


def add_manual_review(doc: Document, checklists: list[dict[str, Any]], recommendations: list[dict[str, Any]]):
    doc.add_heading("7. Item yang Memerlukan Tinjauan Manual", level=1)
    review_items = build_review_items(checklists)
    incomplete = build_incomplete_items(checklists)

    if review_items:
        rows = [
            [
                checklist_id(item),
                checklist_title(item),
                checklist_status(item),
                "Ya" if checklist_finding(item) else "Tidak",
                truncate_with_marker(checklist_observation(item), 350) or "—",
            ]
            for item in review_items
        ]
        add_table(doc, ["Daftar Periksa", "Judul", "Status", "Temuan", "Evidence / Observasi"], rows, widths=[0.75, 2.1, 0.9, 0.65, 3.0])
    else:
        doc.add_paragraph("Tidak terdapat item tinjauan manual pada tingkat daftar periksa.")

    if incomplete:
        doc.add_heading("Cakupan Belum Lengkap", level=2)
        for item in incomplete:
            add_bullet(doc, f"{checklist_id(item)} — {checklist_title(item)} (status: {checklist_status(item)})")

    if recommendations:
        doc.add_heading("Rekomendasi Tinjauan Ahli", level=2)
        doc.add_paragraph(
            "Item berikut berasal dari berkas tinjauan ahli ChatGPT opsional. "
            "Item ini tidak mengubah status evidence maupun membuat temuan baru."
        )
        for rec in recommendations:
            p = doc.add_paragraph()
            r = p.add_run(f"{rec['id']} — {rec['title']} [{rec['priority']}]")
            set_run_font(r, H3_FONT_SIZE, bold=True)
            add_label_value(doc, "Kategori", rec["category"])
            add_label_value(doc, "Jenis", rec["type"])
            add_label_value(doc, "Status", rec["status"])
            add_label_value(doc, "ID Daftar Periksa", ", ".join(str(x) for x in rec["checklist_ids"]))
            for label, field in (("Observasi", "observation"), ("Rekomendasi", "recommendation"), ("Alasan", "rationale")):
                p2 = doc.add_paragraph()
                p2.add_run(f"{label}: ").bold = True
                p2.add_run(clean_multiline(rec[field]))
            add_label_value(doc, "Referensi Evidence", "\n".join(str(x) for x in rec["evidence_refs"]))
            add_label_value(doc, "Memerlukan Validasi Manual", rec["requires_manual_validation"])


def add_security_observations(doc: Document, checklists: list[dict[str, Any]]):
    doc.add_heading("8. Observasi Keamanan / Sinyal Forensik", level=1)
    observations = [
        (checklist_id(item), checklist_title(item), obs)
        for item in sort_checklists(checklists)
        if (obs := checklist_observation(item))
    ]
    if not observations:
        doc.add_paragraph("Tidak tersedia teks observasi tersendiri pada catatan daftar periksa.")
        return
    for cid, title, obs in observations:
        p = doc.add_paragraph()
        r = p.add_run(f"{cid} — {title}")
        set_run_font(r, 9, bold=True)
        doc.add_paragraph(truncate_with_marker(obs, 1200))


def add_limitations(doc: Document, evidence: dict[str, Any], checklists: list[dict[str, Any]]):
    doc.add_heading("9. Keterbatasan", level=1)
    limitations: list[str] = []
    explicit = deep_get(evidence, "limitations", "assessment.limitations", "constraints")
    if explicit:
        limitations.extend(clean_multiline(x) for x in (explicit if isinstance(explicit, list) else [explicit]))
    if build_incomplete_items(checklists):
        limitations.append("Satu atau lebih area daftar periksa masih belum lengkap dan perlu diselesaikan atau diterima secara eksplisit sebelum sign-off akhir.")
    limitations.extend([
        "Evidence terbatas pada hal-hal yang diamati dan direkam selama pengujian.",
        "Respons atau indikator teknis tunggal bukan dengan sendirinya bukti bahwa sistem dapat dieksploitasi.",
    ])
    if build_review_items(checklists):
        limitations.append("Item yang ditandai untuk tinjauan manual tidak otomatis diklasifikasikan sebagai kerentanan.")
    checklist_text = " ".join(f"{checklist_title(item)} {checklist_observation(item)}" for item in checklists).lower()
    if any(token in checklist_text for token in ("cve", "vulnerability database", "version disclosure")):
        limitations.append("Korelasi kandidat CVE memerlukan validasi manual terhadap identitas produk, versi, konfigurasi, dan keterterapan.")
    if any(token in checklist_text for token in ("file upload", "upload berkas", "unggah berkas", "upload")):
        limitations.append("Penerimaan unggahan berkas bukan dengan sendirinya membuktikan persistence, lokasi penyimpanan, overwrite, atau eksekusi kode.")

    seen = set()
    for item in limitations:
        normalized = item.strip()
        if normalized and normalized not in seen:
            add_bullet(doc, normalized)
            seen.add(normalized)


def add_recommendations(doc: Document, recommendations: list[dict[str, Any]]):
    doc.add_heading("10. Rekomendasi", level=1)
    if not recommendations:
        doc.add_paragraph("Tidak ada berkas rekomendasi eksternal yang disediakan. Laporan hanya memuat observasi yang berasal dari evidence.")
        return

    doc.add_paragraph(
        "Rekomendasi berikut diimpor dari berkas tinjauan ahli ChatGPT opsional sebagai bahan advisori "
        "dan tidak mengubah status evidence, temuan, maupun penyelesaian daftar periksa."
    )
    grouped = defaultdict(list)
    for rec in recommendations:
        grouped[rec["priority"]].append(rec)

    priority_labels = {
        "Critical": "Prioritas Kritis",
        "High": "Prioritas Tinggi",
        "Medium": "Prioritas Sedang",
        "Low": "Prioritas Rendah",
        "Informational": "Prioritas Informasional",
    }
    for priority in ("Critical", "High", "Medium", "Low", "Informational"):
        items = grouped.get(priority, [])
        if not items:
            continue
        doc.add_heading(priority_labels[priority], level=2)
        for rec in items:
            doc.add_heading(f"{rec['id']} — {rec['title']}", level=3)
            add_label_value(doc, "Kategori", rec["category"])
            add_label_value(doc, "Jenis", rec["type"])
            add_label_value(doc, "ID Daftar Periksa", ", ".join(str(x) for x in rec["checklist_ids"]))
            p = doc.add_paragraph()
            p.add_run("Rekomendasi: ").bold = True
            p.add_run(clean_multiline(rec["recommendation"]))
            p2 = doc.add_paragraph()
            p2.add_run("Alasan: ").bold = True
            p2.add_run(clean_multiline(rec["rationale"]))
            if rec.get("requires_manual_validation") is True:
                add_note_box(
                    doc,
                    "Validasi manual diperlukan",
                    "Rekomendasi ini harus diverifikasi oleh peninjau manusia yang berwenang sebelum diperlakukan sebagai kesimpulan keamanan terkonfirmasi.",
                    fill="FFF8E1",
                )

    add_note_box(
        doc,
        "Penafian tinjauan berbantuan AI",
        "Rekomendasi ChatGPT bersifat advisori dan bukan bukti independen adanya kerentanan. "
        "Paket evidence tetap menjadi sumber otoritatif.",
        fill="F3E5F5",
    )


def add_retest(doc: Document, evidence: dict[str, Any]):
    doc.add_heading("11. Status Retest / Verifikasi", level=1)
    retest = deep_get(evidence, "retest", "assessment.retest", "verification")
    if retest:
        if isinstance(retest, dict):
            for key, value in retest.items():
                add_label_value(doc, str(key), value)
        else:
            doc.add_paragraph(clean_multiline(retest))
    else:
        doc.add_paragraph(
            "Tidak terdapat dataset retest terpisah dalam paket evidence. "
            "Dokumen ini harus dipahami sebagai laporan pengujian awal kecuali tersedia catatan retest berikutnya."
        )


def add_conclusion(doc: Document, metrics: dict[str, Any], findings: list[dict[str, Any]], checklists: list[dict[str, Any]]):
    doc.add_heading("12. Kesimpulan Umum", level=1)
    if findings:
        doc.add_paragraph(f"Paket evidence mencatat {len(findings)} temuan terkonfirmasi yang perlu ditindaklanjuti dan diverifikasi ulang.")
    else:
        flagged = sum(checklist_finding(item) for item in checklists)
        if flagged:
            conclusion = f"Tidak ada record temuan terstruktur, tetapi {flagged} daftar periksa memiliki flag temuan. Rekonsiliasi secara manual sebelum sign-off."
        else:
            conclusion = (
                "Paket evidence tidak berisi catatan temuan terkonfirmasi. Hal ini tidak menjamin target aman; "
                f"interpretasikan bersama item tinjauan/belum lengkap ({metrics['review']}) dan cakupan belum lengkap ({metrics['incomplete']})."
            )
        doc.add_paragraph(conclusion)

    if build_incomplete_items(checklists):
        add_note_box(
            doc,
            "Pertimbangan Sign-off Akhir",
            "Selesaikan atau terima secara eksplisit cakupan daftar periksa yang belum lengkap sebelum menyatakan pengujian selesai.",
            fill="FFF8E1",
        )


def add_consistency_notes(doc: Document, evidence: dict[str, Any], metrics: dict[str, Any], recommendation_errors: list[str]):
    doc.add_heading("13. Catatan Konsistensi Evidence / Data", level=1)
    project_metadata = evidence.get("project_metadata") if isinstance(evidence.get("project_metadata"), dict) else {}
    assessment_metadata = project_metadata.get("assessment.yaml") if isinstance(project_metadata.get("assessment.yaml"), dict) else {}

    assessment_status = first_nonempty(assessment_metadata.get("status"), deep_get(evidence, "assessment.status", "assessment_status"), default="")
    if assessment_status:
        add_label_value(doc, "Status pengujian yang tercatat pada evidence", assessment_status)

    started = first_nonempty(assessment_metadata.get("started_at"), deep_get(evidence, "assessment.started_at", "started_at"), default="") or None
    completed = first_nonempty(assessment_metadata.get("completed_at"), deep_get(evidence, "assessment.completed_at", "completed_at"), default="") or None
    if started is not None:
        add_label_value(doc, "Waktu Mulai Pengujian", started)
    if completed is not None:
        add_label_value(doc, "Waktu Selesai Pengujian", completed)

    if str(assessment_status or "").strip().lower() in {"not-started", "not_started", "not started", "planned"} and int(metrics.get("completed", 0) or 0) > 0:
        add_note_box(
            doc,
            "Status metadata perlu direkonsiliasi",
            "Metadata assessment menyatakan belum dimulai, tetapi terdapat daftar periksa berstatus selesai.",
            fill="FFF8E1",
        )

    aggregate_counts = metrics.get("aggregate_counts", {})
    if isinstance(aggregate_counts, dict):
        comparisons = {
            "file_count": ("source_files", "Jumlah file pada aggregate berbeda dari inventaris sumber."),
            "checklist_count": ("checklists", "Jumlah daftar periksa pada aggregate berbeda dari record."),
            "completed_checklists": ("completed", "Jumlah selesai pada aggregate berbeda dari record."),
            "incomplete_checklists": ("incomplete", "Jumlah belum lengkap pada aggregate berbeda dari record."),
            "checklists_with_finding_true": ("checklists_with_finding", "Jumlah flag temuan pada aggregate berbeda dari record."),
            "checklists_with_review_true": ("checklists_with_review_flag", "Jumlah flag tinjauan pada aggregate berbeda dari record."),
        }
        mismatches = []
        for agg_key, (metric_key, message) in comparisons.items():
            raw_value = aggregate_counts.get(agg_key)
            if raw_value is None:
                continue
            try:
                if int(raw_value) != int(metrics.get(metric_key, 0)):
                    mismatches.append(f"{message} Aggregate={raw_value}; record={metrics.get(metric_key, 0)}.")
            except (TypeError, ValueError):
                mismatches.append(f"Nilai aggregate {agg_key} tidak numerik: {raw_value!r}.")
        if mismatches:
            add_note_box(doc, "Perbedaan hitungan aggregate dan record", "\n".join(mismatches), fill="FFF8E1")

    if recommendation_errors:
        add_note_box(
            doc,
            "Berkas Rekomendasi Tidak Disertakan",
            "Berkas rekomendasi ChatGPT opsional gagal divalidasi dan dikecualikan:\n\n" + "\n".join(f"• {x}" for x in recommendation_errors),
            fill="FFEBEE",
        )


def add_signoff(doc: Document, meta: dict[str, Any], metrics: dict[str, Any], report_time: str):
    doc.add_heading("14. Daftar Periksa Sign-off Akhir", level=1)
    rows = [
        ["Paket Evidence Dibuat", "Ya"],
        ["Temuan Terkonfirmasi Tercatat", "Ya" if int(str(metrics["findings"])) > 0 else "Tidak"],
        ["Daftar Periksa Ber-flag Tinjauan", "Ya" if int(str(metrics.get("checklists_with_review_flag", 0))) > 0 else "Tidak"],
        ["Cakupan Daftar Periksa Belum Lengkap", "Ya" if int(str(metrics["incomplete"])) > 0 else "Tidak"],
        ["Laporan Akhir Dibuat dari Evidence", "Ya"],
        ["Tinjauan Akhir oleh Manusia Diperlukan", "Ya"],
    ]
    add_table(doc, ["Kontrol", "Status"], rows, widths=[4.8, 1.5])
    doc.add_paragraph()
    add_label_value(doc, "Peninjau", meta["reviewer"])
    add_label_value(doc, "Waktu pembuatan laporan", report_time)
    add_note_box(
        doc,
        "Pernyataan Sign-off",
        "Penerimaan akhir, penerimaan risiko, dan pernyataan kelengkapan pengujian tetap merupakan tanggung jawab manusia.",
    )


def add_gemini_advisory(doc: Document, gemini_analysis: dict[str, Any] | None):
    doc.add_heading("14a. Analisis Tambahan Gemini (Advisory)", level=1)
    if not gemini_analysis:
        doc.add_paragraph(
            "Analisis tambahan Gemini tidak dijalankan atau tidak tersedia pada run ini. "
            "Laporan tetap mengacu penuh pada evidence yang dikumpulkan."
        )
        return

    add_note_box(
        doc,
        "Catatan Advisory AI (Bukan Temuan Terkonfirmasi)",
        "Bagian ini dihasilkan oleh Gemini API dari ringkasan evidence yang sudah diredaksi. "
        "Hasilnya bersifat saran triase/retest dan tidak mengubah status checklist maupun temuan resmi.",
        fill="F3E5F5",
    )

    brief = safe_text(gemini_analysis.get("executive_brief"), "")
    if brief:
        doc.add_heading("Ringkasan Tambahan", level=2)
        doc.add_paragraph(brief)

    gaps = gemini_analysis.get("coverage_gaps")
    if isinstance(gaps, list) and gaps:
        doc.add_heading("Celah Cakupan (Fase Lanjutan / Maintenance)", level=2)
        for item in gaps:
            add_bullet(doc, clean_multiline(item))
    elif isinstance(gaps, str) and gaps.strip():
        doc.add_heading("Celah Cakupan (Fase Lanjutan / Maintenance)", level=2)
        doc.add_paragraph(gaps.strip())

    actions = gemini_analysis.get("prioritized_actions")
    if isinstance(actions, list) and actions:
        doc.add_heading("Rencana Aksi Terprioritas (Advisory)", level=2)
        rows = []
        for idx, act in enumerate(actions, start=1):
            if not isinstance(act, dict):
                rows.append([f"A-{idx:02d}", "—", clean_multiline(act), "—", "—"])
                continue
            cids = act.get("checklist_ids")
            cid_text = ", ".join(str(x) for x in cids) if isinstance(cids, list) else safe_text(cids)
            steps = act.get("validation_steps")
            steps_text = clean_multiline(steps) if steps else "—"
            rows.append([
                safe_text(act.get("id"), f"A-{idx:02d}"),
                safe_text(act.get("priority"), "—"),
                safe_text(act.get("title"), "—"),
                cid_text,
                truncate_with_marker(f"{safe_text(act.get('rationale'), '')}\nValidasi: {steps_text}", 350),
            ])
        add_table(
            doc,
            ["ID", "Prioritas", "Aksi", "Checklist", "Alasan & Validasi"],
            rows,
            widths=[0.65, 0.85, 1.85, 0.95, 2.4],
            font_size=7.5,
        )

    retest_plan = gemini_analysis.get("retest_after_maintenance")
    if retest_plan:
        doc.add_heading("Rencana Retest Pasca-Maintenance", level=2)
        if isinstance(retest_plan, list):
            for step in retest_plan:
                add_bullet(doc, clean_multiline(step))
        else:
            doc.add_paragraph(clean_multiline(retest_plan))


def add_appendix_checklist_matrix(doc: Document, checklists: list[dict[str, Any]]):
    doc.add_heading("Lampiran A — Matriks Daftar Periksa", level=1)
    rows = [
        [
            checklist_id(item),
            checklist_title(item),
            checklist_status(item),
            "Ya" if checklist_review(item) else "Tidak",
            "Ya" if checklist_finding(item) else "Tidak",
            truncate_with_marker(checklist_observation(item), 500) or "—",
        ]
        for item in sort_checklists(checklists)
    ]
    add_table(doc, ["ID", "Judul", "Status", "Tinjauan", "Temuan", "Observasi"], rows, widths=[0.65, 2.0, 0.85, 0.55, 0.55, 3.0])


def add_appendix_evidence_index(doc: Document, source_files: list[dict[str, Any]]):
    doc.add_heading("Lampiran B — Indeks Evidence", level=1)
    if not source_files:
        doc.add_paragraph("Tidak terdapat inventaris berkas sumber.")
        return
    rows = [
        [
            normalize_relpath(first_nonempty(item.get("path"), item.get("relative_path"), item.get("file"), default="—")),
            first_nonempty(item.get("category"), item.get("type"), default="—"),
            first_nonempty(item.get("size"), item.get("bytes"), default="—"),
            first_nonempty(item.get("sha256"), item.get("hash"), default="—"),
        ]
        for item in sorted(
            source_files,
            key=lambda x: normalize_relpath(first_nonempty(x.get("path"), x.get("relative_path"), x.get("file"), default="")).lower(),
        )
    ]
    add_table(doc, ["Berkas Sumber", "Kategori", "Ukuran", "SHA-256"], rows, widths=[4.0, 1.2, 0.8, 2.0], font_size=7.2)


def add_appendix_metrics(doc: Document, metrics: dict[str, Any], recommendations: list[dict[str, Any]]):
    doc.add_heading("Lampiran C — Metrik Penting", level=1)
    rows = [
        ["Berkas sumber", metrics["source_files"]],
        ["Daftar periksa", metrics["checklists"]],
        ["Dieksekusi (selesai atau sebagian)", metrics["executed"]],
        ["Hasil sebagian", metrics["partial"]],
        ["Selesai", metrics["completed"]],
        ["Belum lengkap", metrics["incomplete"]],
        ["Temuan terkonfirmasi", metrics["findings"]],
        ["Record tinjauan/belum lengkap", metrics["review"]],
        ["Record dengan flag tinjauan", metrics.get("checklists_with_review_flag", 0)],
        ["Kesalahan parsing", metrics["parse_errors"]],
        ["Rekomendasi ChatGPT", len(recommendations)],
    ]
    add_table(doc, ["Metrik", "Nilai"], rows, widths=[4.8, 1.5])

    if recommendations:
        doc.add_heading("Distribusi Prioritas Rekomendasi", level=2)
        counts = recommendation_priority_counts(recommendations)
        rows2 = [[p, counts.get(p, 0)] for p in ("Critical", "High", "Medium", "Low", "Informational") if counts.get(p, 0)]
        add_table(doc, ["Prioritas", "Jumlah"], rows2, widths=[4.8, 1.5])


def add_appendix_review_items(doc: Document, checklists: list[dict[str, Any]]):
    doc.add_heading("Lampiran D — Item Tinjauan", level=1)
    review_items = build_review_items(checklists)
    if not review_items:
        doc.add_paragraph("Tidak terdapat item tinjauan yang tercatat.")
        return
    rows = [
        [checklist_id(item), checklist_title(item), checklist_status(item), truncate_with_marker(checklist_observation(item), 800) or "—"]
        for item in review_items
    ]
    add_table(doc, ["Daftar Periksa", "Judul", "Status", "Observasi"], rows, widths=[0.8, 2.0, 1.0, 3.5])


def add_appendix_recommendations(doc: Document, recommendations: list[dict[str, Any]]):
    doc.add_heading("Lampiran E — Indeks Rekomendasi Tinjauan Ahli", level=1)
    if not recommendations:
        doc.add_paragraph("Tidak ada berkas rekomendasi ChatGPT yang tervalidasi yang disertakan.")
        return
    rows = [
        [rec["id"], rec["title"], rec["priority"], rec["type"], ", ".join(str(x) for x in rec["checklist_ids"]), rec["status"]]
        for rec in recommendations
    ]
    add_table(doc, ["ID", "Judul", "Prioritas", "Jenis", "Daftar Periksa", "Status"], rows, widths=[0.55, 2.55, 0.8, 0.8, 1.1, 1.0])


# ---------------------------------------------------------------------------
# Run-preserving localization (keeps badges, bold/italic, hyperlinks, fields)
# ---------------------------------------------------------------------------

PHRASE_REPLACEMENTS: tuple[tuple[str, str], ...] = (
    ("PENETRATION TEST REPORT", "LAPORAN UJI PENETRASI"),
    ("Penetration Test Report", "Laporan Uji Penetrasi"),
    ("Executive Summary", "Ringkasan Eksekutif"),
    ("Scope & Rules of Engagement", "Ruang Lingkup & Aturan Pelaksanaan Pengujian"),
    ("Assessment Coverage", "Cakupan Pengujian"),
    ("Detailed Technical Results", "Hasil Teknis Terperinci"),
    ("Items Requiring Manual Review", "Item yang Memerlukan Tinjauan Manual"),
    ("Security Observations / Forensic Signals", "Observasi Keamanan / Sinyal Forensik"),
    ("Evidence / Data Consistency Notes", "Catatan Konsistensi Evidence / Data"),
    ("Final Sign-off Checklist", "Daftar Periksa Sign-off Akhir"),
    ("Retest / Verification Status", "Status Retest / Verifikasi"),
    ("Overall Conclusion", "Kesimpulan Umum"),
    ("Recommendation priority distribution", "Distribusi Prioritas Rekomendasi"),
    ("Evidence / Observation", "Evidence / Observasi"),
    ("Manual review required.", "Memerlukan tinjauan manual."),
    ("Page ", "Halaman "),
)


def _is_raw_evidence(value: str) -> bool:
    s = value.lstrip()
    return s.startswith("{") or '"requires_review"' in s or '"http_available"' in s or '"initial_status_code"' in s


def _translate_run_text(text: str) -> str:
    if not text or _is_raw_evidence(text):
        return text
    out = text
    for src, dst in PHRASE_REPLACEMENTS:
        if src in out:
            out = out.replace(src, dst)
    out = re.sub(r"\bChecklist Group\s+(\d+)\b", r"Kelompok Daftar Periksa \1", out)
    out = re.sub(r"\bChecklist\s+(\d{1,2}-\d{3})\b", r"Daftar Periksa \1", out)
    return out


def localize_report_document(doc: Document) -> None:
    def localize_paragraph(paragraph) -> None:
        if _is_raw_evidence(paragraph.text):
            return
        for run in paragraph.runs:
            if run.text:
                updated = _translate_run_text(run.text)
                if updated != run.text:
                    run.text = updated

    for paragraph in doc.paragraphs:
        localize_paragraph(paragraph)

    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                if _is_raw_evidence(cell.text):
                    continue
                for paragraph in cell.paragraphs:
                    localize_paragraph(paragraph)

    for section in doc.sections:
        for paragraph in section.footer.paragraphs:
            localize_paragraph(paragraph)


# ---------------------------------------------------------------------------
# Template handling
# ---------------------------------------------------------------------------

def find_placeholder_paragraph(doc: Document, tag: str):
    for paragraph in doc.paragraphs:
        if tag in paragraph.text:
            return paragraph
    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                for paragraph in cell.paragraphs:
                    if tag in paragraph.text:
                        return paragraph
    return None


def clear_document_body(doc: Document) -> None:
    body = doc._body._body
    for child in list(body):
        if child.tag == qn("w:sectPr"):
            continue
        body.remove(child)


def iter_report_blocks(doc: Document):
    body = doc._body._body
    for child in list(body):
        if child.tag == qn("w:sectPr"):
            continue
        yield child


def insert_blocks_at_placeholder(target_doc: Document, tag: str, source_doc: Document) -> None:
    placeholder = find_placeholder_paragraph(target_doc, tag)
    if placeholder is None:
        raise ValueError(f"Template tag {tag!r} tidak ditemukan di template.docx.")
    placeholder_element = placeholder._p
    for block in iter_report_blocks(source_doc):
        placeholder_element.addprevious(deepcopy(block))
    parent = placeholder_element.getparent()
    parent.remove(placeholder_element)


def build_body_document(
    template_path: Path,
    meta: dict[str, Any],
    metrics: dict[str, Any],
    checklists: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    recommendations: list[dict[str, Any]],
    evidence: dict[str, Any],
    evidence_path: Path,
    recommendation_path: Path | None,
    recommendation_errors: list[str],
    report_time: str,
    gemini_analysis: dict[str, Any] | None = None,
) -> Document:
    doc = Document(template_path)
    clear_document_body(doc)
    style_document(doc)

    add_cover(doc, meta, evidence_path, recommendation_path if recommendations else None, gemini_analysis=gemini_analysis)
    doc.add_page_break()

    add_executive_summary(doc, meta, metrics, checklists, findings, recommendations)
    add_scope_roe(doc, meta, evidence)
    add_methodology(doc, evidence, checklists)
    add_coverage(doc, checklists)
    add_detailed_results(doc, checklists)
    add_findings(doc, findings)
    add_manual_review(doc, checklists, recommendations)
    add_security_observations(doc, checklists)
    add_limitations(doc, evidence, checklists)
    add_recommendations(doc, recommendations)
    add_retest(doc, evidence)
    add_conclusion(doc, metrics, findings, checklists)
    add_consistency_notes(doc, evidence, metrics, recommendation_errors)
    add_signoff(doc, meta, metrics, report_time)
    add_gemini_advisory(doc, gemini_analysis)

    localize_report_document(doc)
    return doc


def build_appendix_document(
    template_path: Path,
    checklists: list[dict[str, Any]],
    source_files: list[dict[str, Any]],
    metrics: dict[str, Any],
    recommendations: list[dict[str, Any]],
) -> Document:
    doc = Document(template_path)
    clear_document_body(doc)
    style_document(doc)
    doc.add_page_break()

    add_appendix_checklist_matrix(doc, checklists)
    add_appendix_evidence_index(doc, source_files)
    add_appendix_metrics(doc, metrics, recommendations)
    add_appendix_review_items(doc, checklists)
    add_appendix_recommendations(doc, recommendations)

    localize_report_document(doc)
    return doc


# ---------------------------------------------------------------------------
# Report generation
# ---------------------------------------------------------------------------

def validate_project_identity(active: dict[str, Any], evidence: dict[str, Any]) -> None:
    active_id = str(active.get("project_id") or "").strip()
    evidence_id = first_nonempty(
        deep_get(evidence, "project.project_id"),
        deep_get(evidence, "project_metadata.assessment.yaml.project_id"),
        evidence.get("project_id"),
        default="",
    ).strip()
    if active_id and evidence_id and active_id != evidence_id:
        raise ValueError(
            f"Project identity mismatch: active-project.yaml={active_id!r}, evidence={evidence_id!r}."
        )


def generate_report(
    project_root: Path,
    active: dict[str, Any],
    evidence: dict[str, Any],
    evidence_path: Path,
    recommendations: list[dict[str, Any]],
    recommendation_errors: list[str],
    recommendation_path: Path | None,
    output_path: Path,
    template_path: Path,
    report_time: str,
    gemini_analysis: dict[str, Any] | None = None,
) -> None:
    checklists = extract_checklists(evidence, project_root=project_root)
    source_files = extract_source_files(evidence)
    findings = extract_findings(evidence)
    meta = extract_project_metadata(evidence, active, project_root=project_root)
    metrics = extract_metrics(evidence, checklists, source_files, findings)

    body_doc = build_body_document(
        template_path=template_path,
        meta=meta,
        metrics=metrics,
        checklists=checklists,
        findings=findings,
        recommendations=recommendations,
        evidence=evidence,
        evidence_path=evidence_path,
        recommendation_path=recommendation_path,
        recommendation_errors=recommendation_errors,
        report_time=report_time,
        gemini_analysis=gemini_analysis,
    )
    appendix_doc = build_appendix_document(
        template_path=template_path,
        checklists=checklists,
        source_files=source_files,
        metrics=metrics,
        recommendations=recommendations,
    )

    final_doc = Document(template_path)
    insert_blocks_at_placeholder(final_doc, BODYREPORT_TAG, body_doc)
    insert_blocks_at_placeholder(final_doc, LAMPIRANREPORT_TAG, appendix_doc)

    remaining = []
    for paragraph in final_doc.paragraphs:
        if BODYREPORT_TAG in paragraph.text:
            remaining.append(BODYREPORT_TAG)
        if LAMPIRANREPORT_TAG in paragraph.text:
            remaining.append(LAMPIRANREPORT_TAG)
    for table in final_doc.tables:
        for row in table.rows:
            for cell in row.cells:
                if BODYREPORT_TAG in cell.text:
                    remaining.append(BODYREPORT_TAG)
                if LAMPIRANREPORT_TAG in cell.text:
                    remaining.append(LAMPIRANREPORT_TAG)
    if remaining:
        raise RuntimeError("Template tag masih tersisa setelah proses generate: " + ", ".join(sorted(set(remaining))))

    ensure_dir(output_path.parent)
    final_doc.save(output_path)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Generate deterministic penetration-test Word report.")
    parser.add_argument("--project-root", default=None)
    parser.add_argument("--recommendation-file", default=None)
    parser.add_argument("--output", default=None)
    parser.add_argument("--template", default=None)
    parser.add_argument("--repo-root", default=None)
    parser.add_argument("--report-time", default=None, help="Optional ISO timestamp for deterministic sign-off.")
    parser.add_argument("--no-recommendations", action="store_true")
    parser.add_argument("--gemini-analyze", action="store_true", help="Collect compact evidence summary and request advisory analysis from Gemini API.")
    parser.add_argument("--gemini-model", default=None, help="Gemini model name (defaults to gemini_advisor.DEFAULT_MODEL / gemini-2.5-flash).")
    parser.add_argument("--gemini-timeout", type=int, default=60, help="HTTP timeout in seconds for Gemini API.")
    parser.add_argument("--save-gemini-analysis", default=None, help="Output JSON path for Gemini analysis (defaults to <project_root>/23-final-sign-off/gemini-analysis.json).")
    parser.add_argument("--version", action="version", version=f"%(prog)s {SCRIPT_VERSION}")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        repo_root = Path(args.repo_root).expanduser().resolve() if args.repo_root else find_repo_root(Path(__file__).resolve().parent)
        active = load_active_project(repo_root)
        project_root = resolve_project_root(repo_root, active, args.project_root)

        evidence, evidence_path = load_evidence(project_root)
        validate_project_identity(active, evidence)

        checklists = extract_checklists(evidence, project_root=project_root)
        source_files = extract_source_files(evidence)
        findings = extract_findings(evidence)

        recommendation_errors: list[str] = []
        recommendation_path: Path | None = None
        recommendations: list[dict[str, Any]] = []

        if not args.no_recommendations:
            project_id = first_nonempty(deep_get(evidence, "project.project_id"), evidence.get("project_id"), active.get("project_id"), default="")
            if args.recommendation_file:
                recommendation_path = Path(args.recommendation_file).expanduser()
                if not recommendation_path.is_absolute():
                    recommendation_path = repo_root / recommendation_path
                if recommendation_path.is_file():
                    rec_data = load_yaml(recommendation_path)
                    recommendations, recommendation_errors = validate_recommendations(rec_data, project_id, checklists, source_files, project_root)
                else:
                    recommendation_errors.append(f"Recommendation file not found: {recommendation_path}")
            else:
                recommendations, recommendation_errors, recommendation_path = load_optional_recommendations(
                    project_root, project_id, checklists, source_files
                )

        output_path = Path(args.output).expanduser() if args.output else project_root / FINAL_DIRNAME / OUTPUT_DOCX
        if not output_path.is_absolute():
            output_path = project_root / output_path

        template_path = (Path(args.template).expanduser() if args.template else repo_root / TEMPLATE_RELATIVE)
        if not template_path.is_absolute():
            template_path = repo_root / template_path
        template_path = template_path.resolve()
        if not template_path.is_file():
            raise FileNotFoundError(f"Template report tidak ditemukan: {template_path}")

        report_time = (args.report_time or "").strip() or utc_now_iso()

        gemini_analysis: dict[str, Any] | None = None
        gemini_out_path = (
            Path(args.save_gemini_analysis).expanduser()
            if args.save_gemini_analysis
            else project_root / FINAL_DIRNAME / GEMINI_ANALYSIS_FILE
        )
        if not gemini_out_path.is_absolute():
            gemini_out_path = project_root / gemini_out_path

        if args.gemini_analyze:
            advisor = _load_gemini_advisor()
            if advisor is None:
                print("[WARN] gemini_advisor.py tidak dapat dimuat; lanjutkan tanpa analisis Gemini.")
            else:
                model_name = (args.gemini_model or "").strip() or _default_gemini_model(advisor)
                try:
                    compact_payload = advisor.build_compact_payload(
                        evidence=evidence,
                        checklists=checklists,
                        findings=findings,
                    )
                    analyzed = advisor.analyze_with_gemini(
                        compact_payload,
                        model=model_name,
                        timeout=args.gemini_timeout,
                    )
                    if isinstance(analyzed, dict):
                        gemini_analysis = analyzed
                        advisor.save_analysis(gemini_out_path, gemini_analysis)
                        print(f"[PASS] Gemini analysis saved: {gemini_out_path}")
                except Exception as exc:
                    print(f"[WARN] Gemini analysis gagal ({exc}); lanjutkan pembuatan DOCX berbasis evidence.")

        if recommendation_errors:
            print(f"[WARN] Recommendation validation failed ({len(recommendation_errors)} issue(s)); excluded.")
            for error in recommendation_errors:
                print(f"       - {error}")

        generate_report(
            project_root=project_root,
            active=active,
            evidence=evidence,
            evidence_path=evidence_path,
            recommendations=recommendations,
            recommendation_errors=recommendation_errors,
            recommendation_path=recommendation_path,
            output_path=output_path,
            template_path=template_path,
            report_time=report_time,
            gemini_analysis=gemini_analysis,
        )
        print(f"[PASS] Word report generated: {output_path}")
        return 0
    except KeyboardInterrupt:
        print("\n[ABORT] Interrupted.")
        return 130
    except Exception as exc:
        print(f"[ERROR] {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
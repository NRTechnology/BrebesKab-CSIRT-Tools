#!/usr/bin/env python3
"""
BrebesKab-CSIRT-Tools — Deterministic Penetration Test Report Generator

Generates:
    <project_root>/23-final-sign-off/penetration-test-report.docx
    <project_root>/23-final-sign-off/gemini-analysis.json (optional, when --gemini-analyze is set)

Template:
    <repo_root>/reports/templates/template.docx

Template tags:
    {{BODYREPORT}}       -> isi laporan utama (termasuk pernyataan aman/tidak aman & reasoning)
    {{LAMPIRANREPORT}}   -> isi seluruh lampiran (setelah pernyataan keputusan & sign-off)

Primary inputs:
    .runtime/active-project.yaml
    <project_root>/23-final-sign-off/evidence.json
    <project_root>/23-final-sign-off/evidence.yaml   (fallback)
    <project_root>/23-final-sign-off/report-prompt.md
    <project_root>/23-final-sign-off/chatgpt-recommendation.yaml (optional)

Optional non-sensitive developer locator inputs (if present in 23-final-sign-off):
    finding-locations.json / checklist-locations.json -> {"07-003": {"area": "Authz", "route_hint": "...", "owner": "..."}}

Design principles:
- Evidence is the source of truth.
- This script never changes finding/checklist status in evidence.
- ChatGPT recommendations and Gemini advisory analysis are optional review material.
- Recommendations are validated before inclusion.
- Missing recommendation file or Gemini API failure does not prevent report generation.
- Dates/statuses are not invented from the report generation timestamp.
- The report is deterministic and suitable for repeatable generation.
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


SCRIPT_VERSION = "1.7.1"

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
TITLE_FONT_SIZE = 24
H1_FONT_SIZE = 16
H2_FONT_SIZE = 12.5
H3_FONT_SIZE = 10.5

MARGIN_TOP = 0.7
MARGIN_BOTTOM = 0.65
MARGIN_LEFT = 0.7
MARGIN_RIGHT = 0.7

PLACEHOLDER_RE = re.compile(r"\$\{[A-Za-z0-9_]+\}")
DEFAULT_SIGN_PLACEHOLDERS: dict[str, str] = {
    "${tanggal_naskah}": "[Tanggal Naskah]",
    "${ttd_pengirim1}": "",
    "${nama_pengirim1}": "[Nama Penyusun]",
    "${nip_pengirim1}": "[NIP Penyusun]",
    "${ttd_pengirim2}": "",
    "${nama_pengirim2}": "[Nama Kepala Bidang]",
    "${nip_pengirim2}": "[NIP Kepala Bidang]",
}

PHASE_DOMAIN_HINTS: dict[str, tuple[str, str]] = {
    "01": ("Persiapan & Scope", "Konfigurasi proyek, target, dan batas lingkungan."),
    "02": ("Recon & Exposure", "Header HTTP, fingerprinting, dan jejak aset publik."),
    "03": ("Transport & TLS", "Reverse proxy Nginx, redirect HTTP->HTTPS, sertifikat, dan header keamanan."),
    "04": ("Konten & Endpoint", "Routing aplikasi, handler endpoint, dan status respons."),
    "05": ("Input & Validasi", "Validasi parameter, upload, dan penanganan input."),
    "06": ("Autentikasi", "Alur login, kredensial, dan proteksi brute-force."),
    "07": ("Otorisasi & Akses Data", "Kontrol akses objek/record, middleware peran, dan query berbasis tenant/user."),
    "08": ("Manajemen Sesi & Cookie", "Atribut cookie (HttpOnly/Secure/SameSite), timeout, dan sesi konkuren."),
    "09": ("Konfigurasi & Error Handling", "Pesan galat, mode debug, dan hardening server."),
}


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
    return "gemini-3.5-flash-lite"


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
    return text[:limit].rstrip() + " ... [ringkas]"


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


def normalize_checklist_id(raw_id: Any) -> str:
    text = str(raw_id or "").strip()
    m = re.fullmatch(r"0?(\d+)-(\d+)", text)
    if not m:
        return text
    return f"{int(m.group(1)):02d}-{int(m.group(2)):03d}"


def _parse_obs_dict(obs: Any) -> dict[str, Any] | None:
    if isinstance(obs, dict):
        return obs
    if isinstance(obs, str):
        s = obs.strip()
        if s.startswith("{") and s.endswith("}"):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                return None
    return None


def format_observation_summary(obs: Any, *, max_len: int = 280) -> str:
    if obs is None or obs == "":
        return "—"
    parsed = _parse_obs_dict(obs)
    if parsed is None:
        text = re.sub(r"\s+", " ", str(obs)).strip()
        return truncate_with_marker(text, max_len)

    parts: list[str] = []
    if "result" in parsed:
        parts.append(f"hasil={parsed['result']}")
    elif "status" in parsed:
        parts.append(f"status={parsed['status']}")
    if "classification" in parsed:
        parts.append(f"klasifikasi={parsed['classification']}")

    validity = parsed.get("validity")
    if isinstance(validity, dict):
        v_status = validity.get("status")
        not_after = validity.get("not_after")
        if v_status or not_after:
            parts.append(f"tls={v_status or '-'} (exp {not_after or '-'})")

    if "redirects_to_https" in parsed:
        parts.append(f"redirect_https={parsed['redirects_to_https']}")
    if "final_url" in parsed:
        parts.append(f"url={parsed['final_url']}")

    for key in ("note", "summary", "statement", "reason"):
        val = parsed.get(key)
        if isinstance(val, str) and val.strip():
            parts.append(val.strip())
            break

    if not parts:
        compact = json.dumps(parsed, ensure_ascii=False, separators=(",", ":"))
        return truncate_with_marker(compact, max_len)

    joined = " | ".join(re.sub(r"\s+", " ", p).strip() for p in parts)
    return truncate_with_marker(joined, max_len)


def deduplicate_checklists(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for item in items:
        raw_id = safe_text(item.get("checklist_id") or item.get("id"), "")
        norm_id = normalize_checklist_id(raw_id) or raw_id
        if norm_id not in merged:
            copy_item = dict(item)
            copy_item["checklist_id"] = norm_id
            copy_item["id"] = norm_id
            merged[norm_id] = copy_item
            order.append(norm_id)
            continue

        cur = merged[norm_id]
        cur_obs = str(cur.get("observation") or "").strip()
        new_obs = str(item.get("observation") or "").strip()
        if (not cur_obs or cur_obs in {"—", "not-reported"}) and new_obs and new_obs not in {"—", "not-reported"}:
            cur["observation"] = item.get("observation")
        if str(cur.get("status") or "").strip() in {"", "—", "not-reported"} and str(item.get("status") or "").strip() not in {"", "—"}:
            cur["status"] = item.get("status")
        cur["finding"] = bool(cur.get("finding")) or bool(item.get("finding"))
        cur["requires_review"] = bool(cur.get("requires_review")) or bool(item.get("requires_review"))

    return [merged[k] for k in order]


def load_optional_location_map(project_root: Path) -> dict[str, dict[str, str]]:
    """Load optional non-sensitive developer locator map if present."""
    final_dir = project_root / FINAL_DIRNAME
    candidates = [
        final_dir / "finding-locations.json",
        final_dir / "checklist-locations.json",
        final_dir / "finding-locations.yaml",
    ]
    out: dict[str, dict[str, str]] = {}
    for path in candidates:
        if not path.is_file():
            continue
        try:
            raw = json.loads(path.read_text(encoding="utf-8-sig")) if path.suffix == ".json" else yaml.safe_load(path.read_text(encoding="utf-8-sig"))
        except Exception:
            continue
        if not isinstance(raw, dict):
            continue
        for key, val in raw.items():
            norm_key = normalize_checklist_id(key) or str(key).strip()
            if isinstance(val, dict):
                out[norm_key] = {
                    "area": safe_text(val.get("area") or val.get("module") or val.get("menu"), ""),
                    "route_hint": safe_text(val.get("route_hint") or val.get("endpoint_group") or val.get("controller"), ""),
                    "owner": safe_text(val.get("owner") or val.get("team"), ""),
                }
            elif isinstance(val, str) and val.strip():
                out[norm_key] = {"area": val.strip(), "route_hint": "", "owner": ""}
    return out


def infer_checklist_location(
    cid: str,
    item: dict[str, Any] | None = None,
    loc_map: dict[str, dict[str, str]] | None = None,
) -> dict[str, str]:
    """Return safe, non-exploitative location hints for developers."""
    norm_id = normalize_checklist_id(cid)
    loc_map = loc_map or {}
    if norm_id in loc_map:
        entry = dict(loc_map[norm_id])
    else:
        entry = {"area": "", "route_hint": "", "owner": ""}

    prefix = norm_id.split("-")[0] if "-" in norm_id else norm_id
    domain_name, dev_focus = PHASE_DOMAIN_HINTS.get(
        prefix,
        ("Area Checklist Umum", "Periksa konfigurasi & handler terkait pada proyek."),
    )
    if not entry.get("area"):
        entry["area"] = domain_name
    if not entry.get("route_hint"):
        refs = []
        if isinstance(item, dict):
            for k in ("evidence_files", "source_files", "files", "artifacts"):
                vals = item.get(k)
                if isinstance(vals, list):
                    refs.extend(normalize_relpath(x) for x in vals if normalize_relpath(x))
        entry["route_hint"] = ", ".join(refs[:2]) if refs else f"Belum dipetakan di evidence.json (fokus: {dev_focus})"
    if not entry.get("owner"):
        entry["owner"] = "Infra / Proxy" if prefix in {"02", "03", "09"} else ("Backend / Auth" if prefix in {"06", "07", "08"} else "App / QA")
    return entry


def build_evidence_locator_rows(
    checklists: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    loc_map: dict[str, dict[str, str]] | None = None,
) -> list[list[str]]:
    """Build concise, non-exploitative evidence & location rows for developers."""
    by_id = {checklist_id(item): item for item in checklists}
    prioritized_ids = ["03-006", "07-003", "07-005", "07-006", "08-001", "08-006"]
    rows: list[list[str]] = []
    seen: set[str] = set()

    for cid in prioritized_ids:
        item = by_id.get(cid)
        if not item:
            continue
        loc = infer_checklist_location(cid, item, loc_map)
        obs_dict = _parse_obs_dict(item.get("observation"))
        if cid == "03-006" and isinstance(obs_dict, dict) and obs_dict.get("redirects_to_https") is False:
            proof = "HTTP merespons tanpa redirect 301/308 ke HTTPS (cek vhost/reverse proxy)."
        else:
            proof = format_observation_summary(item.get("observation"), max_len=140)
        rows.append([
            cid,
            loc["area"],
            loc["owner"],
            loc["route_hint"],
            f"status={checklist_status(item)} | {proof}",
            "Bagian 4, 5, 7 & Lampiran A/D",
        ])
        seen.add(cid)

    # Ringkasan temuan terkonfirmasi (tanpa mengekspos payload/eksploitasi)
    finding_ids = [
        first_nonempty(f.get("id"), f.get("finding_id"), default=f"F-{i:03d}")
        for i, f in enumerate(findings, start=1)
    ]
    if finding_ids:
        rng = f"{finding_ids[0]} s.d. {finding_ids[-1]}" if len(finding_ids) > 1 else finding_ids[0]
        rows.append([
            rng,
            "Temuan Terkonfirmasi",
            "Backend / Infra",
            "Belum ada pemetaan menu/rute per-ID di evidence.json (opsional: finding-locations.json).",
            f"{len(findings)} catatan berstatus confirmed; cek metadata/lampiran artefak proyek.",
            "Bagian 6 & Lampiran B",
        ])

    # Ringkasan item belum lengkap / partial
    partial_ids = [checklist_id(i) for i in sort_checklists(checklists) if checklist_id(i) not in seen and checklist_status(i).lower() in {"partial", "incomplete"}]
    if partial_ids:
        rows.append([
            ", ".join(partial_ids[:6]) + ("..." if len(partial_ids) > 6 else ""),
            "Cakupan Partial / Fase Lanjutan",
            "QA / Ops",
            "Status server/fase lanjutan tertunda (maintenance); cek log job/runner.",
            f"{len(partial_ids)} checklist belum tuntas.",
            "Bagian 4, 11 & 13",
        ])

    return rows


def build_security_verdict(
    evidence: dict[str, Any],
    metrics: dict[str, Any],
    checklists: list[dict[str, Any]],
    findings: list[dict[str, Any]],
) -> dict[str, str]:
    project_metadata = evidence.get("project_metadata") if isinstance(evidence.get("project_metadata"), dict) else {}
    assessment_meta = project_metadata.get("assessment.yaml") if isinstance(project_metadata.get("assessment.yaml"), dict) else {}
    meta_status = str(assessment_meta.get("status") or "").strip()

    agg = evidence.get("aggregate") if isinstance(evidence.get("aggregate"), dict) else {}
    agg_counts = agg.get("high_level_counts") if isinstance(agg.get("high_level_counts"), dict) else {}
    agg_inc = agg_counts.get("incomplete_checklists")
    rec_inc = int(metrics.get("incomplete", 0) or 0)

    findings_count = len(findings)
    review_count = int(metrics.get("review", 0) or 0)
    partial_count = int(metrics.get("partial", 0) or 0)
    incomplete_count = rec_inc

    reasons: list[str] = []
    if findings_count > 0:
        reasons.append(
            f"Terdapat {findings_count} catatan temuan terkonfirmasi (F-001 s.d. F-{findings_count:03d}; "
            "rincian di Bagian 6, bukti ringkas di tabel Peta Bukti) yang belum seluruhnya tertutup bukti remediasi."
        )
    if review_count > 0:
        reasons.append(
            f"Terdapat {review_count} record tinjauan/belum lengkap (lihat Bagian 7 & Lampiran D) "
            "yang memerlukan validasi manual."
        )
    if partial_count > 0 or incomplete_count > 0:
        reasons.append(
            f"Cakupan belum tuntas (partial={partial_count}, belum lengkap={incomplete_count}; "
            "cek Bagian 4 & 13); fase lanjutan masih tertunda/maintenance."
        )
    if meta_status and meta_status.lower() not in {"completed", "complete", "closed"}:
        reasons.append(f"Status metadata assessment masih '{meta_status}', belum selaras dengan checklist selesai.")
    if agg_inc is not None and str(agg_inc).isdigit() and int(agg_inc) != rec_inc:
        reasons.append(f"Selisih hitungan incomplete: aggregate={agg_inc} vs record={rec_inc} (Bagian 13).")

    http_no_redirect = False
    for item in checklists:
        if normalize_checklist_id(item.get("checklist_id") or item.get("id")) == "03-006":
            obs_dict = _parse_obs_dict(item.get("observation"))
            if isinstance(obs_dict, dict) and obs_dict.get("redirects_to_https") is False:
                http_no_redirect = True
                break
    if http_no_redirect:
        reasons.append("Transport 03-006: layanan HTTP masih merespons tanpa redirect ke HTTPS (cek konfigurasi Nginx/proxy).")

    if findings_count > 0 or review_count > 0 or partial_count > 0 or incomplete_count > 0 or http_no_redirect:
        verdict = "BELUM AMAN — PERLU PERBAIKAN & RETEST"
        fill = "FDECEA"
    else:
        verdict = "BELUM DAPAT DINYATAKAN AMAN — PERLU KONFIRMASI KELENGKAPAN"
        fill = "FFF8E1"

    reasoning = (
        "Alasan: " + " ".join(reasons)
        if reasons
        else "Alasan: Tidak ada temuan terkonfirmasi, namun kelengkapan cakupan akhir belum diverifikasi untuk sign-off."
    )
    condition = (
        "Syarat sign-off aman: selesaikan bukti remediasi & verifikasi aman pada area 03-006 (redirect HTTPS), "
        "07-003/07-005/07-006 (kontrol akses data/otorisasi), 08-001/08-006 (cookie & sesi), tuntaskan item "
        "partial/fase lanjutan, sinkronkan metadata/aggregate, lalu dokumentasikan hasil retest."
    )
    return {"verdict": verdict, "reasoning": reasoning, "condition": condition, "fill": fill}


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
# Active project & evidence loading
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
    return {
        "path": path,
        "raw": data,
        "project_id": first_nonempty(data.get("project_id"), data.get("id"), nested.get("project_id"), nested.get("id"), default=""),
        "project_path": first_nonempty(
            data.get("project_path"), data.get("path"), data.get("root"), data.get("project_root"),
            nested.get("project_path"), nested.get("path"), nested.get("root"), nested.get("project_root"),
            default="",
        ),
    }


def resolve_project_root(repo_root: Path, active: dict[str, Any], explicit_project_root: str | None = None) -> Path:
    if explicit_project_root:
        candidate = Path(explicit_project_root).expanduser()
        return (candidate if candidate.is_absolute() else repo_root / candidate).resolve()
    project_path = active.get("project_path", "")
    if project_path:
        candidate = Path(project_path).expanduser()
        return (candidate if candidate.is_absolute() else repo_root / candidate).resolve()
    project_id = active.get("project_id", "")
    if project_id:
        return (repo_root / "projects" / project_id).resolve()
    raise ValueError("active-project.yaml must contain project_id or project_path.")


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
    return any(value is True or str(value).strip().lower() == "true" for value in listify(values))


def _first_status(values: Any) -> str:
    vals = [str(x).strip() for x in listify(values) if str(x).strip()]
    if not vals:
        return "—"
    preferred = ("completed", "complete", "passed", "pass", "closed", "partial", "incomplete", "in-progress", "in_progress", "failed", "review", "requires_review")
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


def load_checklist_definition_map(project_root: Path | None, evidence: dict[str, Any] | None = None) -> dict[str, dict[str, str]]:
    cache_key = str(project_root.resolve()) if project_root is not None else "__no_root__"
    if project_root is not None and cache_key in _CHECKLIST_DEF_CACHE:
        return _CHECKLIST_DEF_CACHE[cache_key]

    data_sources: list[tuple[str, dict[str, Any]]] = []
    excluded_parts = {".git", ".runtime", "evidence", "scans", "20-evidence-validation", "21-finding-review", "22-retest", "23-final-sign-off", "report", "findings", "retest", "scoring", "timeline"}
    if project_root is not None:
        candidates = [project_root / "checklist.yaml"]
        prep_dir = project_root / "01-preparation"
        if prep_dir.is_dir():
            candidates.extend(sorted(prep_dir.rglob("*checklist*.yaml")) + sorted(prep_dir.rglob("*checklist*.yml")))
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
            if candidate.is_file():
                try:
                    parsed = load_yaml(candidate)
                    if isinstance(parsed, dict):
                        data_sources.append((str(candidate), parsed))
                except Exception:
                    continue

    if isinstance(evidence, dict):
        pm = evidence.get("project_metadata")
        if isinstance(pm, dict):
            embedded = pm.get("checklist.yaml") or pm.get("checklist")
            if isinstance(embedded, dict):
                data_sources.append(("evidence.project_metadata.checklist.yaml", embedded))

    result: dict[str, dict[str, str]] = {}
    id_pattern = re.compile(r"^\d{1,2}-\d{3}$")
    title_keys = ("name", "title", "checklist_name", "label", "display_name")
    aspect_keys = ("objective", "purpose", "description", "test_objective", "testing_objective", "what_to_test", "test_scope", "scope", "verification", "verification_steps", "test_steps", "checks", "test", "assessment", "summary", "details")

    def scalar_text(v: Any) -> str:
        return "" if v is None or isinstance(v, (dict, list)) else str(v).strip()

    def text_value(v: Any) -> str:
        if v is None:
            return ""
        if isinstance(v, str):
            return v.strip()
        if isinstance(v, (int, float, bool)):
            return str(v)
        if isinstance(v, list):
            return "; ".join(x for x in (text_value(i) for i in v) if x)
        if isinstance(v, dict):
            parts: list[str] = []
            for k in aspect_keys:
                if k in v:
                    item = text_value(v[k])
                    if item and item not in parts:
                        parts.append(item)
            return "; ".join(parts)
        return str(v).strip()

    def walk(value: Any, parent_key: str = "") -> None:
        if isinstance(value, dict):
            norm_parent = normalize_checklist_id(parent_key)
            key_id = norm_parent if id_pattern.fullmatch(norm_parent) else ""
            field_id = normalize_checklist_id(first_nonempty(value.get("id"), value.get("checklist_id"), value.get("checklistId"), value.get("check_id"), default=""))
            cid = field_id if id_pattern.fullmatch(field_id) else key_id
            title = next((scalar_text(value.get(k)) for k in title_keys if scalar_text(value.get(k))), "")
            aspect_parts: list[str] = []
            for k in aspect_keys:
                if k in value:
                    cand = text_value(value[k])
                    if cand and cand not in aspect_parts:
                        aspect_parts.append(cand)
            if cid:
                cur = result.setdefault(cid, {})
                if title and (not cur.get("title") or cur["title"] == cid):
                    cur["title"] = title
                if aspect_parts and not cur.get("aspect"):
                    cur["aspect"] = "; ".join(aspect_parts)
            for k, child in value.items():
                walk(child, str(k))
        elif isinstance(value, list):
            for child in value:
                walk(child, parent_key)

    for _src, data in data_sources:
        walk(data)
    if project_root is not None:
        _CHECKLIST_DEF_CACHE[cache_key] = result
    return result


def _normalize_checklist_record(record: dict[str, Any], title_map: dict[str, str], definition_map: dict[str, dict[str, str]] | None = None) -> dict[str, Any]:
    cid = normalize_checklist_id(first_nonempty(record.get("checklist_id"), record.get("id"), default=""))
    result = _first_assessment_result(listify(record.get("assessment_results")))
    observation = json.dumps(result, ensure_ascii=False, sort_keys=True) if isinstance(result, dict) else safe_text(result, "")
    definition_map = definition_map or {}
    definition = definition_map.get(cid, {})
    record_title = first_nonempty(record.get("title"), record.get("name"), record.get("checklist"), default="")
    is_generic = bool(re.fullmatch(r"(Daftar Periksa|Checklist)\s+\d{1,2}-\d{3}", record_title, re.I))
    title = first_nonempty(definition.get("title") if is_generic or not record_title else record_title, title_map.get(cid), definition.get("title"), record_title, default=f"Daftar Periksa {cid}")
    aspect = first_nonempty(
        record.get("aspect"), record.get("objective"), record.get("purpose"), record.get("test_objective"),
        record.get("testing_objective"), record.get("what_to_test"), record.get("test_scope"), record.get("description"),
        record.get("verification"), record.get("test_steps"), record.get("checks"), definition.get("aspect"), default="",
    )
    normalized = dict(record)
    normalized.update({
        "id": cid, "checklist_id": cid, "title": title, "scope_description": aspect,
        "name": first_nonempty(record.get("name"), title_map.get(cid), default=f"Checklist {cid}"),
        "status": _first_status(listify(record.get("statuses"))),
        "assessment_result": result, "observation": observation,
        "finding": _bool_any(listify(record.get("findings"))),
        "requires_review": _bool_any(listify(record.get("requires_review"))),
        "metrics": record.get("metrics") if isinstance(record.get("metrics"), dict) else {},
    })
    return normalized


def extract_checklists(evidence: dict[str, Any], project_root: Path | None = None) -> list[dict[str, Any]]:
    definition_map = load_checklist_definition_map(project_root, evidence=evidence)
    title_map = {cid: d["title"] for cid, d in definition_map.items() if d.get("title")}
    raw_items: list[dict[str, Any]] = []

    agg = evidence.get("aggregate")
    if isinstance(agg, dict):
        cand = agg.get("checklists")
        if isinstance(cand, dict):
            for k, v in cand.items():
                if isinstance(v, dict):
                    item = dict(v)
                    item.setdefault("checklist_id", k)
                    raw_items.append(_normalize_checklist_record(item, title_map, definition_map))
        elif isinstance(cand, list):
            raw_items = [_normalize_checklist_record(x, title_map, definition_map) for x in cand if isinstance(x, dict)]

    if not raw_items:
        for cand in (evidence.get("checklists"), evidence.get("checklist"), deep_get(evidence, "assessment.checklists"), deep_get(evidence, "results.checklists"), deep_get(evidence, "data.checklists")):
            if isinstance(cand, list):
                raw_items = [_normalize_checklist_record(x, title_map, definition_map) for x in cand if isinstance(x, dict)]
                break
            if isinstance(cand, dict):
                raw_items = [_normalize_checklist_record(dict(v, checklist_id=k), title_map, definition_map) for k, v in cand.items() if isinstance(v, dict)]
                if raw_items:
                    break

    return deduplicate_checklists(raw_items)


def extract_source_files(evidence: dict[str, Any]) -> list[dict[str, Any]]:
    for path in ("source_files", "sources", "evidence_index", "files", "source_inventory"):
        cand = evidence.get(path)
        if isinstance(cand, list):
            return [x for x in cand if isinstance(x, dict)]
        if isinstance(cand, dict):
            return [dict(v, path=k) if isinstance(v, dict) else {"path": k, "value": v} for k, v in cand.items()]
    return []


def extract_findings(evidence: dict[str, Any]) -> list[dict[str, Any]]:
    agg = evidence.get("aggregate")
    cands = [agg.get("findings") if isinstance(agg, dict) else None, evidence.get("findings"), evidence.get("confirmed_findings"), evidence.get("security_findings")]
    for cand in cands:
        if isinstance(cand, list):
            return [x for x in cand if isinstance(x, dict)]
        if isinstance(cand, dict):
            return [dict(v, id=k) if isinstance(v, dict) else {"id": k, "detail": v} for k, v in cand.items() if v]
    return []


def extract_project_metadata(evidence: dict[str, Any], active: dict[str, Any], project_root: Path | None = None) -> dict[str, Any]:
    project = evidence.get("project") if isinstance(evidence.get("project"), dict) else {}
    metadata = evidence.get("project_metadata") if isinstance(evidence.get("project_metadata"), dict) else {}
    assessment = metadata.get("assessment.yaml") if isinstance(metadata.get("assessment.yaml"), dict) else {}
    target_file = metadata.get("target.yaml") if isinstance(metadata.get("target.yaml"), dict) else {}
    target = target_file.get("target") if isinstance(target_file.get("target"), dict) else {}
    scope_data = metadata.get("scope.yaml") or metadata.get("scope") or deep_get(evidence, "scope", "assessment.scope", "project.scope")
    roe_data = metadata.get("rules-of-engagement.yaml") or metadata.get("roe.yaml") or metadata.get("rules_of_engagement") or deep_get(evidence, "rules_of_engagement", "roe", "assessment.roe")

    if project_root is not None:
        if not scope_data:
            for cand in (project_root / "scope.yaml", project_root / "01-preparation" / "scope" / "scope.yaml", project_root / "scope" / "scope.yaml"):
                if cand.is_file():
                    try:
                        scope_data = load_yaml(cand)
                        break
                    except Exception:
                        continue
        if not roe_data:
            roe_cands = [project_root / "rules-of-engagement.yaml", project_root / "roe.yaml", project_root / "01-preparation" / "rules-of-engagement.yaml", project_root / "01-preparation" / "roe.yaml"]
            prep = project_root / "01-preparation"
            if prep.is_dir():
                roe_cands.extend(sorted(prep.rglob("*rules*engagement*.yaml")) + sorted(prep.rglob("*roe*.yaml")))
            for cand in roe_cands:
                if cand.is_file():
                    try:
                        roe_data = load_yaml(cand)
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


def extract_metrics(evidence: dict[str, Any], checklists: list[dict[str, Any]], source_files: list[dict[str, Any]], findings: list[dict[str, Any]]) -> dict[str, Any]:
    aggregate = evidence.get("aggregate") if isinstance(evidence.get("aggregate"), dict) else {}
    counts = aggregate.get("high_level_counts") if isinstance(aggregate.get("high_level_counts"), dict) else {}
    statuses = [checklist_status(x).strip().lower() for x in checklists]
    completed_statuses = {"completed", "complete", "passed", "pass", "closed"}
    incomplete_statuses = {"incomplete", "partial", "in-progress", "in_progress"}
    return {
        "source_files": len(source_files),
        "checklists": len(checklists),
        "executed": sum(s in completed_statuses or s == "partial" for s in statuses),
        "partial": statuses.count("partial"),
        "completed": sum(s in completed_statuses for s in statuses),
        "incomplete": sum(s in incomplete_statuses for s in statuses),
        "findings": len(findings),
        "checklists_with_finding": sum(checklist_finding(x) for x in checklists),
        "checklists_with_review_flag": sum(checklist_review(x) for x in checklists),
        "review": sum(checklist_review(x) or checklist_status(x).strip().lower() in {"review", "requires_review", "partial", "incomplete"} for x in checklists),
        "parse_errors": len(aggregate.get("parse_errors", [])) if isinstance(aggregate.get("parse_errors", []), list) else 0,
        "aggregate_counts": counts,
    }


def resolve_evidence_ref(project_root: Path, ref: str, source_files: list[dict[str, Any]]) -> bool:
    normalized = normalize_relpath(ref)
    if not normalized:
        return False
    inventory = {normalize_relpath(first_nonempty(x.get("path"), x.get("relative_path"), x.get("file"), default="")) for x in source_files if isinstance(x, dict)}
    return normalized in inventory or (project_root / normalized).is_file()


def validate_recommendations(data: dict[str, Any], project_id: str, checklists: list[dict[str, Any]], source_files: list[dict[str, Any]], project_root: Path | None = None) -> tuple[list[dict[str, Any]], list[str]]:
    errors: list[str] = []
    if data.get("schema") != RECOMMENDATION_SCHEMA:
        errors.append(f"schema must be {RECOMMENDATION_SCHEMA!r}, got {data.get('schema')!r}")
    if deep_get(data, "project.project_id") != project_id:
        errors.append(f"project.project_id mismatch: evidence={project_id!r}, recommendation={deep_get(data, 'project.project_id')!r}")
    recs = data.get("recommendations")
    if not isinstance(recs, list):
        return [], errors + ["recommendations must be a list."]
    valid_cids = {first_nonempty(x.get("checklist_id"), x.get("id"), default="") for x in checklists} - {""}
    seen: set[str] = set()
    valid: list[dict[str, Any]] = []
    req_fields = {"id", "title", "category", "priority", "checklist_ids", "type", "status", "evidence_refs", "observation", "recommendation", "rationale", "requires_manual_validation"}
    for i, rec in enumerate(recs, start=1):
        if not isinstance(rec, dict):
            errors.append(f"recommendations[{i}] is not an object.")
            continue
        missing = sorted(req_fields - set(rec.keys()))
        if missing:
            errors.append(f"recommendations[{i}] missing fields: {', '.join(missing)}")
            continue
        rid = safe_text(rec.get("id"), "")
        if not rid or rid in seen:
            errors.append(f"invalid or duplicate recommendation id: {rid!r}")
            continue
        seen.add(rid)
        if safe_text(rec.get("priority"), "") not in VALID_PRIORITIES:
            errors.append(f"{rid}: invalid priority")
        if safe_text(rec.get("type"), "") not in VALID_RECOMMENDATION_TYPES:
            errors.append(f"{rid}: invalid type")
        if safe_text(rec.get("status"), "") not in VALID_RECOMMENDATION_STATUSES:
            errors.append(f"{rid}: invalid status")
        for cid in listify(rec.get("checklist_ids")):
            norm_cid = normalize_checklist_id(cid)
            if str(cid) not in valid_cids and norm_cid not in valid_cids:
                errors.append(f"{rid}: checklist id {cid!r} not found.")
        for ref in listify(rec.get("evidence_refs")):
            if not resolve_evidence_ref(project_root or Path("."), str(ref), source_files):
                errors.append(f"{rid}: evidence ref not found: {ref}")
        valid.append(rec)
    return ([], errors) if errors else (valid, [])


def load_optional_recommendations(project_root: Path, project_id: str, checklists: list[dict[str, Any]], source_files: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[str], Path | None]:
    path = project_root / FINAL_DIRNAME / RECOMMENDATION_FILE
    if not path.is_file():
        return [], [], None
    try:
        data = load_yaml(path)
    except Exception as exc:
        return [], [f"Cannot parse recommendation file: {exc}"], path
    recs, errs = validate_recommendations(data, project_id, checklists, source_files, project_root)
    return recs, errs, path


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


def set_cell_margins(cell, top=75, start=85, bottom=75, end=85) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    tc_mar = tc_pr.first_child_found_in("w:tcMar") or OxmlElement("w:tcMar")
    if tc_mar.getparent() is None:
        tc_pr.append(tc_mar)
    for margin, value in (("top", top), ("start", start), ("bottom", bottom), ("end", end)):
        node = tc_mar.find(qn(f"w:{margin}")) or OxmlElement(f"w:{margin}")
        if node.getparent() is None:
            tc_mar.append(node)
        node.set(qn("w:w"), str(value))
        node.set(qn("w:type"), "dxa")


def set_repeat_table_header(row) -> None:
    tbl_header = OxmlElement("w:tblHeader")
    tbl_header.set(qn("w:val"), "true")
    row._tr.get_or_add_trPr().append(tbl_header)


def set_keep_with_next(paragraph) -> None:
    paragraph._p.get_or_add_pPr().append(OxmlElement("w:keepNext"))


def add_field(run, field: str) -> None:
    for tag, attrs in (("w:fldChar", {"w:fldCharType": "begin"}), ("w:instrText", {"xml:space": "preserve"}), ("w:fldChar", {"w:fldCharType": "end"})):
        el = OxmlElement(tag)
        for k, v in attrs.items():
            el.set(qn(k), v)
        if tag == "w:instrText":
            el.text = field
        run._r.append(el)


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
    normal = doc.styles["Normal"]
    normal.font.name = "Aptos"
    normal.font.size = Pt(BODY_FONT_SIZE)
    normal.paragraph_format.space_after = Pt(4.5)
    normal.paragraph_format.line_spacing = 1.08
    for style_name, size, color, before, after in (("Title", TITLE_FONT_SIZE, "1F2937", 0, 12), ("Heading 1", H1_FONT_SIZE, "17365D", 12, 6), ("Heading 2", H2_FONT_SIZE, "24527A", 9, 4), ("Heading 3", H3_FONT_SIZE, "365F91", 7, 3)):
        if style_name in doc.styles:
            st = doc.styles[style_name]
            st.font.name = "Aptos Display"
            st.font.size = Pt(size)
            st.font.color.rgb = RGBColor.from_string(color)
            st.font.bold = True
            st.paragraph_format.space_before = Pt(before)
            st.paragraph_format.space_after = Pt(after)
    for name, base, size in (("Report Small", "Normal", SMALL_FONT_SIZE), ("Report Table", "Normal", TABLE_FONT_SIZE)):
        st = doc.styles[name] if name in doc.styles else doc.styles.add_style(name, WD_STYLE_TYPE.PARAGRAPH)
        st.base_style = doc.styles[base]
        st.font.name = "Aptos"
        st.font.size = Pt(size)
        st.paragraph_format.space_after = Pt(2)
    p = section.footer.paragraphs[0]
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
    p.paragraph_format.space_before = Pt(45)
    p.paragraph_format.space_after = Pt(12)
    set_run_font(p.add_run(text), TITLE_FONT_SIZE, bold=True)
    if subtitle:
        p2 = doc.add_paragraph()
        p2.alignment = WD_ALIGN_PARAGRAPH.CENTER
        set_run_font(p2.add_run(subtitle), 12, italic=True)


def add_label_value(doc: Document, label: str, value: Any):
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(2)
    set_run_font(p.add_run(f"{label}: "), BODY_FONT_SIZE, bold=True)
    set_run_font(p.add_run(safe_text(value)), BODY_FONT_SIZE)


def add_bullet(doc: Document, text: str, level: int = 0):
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Inches(0.22 + 0.22 * level)
    p.paragraph_format.first_line_indent = Inches(-0.16)
    p.paragraph_format.space_after = Pt(2)
    set_run_font(p.add_run("• "), BODY_FONT_SIZE)
    set_run_font(p.add_run(text), BODY_FONT_SIZE)


def add_numbered(doc: Document, text: str, number: int):
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Inches(0.24)
    p.paragraph_format.first_line_indent = Inches(-0.24)
    p.paragraph_format.space_after = Pt(2)
    set_run_font(p.add_run(f"{number}. "), BODY_FONT_SIZE)
    set_run_font(p.add_run(text), BODY_FONT_SIZE)


def add_note_box(doc: Document, title: str, body: str, fill="EAF2F8"):
    table = doc.add_table(rows=1, cols=1)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    cell = table.cell(0, 0)
    set_cell_shading(cell, fill)
    set_cell_margins(cell, 110, 140, 110, 140)
    set_run_font(cell.paragraphs[0].add_run(title), 9.2, bold=True)
    set_run_font(cell.add_paragraph().add_run(body), 8.6)
    doc.add_paragraph().paragraph_format.space_after = Pt(0)


def add_table(doc: Document, headers: list[str], rows: list[list[Any]], widths: list[float] | None = None, header_fill="17365D", font_size=TABLE_FONT_SIZE):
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
            for j, part in enumerate(safe_text(value).split("\n")):
                if j:
                    p.add_run().add_break()
                set_run_font(p.add_run(part), font_size)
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
    mapping = {"completed": "2E7D32", "complete": "2E7D32", "pass": "2E7D32", "passed": "2E7D32", "incomplete": "C62828", "partial": "EF6C00", "review": "EF6C00", "requires_review": "EF6C00", "requires_validation": "EF6C00"}
    fill = mapping.get(status.lower(), "607D8B")
    r = paragraph.add_run(f" {status} ")
    set_run_font(r, 8, bold=True)
    r.font.color.rgb = RGBColor(255, 255, 255)
    shd = OxmlElement("w:shd")
    shd.set(qn("w:fill"), fill)
    r._element.get_or_add_rPr().append(shd)


# ---------------------------------------------------------------------------
# Checklist accessors & report sections
# ---------------------------------------------------------------------------

def checklist_id(item: dict[str, Any]) -> str:
    val = first_nonempty(item.get("checklist_id"), item.get("id"), default="—")
    return "—" if val == "—" else (normalize_checklist_id(val) or val)

def checklist_title(item: dict[str, Any]) -> str:
    return first_nonempty(item.get("title"), item.get("name"), item.get("checklist"), item.get("description"), default="—")

def checklist_status(item: dict[str, Any]) -> str:
    return first_nonempty(item.get("status"), item.get("assessment_status"), item.get("result"), default="—")

def checklist_review(item: dict[str, Any]) -> bool:
    v = item.get("requires_review")
    return v is True or str(v).lower() == "true"

def checklist_finding(item: dict[str, Any]) -> bool:
    v = item.get("finding")
    return v is True or str(v).lower() == "true"

def checklist_observation(item: dict[str, Any]) -> str:
    return first_nonempty(item.get("observation"), item.get("summary"), item.get("result_summary"), item.get("details"), item.get("assessment"), default="")

def sort_checklists(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(items, key=lambda item: ([int(x) for x in re.findall(r"\d+", checklist_id(item))], checklist_id(item)))

def build_review_items(checklists: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [i for i in checklists if checklist_review(i) or checklist_status(i).lower() in {"review", "requires_review", "partial", "incomplete"}]

def build_incomplete_items(checklists: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [i for i in checklists if checklist_status(i).lower() in {"incomplete", "partial", "in-progress", "in_progress"}]

def recommendation_priority_counts(recs: list[dict[str, Any]]) -> Counter:
    return Counter(safe_text(x.get("priority")) for x in recs)


def add_cover(doc: Document, meta: dict[str, Any], evidence_path: Path, recommendation_path: Path | None, gemini_analysis: dict[str, Any] | None = None):
    add_title(doc, "LAPORAN UJI PENETRASI", "BrebesKab-CSIRT-Tools — Pengujian Berbasis Evidence")
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    set_run_font(p.add_run(meta["application"]), 18, bold=True)
    p2 = doc.add_paragraph()
    p2.alignment = WD_ALIGN_PARAGRAPH.CENTER
    set_run_font(p2.add_run(meta["target"]), 11)
    ai_status = "Disertakan (ChatGPT + Gemini Advisory)" if recommendation_path and gemini_analysis else ("Disertakan (ChatGPT)" if recommendation_path else ("Disertakan (Gemini Advisory)" if gemini_analysis else "Tidak disediakan"))
    doc.add_paragraph()
    add_table(doc, ["Atribut Pengujian", "Nilai"], [
        ["ID Proyek", meta["project_id"]], ["Jenis Pengujian", meta["assessment_type"]],
        ["Lingkungan", meta["environment"]], ["Penguji", meta["tester"]],
        ["Peninjau", meta["reviewer"]], ["Evidence Dibuat", meta["generated_at"]],
        ["Sumber Evidence", evidence_path.name], ["Tinjauan Berbantuan AI", ai_status],
    ], widths=[2.0, 4.8])
    add_note_box(doc, "Prinsip Penting Laporan", "Laporan ini dibuat berdasarkan evidence yang dikumpulkan. Tidak adanya temuan terkonfirmasi bukan berarti target dijamin aman. Item yang ditandai untuk ditinjau memerlukan validasi manusia sebelum kesimpulan keamanan akhir ditetapkan.")


def add_executive_summary(doc: Document, meta: dict[str, Any], metrics: dict[str, Any], checklists: list[dict[str, Any]], findings: list[dict[str, Any]], recommendations: list[dict[str, Any]], verdict: dict[str, str], loc_map: dict[str, dict[str, str]] | None = None):
    doc.add_heading("1. Ringkasan Eksekutif", level=1)
    add_note_box(doc, f"Status Keamanan: {verdict['verdict']}", f"{verdict['reasoning']}\n\n{verdict['condition']}", fill=verdict["fill"])
    doc.add_paragraph(
        f"Evidence pengujian berisi {len(findings)} catatan temuan terkonfirmasi. "
        f"Cakupan: {metrics['checklists']} daftar periksa; {metrics['completed']} selesai; "
        f"{metrics['incomplete']} belum lengkap; {metrics['review']} tinjauan/belum lengkap; "
        f"{metrics['findings']} catatan temuan; {metrics['parse_errors']} kesalahan parsing."
    )
    locator_rows = build_evidence_locator_rows(checklists, findings, loc_map)
    if locator_rows:
        doc.add_heading("Peta Bukti & Lokasi Investigasi (Ringkas)", level=2)
        add_table(
            doc,
            ["ID / Rentang", "Domain", "Tim", "Petunjuk Lokasi / Rute", "Bukti Aman (Non-Eksploitasi)", "Rujukan"],
            locator_rows,
            widths=[0.9, 1.15, 0.85, 1.55, 1.45, 0.9],
            font_size=7.0,
        )
    if recommendations:
        counts = recommendation_priority_counts(recommendations)
        add_label_value(doc, "Tinjauan ahli ChatGPT", f"{len(recommendations)} rekomendasi ({', '.join(f'{k}: {v}' for k, v in counts.items())})")
    add_note_box(doc, "Batas Interpretasi", "Evidence seperti respons HTTP 200, refleksi payload, atau sertifikat valid bukan otomatis kerentanan maupun jaminan keamanan menyeluruh.", fill="FFF8E1")


def _render_metadata_block(doc: Document, title: str, value: Any) -> None:
    doc.add_paragraph(title)
    if isinstance(value, dict):
        for k, v in value.items():
            add_label_value(doc, str(k), format_observation_summary(v, max_len=450) if isinstance(v, (dict, list)) else v)
    elif isinstance(value, list):
        for item in value:
            add_bullet(doc, format_observation_summary(item, max_len=400))
    elif value not in (None, ""):
        doc.add_paragraph(clean_multiline(value))


def add_scope_roe(doc: Document, meta: dict[str, Any], evidence: dict[str, Any]):
    doc.add_heading("2. Ruang Lingkup & Aturan Pelaksanaan Pengujian", level=1)
    for lbl, k in (("ID Proyek", "project_id"), ("Aplikasi", "application"), ("Target", "target"), ("Jenis Pengujian", "assessment_type"), ("Lingkungan", "environment")):
        add_label_value(doc, lbl, meta[k])
    doc.add_heading("2.1 Ruang Lingkup Pengujian", level=2)
    if meta.get("scope") not in (None, "", {}, []):
        _render_metadata_block(doc, "Ringkasan metadata scope proyek:", meta["scope"])
    else:
        add_note_box(doc, "Ruang lingkup belum terdokumentasi lengkap", "Lengkapi metadata scope secara manual sebelum sign-off.", fill="FFF8E1")
    doc.add_heading("2.2 Aturan Pelaksanaan Pengujian", level=2)
    if meta.get("roe") not in (None, "", {}, []):
        _render_metadata_block(doc, "Ringkasan metadata Rules of Engagement:", meta["roe"])
    else:
        add_note_box(doc, "Rules of Engagement belum terdokumentasi", "Lengkapi RoE secara manual.", fill="FFF8E1")


def add_methodology(doc: Document, evidence: dict[str, Any], checklists: list[dict[str, Any]]):
    doc.add_heading("3. Metodologi", level=1)
    doc.add_paragraph("Laporan ini disusun secara deterministik berdasarkan record daftar periksa, metadata proyek, dan evidence yang telah divalidasi.")
    for idx, step in enumerate(("Memuat metadata proyek aktif dan paket evidence.", "Menormalisasi & mendeduplikasi ID daftar periksa.", "Memvalidasi rekomendasi eksternal opsional.", "Menyusun keputusan keamanan, bagian utama, sign-off, dan lampiran."), start=1):
        add_numbered(doc, step, idx)


def checklist_scope_description(item: dict[str, Any]) -> str:
    aspect = first_nonempty(
        item.get("scope_description"),
        item.get("objective"),
        item.get("description"),
        item.get("verification"),
        item.get("test_scope"),
        default="",
    )
    if aspect:
        return aspect
    cid = checklist_id(item)
    prefix = cid.split("-")[0] if "-" in cid else cid
    domain_name, dev_focus = PHASE_DOMAIN_HINTS.get(
        prefix,
        ("Area Checklist Umum", "Pemeriksaan konfigurasi, kontrol akses, dan perilaku aplikasi terkait."),
    )
    obs_summary = format_observation_summary(item.get("observation"), max_len=140)
    if obs_summary and obs_summary != "—":
        return f"{domain_name} — {dev_focus} (ringkasan bukti: {obs_summary})"
    return f"{domain_name} — {dev_focus} (definisi katalog ID {cid} belum tercantum di checklist.yaml)."


def add_coverage(doc: Document, checklists: list[dict[str, Any]]):
    doc.add_heading("4. Cakupan Pengujian", level=1)
    rows = [[checklist_id(i), checklist_title(i), checklist_scope_description(i), checklist_status(i), "Ya" if checklist_review(i) else "Tidak", "Ya" if checklist_finding(i) else "Tidak"] for i in sort_checklists(checklists)]
    if rows:
        add_table(doc, ["ID", "Nama Daftar Periksa", "Aspek/Objek yang Diuji", "Status", "Tinjauan", "Temuan"], rows, widths=[0.6, 1.25, 3.15, 0.72, 0.54, 0.54], font_size=7.2)


def add_detailed_results(doc: Document, checklists: list[dict[str, Any]]):
    doc.add_heading("5. Hasil Teknis Terperinci", level=1)
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in sort_checklists(checklists):
        cid = checklist_id(item)
        grouped[cid.split("-")[0] if "-" in cid else cid].append(item)
    for prefix in sorted(grouped, key=lambda x: [int(n) for n in re.findall(r"\d+", x)] or [999]):
        doc.add_heading(f"Kelompok Daftar Periksa {prefix}", level=2)
        for item in grouped[prefix]:
            p = doc.add_paragraph()
            set_keep_with_next(p)
            set_run_font(p.add_run(f"{checklist_id(item)} — {checklist_title(item)}"), H3_FONT_SIZE, bold=True)
            p2 = doc.add_paragraph()
            p2.add_run("Status: ").bold = True
            add_status_badge(p2, checklist_status(item))
            if checklist_review(item):
                p2.add_run("  Memerlukan tinjauan manual.")
            obs = checklist_observation(item)
            if obs:
                p3 = doc.add_paragraph()
                p3.add_run("Observasi: ").bold = True
                p3.add_run(format_observation_summary(obs, max_len=420))


def add_findings(doc: Document, findings: list[dict[str, Any]], loc_map: dict[str, dict[str, str]] | None = None):
    doc.add_heading("6. Temuan", level=1)
    if not findings:
        add_note_box(doc, "Tidak Terdapat Temuan Terkonfirmasi", "Paket evidence tidak berisi temuan terkonfirmasi.", fill="E8F5E9")
        return
    has_detail = any(first_nonempty(f.get("description"), f.get("observation"), f.get("summary"), default="") for f in findings)
    if not has_detail:
        doc.add_paragraph(
            "Catatan temuan berikut memuat ID & status terstruktur pada evidence.json. "
            "Untuk membantu developer tanpa mengekspos detail eksploitasi, kolom Lokasi/Rute menggunakan "
            "pemetaan opsional (finding-locations.json) atau menandai bahwa pemetaan menu perlu dilengkapi saat retest."
        )
        rows = []
        for i, f in enumerate(findings, start=1):
            fid = first_nonempty(f.get("id"), f.get("finding_id"), default=f"F-{i:03d}")
            loc = infer_checklist_location(fid, f, loc_map)
            rows.append([
                fid,
                first_nonempty(f.get("title"), f.get("name"), default=f"Temuan {i}"),
                first_nonempty(f.get("severity"), f.get("priority"), default="—"),
                first_nonempty(f.get("status"), default="confirmed"),
                f"{loc['area']} ({loc['owner']})",
                loc["route_hint"],
            ])
        add_table(doc, ["ID", "Judul", "Severity", "Status", "Domain / Tim", "Lokasi / Rute"], rows, widths=[0.8, 1.85, 0.75, 0.85, 1.15, 1.4], font_size=7.3)
        return
    for idx, f in enumerate(findings, start=1):
        doc.add_heading(f"{idx}. {first_nonempty(f.get('title'), f.get('name'), default=f'Temuan {idx}')}", level=2)
        add_label_value(doc, "ID", first_nonempty(f.get("id"), f.get("finding_id"), default=f"F-{idx:03d}"))
        add_label_value(doc, "Status", first_nonempty(f.get("status"), default="confirmed"))


def add_manual_review(doc: Document, checklists: list[dict[str, Any]], recommendations: list[dict[str, Any]]):
    doc.add_heading("7. Item yang Memerlukan Tinjauan Manual", level=1)
    review_items = build_review_items(checklists)
    if review_items:
        rows = [[checklist_id(i), checklist_title(i), checklist_status(i), "Ya" if checklist_finding(i) else "Tidak", format_observation_summary(checklist_observation(i), max_len=240)] for i in review_items]
        add_table(doc, ["Daftar Periksa", "Judul", "Status", "Temuan", "Ringkasan Observasi"], rows, widths=[0.75, 1.85, 0.85, 0.65, 2.7], font_size=7.5)
    incomplete = build_incomplete_items(checklists)
    if incomplete:
        doc.add_heading("Cakupan Belum Lengkap", level=2)
        for i in incomplete:
            add_bullet(doc, f"{checklist_id(i)} — {checklist_title(i)} (status: {checklist_status(i)})")


def add_security_observations(doc: Document, checklists: list[dict[str, Any]]):
    doc.add_heading("8. Observasi Keamanan / Sinyal Forensik", level=1)
    flagged = [i for i in sort_checklists(checklists) if checklist_finding(i) or checklist_review(i) or checklist_id(i) in {"02-007", "03-008", "03-010"}]
    for i in flagged:
        obs = checklist_observation(i)
        if obs and obs != "not-reported":
            p = doc.add_paragraph()
            set_run_font(p.add_run(f"{checklist_id(i)} — {checklist_title(i)}: "), 9, bold=True)
            p.add_run(format_observation_summary(obs, max_len=450))


def add_limitations(doc: Document, evidence: dict[str, Any], checklists: list[dict[str, Any]]):
    doc.add_heading("9. Keterbatasan", level=1)
    for b in (
        "Cakupan setelah Fase 09 masih tertunda/maintenance sehingga kesimpulan berlaku terbatas pada evidence yang tersedia.",
        "Item tinjauan manual bukan otomatis kerentanan terkonfirmasi.",
        "Evidence terbatas pada waktu pengambilan sampel dan aturan RoE yang berlaku.",
    ):
        add_bullet(doc, b)


def add_recommendations(doc: Document, recommendations: list[dict[str, Any]]):
    doc.add_heading("10. Rekomendasi", level=1)
    if not recommendations:
        doc.add_paragraph("Tidak ada berkas rekomendasi eksternal yang disediakan. Laporan mengacu pada evidence dan bagian 14a (jika diaktifkan).")
        return
    for rec in recommendations:
        add_bullet(doc, f"{rec['id']} [{rec['priority']}] {rec['title']}: {clean_multiline(rec['recommendation'])}")


def add_retest(doc: Document, evidence: dict[str, Any]):
    doc.add_heading("11. Status Retest / Verifikasi", level=1)
    doc.add_paragraph("Tidak terdapat dataset retest terpisah dalam paket evidence. Dokumen ini merupakan laporan pengujian awal.")


def add_conclusion(doc: Document, metrics: dict[str, Any], findings: list[dict[str, Any]], checklists: list[dict[str, Any]], verdict: dict[str, str], loc_map: dict[str, dict[str, str]] | None = None):
    doc.add_heading("12. Kesimpulan Umum", level=1)
    add_note_box(doc, f"Keputusan Akhir Sementara: {verdict['verdict']}", f"{verdict['reasoning']}\n\n{verdict['condition']}", fill=verdict["fill"])
    locator_rows = build_evidence_locator_rows(checklists, findings, loc_map)
    if locator_rows:
        doc.add_paragraph("Ringkasan titik pemeriksaan untuk tim pengembang & retest:")
        add_table(
            doc,
            ["ID / Rentang", "Domain", "Tim", "Petunjuk Lokasi / Rute", "Bukti Aman (Non-Eksploitasi)", "Rujukan"],
            locator_rows,
            widths=[0.9, 1.15, 0.85, 1.55, 1.45, 0.9],
            font_size=7.0,
        )


def add_consistency_notes(doc: Document, evidence: dict[str, Any], metrics: dict[str, Any], recommendation_errors: list[str]):
    doc.add_heading("13. Catatan Konsistensi Evidence / Data", level=1)
    pm = evidence.get("project_metadata") if isinstance(evidence.get("project_metadata"), dict) else {}
    am = pm.get("assessment.yaml") if isinstance(pm.get("assessment.yaml"), dict) else {}
    status = first_nonempty(am.get("status"), default="")
    if status:
        add_label_value(doc, "Status pengujian pada metadata", status)
    agg = (evidence.get("aggregate") or {}).get("high_level_counts") or {}
    if isinstance(agg, dict) and agg.get("incomplete_checklists") is not None:
        add_label_value(doc, "Perbandingan incomplete (aggregate vs record)", f"aggregate={agg.get('incomplete_checklists')}; record={metrics.get('incomplete', 0)}")
    if recommendation_errors:
        add_note_box(doc, "Rekomendasi Dikecualikan", "\n".join(f"• {e}" for e in recommendation_errors), fill="FFEBEE")


def add_signoff(doc: Document, meta: dict[str, Any], metrics: dict[str, Any], report_time: str):
    doc.add_heading("14. Daftar Periksa Sign-off Akhir", level=1)
    add_table(doc, ["Kontrol", "Status"], [
        ["Paket Evidence Dibuat", "Ya"],
        ["Temuan Terkonfirmasi Tercatat", "Ya" if metrics["findings"] > 0 else "Tidak"],
        ["Daftar Periksa Ber-flag Tinjauan", "Ya" if metrics.get("checklists_with_review_flag", 0) > 0 else "Tidak"],
        ["Cakupan Daftar Periksa Belum Lengkap", "Ya" if metrics["incomplete"] > 0 else "Tidak"],
        ["Tinjauan Akhir oleh Manusia Diperlukan", "Ya"],
    ], widths=[4.8, 1.8])
    add_label_value(doc, "Peninjau", meta["reviewer"])
    add_label_value(doc, "Waktu pembuatan laporan", report_time)


def add_gemini_advisory(doc: Document, gemini_analysis: dict[str, Any] | None):
    doc.add_heading("14a. Analisis Tambahan Gemini (Advisory)", level=1)
    if not gemini_analysis:
        doc.add_paragraph("Analisis tambahan Gemini tidak dijalankan pada run ini.")
        return
    add_note_box(doc, "Catatan Advisory AI (Bukan Temuan Terkonfirmasi)", f"Model: {gemini_analysis.get('model_used', 'gemini')}. Bersifat saran triase/retest.", fill="F3E5F5")
    if gemini_analysis.get("executive_brief"):
        doc.add_paragraph(clean_multiline(gemini_analysis["executive_brief"]))
    actions = gemini_analysis.get("prioritized_actions")
    if isinstance(actions, list) and actions:
        rows = []
        for idx, act in enumerate(actions, start=1):
            if not isinstance(act, dict):
                continue
            cids = ", ".join(str(x) for x in act.get("checklist_ids", [])) if isinstance(act.get("checklist_ids"), list) else safe_text(act.get("checklist_ids"))
            detail = f"{safe_text(act.get('rationale'), '')}\nValidasi: {clean_multiline(act.get('validation_steps'))}"
            rows.append([safe_text(act.get("id"), f"A-{idx:02d}"), safe_text(act.get("priority"), "—"), safe_text(act.get("title"), "—"), cids, truncate_with_marker(detail, 700)])
        add_table(doc, ["ID", "Prioritas", "Aksi", "Checklist", "Alasan & Validasi"], rows, widths=[0.6, 0.75, 1.65, 0.85, 2.95], font_size=7.4)
    if gemini_analysis.get("retest_after_maintenance"):
        add_label_value(doc, "Rencana Retest Pasca-Maintenance", clean_multiline(gemini_analysis["retest_after_maintenance"]))


# ---------------------------------------------------------------------------
# Appendices (rendered AFTER body verdict & sign-off)
# ---------------------------------------------------------------------------

def add_appendix_checklist_matrix(doc: Document, checklists: list[dict[str, Any]]):
    doc.add_heading("Lampiran A — Matriks Daftar Periksa", level=1)
    rows = [[checklist_id(i), checklist_title(i), checklist_status(i), "Ya" if checklist_review(i) else "Tidak", "Ya" if checklist_finding(i) else "Tidak", format_observation_summary(checklist_observation(i), max_len=220)] for i in sort_checklists(checklists)]
    add_table(doc, ["ID", "Judul", "Status", "Tinjauan", "Temuan", "Ringkasan Observasi"], rows, widths=[0.65, 1.8, 0.8, 0.55, 0.55, 2.45], font_size=7.2)


def add_appendix_evidence_index(doc: Document, source_files: list[dict[str, Any]]):
    doc.add_heading("Lampiran B — Indeks Evidence", level=1)
    if not source_files:
        doc.add_paragraph("Tidak terdapat inventaris berkas sumber.")
        return
    rows = [[normalize_relpath(first_nonempty(x.get("path"), x.get("file"), default="—")), first_nonempty(x.get("category"), x.get("type"), default="—"), first_nonempty(x.get("size"), default="—"), first_nonempty(x.get("sha256"), default="—")] for x in sorted(source_files, key=lambda r: normalize_relpath(first_nonempty(r.get("path"), r.get("file"), default="")).lower())]
    add_table(doc, ["Berkas Sumber", "Kategori", "Ukuran", "SHA-256"], rows, widths=[3.6, 1.1, 0.7, 1.4], font_size=7.0)


def add_appendix_metrics(doc: Document, metrics: dict[str, Any], recommendations: list[dict[str, Any]]):
    doc.add_heading("Lampiran C — Metrik Penting", level=1)
    add_table(doc, ["Metrik", "Nilai"], [
        ["Berkas sumber", metrics["source_files"]], ["Daftar periksa", metrics["checklists"]],
        ["Selesai", metrics["completed"]], ["Hasil sebagian", metrics["partial"]],
        ["Belum lengkap", metrics["incomplete"]], ["Temuan terkonfirmasi", metrics["findings"]],
        ["Record tinjauan/belum lengkap", metrics["review"]], ["Kesalahan parsing", metrics["parse_errors"]],
        ["Rekomendasi ChatGPT", len(recommendations)],
    ], widths=[4.8, 1.8])


def add_appendix_review_items(doc: Document, checklists: list[dict[str, Any]]):
    doc.add_heading("Lampiran D — Item Tinjauan", level=1)
    items = build_review_items(checklists)
    if items:
        add_table(doc, ["Daftar Periksa", "Judul", "Status", "Ringkasan Observasi"], [[checklist_id(i), checklist_title(i), checklist_status(i), format_observation_summary(checklist_observation(i), max_len=280)] for i in items], widths=[0.8, 1.9, 0.9, 3.2], font_size=7.3)


def add_appendix_recommendations(doc: Document, recommendations: list[dict[str, Any]]):
    doc.add_heading("Lampiran E — Indeks Rekomendasi Tinjauan Ahli", level=1)
    if not recommendations:
        doc.add_paragraph("Tidak ada berkas rekomendasi ChatGPT yang tervalidasi.")
        return
    add_table(doc, ["ID", "Judul", "Prioritas", "Status"], [[r["id"], r["title"], r["priority"], r["status"]] for r in recommendations], widths=[0.8, 3.8, 1.0, 1.0])


# ---------------------------------------------------------------------------
# Template assembly & placeholder cleanup
# ---------------------------------------------------------------------------

def find_placeholder_paragraph(doc: Document, tag: str):
    for p in doc.paragraphs:
        if tag in p.text:
            return p
    for t in doc.tables:
        for r in t.rows:
            for c in r.cells:
                for p in c.paragraphs:
                    if tag in p.text:
                        return p
    return None


def clear_document_body(doc: Document) -> None:
    body = doc._body._body
    for child in list(body):
        if child.tag != qn("w:sectPr"):
            body.remove(child)


def iter_report_blocks(doc: Document):
    for child in list(doc._body._body):
        if child.tag != qn("w:sectPr"):
            yield child


def insert_blocks_at_placeholder(target_doc: Document, tag: str, source_doc: Document) -> None:
    placeholder = find_placeholder_paragraph(target_doc, tag)
    if placeholder is None:
        raise ValueError(f"Template tag {tag!r} tidak ditemukan di template.docx.")
    pe = placeholder._p
    for block in iter_report_blocks(source_doc):
        pe.addprevious(deepcopy(block))
    pe.getparent().remove(pe)


def clean_template_placeholders(doc: Document, mapping: dict[str, str] | None = None) -> None:
    repl = dict(DEFAULT_SIGN_PLACEHOLDERS)
    if mapping:
        repl.update(mapping)

    def _clean_paras(paras):
        for p in paras:
            txt = p.text
            if "${" not in txt:
                continue
            new_txt = txt
            for k, v in repl.items():
                if k in new_txt:
                    new_txt = new_txt.replace(k, v)
            new_txt = PLACEHOLDER_RE.sub("[Belum Diisi]", new_txt)
            if new_txt != txt:
                p.text = new_txt

    _clean_paras(doc.paragraphs)
    for t in doc.tables:
        for r in t.rows:
            for c in r.cells:
                _clean_paras(c.paragraphs)
    for section in doc.sections:
        _clean_paras(section.header.paragraphs)
        _clean_paras(section.footer.paragraphs)


def build_body_document(template_path: Path, meta: dict[str, Any], metrics: dict[str, Any], checklists: list[dict[str, Any]], findings: list[dict[str, Any]], recommendations: list[dict[str, Any]], evidence: dict[str, Any], evidence_path: Path, recommendation_path: Path | None, recommendation_errors: list[str], report_time: str, gemini_analysis: dict[str, Any] | None = None, loc_map: dict[str, dict[str, str]] | None = None) -> Document:
    doc = Document(template_path)
    clear_document_body(doc)
    style_document(doc)
    verdict = build_security_verdict(evidence, metrics, checklists, findings)

    add_cover(doc, meta, evidence_path, recommendation_path if recommendations else None, gemini_analysis=gemini_analysis)
    doc.add_page_break()
    add_executive_summary(doc, meta, metrics, checklists, findings, recommendations, verdict, loc_map=loc_map)
    add_scope_roe(doc, meta, evidence)
    add_methodology(doc, evidence, checklists)
    add_coverage(doc, checklists)
    add_detailed_results(doc, checklists)
    add_findings(doc, findings, loc_map=loc_map)
    add_manual_review(doc, checklists, recommendations)
    add_security_observations(doc, checklists)
    add_limitations(doc, evidence, checklists)
    add_recommendations(doc, recommendations)
    add_retest(doc, evidence)
    add_conclusion(doc, metrics, findings, checklists, verdict, loc_map=loc_map)
    add_consistency_notes(doc, evidence, metrics, recommendation_errors)
    add_signoff(doc, meta, metrics, report_time)
    add_gemini_advisory(doc, gemini_analysis)
    return doc


def build_appendix_document(template_path: Path, checklists: list[dict[str, Any]], source_files: list[dict[str, Any]], metrics: dict[str, Any], recommendations: list[dict[str, Any]]) -> Document:
    doc = Document(template_path)
    clear_document_body(doc)
    style_document(doc)
    add_appendix_checklist_matrix(doc, checklists)
    add_appendix_evidence_index(doc, source_files)
    add_appendix_metrics(doc, metrics, recommendations)
    add_appendix_review_items(doc, checklists)
    add_appendix_recommendations(doc, recommendations)
    return doc


def validate_project_identity(active: dict[str, Any], evidence: dict[str, Any]) -> None:
    active_id = str(active.get("project_id") or "").strip()
    evidence_id = first_nonempty(deep_get(evidence, "project.project_id"), deep_get(evidence, "project_metadata.assessment.yaml.project_id"), evidence.get("project_id"), default="").strip()
    if active_id and evidence_id and active_id != evidence_id:
        raise ValueError(f"Project identity mismatch: active={active_id!r}, evidence={evidence_id!r}.")


def generate_report(project_root: Path, active: dict[str, Any], evidence: dict[str, Any], evidence_path: Path, recommendations: list[dict[str, Any]], recommendation_errors: list[str], recommendation_path: Path | None, output_path: Path, template_path: Path, report_time: str, gemini_analysis: dict[str, Any] | None = None) -> None:
    checklists = extract_checklists(evidence, project_root=project_root)
    source_files = extract_source_files(evidence)
    findings = extract_findings(evidence)
    meta = extract_project_metadata(evidence, active, project_root=project_root)
    metrics = extract_metrics(evidence, checklists, source_files, findings)
    loc_map = load_optional_location_map(project_root)

    body_doc = build_body_document(template_path, meta, metrics, checklists, findings, recommendations, evidence, evidence_path, recommendation_path, recommendation_errors, report_time, gemini_analysis=gemini_analysis, loc_map=loc_map)
    appendix_doc = build_appendix_document(template_path, checklists, source_files, metrics, recommendations)

    final_doc = Document(template_path)
    insert_blocks_at_placeholder(final_doc, BODYREPORT_TAG, body_doc)
    insert_blocks_at_placeholder(final_doc, LAMPIRANREPORT_TAG, appendix_doc)
    clean_template_placeholders(final_doc)

    ensure_dir(output_path.parent)
    final_doc.save(output_path)


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Generate deterministic penetration-test Word report.")
    p.add_argument("--project-root", default=None)
    p.add_argument("--recommendation-file", default=None)
    p.add_argument("--output", default=None)
    p.add_argument("--template", default=None)
    p.add_argument("--repo-root", default=None)
    p.add_argument("--report-time", default=None)
    p.add_argument("--no-recommendations", action="store_true")
    p.add_argument("--gemini-analyze", action="store_true")
    p.add_argument("--gemini-model", default=None)
    p.add_argument("--gemini-timeout", type=int, default=60)
    p.add_argument("--save-gemini-analysis", default=None)
    p.add_argument("--version", action="version", version=f"%(prog)s {SCRIPT_VERSION}")
    return p.parse_args()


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
            pid = first_nonempty(deep_get(evidence, "project.project_id"), evidence.get("project_id"), active.get("project_id"), default="")
            if args.recommendation_file:
                recommendation_path = Path(args.recommendation_file).expanduser()
                if not recommendation_path.is_absolute():
                    recommendation_path = repo_root / recommendation_path
                if recommendation_path.is_file():
                    recommendations, recommendation_errors = validate_recommendations(load_yaml(recommendation_path), pid, checklists, source_files, project_root)
                else:
                    recommendation_errors.append(f"Recommendation file not found: {recommendation_path}")
            else:
                recommendations, recommendation_errors, recommendation_path = load_optional_recommendations(project_root, pid, checklists, source_files)

        output_path = Path(args.output).expanduser() if args.output else project_root / FINAL_DIRNAME / OUTPUT_DOCX
        if not output_path.is_absolute():
            output_path = project_root / output_path

        template_path = (Path(args.template).expanduser() if args.template else repo_root / TEMPLATE_RELATIVE).resolve()
        if not template_path.is_file():
            raise FileNotFoundError(f"Template report tidak ditemukan: {template_path}")

        report_time = (args.report_time or "").strip() or utc_now_iso()
        gemini_analysis: dict[str, Any] | None = None
        gemini_out = Path(args.save_gemini_analysis).expanduser() if args.save_gemini_analysis else project_root / FINAL_DIRNAME / GEMINI_ANALYSIS_FILE
        if not gemini_out.is_absolute():
            gemini_out = project_root / gemini_out

        if args.gemini_analyze:
            advisor = _load_gemini_advisor()
            if advisor is not None:
                try:
                    model_name = (args.gemini_model or "").strip() or _default_gemini_model(advisor)
                    payload = advisor.build_compact_payload(evidence=evidence, checklists=checklists, findings=findings)
                    analyzed = advisor.analyze_with_gemini(payload, model=model_name, timeout=args.gemini_timeout)
                    if isinstance(analyzed, dict):
                        gemini_analysis = analyzed
                        advisor.save_analysis(gemini_out, gemini_analysis)
                        print(f"[PASS] Gemini analysis saved: {gemini_out}")
                except Exception as exc:
                    print(f"[WARN] Gemini analysis gagal ({exc}); lanjutkan pembuatan DOCX berbasis evidence.")

        generate_report(project_root, active, evidence, evidence_path, recommendations, recommendation_errors, recommendation_path, output_path, template_path, report_time, gemini_analysis=gemini_analysis)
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
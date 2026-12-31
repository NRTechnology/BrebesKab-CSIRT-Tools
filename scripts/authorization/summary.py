#!/usr/bin/env python3
"""
BrebesKab-CSIRT-Tools
Authorization Phase Summary

Aggregates all checklist artifacts in Phase 07 Authorization:
    - 07-001 Access Control Verification       (access/access.yaml)
    - 07-002 Endpoint / Direct URL Access      (endpoint/endpoint.yaml)
    - 07-003 Role-Based Access Control (RBAC)  (role/role.yaml)
    - 07-004 Privilege Escalation              (privilege/privilege.yaml)
    - 07-005 Resource Ownership Validation     (ownership/ownership.yaml)
    - 07-006 IDOR                              (idor/idor.yaml)
"""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError as exc:
    print(f"[FAIL] Dependency tidak tersedia: {exc}")
    raise SystemExit(1)


VERSION = "1.0.0"
SCHEMA_VERSION = "1.0"
PHASE = "07 Authorization"
PHASE_DIR = "07-authorization"

CHECKLIST_SOURCES: list[dict[str, str]] = [
    {"id": "07-001", "name": "Access Control Verification", "relpath": "access/access.yaml"},
    {"id": "07-002", "name": "Endpoint / Direct URL Access", "relpath": "endpoint/endpoint.yaml"},
    {"id": "07-003", "name": "Role-Based Access Control (RBAC)", "relpath": "role/role.yaml"},
    {"id": "07-004", "name": "Privilege Escalation Testing", "relpath": "privilege/privilege.yaml"},
    {"id": "07-005", "name": "Resource Ownership Validation", "relpath": "ownership/ownership.yaml"},
    {"id": "07-006", "name": "IDOR (Insecure Direct Object Reference)", "relpath": "idor/idor.yaml"},
]


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def runtime_root() -> Path:
    return repo_root() / ".runtime"


def active_project_file() -> Path:
    return runtime_root() / "active-project.yaml"


def load_yaml(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def save_yaml(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        yaml.safe_dump(
            data,
            handle,
            allow_unicode=True,
            sort_keys=False,
            default_flow_style=False,
        )


def load_active_project() -> dict[str, Any]:
    path = active_project_file()
    if not path.exists():
        raise FileNotFoundError(f"Active project file tidak ditemukan: {path}")

    data = load_yaml(path)
    if not isinstance(data, dict):
        raise ValueError("Active project file memiliki format yang tidak valid.")

    project_id = str(data.get("project_id", "")).strip()
    project_path = str(data.get("project_path", "")).strip()
    if not project_id or not project_path:
        raise ValueError("project_id atau project_path tidak ditemukan pada active-project.yaml.")
    return data


def active_project_path(active_project: dict[str, Any]) -> Path:
    raw = str(active_project.get("project_path", "")).strip()
    path = Path(raw)
    if not path.is_absolute():
        path = repo_root() / path
    return path.resolve()


def phase_dir_path() -> Path:
    return active_project_path(load_active_project()) / PHASE_DIR


def summary_file() -> Path:
    return phase_dir_path() / "summary.yaml"


def _extract_findings(data: dict[str, Any], checklist_id: str, checklist_name: str) -> list[dict[str, Any]]:
    raw_findings = data.get("results", {}).get("findings", [])
    if not isinstance(raw_findings, list):
        return []

    items: list[dict[str, Any]] = []
    for f in raw_findings:
        if not isinstance(f, dict):
            continue
        items.append(
            {
                "checklist_id": checklist_id,
                "checklist_name": checklist_name,
                "finding_id": f.get("finding_id", "-"),
                "title": f.get("title", checklist_name),
                "url": f.get("url", ""),
                "vector": f.get("vector", ""),
                "status_code": f.get("status_code", ""),
                "note": f.get("note", ""),
            }
        )
    return items


def cmd_build() -> int:
    active_project = load_active_project()
    pdir = phase_dir_path()
    out_path = summary_file()

    checklists: list[dict[str, Any]] = []
    all_findings: list[dict[str, Any]] = []
    completed_count = 0
    missing_count = 0
    pass_count = 0
    finding_checklists = 0
    review_count = 0
    total_probes = 0

    for src in CHECKLIST_SOURCES:
        artifact_path = pdir / src["relpath"]
        entry: dict[str, Any] = {
            "id": src["id"],
            "name": src["name"],
            "file": f"{PHASE_DIR}/{src['relpath']}",
            "exists": artifact_path.exists(),
            "status": "missing",
            "result": "not-tested",
            "probes_total": 0,
            "finding_count": 0,
            "requires_review": False,
        }

        if artifact_path.exists():
            data = load_yaml(artifact_path)
            if isinstance(data, dict):
                status = str(data.get("checklist", {}).get("status", "unknown")).strip().lower()
                assessment = data.get("assessment", {})
                result = str(assessment.get("result", "not-tested")).strip().lower()
                requires_review = bool(assessment.get("requires_review", False))

                probes = data.get("results", {}).get("probes", [])
                probes_count = len(probes) if isinstance(probes, list) else int(data.get("summary", {}).get("probes_total", 0) or 0)
                findings = _extract_findings(data, src["id"], src["name"])

                entry["status"] = status
                entry["result"] = result
                entry["probes_total"] = probes_count
                entry["finding_count"] = len(findings)
                entry["requires_review"] = requires_review

                if status == "completed":
                    completed_count += 1
                if result == "pass":
                    pass_count += 1
                elif result == "finding":
                    finding_checklists += 1
                elif result == "review":
                    review_count += 1

                total_probes += probes_count
                all_findings.extend(findings)
        else:
            missing_count += 1

        checklists.append(entry)

    if finding_checklists > 0 or all_findings:
        overall_result = "finding"
        overall_finding = True
        overall_review = True
        overall_note = (
            f"Ditemukan {len(all_findings)} temuan pada {finding_checklists} checklist "
            f"di fase {PHASE}. Segera lakukan review dan remediasi authorization/ownership check."
        )
    elif review_count > 0 or missing_count > 0:
        overall_result = "review"
        overall_finding = False
        overall_review = True
        overall_note = f"Fase {PHASE} masih memiliki item review atau belum lengkap."
    else:
        overall_result = "pass"
        overall_finding = False
        overall_review = False
        overall_note = f"Seluruh checklist fase {PHASE} selesai tanpa temuan."

    document: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "project_id": str(active_project["project_id"]).strip(),
        "tool": {
            "name": "BrebesKab-CSIRT-Tools",
            "script": "summary.py",
            "version": VERSION,
        },
        "phase": {
            "name": PHASE,
            "directory": PHASE_DIR,
            "status": "completed" if missing_count == 0 and completed_count == len(CHECKLIST_SOURCES) else "in-progress",
        },
        "target": {
            "application": str(active_project.get("application", "")).strip(),
            "target": str(active_project.get("target", "")).strip(),
            "environment": str(active_project.get("environment", "")).strip(),
            "assessment_type": str(active_project.get("assessment_type", "")).strip(),
        },
        "checklists": checklists,
        "findings": all_findings,
        "totals": {
            "checklists_total": len(CHECKLIST_SOURCES),
            "checklists_completed": completed_count,
            "checklists_missing": missing_count,
            "checklists_pass": pass_count,
            "checklists_finding": finding_checklists,
            "checklists_review": review_count,
            "probes_total": total_probes,
            "findings_total": len(all_findings),
        },
        "assessment": {
            "result": overall_result,
            "finding": overall_finding,
            "requires_review": overall_review,
            "note": overall_note,
        },
        "generated_at": now_iso(),
        "updated_at": now_iso(),
    }

    save_yaml(out_path, document)
    print(f"[PASS] Phase {PHASE} summary berhasil dibuat.")
    print(f"PROJECT   : {active_project['project_id']}")
    print(f"CHECKLIST : {completed_count}/{len(CHECKLIST_SOURCES)} completed")
    print(f"PROBES    : {total_probes}")
    print(f"FINDINGS  : {len(all_findings)} (dari {finding_checklists} checklist)")
    print(f"RESULT    : {overall_result}")
    print(f"FILE      : {out_path}")
    return 0


def cmd_list() -> int:
    active_project = load_active_project()
    path = summary_file()
    if not path.exists():
        print("[INFO] summary.yaml fase 07 belum ada. Jalankan: build")
        return 0

    data = load_yaml(path)
    totals = data.get("totals", {})
    print(f"Project ID : {active_project['project_id']}")
    print(f"Phase      : {PHASE} ({data.get('phase', {}).get('status', 'unknown')})")
    print(f"Result     : {data.get('assessment', {}).get('result', 'unknown')}")
    print(f"Probes     : {totals.get('probes_total', 0)} | Findings: {totals.get('findings_total', 0)}")
    print("-" * 72)

    print("[CHECKLISTS]")
    for item in data.get("checklists", []):
        print(
            f"  - [{item.get('id', '-')}] {item.get('name', '-'):42} "
            f"| status={item.get('status', '-'):9} | result={item.get('result', '-'):7} "
            f"| probes={item.get('probes_total', 0):2} | findings={item.get('finding_count', 0)}"
        )

    findings = data.get("findings", [])
    print(f"\n[ALL FINDINGS] ({len(findings)})")
    if not findings:
        print("  - Tidak ada temuan.")
    else:
        for f in findings:
            vec = f" [{f['vector']}]" if f.get("vector") else ""
            print(
                f"  - [{f.get('checklist_id', '-')}] {f.get('finding_id', '-')}{vec} "
                f"-> {f.get('url', '-')} (HTTP {f.get('status_code', '-')})"
            )
    return 0


def cmd_show() -> int:
    path = summary_file()
    if not path.exists():
        print("[INFO] summary.yaml fase 07 belum ada.")
        return 0
    data = load_yaml(path)
    print(
        yaml.safe_dump(
            data,
            allow_unicode=True,
            sort_keys=False,
            default_flow_style=False,
        ).rstrip()
    )
    return 0


def cmd_status() -> int:
    active_project = load_active_project()
    path = summary_file()
    if not path.exists():
        print(f"Project ID : {active_project['project_id']}")
        print("Status     : not-built")
        return 0

    data = load_yaml(path)
    status = str(data.get("phase", {}).get("status", "unknown")).strip().lower()
    result = str(data.get("assessment", {}).get("result", "unknown")).strip().lower()
    print(f"Project ID : {active_project['project_id']}")
    print(f"Status     : {status}")
    print(f"Result     : {result}")
    return 0


def cmd_verify() -> int:
    active_project = load_active_project()
    path = summary_file()
    if not path.exists():
        print("[ERROR] summary.yaml belum ada. Jalankan: build")
        return 1

    data = load_yaml(path)
    if not isinstance(data, dict):
        print("[ERROR] summary.yaml bukan mapping YAML.")
        return 1

    errors: list[str] = []
    if data.get("schema_version") != SCHEMA_VERSION:
        errors.append("schema_version harus 1.0.")
    if data.get("project_id") != active_project.get("project_id"):
        errors.append("project_id tidak sesuai active project.")
    if data.get("phase", {}).get("directory") != PHASE_DIR:
        errors.append(f"phase.directory harus {PHASE_DIR}.")
    if data.get("totals", {}).get("checklists_total") != len(CHECKLIST_SOURCES):
        errors.append(f"totals.checklists_total harus {len(CHECKLIST_SOURCES)}.")

    if errors:
        print("[FAIL] Phase 07 summary gagal validasi.")
        for err in errors:
            print(f"[FAIL] {err}")
        return 1

    totals = data.get("totals", {})
    print("[PASS] Phase 07 Authorization summary memenuhi validasi.")
    print(f"[PASS] Project   : {active_project['project_id']}")
    print(f"[PASS] Checklists: {totals.get('checklists_completed', 0)}/{totals.get('checklists_total', 0)} completed")
    print(f"[PASS] Findings  : {totals.get('findings_total', 0)}")
    print(f"[PASS] File      : {path}")
    print("[PASS] Encoding  : UTF-8 tanpa BOM")
    return 0


def cmd_remove() -> int:
    path = summary_file()
    if not path.exists():
        print("[INFO] summary.yaml belum ada.")
        return 0
    path.unlink()
    print("[PASS] summary.yaml fase 07 berhasil dihapus.")
    print(f"FILE   : {path}")
    return 0


def print_help() -> None:
    print(
        f"""BrebesKab-CSIRT-Tools
{PHASE} Summary v{VERSION}

Usage:
  python scripts/authorization/summary.py build
  python scripts/authorization/summary.py list
  python scripts/authorization/summary.py show
  python scripts/authorization/summary.py status
  python scripts/authorization/summary.py verify
  python scripts/authorization/summary.py remove
  python scripts/authorization/summary.py version
  python scripts/authorization/summary.py --help
"""
    )


def main() -> int:
    args = sys.argv[1:]
    command = args[0].strip().lower() if args else "help"

    if command == "version":
        print(f"BrebesKab-CSIRT-Tools authorization summary.py v{VERSION}")
        print(f"Phase    : {PHASE}")
        print(f"Schema   : {SCHEMA_VERSION}")
        return 0

    try:
        if command == "build":
            return cmd_build()
        if command == "list":
            return cmd_list()
        if command == "show":
            return cmd_show()
        if command == "status":
            return cmd_status()
        if command == "verify":
            return cmd_verify()
        if command == "remove":
            return cmd_remove()
        if command in {"help", "-h", "--help"}:
            print_help()
            return 0

        print(f"[ERROR] Command tidak dikenal: {command}")
        print_help()
        return 2
    except (FileNotFoundError, RuntimeError, ValueError, yaml.YAMLError) as exc:
        print(f"[ERROR] {exc}")
        return 1
    except Exception as exc:
        print(f"[ERROR] Unexpected failure: {type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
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


VERSION = "1.1.0"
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

INCOMPLETE_STATUS_OPTIONS = {
    "1": "deferred",
    "2": "skipped",
    "3": "not_applicable",
    "4": "pending",
}

EXEMPT_STATUSES = {"deferred", "skipped", "not_applicable", "not-applicable"}


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def runtime_root() -> Path:
    return repo_root() / ".runtime"


def active_project_file() -> Path:
    return runtime_root() / "active-project.yaml"


def load_yaml(path: Path) -> Any:
    with path.open("r", encoding="utf-8-sig") as handle:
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


def _extract_source_reason(data: dict[str, Any]) -> str:
    for container_key in ("assessment", "checklist", "results", "summary"):
        container = data.get(container_key)
        if isinstance(container, dict):
            for field in ("reason", "skip_reason", "defer_reason", "note"):
                val = str(container.get(field, "")).strip()
                if val:
                    return val
    for field in ("reason", "note"):
        val = str(data.get(field, "")).strip()
        if val:
            return val
    return ""


def _existing_decisions(existing_path: Path) -> dict[str, dict[str, str]]:
    if not existing_path.exists():
        return {}
    try:
        existing = load_yaml(existing_path)
    except Exception:
        return {}
    if not isinstance(existing, dict):
        return {}

    out: dict[str, dict[str, str]] = {}
    for row in existing.get("checklists", []) or []:
        if not isinstance(row, dict):
            continue
        cid = str(row.get("id", "")).strip()
        reason = str(row.get("reason", "")).strip()
        status = str(row.get("status", "")).strip().lower()
        if cid and reason:
            out[cid] = {"status": status, "reason": reason}
    return out


def _prompt_incomplete_checklist(
    checklist_id: str,
    checklist_name: str,
    rel_file: str,
    exists: bool,
    source_status: str,
    prev_status: str,
    prev_reason: str,
) -> tuple[str, str, str]:
    print()
    print("=" * 72)
    print("[INPUT REQUIRED] Checklist Authorization belum berstatus completed.")
    print(f"Checklist      : {checklist_id} - {checklist_name}")
    print(f"Artifact       : {rel_file} (exists={exists})")
    print(f"Status sumber  : {source_status}")
    print()
    print("Pilih status ringkasan / klasifikasi alasan:")
    print("  1. deferred")
    print("  2. skipped")
    print("  3. not_applicable")
    print("  4. pending")
    if exists and source_status not in {"missing", "unknown"}:
        print(f"  0. pertahankan status sumber ({source_status})")
    print()

    if prev_reason:
        print(f"[INFO] Alasan sebelumnya ({prev_status or source_status}): {prev_reason}")

    while True:
        raw = input("Pilihan status (Enter = pertahankan): ").strip()
        if not raw:
            chosen = prev_status or source_status
            break
        if raw == "0" and exists and source_status not in {"missing", "unknown"}:
            chosen = source_status
            break
        mapped = INCOMPLETE_STATUS_OPTIONS.get(raw)
        if mapped:
            chosen = mapped
            break
        print("[WARN] Pilihan tidak valid.")

    while True:
        prompt_text = (
            "Alasan (Enter = pertahankan alasan sebelumnya): "
            if prev_reason
            else "Alasan wajib diisi: "
        )
        reason = input(prompt_text).strip()
        if not reason and prev_reason:
            reason = prev_reason
        if reason:
            break
        print("[WARN] Alasan tidak boleh kosong.")

    print(f"[PASS] {checklist_id} -> status={chosen} | reason={reason}")
    print("=" * 72)
    return chosen, reason, "operator_prompt"


def cmd_build(interactive: bool = True) -> int:
    active_project = load_active_project()
    pdir = phase_dir_path()
    out_path = summary_file()
    prev_decisions = _existing_decisions(out_path)

    checklists: list[dict[str, Any]] = []
    all_findings: list[dict[str, Any]] = []
    completed_count = 0
    missing_count = 0
    incomplete_count = 0
    deferred_count = 0
    skipped_count = 0
    not_applicable_count = 0
    pass_count = 0
    finding_checklists = 0
    review_count = 0
    total_probes = 0

    for src in CHECKLIST_SOURCES:
        artifact_path = pdir / src["relpath"]
        rel_file = f"{PHASE_DIR}/{src['relpath']}"
        exists = artifact_path.exists()
        prev = prev_decisions.get(src["id"], {})
        prev_status = prev.get("status", "")
        prev_reason = prev.get("reason", "")

        entry: dict[str, Any] = {
            "id": src["id"],
            "name": src["name"],
            "file": rel_file,
            "exists": exists,
            "source_status": "missing" if not exists else "unknown",
            "status": "missing" if not exists else "unknown",
            "result": "not-tested",
            "probes_total": 0,
            "finding_count": 0,
            "requires_review": False,
        }

        if exists:
            data = load_yaml(artifact_path)
            if isinstance(data, dict):
                source_status = str(data.get("checklist", {}).get("status", "unknown")).strip().lower() or "unknown"
                assessment = data.get("assessment", {}) if isinstance(data.get("assessment"), dict) else {}
                result = str(assessment.get("result", "not-tested")).strip().lower()
                requires_review = bool(assessment.get("requires_review", False))

                probes = data.get("results", {}).get("probes", []) if isinstance(data.get("results"), dict) else []
                probes_count = len(probes) if isinstance(probes, list) else int(data.get("summary", {}).get("probes_total", 0) or 0)
                findings = _extract_findings(data, src["id"], src["name"])

                entry["source_status"] = source_status
                entry["result"] = result
                entry["probes_total"] = probes_count
                entry["finding_count"] = len(findings)
                entry["requires_review"] = requires_review

                if source_status == "completed":
                    entry["status"] = "completed"
                    completed_count += 1
                else:
                    src_reason = _extract_source_reason(data) or prev_reason
                    if interactive and sys.stdin.isatty():
                        chosen, reason, decision_src = _prompt_incomplete_checklist(
                            checklist_id=src["id"],
                            checklist_name=src["name"],
                            rel_file=rel_file,
                            exists=True,
                            source_status=source_status,
                            prev_status=prev_status,
                            prev_reason=src_reason,
                        )
                    else:
                        chosen = prev_status if prev_status in INCOMPLETE_STATUS_OPTIONS.values() else source_status
                        reason = src_reason or f"Checklist berstatus '{source_status}'; alasan belum dicatat."
                        decision_src = "source_artifact" if _extract_source_reason(data) else ("previous_summary" if prev_reason else "default_incomplete")

                    entry["status"] = chosen
                    entry["reason"] = reason
                    entry["decision_source"] = decision_src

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
            if interactive and sys.stdin.isatty():
                chosen, reason, decision_src = _prompt_incomplete_checklist(
                    checklist_id=src["id"],
                    checklist_name=src["name"],
                    rel_file=rel_file,
                    exists=False,
                    source_status="missing",
                    prev_status=prev_status,
                    prev_reason=prev_reason,
                )
            else:
                chosen = prev_status if prev_status in INCOMPLETE_STATUS_OPTIONS.values() else "missing"
                reason = prev_reason or "Artifact tidak ditemukan; status dan alasan harus ditetapkan secara eksplisit."
                decision_src = "previous_summary" if prev_reason else "default_missing"

            entry["status"] = chosen
            entry["reason"] = reason
            entry["decision_source"] = decision_src

        st = str(entry["status"]).strip().lower()
        if st == "deferred":
            deferred_count += 1
        elif st == "skipped":
            skipped_count += 1
        elif st in {"not_applicable", "not-applicable"}:
            not_applicable_count += 1
        elif st != "completed":
            incomplete_count += 1

        checklists.append(entry)

    if finding_checklists > 0 or all_findings:
        overall_result = "finding"
        overall_finding = True
        overall_review = True
        overall_note = (
            f"Ditemukan {len(all_findings)} temuan pada {finding_checklists} checklist "
            f"di fase {PHASE}. Segera lakukan review dan remediasi authorization/ownership check."
        )
    elif review_count > 0 or missing_count > 0 or incomplete_count > 0:
        overall_result = "review"
        overall_finding = False
        overall_review = True
        overall_note = f"Fase {PHASE} masih memiliki item review, missing, atau belum completed."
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
            "status": "completed" if missing_count == 0 and incomplete_count == 0 and completed_count + deferred_count + skipped_count + not_applicable_count == len(CHECKLIST_SOURCES) else "in-progress",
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
            "checklists_deferred": deferred_count,
            "checklists_skipped": skipped_count,
            "checklists_not_applicable": not_applicable_count,
            "checklists_missing": missing_count,
            "checklists_incomplete": incomplete_count,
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
    print(f"EXEMPT    : deferred={deferred_count}, skipped={skipped_count}, not_applicable={not_applicable_count}")
    print(f"INCOMPLETE: {incomplete_count} (missing={missing_count})")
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
        reason_suffix = f" | reason={item['reason']}" if item.get("reason") else ""
        print(
            f"  - [{item.get('id', '-')}] {item.get('name', '-'):42} "
            f"| status={item.get('status', '-'):14} | result={item.get('result', '-'):7} "
            f"| probes={item.get('probes_total', 0):2} | findings={item.get('finding_count', 0)}{reason_suffix}"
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

    for row in data.get("checklists", []) or []:
        if not isinstance(row, dict):
            continue
        cid = row.get("id", "?")
        st = str(row.get("status", "")).strip().lower()
        if (not row.get("exists") or st != "completed") and not str(row.get("reason", "")).strip():
            errors.append(f"Checklist {cid} belum completed/missing tetapi reason kosong.")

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
  python scripts/authorization/summary.py build [--non-interactive]
  python scripts/authorization/summary.py generate [--non-interactive]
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
    interactive = "--non-interactive" not in args
    pos = [a for a in args if a != "--non-interactive"]
    command = pos[0].strip().lower() if pos else "help"

    if command == "version":
        print(f"BrebesKab-CSIRT-Tools authorization summary.py v{VERSION}")
        print(f"Phase    : {PHASE}")
        print(f"Schema   : {SCHEMA_VERSION}")
        return 0

    try:
        if command in {"build", "generate"}:
            return cmd_build(interactive=interactive)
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
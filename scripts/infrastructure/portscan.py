"""03-001: record existing TCP port inventory evidence without network I/O."""

import argparse
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
import sys

import yaml

if __package__ == "scripts.infrastructure":
    from ..activity import record_activity
    from ..context import require_active_project
else:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from activity import record_activity
    from context import require_active_project


CHECKLIST_ID = "03-001"
SOURCE_PATH = Path("02-reconnaissance/network/network.yaml")
RESULT_PATH = Path("03-infrastructure/portscan/portscan.yaml")


def read_legacy_evidence(root: Path, project_id: str) -> dict:
    """Project the legacy port result independently of IP metadata status."""
    content = (root / SOURCE_PATH).read_bytes()
    source = yaml.safe_load(content)
    if not isinstance(source, dict) or source.get("project_id") != project_id:
        raise ValueError("Project ID pada network.yaml tidak sesuai.")
    network = source.get("network")
    if not isinstance(network, dict):
        raise ValueError("Blok network belum tersedia.")
    scan = network.get("port_scan", {})
    if not isinstance(scan, dict):
        raise ValueError("Format port_scan tidak valid.")
    status = scan.get("status") or "not-run"
    ports = network.get("ports")
    if status == "completed" and (
        not isinstance(ports, list)
        or not scan.get("tool")
        or not scan.get("completed_at")
    ):
        raise ValueError("Hasil port scan completed belum memiliki bukti yang lengkap.")

    return {
        "schema_version": "1.0",
        "project_id": project_id,
        "checklist_id": CHECKLIST_ID,
        "port_scan": {
            "status": status,
            "application": network.get("application"),
            "target_url": network.get("target_url"),
            "hostname": network.get("hostname"),
            "environment": network.get("environment"),
            "assessment_type": network.get("assessment_type"),
            "scope_reference": network.get("scope_reference"),
            "tool": scan.get("tool"),
            "started_at": scan.get("started_at"),
            "completed_at": scan.get("completed_at"),
            "ports": ports if status == "completed" else [],
            "source": SOURCE_PATH.as_posix(),
            "source_sha256": sha256(content).hexdigest(),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="03-001 - Existing TCP port scan evidence")
    parser.add_argument("command", choices=("status", "import-legacy"))
    args = parser.parse_args()
    try:
        context = require_active_project()
        root = context.project_path
        path = root / RESULT_PATH
        if args.command == "status" and path.exists():
            document = yaml.safe_load(path.read_bytes())
        else:
            document = read_legacy_evidence(root, context.project_id)
        result = document["port_scan"]
        print(f"Checklist : {CHECKLIST_ID}")
        print(f"Status    : {result['status']}")
        if args.command == "status":
            if result["status"] == "completed":
                print(f"Ports      : {len(result['ports'])}")
            return 0
        if result["status"] != "completed":
            print("[INFO] Hasil pemindaian belum tersedia untuk diimpor.")
            return 1
        if path.exists():
            previous = yaml.safe_load(path.read_bytes())
            if previous.get("port_scan", {}).get("source_sha256") == result["source_sha256"]:
                print("[INFO] Evidence ini sudah diimpor.")
                return 0
        activity = record_activity(
            phase="03-infrastructure",
            item=CHECKLIST_ID,
            action="Evidence hasil pemeriksaan port dari network.yaml diimpor",
            status="completed",
            context=context,
        )
        document["activity_id"] = activity.activity_id
        document["recorded_at"] = datetime.now(timezone.utc).isoformat()
        path.parent.mkdir(parents=True, exist_ok=True)
        temp_path = path.with_suffix(".yaml.tmp")
        temp_path.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
        temp_path.replace(path)
        print(f"[PASS] Evidence diimpor: {activity.activity_id}")
        print(f"File      : {path}")
        return 0
    except (OSError, RuntimeError, ValueError, KeyError, yaml.YAMLError) as exc:
        print(f"[FAIL] {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

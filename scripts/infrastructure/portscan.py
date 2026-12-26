"""03-001: Discover and record TCP port inventory evidence."""

import argparse
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
import re
import ipaddress
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit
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


def verify_evidence(document: dict, project_id: str) -> int:
    """Validate a saved inventory without changing its state."""
    if (
        document.get("schema_version") != "1.0"
        or document.get("project_id") != project_id
        or document.get("checklist_id") != CHECKLIST_ID
    ):
        raise ValueError("Metadata evidence port scan tidak sesuai.")
    result = document["port_scan"]
    if result.get("status") != "completed":
        raise ValueError(f"Hasil pemindaian belum tersedia (status: {result.get('status', 'unknown')}).")
    if not all(result.get(key) for key in ("hostname", "tool", "completed_at", "source")):
        raise ValueError("Identitas target atau detail sumber evidence belum lengkap.")
    if not re.fullmatch(r"[0-9a-f]{64}", str(result.get("source_sha256", ""))):
        raise ValueError("SHA-256 sumber evidence tidak valid.")
    ports = result.get("ports")
    if not isinstance(ports, list) or any(
        not isinstance(port, dict)
        or type(port.get("port")) is not int
        or not 1 <= port["port"] <= 65535
        or port.get("protocol") != "tcp"
        for port in ports
    ):
        raise ValueError("Daftar port TCP tidak valid.")
    print(f"[PASS] Evidence {CHECKLIST_ID} memenuhi validasi struktur ({len(ports)} port).")
    return 0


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


class PortScanner:
    """Inventory one explicitly approved IP from the active project."""

    def __init__(self, context):
        self.context = context
        self.root = context.project_path
        self.path = self.root / RESULT_PATH

    def discover(self, approved_ip=None, rescan=False):
        content = (self.root / SOURCE_PATH).read_bytes()
        source = yaml.safe_load(content)
        if source.get("project_id") != self.context.project_id:
            raise ValueError("Project ID tidak sesuai.")
        network = source["network"]
        if network.get("status") != "completed":
            raise ValueError("Jalankan network.py verify terlebih dahulu.")
        hostname = network["hostname"].rstrip(".").lower()
        if urlsplit(network["target_url"]).hostname != hostname:
            raise ValueError("Hostname dan target URL tidak sesuai.")
        if network.get("scope_reference") != "01-preparation/scope/scope.yaml":
            raise ValueError("Scope reference tidak sesuai.")
        scope = self.root / network["scope_reference"]
        if not scope.is_file():
            raise ValueError("Scope belum tersedia.")
        addresses = {str(ipaddress.ip_address(x)) for x in
                     network.get("ipv4", []) + network.get("ipv6", [])}
        if not approved_ip:
            print(f"Target: {hostname}")
            print(f"IP tercatat: {', '.join(sorted(addresses))}")
            print("Periksa scope dan RoE, lalu gunakan --approved-ip IP yang diizinkan.")
            return 1
        address = ipaddress.ip_address(approved_ip)
        if str(address) not in addresses:
            raise ValueError("IP tidak tercatat dalam network.yaml.")
        if self.path.exists() and not rescan:
            print("[INFO] Evidence sudah tersedia. Gunakan --rescan untuk pemeriksaan ulang.")
            return 0
        executable = shutil.which("nmap")
        if not executable:
            raise ValueError("Nmap tidak ditemukan di PATH.")
        command = [executable, "-sT", "-n", "--top-ports", "100", "-oX", "-"]
        if address.version == 6:
            command.append("-6")
        command.append(str(address))
        started = datetime.now(timezone.utc).isoformat()
        print(f"[INFO] TCP inventory: {address}", flush=True)
        completed = subprocess.run(command, capture_output=True, timeout=300, check=True)
        xml = ET.fromstring(completed.stdout)
        host = xml.find("host")
        if host is None or host.find("status").get("state") != "up":
            raise ValueError("Host tidak terkonfirmasi aktif; evidence tidak diganti.")
        ports = []
        for item in host.findall("ports/port"):
            state = item.find("state")
            if state is not None and state.get("state") == "open":
                ports.append({"port": int(item.get("portid")), "protocol": "tcp", "state": "open"})
        document = {"schema_version": "1.0", "project_id": self.context.project_id,
                    "checklist_id": CHECKLIST_ID, "port_scan": {
                        **{key: network.get(key) for key in ("application", "target_url", "hostname", "environment", "assessment_type", "scope_reference")},
                        "status": "completed", "tool": "nmap", "target_ip": str(address),
                        "command": command, "started_at": started,
                        "completed_at": datetime.now(timezone.utc).isoformat(),
                        "ports": sorted(ports, key=lambda x: x["port"]),
                        "source": SOURCE_PATH.as_posix(), "source_sha256": sha256(content).hexdigest(),
                        "scope_sha256": sha256(scope.read_bytes()).hexdigest(),
                    }}
        verify_evidence(document, self.context.project_id)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            old = self.path.read_bytes()
            archive = self.path.parent / "history" / (sha256(old).hexdigest() + ".yaml")
            archive.parent.mkdir(exist_ok=True)
            if not archive.exists():
                archive.write_bytes(old)
        activity = record_activity(phase="03-infrastructure", item=CHECKLIST_ID,
                                   action=f"TCP port inventory recorded: {address}",
                                   status="completed", context=self.context)
        document["activity_id"] = activity.activity_id
        document["recorded_at"] = datetime.now(timezone.utc).isoformat()
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=self.path.parent,
                                         delete=False) as handle:
            temp = Path(handle.name)
            yaml.safe_dump(document, handle, sort_keys=False)
        try:
            temp.replace(self.path)
        finally:
            temp.unlink(missing_ok=True)
        print(f"[PASS] Evidence: {self.path}")
        for port in document["port_scan"]["ports"]:
            print(f"  {port['port']}/tcp open")
        return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="03-001 - TCP port inventory and evidence")
    parser.add_argument("command", choices=("discover", "status", "import-legacy", "verify"))
    parser.add_argument("--approved-ip", help="IP explicitly approved in scope and RoE")
    parser.add_argument("--rescan", action="store_true")
    args = parser.parse_args()
    try:
        context = require_active_project()
        if args.command == "discover":
            return PortScanner(context).discover(args.approved_ip, args.rescan)
        root = context.project_path
        path = root / RESULT_PATH
        if args.command in {"status", "verify"} and path.exists():
            document = yaml.safe_load(path.read_bytes())
        else:
            document = read_legacy_evidence(root, context.project_id)
        result = document["port_scan"]
        print(f"Checklist : {CHECKLIST_ID}")
        print(f"Status    : {result['status']}")
        if args.command == "verify":
            if not path.exists():
                if result["status"] != "completed":
                    raise ValueError(f"Hasil pemindaian belum tersedia (status: {result['status']}).")
                raise ValueError("Evidence belum tersimpan. Gunakan import-legacy.")
            return verify_evidence(document, context.project_id)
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
    except (OSError, RuntimeError, ValueError, KeyError, yaml.YAMLError, subprocess.SubprocessError, ET.ParseError) as exc:
        print(f"[FAIL] {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

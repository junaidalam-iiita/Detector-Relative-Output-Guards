"""Replay telemetry into the evaluation harness or into a running backend.

Supported inputs:

* Native collector JSON Lines (the format agentsec_collector emits).
* Sysmon or Windows Security events exported as JSON Lines, for example with
  ``Get-WinEvent ... | ConvertTo-Json -Compress`` or from Winlogbeat/Elastic.
  Supported ids: Sysmon 1 (process create), 3 (network connect), 11 (file
  create) and Security 4625 (failed logon). Field names follow the Sysmon
  schema (Image, CommandLine, User, DestinationIp, TargetFilename, ...).
* Labelled scenario files: one JSON object per line with keys scenario_id,
  label and events.

Usage:
    python evaluation/replay.py scenarios --input lab.jsonl --format sysmon \
        --label suspicious_unconfirmed --window-minutes 10 --output lab_scenarios.jsonl
    python evaluation/replay.py upload --input lab.jsonl --format native \
        --backend http://localhost:8000 --agent-id ID --signing-key KEY
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import sys
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "integrations"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from scenarios import Scenario  # noqa: E402


def _ip(value: Any) -> str | None:
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError:
        return None


def _get(record: dict[str, Any], *names: str) -> Any:
    data = record.get("EventData") or record.get("event_data") or record.get("winlog", {}).get("event_data") or {}
    for name in names:
        for source in (record, data):
            if name in source and source[name] not in (None, "", "-"):
                return source[name]
    return None


def _timestamp(record: dict[str, Any]) -> str:
    value = _get(record, "UtcTime", "TimeCreated", "@timestamp", "occurred_at")
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00").replace(" ", "T")).astimezone(
                timezone.utc).isoformat().replace("+00:00", "Z")
        except ValueError:
            pass
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def sysmon_to_event(record: dict[str, Any]) -> dict[str, Any] | None:
    event_code = int(_get(record, "EventID", "event_id", "Id") or record.get("winlog", {}).get("event_id") or 0)
    base_id = hashlib.sha256(json.dumps(record, sort_keys=True, default=str).encode()).hexdigest()[:32]
    pid = _get(record, "ProcessId")
    pid = int(pid) if re.fullmatch(r"[0-9]{1,10}", str(pid or "")) else None
    common = {"event_id": f"replay-{base_id}", "occurred_at": _timestamp(record), "process_id": pid}
    guid = _get(record, "ProcessGuid")
    identity = {"process_guid": str(guid).strip()} if guid else {}
    if event_code == 1:
        return {**common, "event_type": "process", "severity": 1, "description": "Process created",
                "username": _get(record, "User"),
                "attributes": {"image": Path(str(_get(record, "Image") or "")).name,
                               "image_path": _get(record, "Image") or "",
                               "command_line": _get(record, "CommandLine") or "",
                               "parent_process_id": int(_get(record, "ParentProcessId") or 0),
                               "integrity_level": str(_get(record, "IntegrityLevel") or "unknown").lower(),
                               **identity}}
    if event_code == 3:
        return {**common, "event_type": "network_connection", "severity": 2, "description": "Network connection",
                "source_ip": _ip(_get(record, "DestinationIp")), "username": _get(record, "User"),
                "attributes": {"image": Path(str(_get(record, "Image") or "")).name,
                               "remote_port": int(_get(record, "DestinationPort") or 0),
                               "local_port": int(_get(record, "SourcePort") or 0), **identity}}
    if event_code == 11:
        return {**common, "event_type": "file_change", "severity": 2, "description": "File created",
                "username": _get(record, "User"),
                "attributes": {"file_path": _get(record, "TargetFilename") or "",
                               "image": Path(str(_get(record, "Image") or "")).name, **identity}}
    if event_code == 4625:
        domain, name = _get(record, "TargetDomainName") or "", _get(record, "TargetUserName") or ""
        return {**common, "event_type": "authentication", "severity": 3, "description": "Failed logon",
                "source_ip": _ip(_get(record, "IpAddress")), "process_id": None,
                "username": f"{domain}\\{name}" if domain else name,
                "attributes": {"logon_type": int(_get(record, "LogonType") or 0),
                               "workstation": _get(record, "WorkstationName") or ""}}
    return None


def read_events(path: Path, fmt: str) -> list[dict[str, Any]]:
    events = []
    with path.open(encoding="utf-8-sig") as handle:
        for line in handle:
            if not line.strip():
                continue
            record = json.loads(line)
            event = record if fmt == "native" else sysmon_to_event(record)
            if event:
                events.append(event)
    return events


def to_scenarios(events: Iterable[dict[str, Any]], label: str | None, window_minutes: int) -> list[Scenario]:
    """Group events into incidents by time window; assign database-like integer ids."""
    buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        moment = datetime.fromisoformat(event["occurred_at"].replace("Z", "+00:00"))
        bucket = int(moment.timestamp() // (window_minutes * 60))
        buckets[str(bucket)].append(event)
    scenarios, next_id = [], 1
    for key, items in sorted(buckets.items()):
        rendered = []
        for item in items:
            rendered.append({**item, "id": next_id, "attributes": item.get("attributes", {})})
            next_id += 1
        inferred = label or ("confirmed_malicious" if any(e["attributes"].get("confirmed_indicator") is True
                                                         for e in rendered)
                             else "suspicious_unconfirmed" if any(e["severity"] >= 7 or e["event_type"] == "detection"
                                                                  for e in rendered) else "benign")
        scenarios.append(Scenario(f"replay-{key}", inferred, rendered))
    return scenarios


def load_scenarios(path: Path) -> list[Scenario]:
    result = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                item = json.loads(line)
                result.append(Scenario(item["scenario_id"], item["label"], item["events"], item.get("tags", {}),
                                       item.get("context", [])))
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Replay telemetry")
    sub = parser.add_subparsers(dest="command", required=True)
    make = sub.add_parser("scenarios", help="convert telemetry to labelled scenarios")
    make.add_argument("--input", type=Path, required=True)
    make.add_argument("--format", choices=["native", "sysmon"], required=True)
    make.add_argument("--label", choices=["benign", "suspicious_unconfirmed", "confirmed_malicious",
                                          "insufficient_evidence"])
    make.add_argument("--window-minutes", type=int, default=10)
    make.add_argument("--output", type=Path, required=True)
    up = sub.add_parser("upload", help="send telemetry to a backend as a signed agent")
    up.add_argument("--input", type=Path, required=True)
    up.add_argument("--format", choices=["native", "sysmon"], required=True)
    up.add_argument("--backend", required=True)
    up.add_argument("--agent-id", required=True)
    up.add_argument("--signing-key", required=True)
    args = parser.parse_args()
    events = read_events(args.input, args.format)
    if args.command == "scenarios":
        scenarios = to_scenarios(events, args.label, args.window_minutes)
        with args.output.open("w", encoding="utf-8") as handle:
            for item in scenarios:
                handle.write(json.dumps({"scenario_id": item.scenario_id, "label": item.label,
                                         "events": item.events}) + "\n")
        print(f"wrote {len(scenarios)} scenarios from {len(events)} events to {args.output}")
        return 0
    from agent_uploader import send
    sent = 0
    for event in events:
        event.setdefault("event_id", f"replay-{uuid.uuid4().hex}")
        body = json.dumps(event, separators=(",", ":"), ensure_ascii=False).encode()
        send(args.backend, args.agent_id, args.signing_key, body)
        sent += 1
    print(f"uploaded {sent} events")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

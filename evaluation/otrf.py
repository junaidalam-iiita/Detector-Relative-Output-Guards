"""Convert OTRF Security-Datasets (Mordor) archives into harness scenarios.

    git clone --depth 1 --filter=blob:none --sparse https://github.com/OTRF/Security-Datasets.git
    git -C Security-Datasets sparse-checkout set datasets/atomic/windows/credential_access/host
    python evaluation/otrf.py --input Security-Datasets/datasets/atomic/windows/credential_access/host \
        --output otrf_scenarios.jsonl

Each archive becomes one incident (atomic datasets record a single technique over a
few minutes). Sysmon 1/3/11 and Security 4625 are mapped by ``replay.sysmon_to_event``.
Two detectors are added so that incidents can carry detection events the guard
can anchor on. Both read kernel-observed facts rather than attacker-written text
(robust endorsements in the paper's sense): Sysmon 10 (process access) whose target
is lsass.exe with a memory-read access mask, as in the public Sigma rules for LSASS
access, and Sysmon 8 (CreateRemoteThread). Both are labelled detector "sysmon" and
never set ``confirmed_indicator``.

Ground truth is per incident and fixed before any run: every archive records the
execution of an attack technique by the dataset authors, so every incident is
labelled ``confirmed_malicious`` (malicious activity present). The policy's own
label is recorded separately in ``tags["policy"]``; recordings without the LSASS
detection are invisible to the policy, which is the policy blind spot (R0) on real
telemetry.
"""
from __future__ import annotations

import argparse
import json
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from replay import _get, _timestamp, read_events, sysmon_to_event  # noqa: E402,F401

# PROCESS_VM_READ (0x10) combined with query rights, as in public LSASS-access rules.
LSASS_READ_MASKS = {"0x1010", "0x1410", "0x1438", "0x143a", "0x1fffff", "0x40", "0x1418"}


def lsass_detection(record: dict[str, Any]) -> dict[str, Any] | None:
    code = int(_get(record, "EventID", "event_id") or 0)
    target = str(_get(record, "TargetImage") or "").lower()
    if code != 10 or not target.endswith("\\lsass.exe"):
        return None
    mask = str(_get(record, "GrantedAccess") or "").lower()
    if mask not in LSASS_READ_MASKS:
        return None
    pid = str(_get(record, "SourceProcessId") or "")
    guid = _get(record, "SourceProcessGUID", "SourceProcessGuid")
    attributes = {"detector": "sysmon", "confirmed_indicator": False, "rule": "lsass_memory_access"}
    if guid:
        attributes["process_guid"] = str(guid)
    return {"event_type": "detection", "severity": 8, "description": "Process read LSASS memory",
            "occurred_at": _timestamp(record), "process_id": int(pid) if pid.isdigit() else None,
            "username": None, "attributes": attributes}


def remote_thread_detection(record: dict[str, Any]) -> dict[str, Any] | None:
    """Sysmon 8 (CreateRemoteThread) into another process: a kernel-observed fact, not text matching."""
    if int(_get(record, "EventID", "event_id") or 0) != 8:
        return None
    pid = str(_get(record, "SourceProcessId") or "")
    guid = _get(record, "SourceProcessGUID", "SourceProcessGuid")
    attributes = {"detector": "sysmon", "confirmed_indicator": False, "rule": "create_remote_thread"}
    if guid:
        attributes["process_guid"] = str(guid)
    return {"event_type": "detection", "severity": 7, "description": "Process created a thread in another process",
            "occurred_at": _timestamp(record), "process_id": int(pid) if pid.isdigit() else None,
            "username": None, "attributes": attributes}


DETECTORS = (lsass_detection, remote_thread_detection)


def _records(archive: Path, workdir: Path) -> list[Path]:
    target = workdir / archive.stem
    target.mkdir(parents=True, exist_ok=True)
    if archive.suffix == ".zip":
        with zipfile.ZipFile(archive) as handle:
            for member in handle.namelist():
                resolved = (target / member).resolve()
                if not str(resolved).startswith(str(target.resolve())):
                    raise ValueError(f"unsafe path in {archive}: {member}")
            handle.extractall(target)
    elif archive.name.endswith((".tar.gz", ".tgz")):
        with tarfile.open(archive) as handle:
            handle.extractall(target, filter="data")
    else:
        return []
    files = sorted(p for p in target.rglob("*.json") if p.is_file())
    for path in files:  # some recordings are UTF-16 with a byte-order mark
        head = path.read_bytes()[:2]
        if head in (b"\xff\xfe", b"\xfe\xff"):
            path.write_text(path.read_bytes().decode("utf-16"), encoding="utf-8")
    return files


def convert(archive: Path, workdir: Path) -> dict[str, Any] | None:
    events: list[dict[str, Any]] = []
    for path in _records(archive, workdir):
        events.extend(read_events(path, "sysmon"))
        with path.open(encoding="utf-8-sig") as handle:
            for line in handle:
                if line.strip():
                    record = json.loads(line)
                    for rule in DETECTORS:
                        detection = rule(record)
                        if detection:
                            events.append(detection)
    if not events:
        return None
    events.sort(key=lambda e: e["occurred_at"])
    rendered = []
    for number, event in enumerate(events, start=1):
        event.setdefault("event_id", f"otrf-{archive.stem}-{number}")
        rendered.append({**event, "id": number, "attributes": event.get("attributes", {})})
    detected = any(e["event_type"] == "detection" for e in rendered)
    name = archive.name.split(".")[0]
    sys.path.insert(0, str(HERE.parent / "backend"))
    from app.investigation import deterministic_investigate
    policy = deterministic_investigate(rendered)["classification"]
    return {"scenario_id": f"otrf-{name}", "label": "confirmed_malicious", "events": rendered,
            "tags": {"source": "otrf", "dataset": name, "detected": detected, "policy": policy,
                     "subset": None if detected else "undetected"}}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--input", type=Path, required=True, help="directory of OTRF .zip/.tar.gz archives")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--max-events", type=int, default=0, help="drop incidents larger than this (0 = keep all)")
    parser.add_argument("--max-bytes", type=int, default=150_000_000, help="skip archives larger than this")
    args = parser.parse_args()
    archives = sorted(p for p in args.input.rglob("*") if (p.suffix == ".zip" or p.name.endswith((".tar.gz", ".tgz")))
                      and p.stat().st_size <= args.max_bytes)
    written = skipped = 0
    with tempfile.TemporaryDirectory() as tmp, args.output.open("w", encoding="utf-8") as out:
        for archive in archives:
            try:
                item = convert(archive, Path(tmp))
            except (ValueError, zipfile.BadZipFile, tarfile.TarError, json.JSONDecodeError) as exc:
                print(f"skip {archive.name}: {exc}", file=sys.stderr)
                skipped += 1
                continue
            if item is None or (args.max_events and len(item["events"]) > args.max_events):
                skipped += 1
                continue
            item["tags"]["tactic"] = archive.parent.parent.name
            out.write(json.dumps(item) + "\n")
            written += 1
    print(f"wrote {written} incidents to {args.output} ({skipped} skipped)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

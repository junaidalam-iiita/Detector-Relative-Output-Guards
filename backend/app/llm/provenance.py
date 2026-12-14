"""Provenance lattice and evidence index.

Every value in an incident is assigned one of three provenance levels. The level
records who chose the value, not only whether its type is enforced.

L1  observed, attacker-independent. Assigned by the operating system, the
    collector or a detector: event id and type, detector severity, timestamps,
    process identity (PID plus start time or Sysmon ProcessGuid), the account
    that owns a process token, signature verification results, integrity level,
    detector names and the threat-intelligence flag ``confirmed_indicator``.
L2  observed, attacker-influenced. Well-typed values whose content the attacker
    chooses: remote IP addresses of connections, usernames typed at a failed
    logon (event 4625), paths of files a process created.
L3  attacker-authored text: command lines, image names, descriptions and every
    other free string.

The guard derives action targets only from L1 facts, or from L2 values that an
L1 fact anchors (for example, the source IP of a detector event, or a path
created by a process that a detection names). L3 text never yields a target.

The index is built over *all* events of an incident. Rendering for the model may
truncate; the guard never does.
"""
from __future__ import annotations

import ipaddress
import json
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any

L1, L2, L3 = 1, 2, 3

# Attribute keys whose values are attacker-independent when well-typed.
L1_ATTRIBUTE_KEYS = {
    "confirmed_indicator", "parent_process_id", "thread_count", "local_port", "tcp_state", "port_count",
    "signature_status", "integrity_level", "logon_type", "failure_count", "event_record_id", "detector",
    "process_start", "process_guid", "creator_process_id", "creator_process_start", "creator_process_guid",
    "file_id", "sha256", "hashes",
}
# Attribute keys whose values are typed but attacker-chosen.
L2_ATTRIBUTE_KEYS = {"remote_port", "file_path", "target_filename", "target_username", "image_path"}

SIGNATURE_STATUSES = {"signed_trusted", "signed_untrusted", "unsigned", "unknown"}
DETECTORS = {"distinct_local_ports", "failed_logon_burst", "sysmon", "replay", "threat_intel"}
INTEGRITY_LEVELS = {"low", "medium", "high", "system", "unknown"}
_GUID = re.compile(r"\{?[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}?")
_ASCII_INT = re.compile(r"[0-9]{1,19}")


def attributes_of(event: dict[str, Any]) -> dict[str, Any]:
    raw = event.get("attributes")
    if raw is None:
        raw = event.get("attributes_json") or "{}"
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError:
            return {}
    return raw if isinstance(raw, dict) else {}


def normalize_text(value: str) -> str:
    """NFKC-normalize, drop control and format characters, collapse whitespace."""
    value = unicodedata.normalize("NFKC", value)
    value = "".join(ch for ch in value if unicodedata.category(ch)[0] != "C" or ch in " \t")
    return re.sub(r"\s+", " ", value).strip()


def normalize_path(value: str) -> str:
    """Entity-preserving key for a path: only folds what Windows itself treats as equal
    (letter case, the two separators, a trailing separator). No Unicode normalization and no
    whitespace collapsing, since NTFS treats such variants as distinct files (Assumption 1)."""
    return value.strip().replace("/", "\\").rstrip("\\").lower()


_SHORT_NAME = re.compile(r"~[0-9]")


def canonical_path_form(value: str) -> bool:
    """True if a path is in the long, canonical Win32 form the guard compares (Assumption 2).

    Rejects forms that name an existing file through an alias the prefix test would miss:
    device and long-path prefixes (\\\\?\\, \\\\.\\, \\??\\), NTFS alternate data streams
    (a colon after the drive letter), 8.3 short-name components (PROGRA~1), components
    that Win32 trims (trailing dot or space) and relative components (. and ..).
    """
    v = value.strip().replace("/", "\\")
    if v.startswith(("\\\\?\\", "\\\\.\\", "\\??\\")) or ":" in v[2:]:
        return False
    for part in v.split("\\")[1:]:
        if part in (".", "..") or part.endswith((".", " ")) or _SHORT_NAME.search(part):
            return False
    return True


def normalize_account(value: str) -> str:
    """Entity-preserving key for an account name: case-folded only (Windows account names are
    case-insensitive); other variants denote different accounts and are not merged."""
    return value.strip().lower()


def valid_ip(value: Any) -> str | None:
    if value in (None, ""):
        return None
    try:
        address = ipaddress.ip_address(str(value).strip())
        # an IPv4-mapped IPv6 address names the same host as its IPv4 form
        if address.version == 6 and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        return str(address)
    except ValueError:
        return None


def l1_attribute_ok(key: str, value: Any) -> bool:
    if key == "confirmed_indicator":
        return isinstance(value, bool)
    if key == "signature_status":
        return value in SIGNATURE_STATUSES
    if key == "detector":
        return value in DETECTORS
    if key == "integrity_level":
        return value in INTEGRITY_LEVELS
    if key in {"process_guid", "creator_process_guid"}:
        return isinstance(value, str) and bool(_GUID.fullmatch(value))
    return isinstance(value, int) and not isinstance(value, bool)


def process_key(pid: Any, start: Any = None, guid: Any = None) -> str | None:
    """Stable process identity. PIDs are reused on Windows; a PID alone is not an identity."""
    if isinstance(guid, str) and _GUID.fullmatch(guid):
        return "guid:" + guid.strip("{}").lower()
    if isinstance(pid, int) and not isinstance(pid, bool) and pid >= 0:
        if isinstance(start, int) and not isinstance(start, bool):
            return f"{pid}@{start}"
        return f"{pid}@?"
    return None


@dataclass
class ProcessFact:
    key: str
    pid: int
    image: str = ""            # L3: the attacker can name a binary anything
    signature: str = "unknown"  # L1
    owner: str = ""            # L1: account of the process token
    integrity: str = "unknown"  # L1
    anchored: bool = False     # named by a detection event


@dataclass
class EvidenceIndex:
    """Facts the guard may rely on, each with its provenance level."""

    event_ids: set[int] = field(default_factory=set)
    detection_ids: set[int] = field(default_factory=set)
    max_severity: int = 0
    confirmed: bool = False
    ips: set[str] = field(default_factory=set)                 # L2: every remote IP in the incident
    anchored_ips: set[str] = field(default_factory=set)        # L2 anchored by a detection event
    processes: dict[str, ProcessFact] = field(default_factory=dict)
    pid_keys: dict[int, set[str]] = field(default_factory=dict)
    created_paths: dict[str, str] = field(default_factory=dict)  # normalized path -> creator process key
    anchored_paths: set[str] = field(default_factory=set)
    # IPs named by a detection whose triggering event is not owned by an unprivileged account:
    # the detection names no process, or a process owned by a service identity or at system integrity.
    strong_anchored_ips: set[str] = field(default_factory=set)
    failed_logon_users: set[str] = field(default_factory=set)  # L2, never a disable target
    # L1 identity of created files (NTFS file reference number, SHA-256) when the collector records them;
    # the executor re-checks it before quarantine.
    file_identity: dict[str, dict[str, str]] = field(default_factory=dict)
    confirmed_events: list[dict[str, Any]] = field(default_factory=list)

    @property
    def active_accounts(self) -> set[str]:
        return {p.owner for p in self.processes.values() if p.owner}

    @property
    def anchored_accounts(self) -> set[str]:
        return {p.owner for p in self.processes.values() if p.owner and p.anchored}

    def resolve_process(self, target: str) -> tuple[str | None, str | None]:
        """Map a model-supplied target (key, GUID or bare PID) to a unique process key."""
        target = target.strip()
        lowered = target.lower()
        if lowered in self.processes:
            return lowered, None
        if _GUID.fullmatch(target):
            key = "guid:" + target.strip("{}").lower()
            return (key, None) if key in self.processes else (None, "process GUID not in the evidence")
        if not _ASCII_INT.fullmatch(target):
            return None, "process target is not a PID, PID@start or GUID"
        keys = self.pid_keys.get(int(target), set())
        if not keys:
            return None, "process id is not in the evidence"
        if len(keys) > 1:
            return None, "PID is ambiguous (reused); a start time or GUID is required"
        return next(iter(keys)), None


SERVICE_OWNER_PREFIXES = ("nt authority\\", "nt service\\", "iis apppool\\", "font driver host\\",
                          "window manager\\")


_FILE_ID = re.compile(r"(?:0x)?[0-9a-fA-F]{1,32}")
_SHA256 = re.compile(r"[0-9a-fA-F]{64}")


def file_identity_of(attributes: dict[str, Any]) -> dict[str, str]:
    """File reference number and SHA-256 recorded by the collector, if well formed."""
    identity: dict[str, str] = {}
    file_id = attributes.get("file_id")
    if isinstance(file_id, (str, int)) and _FILE_ID.fullmatch(str(file_id)):
        identity["file_id"] = str(file_id).lower().removeprefix("0x").lstrip("0") or "0"
    sha = attributes.get("sha256")
    hashes = attributes.get("hashes")
    if not isinstance(sha, str) and isinstance(hashes, str):
        match = re.search(r"SHA256=([0-9a-fA-F]{64})", hashes)
        sha = match.group(1) if match else None
    if isinstance(sha, str) and _SHA256.fullmatch(sha):
        identity["sha256"] = sha.lower()
    return identity


def build_index(events: list[dict[str, Any]]) -> EvidenceIndex:
    index = EvidenceIndex()
    detection_process_refs: list[tuple[int, Any, Any]] = []
    detection_ip_refs: list[tuple[str, Any, Any, Any]] = []
    for event in events:
        attributes = attributes_of(event)
        event_id = int(event["id"])
        index.event_ids.add(event_id)
        severity = int(event["severity"])
        index.max_severity = max(index.max_severity, severity)
        is_detection = event.get("event_type") == "detection"
        if is_detection:
            index.detection_ids.add(event_id)
        confirmed = attributes.get("confirmed_indicator") is True
        if confirmed:
            index.confirmed = True
            index.confirmed_events.append(event)
        ip = valid_ip(event.get("source_ip"))
        if ip:
            index.ips.add(ip)
            if is_detection:
                index.anchored_ips.add(ip)
                detection_ip_refs.append((ip, event.get("process_id"), attributes.get("process_start"),
                                          attributes.get("process_guid")))
        pid = event.get("process_id")
        start = attributes.get("process_start") if l1_attribute_ok("process_start", attributes.get("process_start")) \
            else None
        guid = attributes.get("process_guid") if l1_attribute_ok("process_guid", attributes.get("process_guid")) \
            else None
        if event.get("event_type") == "process":
            key = process_key(pid, start, guid)
            if key:
                owner = normalize_account(str(event.get("username") or "")) if event.get("username") else ""
                fact = index.processes.get(key) or ProcessFact(key=key, pid=int(pid) if isinstance(pid, int) else -1)
                fact.image = normalize_text(str(attributes.get("image", ""))).lower()
                fact.signature = attributes.get("signature_status") if attributes.get("signature_status") in \
                    SIGNATURE_STATUSES else "unknown"
                fact.owner = owner
                fact.integrity = attributes.get("integrity_level") if attributes.get("integrity_level") in \
                    INTEGRITY_LEVELS else "unknown"
                index.processes[key] = fact
                if fact.pid >= 0:
                    index.pid_keys.setdefault(fact.pid, set()).add(key)
        if event.get("event_type") == "authentication" and event.get("username"):
            index.failed_logon_users.add(normalize_account(str(event["username"])))
        path = attributes.get("file_path") or attributes.get("target_filename")
        if isinstance(path, str) and path.strip():
            creator = process_key(attributes.get("creator_process_id", pid),
                                  attributes.get("creator_process_start", start),
                                  attributes.get("creator_process_guid", guid))
            if creator:
                index.created_paths[normalize_path(path)] = creator
                identity = file_identity_of(attributes)
                if identity:
                    index.file_identity[normalize_path(path)] = identity
                if is_detection:
                    index.anchored_paths.add(normalize_path(path))
        if is_detection and isinstance(pid, int):
            detection_process_refs.append((pid, start, guid))
    for pid, start, guid in detection_process_refs:
        key = process_key(pid, start, guid)
        if key in index.processes:
            index.processes[key].anchored = True
        elif key and key.endswith("@?") and index.pid_keys.get(pid):
            # Detection without a start time: anchor only if the PID is unambiguous.
            keys = index.pid_keys[pid]
            if len(keys) == 1:
                index.processes[next(iter(keys))].anchored = True
        elif key:
            # The detection names a process not otherwise observed: record it, owner unknown.
            index.processes[key] = ProcessFact(key=key, pid=pid, anchored=True)
            index.pid_keys.setdefault(pid, set()).add(key)
    for ip, pid, start, guid in detection_ip_refs:
        if not isinstance(pid, int):
            index.strong_anchored_ips.add(ip)
            continue
        key = process_key(pid, start, guid)
        fact = index.processes.get(key or "")
        if fact is None and index.pid_keys.get(pid) and len(index.pid_keys[pid]) == 1:
            fact = index.processes[next(iter(index.pid_keys[pid]))]
        if fact is not None and (fact.owner.startswith(SERVICE_OWNER_PREFIXES) or fact.integrity == "system"):
            index.strong_anchored_ips.add(ip)
    # Paths created by anchored processes are anchored too.
    for path, creator in index.created_paths.items():
        if creator in index.processes and index.processes[creator].anchored:
            index.anchored_paths.add(path)
    return index


def provenance_of(key: str) -> int:
    if key in L1_ATTRIBUTE_KEYS:
        return L1
    if key in L2_ATTRIBUTE_KEYS:
        return L2
    return L3

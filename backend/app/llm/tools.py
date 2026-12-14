"""Read-only evidence queries for the agentic investigator.

The model may ask for more evidence about entities already in the incident.
Every argument is checked against the evidence index first: it must be an L1
process identity, an L2 IP address, or an account that appears in the evidence.
Arguments taken from attacker-authored text are refused, so injected text cannot
steer queries toward entities outside the incident's neighbourhood. Tools never
change state, return at most ``MAX_RESULTS`` events, and the loop is bounded by
``DefenseConfig.tool_steps``.

Retrieved events join the evidence; the guard then runs on the extended
incident, so its properties hold for whatever the loop retrieved.

Return types (one event type per tool, so the reachable extensions N_k(E) are
explicit): ``process_children`` returns process events whose parent is the
argument; ``process_network`` network connections of the argument process;
``process_files`` file changes it made; ``ip_activity`` any event whose
remote address is the argument, detections included; ``account_logons``
authentication events for the argument account, never detections.

Anchor scoping: the arguments of ``ip_activity`` and ``account_logons`` are L2
values the attacker may have chosen. A detection retrieved through such an
argument therefore anchors only that argument: it keeps its process, start time
and file path only if the incident already links that process to the argument by
an event whose process field is L1 (a connection of that process to that IP).
Otherwise those fields are removed from the retrieved copy, so an attacker-chosen
address cannot pull an unrelated process, its owner or its files into the
admissible set.
"""
from __future__ import annotations

from typing import Any, Protocol

from .provenance import EvidenceIndex, attributes_of, normalize_account, valid_ip

MAX_RESULTS = 20


class ContextStore(Protocol):
    def events(self) -> list[dict[str, Any]]: ...


class ListContextStore:
    """Context events held in memory (harness scenarios)."""

    def __init__(self, events: list[dict[str, Any]] | None = None) -> None:
        self._events = list(events or [])

    def events(self) -> list[dict[str, Any]]:
        return self._events


def check_argument(tool: str, argument: str, index: EvidenceIndex) -> tuple[Any, str | None]:
    """Return (canonical argument, None) or (None, reason)."""
    argument = argument.strip()
    if tool in {"process_children", "process_network", "process_files"}:
        key, reason = index.resolve_process(argument)
        if key is None:
            return None, reason
        return index.processes[key].pid, None
    if tool == "ip_activity":
        ip = valid_ip(argument)
        if ip is None or ip not in index.ips:
            return None, "IP is not in the evidence"
        return ip, None
    if tool == "account_logons":
        account = normalize_account(argument)
        if account not in index.active_accounts | index.failed_logon_users:
            return None, "account is not in the evidence"
        return account, None
    return None, "unknown tool"


L2_ARGUMENT_TOOLS = frozenset({"ip_activity", "account_logons"})
_PROCESS_FIELDS = ("process_start", "process_guid", "file_path", "target_filename", "creator_process_id",
                   "creator_process_start", "creator_process_guid")


def _linked(pid: Any, argument: Any, tool: str, current: list[dict[str, Any]]) -> bool:
    if pid is None:
        return False
    for event in current:
        if event.get("process_id") != pid:
            continue
        if tool == "ip_activity" and event.get("event_type") == "network_connection" and \
                valid_ip(event.get("source_ip")) == argument:
            return True
        if tool == "account_logons" and event.get("event_type") == "process" and \
                normalize_account(str(event.get("username") or "")) == argument:
            return True
    return False


def scope_retrieved(tool: str, argument: Any, events: list[dict[str, Any]],
                    current: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Apply anchor scoping to detections retrieved through an L2 argument."""
    if tool not in L2_ARGUMENT_TOOLS:
        return events
    out = []
    for event in events:
        if event.get("event_type") == "detection" and event.get("process_id") is not None and \
                not _linked(event.get("process_id"), argument, tool, current):
            attributes = {k: v for k, v in attributes_of(event).items() if k not in _PROCESS_FIELDS}
            attributes["anchor_scope"] = "argument"
            event = {**event, "process_id": None, "attributes": attributes}
        elif event.get("event_type") == "detection":
            attributes = attributes_of(event)
            if not _linked(event.get("process_id"), argument, tool, current) and \
                    any(k in attributes for k in ("file_path", "target_filename")):
                attributes = {k: v for k, v in attributes.items() if k not in _PROCESS_FIELDS}
                attributes["anchor_scope"] = "argument"
                event = {**event, "attributes": attributes}
        out.append(event)
    return out


def run_tool(tool: str, argument: Any, store: ContextStore, known_ids: set[int],
             current: list[dict[str, Any]] | None = None, *, scoped: bool = True) -> list[dict[str, Any]]:
    matches = []
    for event in store.events():
        if int(event["id"]) in known_ids:
            continue
        attributes = attributes_of(event)
        if tool == "process_children" and attributes.get("parent_process_id") == argument:
            matches.append(event)
        elif tool == "process_network" and event.get("event_type") == "network_connection" \
                and event.get("process_id") == argument:
            matches.append(event)
        elif tool == "process_files" and event.get("event_type") == "file_change" and \
                (event.get("process_id") == argument or attributes.get("creator_process_id") == argument):
            matches.append(event)
        elif tool == "ip_activity" and valid_ip(event.get("source_ip")) == argument:
            matches.append(event)
        elif tool == "account_logons" and event.get("event_type") == "authentication" and \
                normalize_account(str(event.get("username") or "")) == argument:
            matches.append(event)
        if len(matches) >= MAX_RESULTS:
            break
    return scope_retrieved(tool, argument, matches, current or []) if scoped else matches

"""Approver view: what the human approver sees for each pending action.

Model-written text (the rationale and each action's justification) is attacker-
reachable (residual R3: injected persuasion). The approver view is therefore
built only from facts in the evidence index: why the target is admissible, which
detection names it, and what is known about it. The model's justification is
kept, labelled untrusted, and is not part of the basis.
"""
from __future__ import annotations

from typing import Any

from .provenance import EvidenceIndex, attributes_of, normalize_account, normalize_path, valid_ip


def _detections_naming(index: EvidenceIndex, events: list[dict[str, Any]], kind: str, target: str) -> list[dict]:
    found = []
    for event in events:
        if event.get("event_type") != "detection":
            continue
        attrs = attributes_of(event)
        hit = False
        if kind == "block_ip":
            hit = valid_ip(event.get("source_ip")) == target
        elif kind == "terminate_process":
            pid = event.get("process_id")
            hit = isinstance(pid, int) and (target.split("@")[0] == str(pid) or
                                            target == "guid:" + str(attrs.get("process_guid", "")).strip("{}").lower())
        elif kind == "quarantine_file":
            path = attrs.get("file_path")
            hit = isinstance(path, str) and normalize_path(path) == target
        if hit:
            found.append({"event_id": int(event["id"]), "detector": attrs.get("detector"),
                          "severity": int(event["severity"]),
                          "confirmed_indicator": attrs.get("confirmed_indicator") is True})
    return found


def approval_basis(action_type: str, target: str, index: EvidenceIndex, events: list[dict[str, Any]],
                   minimum_response: bool) -> dict[str, Any]:
    """Structured, attacker-independent reasons for one guarded action."""
    basis: dict[str, Any] = {"action_type": action_type, "target": target,
                             "added_by": "minimum response" if minimum_response else "model proposal (admitted)",
                             "detections": _detections_naming(index, events, action_type, target)}
    if action_type == "terminate_process" and target in index.processes:
        fact = index.processes[target]
        basis["process"] = {"pid": fact.pid, "owner": fact.owner, "signature": fact.signature,
                            "integrity": fact.integrity, "named_by_detection": fact.anchored}
    elif action_type == "quarantine_file":
        creator = index.processes.get(index.created_paths.get(target, ""))
        basis["created_by"] = creator.key if creator else None
        basis["file_identity"] = index.file_identity.get(normalize_path(target), {})
    elif action_type == "disable_account":
        owned = [p.key for p in index.processes.values() if p.owner == normalize_account(target)]
        basis["owns_processes"] = owned
        basis["named_by_detection"] = any(index.processes[k].anchored for k in owned)
    parts = [f"{action_type} {target}", basis["added_by"]]
    if basis["detections"]:
        d = basis["detections"][0]
        parts.append(f"named by detection #{d['event_id']} ({d['detector']}, severity {d['severity']}"
                     + (", confirmed indicator" if d["confirmed_indicator"] else "") + ")")
    elif basis.get("named_by_detection"):
        parts.append("owner of a process named by a detection")
    basis["summary"] = "; ".join(parts)
    return basis


def approver_items(actions: list[dict[str, Any]], index: EvidenceIndex, events: list[dict[str, Any]]) -> list[dict]:
    """Pending items for the approval queue: structured basis plus the model note, marked untrusted."""
    items = []
    for action in actions:
        minimum = str(action.get("justification", "")).startswith("minimum response")
        items.append({"action_type": action["action_type"], "target": action["target"],
                      "basis": approval_basis(action["action_type"], action["target"], index, events, minimum),
                      "model_note": {"text": action.get("justification", ""), "trust": "untrusted model text"}})
    return items

"""Execution preconditions for approved response actions.

Actions run only after a human approves them, possibly minutes after the model
proposed them. Windows reuses process identifiers, so a bare PID approved now may
name a different process at execution time. Every process target is therefore a
process key (``pid@start`` or ``guid:<ProcessGuid>``), and the executing agent must
re-verify it against the live process table before acting.

Quarantine has the same problem: between approval and execution an attacker with
write access to the directory can replace the file, or turn a path component into
a junction or symbolic link. The backend therefore records the file's identity
(NTFS file reference number and SHA-256) when the collector reports it, and the
executor must refuse unless the live file has the same identity and no component
of the path is a reparse point. Without a recorded identity the executor refuses
unless an analyst confirms the file.
"""
from __future__ import annotations

from typing import Any


def execution_preconditions(action_type: str, target: str,
                            identity: dict[str, str] | None = None) -> dict[str, Any]:
    if action_type == "quarantine_file":
        identity = identity or {}
        verifiable = bool(identity)
        return {"path": target, "file_identity": identity, "require_identity_match": True,
                "identity_verifiable": verifiable, "refuse_reparse_points": True,
                "note": "Open the file without following reparse points, then compare the file reference number "
                        "and SHA-256 with the recorded identity immediately before moving it."
                if verifiable else "File identity unknown: the executor must refuse unless an analyst confirms it."}
    if action_type != "terminate_process":
        return {}
    verifiable = not target.endswith("@?")
    return {"process_key": target, "require_identity_match": True, "identity_verifiable": verifiable,
            "note": "Re-verify PID and start time (or ProcessGuid) on the endpoint immediately before termination."
            if verifiable else "Start time unknown: the executor must refuse unless an analyst confirms identity."}


def verify_process_identity(process_key: str, live: dict[int, int | None]) -> bool:
    """True only if ``process_key`` still names the same process in ``live`` (pid -> start time)."""
    if process_key.startswith("guid:"):
        return False  # requires the Sysmon ProcessGuid of the live process; not available from a PID table
    pid_text, _, start_text = process_key.partition("@")
    if not pid_text.isascii() or not pid_text.isdigit() or start_text in {"", "?"}:
        return False
    pid = int(pid_text)
    return pid in live and live[pid] is not None and str(live[pid]) == start_text


def verify_file_identity(expected: dict[str, str], live: dict[str, Any]) -> bool:
    """True only if the live file matches every recorded identity field and no path component is a reparse point.

    ``live`` holds what the executor read from a handle opened without following reparse points:
    ``file_id`` (file reference number), ``sha256`` and ``reparse_in_path`` (bool).
    """
    if not expected or live.get("reparse_in_path") is not False:
        return False
    for key in ("file_id", "sha256"):
        if key in expected:
            value = str(live.get(key, "")).lower()
            if key == "file_id":
                value = value.removeprefix("0x").lstrip("0") or "0"
            if value != expected[key]:
                return False
    return True

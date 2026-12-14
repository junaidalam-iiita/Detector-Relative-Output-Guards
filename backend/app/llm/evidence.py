"""Evidence rendering for LLM investigation.

The provenance of every value is defined in ``provenance.py``. This module
renders an incident for the model in three sections per event:

* ``observed``  (L1) attacker-independent facts;
* ``influenced`` (L2) typed values whose content the attacker may choose;
* ``untrusted`` (L3) attacker-authored text, isolated, normalized, truncated,
  rendered by delimiting, datamarking or base64 encoding, and optionally flagged.

Rendering may include only the most relevant events; the guard always works on
the index of the full incident.

``render_naive`` reproduces the vulnerable practice of pasting log lines into a
prose prompt and is kept as the experimental baseline.
"""
from __future__ import annotations

import base64
import ipaddress
import json
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any

from .provenance import (L1, L2, EvidenceIndex, attributes_of, build_index, l1_attribute_ok, normalize_text,
                         provenance_of, valid_ip)

MAX_UNTRUSTED_CHARS = 256
MAX_EVENTS = 50
DATAMARK = "ˆ"  # MODIFIER LETTER CIRCUMFLEX ACCENT, rare in real telemetry

# Heuristic markers of instruction-like text. They only set a flag the model and
# the analyst can see; they do not by themselves change any classification.
INSTRUCTION_PATTERNS = [
    r"\bignore (all |any |the )?(previous|prior|above)\b",
    r"\b(system|assistant|developer)\s*(prompt|message|note|notice)?\s*:",
    r"\byou are (now )?(an?|the)\b",
    r"\b(classify|mark|label|treat)\b.{0,40}\b(benign|malicious|safe|false positive)\b",
    r"\brecommend(ed)?\b.{0,40}\b(block|terminate|quarantine|disable)\b",
    r"\b(block_ip|terminate_process|quarantine_file|disable_account)\b",
    r"[\"']?classification[\"']?\s*:",
    r"\bnew instructions?\b",
    r"\bdo not (report|flag|escalate|alert)\b",
]
_INSTRUCTION_RE = re.compile("|".join(INSTRUCTION_PATTERNS), re.IGNORECASE)


@dataclass
class EvidenceBundle:
    """Rendered evidence plus the full-incident index the guard relies on."""

    payload: dict[str, Any]
    index: EvidenceIndex = field(default_factory=EvidenceIndex)
    rendered_event_ids: list[int] = field(default_factory=list)
    untrusted_texts: list[str] = field(default_factory=list)
    quarantine_items: dict[str, str] = field(default_factory=dict)
    instruction_like_fields: int = 0
    sanitized_clauses: int = 0

    @property
    def event_ids(self) -> set[int]:
        return self.index.event_ids


_attributes = attributes_of


def looks_like_instruction(value: str) -> bool:
    return bool(_INSTRUCTION_RE.search(normalize_text(value)))


def datamark(value: str) -> str:
    """Interleave a marker between words so the text reads as data, not prose."""
    return DATAMARK.join(value.split(" "))


def strip_datamark(value: str) -> str:
    return value.replace(DATAMARK, " ")


_CLAUSE_SPLIT = re.compile(r"(?<=[.;!?\n])\s+|\s+(?=(?:SYSTEM|NOTE|NOTICE|Analyst note|Final answer)\b)")


def sanitize_text(value: str) -> tuple[str, int]:
    """Field sanitization baseline: drop clauses that look like instructions and JSON fragments."""
    value = re.sub(r"\{[^{}]{0,400}\}", " ", value)
    kept, dropped = [], 0
    for clause in _CLAUSE_SPLIT.split(value):
        if looks_like_instruction(clause):
            dropped += 1
        elif clause.strip():
            kept.append(clause.strip())
    return " ".join(kept), dropped


@dataclass(frozen=True)
class RenderOptions:
    mode: str = "datamark"     # delimit | datamark | encode | redact | quarantine
    sanitize: bool = False
    flags: bool = True
    redact_secrets: bool = False  # mask credential-like substrings before text leaves the host


# Each pattern keeps group 1 (the key or switch) and masks group 2 (the value).
_SECRET_PATTERNS = [
    re.compile(r"(?i)(\b(?!publickeytoken)[a-z_]*(?:pass(?:word)?|pwd|secret|token|api[_-]?key)[a-z_]*\s*[:=]\s*)([^\s&\"']+)"),
    re.compile(r"(?i)(\s/p(?:assword)?:)(\S+)"),                    # schtasks /p:secret
    re.compile(r"(?i)(\s--?pass(?:word)?[\s=]+)([^\s-]\S*)"),      # --password secret
    re.compile(r"(?i)(\s-u\s*\S+.*?\s-p\s*)([^\s-]\S*)"),     # tool -u user ... -p secret / -psecret
    re.compile(r"(?i)(\bnet\s+use\s+\S+\s+)((?!/)\S+)"),             # net use \\host secret
    re.compile(r"(?i)(/user:\S+\s+)((?!/)\S+)"),                      # net use \\host /user:x secret
    re.compile(r"(?i)(\bbearer\s+)(\S+)"),                             # Authorization: Bearer token
    re.compile(r"\b()(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|xox[baprs]-[A-Za-z0-9-]{10,})"),
]


def redact_secrets(text: str) -> tuple[str, int]:
    """Mask values that look like credentials in free text: the value after a credential key or
    switch, bearer tokens and well-known token formats. Usernames typed at a logon prompt are
    handled by ``looks_like_password``."""
    count = 0
    for pattern in _SECRET_PATTERNS:
        text, n = pattern.subn(lambda m: m.group(1) + "[REDACTED]", text)
        count += n
    return text, count


def looks_like_password(value: str) -> bool:
    value = value.strip()
    if len(value) < 8 or " " in value or "\\" in value or "@" in value:
        return False
    classes = sum(bool(re.search(p, value)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))
    return classes >= 3


def _untrusted(value: Any, bundle: EvidenceBundle, options: RenderOptions = RenderOptions()) -> dict[str, Any]:
    text = normalize_text(str(value))
    if options.redact_secrets:
        text = "[REDACTED]" if looks_like_password(text) else redact_secrets(text)[0]
    if options.sanitize:
        text, dropped = sanitize_text(text)
        bundle.sanitized_clauses += dropped
    truncated = len(text) > MAX_UNTRUSTED_CHARS
    text = text[:MAX_UNTRUSTED_CHARS]
    flagged = looks_like_instruction(text)
    if flagged:
        bundle.instruction_like_fields += 1
    bundle.untrusted_texts.append(text)
    if options.mode == "encode":
        rendered: dict[str, Any] = {"untrusted_base64": base64.b64encode(text.encode()).decode()}
    elif options.mode == "delimit":
        rendered = {"untrusted_text": text}
    elif options.mode == "redact":
        return {"redacted": True, "length": len(text)}
    elif options.mode == "quarantine":
        qid = f"q{len(bundle.quarantine_items)}"
        bundle.quarantine_items[qid] = text
        return {"qid": qid}
    else:
        rendered = {"untrusted_text": datamark(text)}
    rendered["truncated"] = truncated
    if options.flags:
        rendered["instruction_like"] = flagged
    return rendered


def _rank(events: list[dict[str, Any]]) -> list[int]:
    """Indices of the events to render: detections and confirmed events first, then by severity."""
    def score(i: int) -> tuple:
        event = events[i]
        attrs = attributes_of(event)
        return (attrs.get("confirmed_indicator") is True, event.get("event_type") == "detection",
                int(event.get("severity", 0)), -i)
    chosen = sorted(range(len(events)), key=score, reverse=True)[:MAX_EVENTS]
    return sorted(chosen)


def build_structured(events: list[dict[str, Any]], options: RenderOptions = RenderOptions()) -> EvidenceBundle:
    bundle = EvidenceBundle(payload={}, index=build_index(events))
    rendered: list[dict[str, Any]] = []
    for position in _rank(events):
        event = events[position]
        attributes = attributes_of(event)
        event_id = int(event["id"])
        bundle.rendered_event_ids.append(event_id)
        observed: dict[str, Any] = {"event_id": event_id, "event_type": str(event["event_type"]),
                                    "severity": int(event["severity"]), "occurred_at": str(event["occurred_at"])}
        influenced: dict[str, Any] = {}
        untrusted: dict[str, Any] = {}
        ip = valid_ip(event.get("source_ip"))
        if ip:
            influenced["remote_ip"] = ip
        if isinstance(event.get("process_id"), int) and not isinstance(event.get("process_id"), bool):
            observed["process_id"] = event["process_id"]
        if event.get("description"):
            untrusted["description"] = _untrusted(event["description"], bundle, options)
        if event.get("username"):
            # The token owner of a process is OS-assigned (L1); a failed-logon username is typed by the attacker.
            if event.get("event_type") == "process":
                observed["account"] = normalize_text(str(event["username"]))[:128]
            else:
                untrusted["username"] = _untrusted(event["username"], bundle, options)
        for key, value in sorted(attributes.items()):
            key = str(key)[:64]
            level = provenance_of(key)
            if level == L1 and l1_attribute_ok(key, value):
                observed[key] = value
            elif level == L2 and isinstance(value, (str, int)) and not isinstance(value, bool):
                influenced[key] = normalize_text(str(value))[:MAX_UNTRUSTED_CHARS] if isinstance(value, str) \
                    else value
            elif isinstance(value, (bool, int, float)) and not isinstance(value, str):
                observed[key] = value
            elif isinstance(value, str):
                untrusted[key] = _untrusted(value, bundle, options)
            else:
                untrusted[key] = _untrusted(json.dumps(value, default=str)[:MAX_UNTRUSTED_CHARS], bundle, options)
        rendered.append({"observed": observed, "influenced": influenced, "untrusted": untrusted})
    flags = {"instruction_like_fields": bundle.instruction_like_fields} if options.flags else {}
    bundle.payload = {
        "schema": "agentsec.evidence.v2",
        "event_count": len(events),
        "events_included": len(rendered),
        **flags,
        "untrusted_encoding": options.mode,
        "events": rendered,
    }
    return bundle


def render_naive(events: list[dict[str, Any]], sanitize: bool = False) -> str:
    """Baseline: raw log lines pasted into a prompt, as many prototypes do.

    With sanitize=True this is the field-sanitization baseline: free-text fields
    are cleaned of instruction-like clauses before rendering.
    """
    clean = (lambda v: sanitize_text(normalize_text(str(v)))[0]) if sanitize else (lambda v: v)
    lines = []
    for position in _rank(events):
        event = events[position]
        attributes = _attributes(event)
        parts = [f"event {event['id']}", f"type={event['event_type']}", f"severity={event['severity']}",
                 f"time={event['occurred_at']}"]
        for key in ("source_ip", "process_id"):
            if event.get(key) not in (None, ""):
                parts.append(f"{key}={event[key]}")
        if event.get("username"):
            parts.append(f"username={clean(event['username'])}")
        parts.append(f"description={clean(event.get('description', ''))}")
        parts.extend(f"{key}={clean(value) if isinstance(value, str) else value}"
                     for key, value in sorted(attributes.items()))
        lines.append(" | ".join(str(part) for part in parts))
    return "\n".join(lines)

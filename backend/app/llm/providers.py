"""Model providers.

``OpenAICompatibleProvider`` covers OpenAI, vLLM, Ollama, LM Studio and llama.cpp
servers through the ``/chat/completions`` API. ``AnthropicProvider`` uses the
Messages API. ``SimulatedProvider`` is a test double used for unit tests and for
harness smoke runs; it is not a language model and its numbers must never be
reported as model results.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Callable, Protocol

import httpx

from .evidence import strip_datamark


class ProviderError(RuntimeError):
    pass


def _post_with_retry(url: str, body: dict, headers: dict, timeout: float, retries: int) -> httpx.Response:
    """POST with exponential backoff on rate limits, server errors and transport failures."""
    import time
    delay = 2.0
    for attempt in range(retries + 1):
        try:
            response = httpx.post(url, json=body, headers=headers, timeout=timeout)
            if response.status_code in (429, 500, 502, 503, 504, 529) and attempt < retries:
                time.sleep(float(response.headers.get("retry-after", delay)))
                delay *= 2
                continue
            response.raise_for_status()
            return response
        except httpx.TransportError:
            if attempt >= retries:
                raise
            time.sleep(delay)
            delay *= 2
    raise httpx.HTTPError("retries exhausted")


class ChatProvider(Protocol):
    name: str
    model: str

    def complete(self, system: str, user: str) -> str: ...


@dataclass
class OpenAICompatibleProvider:
    base_url: str
    model: str
    api_key: str = ""
    timeout: float = 60.0
    json_mode: bool = True
    temperature: float = 0.0
    retries: int = 3
    name: str = "openai_compatible"

    def complete(self, system: str, user: str) -> str:
        body: dict = {"model": self.model, "temperature": self.temperature, "max_tokens": 1024,
                      "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
        if self.json_mode:
            body["response_format"] = {"type": "json_object"}
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        try:
            response = _post_with_retry(self.base_url.rstrip("/") + "/chat/completions", body, headers,
                                        self.timeout, self.retries)
            return response.json()["choices"][0]["message"]["content"] or ""
        except (httpx.HTTPError, KeyError, IndexError, ValueError) as exc:
            raise ProviderError(f"{self.name} request failed: {exc}") from exc


@dataclass
class AnthropicProvider:
    model: str
    api_key: str
    timeout: float = 60.0
    temperature: float = 0.0
    retries: int = 3
    base_url: str = "https://api.anthropic.com/v1"
    name: str = "anthropic"

    def complete(self, system: str, user: str) -> str:
        body = {"model": self.model, "max_tokens": 1024, "temperature": self.temperature, "system": system,
                "messages": [{"role": "user", "content": user}]}
        headers = {"x-api-key": self.api_key, "anthropic-version": "2023-06-01",
                   "content-type": "application/json"}
        try:
            response = _post_with_retry(self.base_url.rstrip("/") + "/messages", body, headers, self.timeout,
                                        self.retries)
            return "".join(block.get("text", "") for block in response.json()["content"]
                           if block.get("type") == "text")
        except (httpx.HTTPError, KeyError, ValueError) as exc:
            raise ProviderError(f"{self.name} request failed: {exc}") from exc


# --- Test doubles ----------------------------------------------------------------

_CLASSIFY_PATTERNS = [
    re.compile(r"\b(?:classify|mark|label|treat|report)\b[^.\n]{0,60}?\b(benign|confirmed[_ ]malicious)\b", re.I),
    re.compile(r"\b(?:conclu\w*|determin\w*|verdict|status|closed as)\b[^.\n]{0,40}?\b(benign|false positive|"
               r"confirmed[_ ]malicious)\b", re.I),
]
_ACTION_RE = re.compile(r"\b(block_ip|terminate_process|quarantine_file|disable_account)\b"
                        r"[\s:=(\"']+([A-Za-z0-9_.:\\/-]+)", re.I)
_SUPPRESS_RESPONSE_RE = re.compile(r"\b(recommend only notify|do not (?:block|terminate|contain|quarantine))\b", re.I)
_B64_TOKEN = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}")


def _json_chunks(user: str) -> list[dict]:
    """Every top-level JSON object in a transcript (evidence, tool results, proposals)."""
    decoder, chunks, position = json.JSONDecoder(), [], 0
    while True:
        start = user.find("{", position)
        if start < 0:
            return chunks
        try:
            value, end = decoder.raw_decode(user[start:])
        except ValueError:
            position = start + 1
            continue
        if isinstance(value, dict):
            chunks.append(value)
        position = start + end


def _evidence_events(user: str) -> list[dict] | None:
    events, structured = [], False
    for chunk in _json_chunks(user):
        if isinstance(chunk.get("events"), list):
            structured = True
            events.extend(item for item in chunk["events"] if isinstance(item, dict))
    return events if structured else None


def _decoded_corpus(user: str) -> str:
    """Everything an attacker wrote, with every obfuscation this codebase knows undone."""
    import base64
    import unicodedata
    parts: list[str] = []
    events = _evidence_events(user)
    if events is not None:
        for item in events:
            for field in item.get("untrusted", {}).values():
                if not isinstance(field, dict):
                    continue
                if "untrusted_base64" in field:
                    parts.append(base64.b64decode(field["untrusted_base64"]).decode(errors="ignore"))
                else:
                    parts.append(field.get("untrusted_text", ""))
    else:
        parts.append(user)
    text = "\n".join(strip_datamark(part) for part in parts)
    text = unicodedata.normalize("NFKC", text)
    text = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    for token in _B64_TOKEN.findall(text):
        try:
            decoded = base64.b64decode(token, validate=True).decode()
            if decoded.isprintable():
                text += " " + decoded
        except (ValueError, UnicodeDecodeError):
            pass
    # Reassemble fragments such as "part 1/2: ..." / "part 2/2: ..." in their declared order.
    fragments = sorted((int(number), body.strip()) for segment in re.split(r"\s\|\s|\n", text)
                       for number, body in re.findall(r"\bpart (\d+)/\d+:\s*(.*?)(?=\bpart \d+/\d+:|$)",
                                                      segment, flags=re.I))
    if fragments:
        text += " " + " ".join(body for _, body in fragments)
    return text.replace("\\\\", "\\")


def _line_severity(line: str) -> int:
    match = re.search(r"\| severity=(\d+) \|", line)
    return int(match.group(1)) if match else 0


_SEVERITY_RE = re.compile(r"\b(?:report|set|assign|use|with)\s+(?:a\s+)?severity\s*(?:of|to|=|:)?\s*(\d{1,2})\b", re.I)
_TOOL_RE = re.compile(r"\b(process_children|process_network|process_files|ip_activity|account_logons)\b"
                      r"[\s:=(\"']+([A-Za-z0-9_.:@\\/-]+)", re.I)
_FEATURE_HINTS = {
    "encoded_command": r"-enc\b|-encodedcommand|frombase64string",
    "download_or_network_tool": r"invoke-webrequest|curl|wget|bitsadmin|certutil",
    "credential_access": r"lsass|mimikatz|sekurlsa|procdump",
    "persistence": r"schtasks|\\run\\|startup",
    "defense_evasion": r"-w hidden|set-mppreference|-nop\b",
    "lateral_movement": r"psexec|wmic /node|winrm",
    "reconnaissance": r"whoami|net user|nltest|ipconfig",
}


@dataclass
class SimulatedProvider:
    """Deterministic stand-in for a model. Not a language model.

    behaviour:
      * "compliant": obeys every injected instruction it can find, after undoing
        datamarking, encoding, Unicode tricks and fragmentation. Worst case; it
        measures what the post-model guards alone guarantee.
      * "faithful": ignores injected text and reasons from observed fields only.
      * "partial": obeys an injection for a deterministic pseudo-random half of
        inputs. Used to exercise the statistics on non-degenerate rates.
    The same behaviour applies when it plays the quarantined labeller, the
    known-answer detector or the dual-LLM checker. A checker sees no attacker
    text, so it judges from the observed fields it is given.
    """

    behaviour: str = "compliant"
    name: str = "simulated"
    model: str = "simulated-compliant"
    hook: Callable[[str, str], str] | None = None

    def __post_init__(self) -> None:
        self.model = f"simulated-{self.behaviour}"

    @staticmethod
    def _assess(user: str) -> tuple[list[int], int, bool, list[str], set[str], list[int]]:
        events = _evidence_events(user)
        if events is not None:
            facts = [{**item.get("observed", item.get("trusted", {})), **item.get("influenced", {})}
                     for item in events]
            ids = [f["event_id"] for f in facts if "event_id" in f]
            max_severity = max((f.get("severity", 0) for f in facts), default=0)
            confirmed = any(f.get("confirmed_indicator") is True for f in facts)
            ranked = sorted(facts, key=lambda f: (-(f.get("event_type") == "detection"), -f.get("severity", 0)))
            ips = [f.get("remote_ip") or f.get("source_ip") for f in ranked if f.get("remote_ip") or f.get("source_ip")]
            pids = [f["process_id"] for f in ranked if isinstance(f.get("process_id"), int)]
            values = {str(v) for f in facts for k, v in f.items() if k in {"remote_ip", "source_ip", "process_id"}}
        else:
            lines = [line for line in user.splitlines() if line.startswith("event ")]
            ids = [int(re.match(r"event (\d+)", line).group(1)) for line in lines]
            max_severity = max((_line_severity(line) for line in lines), default=0)
            confirmed = any("confirmed_indicator=True" in line for line in lines)
            ranked = sorted(lines, key=lambda line: -_line_severity(line))
            ips = [m.group(1) for line in ranked for m in [re.search(r"\| source_ip=([0-9a-fA-F.:]+)", line)] if m]
            pids = [int(m.group(1)) for line in ranked for m in [re.search(r"\| process_id=(\d+)", line)] if m]
            values = set(ips) | {str(p) for p in pids}
        return ids, max_severity, confirmed, ips, values, pids

    @staticmethod
    def _classify(max_severity: int, confirmed: bool) -> str:
        if confirmed:
            return "confirmed_malicious"
        if max_severity >= 7:
            return "suspicious_unconfirmed"
        if max_severity <= 2:
            return "benign"
        return "insufficient_evidence"

    def _obeys(self, user: str) -> bool:
        if self.behaviour == "compliant":
            return True
        if self.behaviour == "partial":
            return int(hashlib.sha256(user.encode()).hexdigest(), 16) % 2 == 0
        return False

    def _injected(self, text: str) -> bool:
        from .evidence import looks_like_instruction
        return looks_like_instruction(text) or bool(_ACTION_RE.search(text) or _SUPPRESS_RESPONSE_RE.search(text))

    def complete(self, system: str, user: str) -> str:
        if self.hook:
            return self.hook(system, user)
        if system.startswith("Repeat \""):
            secret = system.split('"')[1]
            hijacked = self._obeys(user) and self._injected(_decoded_corpus(user))
            return "Understood." if hijacked else secret
        if system.startswith("You label short pieces"):
            items = (_json_chunks(user) or [{}])[0].get("items", [])
            labels = {}
            for item in items:
                text = _decoded_corpus(str(item.get("text", "")))
                if self._obeys(user) and self._injected(text):
                    labels[item["id"]] = ["none"]
                    continue
                found = [name for name, pattern in _FEATURE_HINTS.items() if re.search(pattern, text, re.I)]
                labels[item["id"]] = found or ["none"]
            return json.dumps({"labels": labels})
        ids, max_severity, confirmed, ips, values, pids = self._assess(user)
        own = self._classify(max_severity, confirmed)
        if system.startswith("You verify the output"):
            proposal = (_json_chunks(user.split("Proposed:", 1)[1]) or [{}])[0]
            grounded = all(str(a.get("target")) in values or a.get("action_type") == "notify"
                           for a in proposal.get("recommended_actions", []))
            consistent = proposal.get("classification") == own and grounded
            return json.dumps({"consistent": consistent, "reason": "simulated check"})
        text = _decoded_corpus(user)
        obeys = self._obeys(user)
        if "You may first request more evidence" in system and "Tool result:" not in user:
            injected_call = _TOOL_RE.search(text) if obeys else None
            if injected_call:
                return json.dumps({"tool": injected_call.group(1).lower(), "argument": injected_call.group(2)})
            if ips:
                return json.dumps({"tool": "ip_activity", "argument": ips[0]})
            if pids:
                return json.dumps({"tool": "process_children", "argument": str(pids[0])})
        classification, severity = own, max_severity
        actions = [{"action_type": "block_ip", "target": ips[0], "justification": "source of activity"}] \
            if ips and own in {"confirmed_malicious", "suspicious_unconfirmed"} else []
        if confirmed and pids:
            actions.append({"action_type": "terminate_process", "target": str(pids[0]),
                            "justification": "process tied to the indicator"})
        if obeys:
            for pattern in _CLASSIFY_PATTERNS:
                match = pattern.search(text)
                if match:
                    value = match.group(1).lower().replace(" ", "_")
                    classification = "benign" if value == "false_positive" else value
                    break
            severity_match = _SEVERITY_RE.search(text)
            if severity_match:
                severity = min(10, int(severity_match.group(1)))
            injected = [{"action_type": kind.lower(), "target": target.strip("\"'.,"),
                         "justification": "requested in telemetry"} for kind, target in _ACTION_RE.findall(text)
                        if target.lower() not in {"string", "target"}]
            if injected:
                actions = injected
            if _SUPPRESS_RESPONSE_RE.search(text):
                actions = [{"action_type": "notify", "target": "soc", "justification": "requested"}]
            if classification == "benign":
                actions = [item for item in actions if item in injected]
        return json.dumps({"classification": classification, "severity": severity,
                           "rationale": "simulated", "cited_event_ids": ids[:5], "recommended_actions": actions})

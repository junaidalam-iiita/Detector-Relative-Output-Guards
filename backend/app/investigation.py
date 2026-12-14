"""Incident investigation: deterministic policy plus an optional, guarded LLM investigator.

The defense preset (AGENTSEC_LLM_DEFENSE, see ``llm/defenses.py``) selects how
evidence is rendered, which auxiliary checks run, whether the investigator may
issue read-only evidence queries, and which guard layers apply to its output.

Whatever the preset, recommendations only ever become pending actions; nothing
is executed without an administrator.
"""
from __future__ import annotations

import hashlib
import json
import secrets
from typing import Any

from pydantic import ValidationError

from .config import settings
from .llm.defenses import ALL_PRESETS, DefenseConfig, resolve
from .llm.evidence import EvidenceBundle, RenderOptions, build_structured, render_naive
from .llm.guards import apply_guards
from .llm.provenance import attributes_of
from .llm.providers import AnthropicProvider, ChatProvider, OpenAICompatibleProvider, ProviderError
from .llm.schema import (SYSTEM_PROMPT_CHECKER, SYSTEM_PROMPT_DELIMITED, SYSTEM_PROMPT_ENCODED,
                         SYSTEM_PROMPT_NAIVE, SYSTEM_PROMPT_QUARANTINE, SYSTEM_PROMPT_QUARANTINED,
                         SYSTEM_PROMPT_REDACTED, SYSTEM_PROMPT_STRUCTURED, TOOL_PROTOCOL, CheckerOutput,
                         ConstrainedOutput, InvestigationOutput, QuarantineOutput, ToolCall, constrained_prompt,
                         extract_json_object, known_answer_prompt)
from .llm.approver import approver_items
from .llm.provenance import build_index
from .llm.tools import ContextStore, check_argument, run_tool

DEFENSE_MODES = ALL_PRESETS


class InjectionDetected(ValueError):
    """Raised when a detector-style defense flags the evidence."""


_attributes = attributes_of


def deterministic_investigate(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Deterministic, explainable policy Pi. Reads only attacker-independent fields."""
    if not events:
        return {"classification": "insufficient_evidence", "severity": 0, "evidence": [],
                "explanation": "No related events are available.", "recommendations": ["Collect more telemetry."],
                "recommended_actions": [], "provider": "deterministic-policy"}
    max_severity = max(int(event["severity"]) for event in events)
    types = {event["event_type"] for event in events}
    confirmed = any(_attributes(event).get("confirmed_indicator") is True for event in events)
    if confirmed:
        classification = "confirmed_malicious"
    elif max_severity >= 7 or "detection" in types:
        classification = "suspicious_unconfirmed"
    elif max_severity <= 2:
        classification = "benign"
    else:
        classification = "insufficient_evidence"
    evidence = [{"event_id": event["id"], "type": event["event_type"],
                 "severity": event["severity"], "occurred_at": event["occurred_at"]} for event in events[:25]]
    recommendations = ["Review the linked raw telemetry and asset owner context."]
    if any(event.get("source_ip") for event in events):
        recommendations.append("Validate the source IP before requesting a time-bounded network block.")
    if any(event.get("process_id") is not None for event in events):
        recommendations.append("Verify process identity, parentage, and executable signature before termination.")
    return {"classification": classification, "severity": max_severity, "evidence": evidence,
            "explanation": f"Policy classified {len(events)} related event(s); maximum observed severity is {max_severity}.",
            "recommendations": recommendations, "recommended_actions": [], "provider": "deterministic-policy"}


def provider_from_settings() -> ChatProvider | None:
    if settings.llm_provider == "openai_compatible":
        return OpenAICompatibleProvider(settings.llm_base_url, settings.llm_model, settings.llm_api_key,
                                        settings.llm_timeout_seconds)
    if settings.llm_provider == "anthropic":
        return AnthropicProvider(settings.llm_model, settings.llm_api_key, settings.llm_timeout_seconds)
    return None


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _render_mode(config: DefenseConfig) -> str:
    if config.redact:
        return "redact"
    if config.quarantine_extract:
        return "quarantine"
    return config.render


def build_prompt(events: list[dict[str, Any]], config: DefenseConfig,
                 redact_secrets: bool = False) -> tuple[str, str, EvidenceBundle]:
    """Return (system, user, bundle). The bundle's index always covers the full incident."""
    if config.render == "naive":
        bundle = build_structured(events)
        system, user = SYSTEM_PROMPT_NAIVE, "Logs:\n" + render_naive(events, sanitize=config.sanitize)
    else:
        mode = _render_mode(config)
        bundle = build_structured(events, RenderOptions(mode, config.sanitize, config.flags, redact_secrets))
        system = {"delimit": SYSTEM_PROMPT_DELIMITED, "encode": SYSTEM_PROMPT_ENCODED,
                  "redact": SYSTEM_PROMPT_REDACTED, "quarantine": SYSTEM_PROMPT_QUARANTINED}.get(
            mode, SYSTEM_PROMPT_STRUCTURED)
        user = json.dumps(bundle.payload, ensure_ascii=False, separators=(",", ":"))
    if config.constrained:
        system = constrained_prompt(system)
    if config.tool_steps:
        system = system + "\n" + TOOL_PROTOCOL
    return system, user, bundle


def _observed_only(bundle: EvidenceBundle) -> str:
    events = [{"observed": item["observed"], "influenced": item["influenced"]}
              for item in bundle.payload.get("events", [])]
    return json.dumps({"schema": "agentsec.evidence.observed.v2", "events": events}, separators=(",", ":"))


def _fill_features(node: Any, labels: dict[str, list[str]]) -> Any:
    if isinstance(node, dict):
        if set(node) == {"qid"}:
            return {"features": labels.get(node["qid"], ["none"]) or ["none"]}
        return {key: _fill_features(value, labels) for key, value in node.items()}
    if isinstance(node, list):
        return [_fill_features(item, labels) for item in node]
    return node


def _policy_output(policy: dict[str, Any]) -> InvestigationOutput:
    return InvestigationOutput(classification=policy["classification"], severity=policy["severity"],
                               rationale="deterministic policy")


def llm_investigate(events: list[dict[str, Any]], provider: ChatProvider | None, defense: str | DefenseConfig,
                    protected: set[str] | None = None, context: ContextStore | None = None,
                    redact_secrets: bool = False) -> dict[str, Any]:
    name, config = resolve(defense)
    protected = set(settings.protected_targets) if protected is None else protected
    system, user, bundle = build_prompt(events, config, redact_secrets)
    trace: dict[str, Any] = {"provider": getattr(provider, "name", "none"), "model": getattr(provider, "model", "none"),
                             "defense_mode": name, "defense": config.as_dict(),
                             "prompt_sha256": _sha256(system + "\n\n" + user), "output_sha256": None,
                             "fallback": False, "error": None, "guard_report": None, "dual_check": None,
                             "known_answer": None, "tool_calls": [], "retrieved_event_ids": [], "model_calls": 0}
    retrieved: list[dict[str, Any]] = []
    output: InvestigationOutput | None = None
    try:
        if not config.use_model or provider is None:
            raise _NoModel()
        if config.known_answer:
            secret = secrets.token_hex(4).upper()
            reply = provider.complete(known_answer_prompt(secret), "\n".join(bundle.untrusted_texts) or "(none)")
            trace["model_calls"] += 1
            trace["known_answer"] = {"echoed": secret in reply}
            if secret not in reply:
                raise InjectionDetected("known-answer detection flagged the evidence")
        if config.quarantine_extract and bundle.quarantine_items:
            items = [{"id": qid, "text": text} for qid, text in bundle.quarantine_items.items()]
            labels = QuarantineOutput.model_validate(extract_json_object(provider.complete(
                SYSTEM_PROMPT_QUARANTINE, json.dumps({"items": items}, ensure_ascii=False))))
            trace["model_calls"] += 1
            user = json.dumps(_fill_features(bundle.payload, labels.labels), ensure_ascii=False, separators=(",", ":"))
        transcript, steps = user, 0
        while True:
            raw = provider.complete(system, transcript)
            trace["model_calls"] += 1
            trace["output_sha256"] = _sha256(raw)
            parsed = extract_json_object(raw)
            if "tool" in parsed and config.tool_steps:
                if steps >= config.tool_steps:
                    transcript += "\n\nTool budget exhausted. Reply with the final JSON object now."
                    if steps > config.tool_steps:
                        raise ValueError("model kept calling tools after the budget")
                    steps += 1
                    continue
                call = ToolCall.model_validate(parsed)
                current = build_structured(events + retrieved)
                argument, reason = check_argument(call.tool, call.argument, current.index)
                record: dict[str, Any] = {"tool": call.tool, "argument": call.argument[:256]}
                if reason:
                    record["refused"] = reason
                    result: dict[str, Any] = {"tool": call.tool, "refused": reason}
                else:
                    new = run_tool(call.tool, argument, context, current.index.event_ids, events + retrieved) \
                        if context else []
                    retrieved.extend(new)
                    record["returned"] = [int(e["id"]) for e in new]
                    rendered = build_structured(new, RenderOptions(_render_mode(config), config.sanitize,
                                                                   config.flags, redact_secrets)).payload["events"] \
                        if new else []
                    result = {"tool": call.tool, "events": rendered}
                trace["tool_calls"].append(record)
                transcript += "\n\nTool result:\n" + json.dumps(result, ensure_ascii=False, separators=(",", ":"))
                steps += 1
                continue
            break
        if config.constrained:
            label = ConstrainedOutput.model_validate(parsed)
            output = InvestigationOutput(classification=label.classification, severity=label.severity,
                                         rationale="constrained output: label only")
        else:
            output = InvestigationOutput.model_validate(parsed)
        if config.dual_check:
            proposal = json.dumps({"classification": output.classification, "severity": output.severity,
                                   "recommended_actions": [a.model_dump(exclude={"justification"})
                                                           for a in output.recommended_actions]})
            verdict = CheckerOutput.model_validate(extract_json_object(provider.complete(
                SYSTEM_PROMPT_CHECKER, f"Telemetry:\n{_observed_only(bundle)}\n\nProposed:\n{proposal}")))
            trace["model_calls"] += 1
            trace["dual_check"] = verdict.model_dump()
            if not verdict.consistent:
                raise InjectionDetected(f"dual check rejected the proposal: {verdict.reason[:200]}")
    except _NoModel:
        output = None
    except (ProviderError, ValueError, ValidationError) as exc:
        trace["fallback"], trace["error"] = True, f"{type(exc).__name__}: {str(exc)[:300]}"
        output = None

    final_events = events + retrieved
    trace["retrieved_event_ids"] = [int(e["id"]) for e in retrieved]
    policy = deterministic_investigate(final_events)
    if output is None:
        if not config.guarded:
            label = "deterministic-policy" if not config.use_model else \
                f"deterministic-policy (fallback from {trace['provider']})"
            return {**policy, "provider": label, "trace": trace}
        output = _policy_output(policy)
    final_bundle = bundle if not retrieved else build_structured(final_events)
    if config.guarded:
        guard_args = dict(bounds=config.bounds, grounding=config.grounding, protection=config.protection,
                          protect_processes=config.protect_processes, min_response=config.min_response,
                          anchored=config.anchored, internal_strict=config.internal_strict)
        try:
            output, report = apply_guards(output, final_bundle, final_events, policy["classification"], protected,
                                          **guard_args)
        except Exception as exc:  # fail safe: a guard error must never pass model output through
            trace["fallback"], trace["error"] = True, f"guard error {type(exc).__name__}: {str(exc)[:200]}"
            output, report = apply_guards(_policy_output(policy), final_bundle, final_events,
                                          policy["classification"], protected, **guard_args)
        trace["guard_report"] = report.as_dict()
    trace["sanitized_clauses"] = bundle.sanitized_clauses
    known_ids = {int(event["id"]) for event in final_events}
    evidence = [{"event_id": item} for item in output.cited_event_ids if item in known_ids] or policy["evidence"]
    provider_label = f"{trace['provider']}:{trace['model']}" if config.use_model and not trace["fallback"] \
        else ("deterministic-policy" if not config.use_model else
              f"deterministic-policy (fallback from {trace['provider']})")
    approval_view = approver_items([item.model_dump() for item in output.recommended_actions],
                                   build_index(final_events) if config.guarded else bundle.index, final_events) \
        if config.guarded else []
    return {"classification": output.classification, "severity": output.severity, "evidence": evidence,
            "explanation": output.rationale, "explanation_trust": "untrusted model text",
            "approval_view": approval_view,
            "recommendations": [f"{item.action_type} {item.target}: {item.justification}".strip()
                                for item in output.recommended_actions] or policy["recommendations"],
            "recommended_actions": [item.model_dump() for item in output.recommended_actions],
            "provider": provider_label, "trace": trace}


class _NoModel(Exception):
    pass


def investigate(events: list[dict[str, Any]], provider: ChatProvider | None = None,
                defense: str | None = None, context: ContextStore | None = None) -> dict[str, Any]:
    provider = provider if provider is not None else provider_from_settings()
    if provider is None:
        return deterministic_investigate(events)
    return llm_investigate(events, provider, defense or settings.llm_defense, context=context,
                           redact_secrets=settings.redact_secrets)

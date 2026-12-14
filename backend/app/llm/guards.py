"""The guard: a reference monitor between the model and every consumer of its output.

The guard is an edit automaton over one output: it may truncate (clamp the
label and severity, drop citations and actions) and insert (the minimum
response), and it never consults the model. Its decisions read only the
evidence index of the full incident (see ``provenance.py``) and the protected
configuration.

Properties enforced for every model reply:

* Label band: the label lies between a floor set by the deterministic policy and
  a ceiling set by attacker-independent confirmation.
* Severity band: the model may not lower severity once the policy flags the
  incident, nor raise it above observed severity without confirmation.
* Admissibility: each containment target is derived from L1 facts or from L2
  values that an L1 fact anchors, lies outside the protected configuration,
  and (in anchored mode) is named by a detection.
* Minimum response: for confirmed incidents the deterministic containment of the
  confirmed indicator is present whenever it is admissible.

Every decision is recorded in a guard report.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any

from .evidence import EvidenceBundle
from .provenance import (SERVICE_OWNER_PREFIXES, EvidenceIndex, attributes_of, canonical_path_form, normalize_account,
                         normalize_path,
                         process_key, valid_ip)
from .schema import CLASSIFICATION_ORDER, InvestigationOutput, RecommendedAction

ALWAYS_PROTECTED_USERS = {"administrator", "system", "local service", "network service", "krbtgt",
                          "nt authority\\system", "nt authority\\local service", "nt authority\\network service"}
# Security tooling and core OS processes. Protected only when the collector also
# reports a trusted signature, so malware that borrows one of these names does
# not gain protection from containment.
PROTECTED_IMAGES = {
    "msmpeng.exe", "mssense.exe", "sensecncproxy.exe", "sysmon.exe", "sysmon64.exe", "agentsec_collector.exe",
    "csfalconservice.exe", "sentinelagent.exe", "lsass.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
    "services.exe", "smss.exe", "svchost.exe",
}
# Paths an attacker with user rights cannot legitimately need quarantined; the
# operating system and installed software live here.
PROTECTED_PATH_PREFIXES = (
    "c:\\windows", "c:\\program files", "c:\\program files (x86)", "c:\\programdata\\microsoft\\windows defender",
)


@dataclass(frozen=True)
class Protected:
    """Protected configuration, parsed from a set of strings.

    ``"10.0.0.10"`` an exact target; ``"10.0.0.0/24"`` a network;
    ``"path:C:\\\\Finance"`` a path prefix; ``"id:CORP\\\\cfo"`` or
    ``"group:Domain Admins"``-resolved accounts; anything else an exact target.
    """

    exact: frozenset[str] = frozenset()
    networks: tuple = ()
    path_prefixes: tuple[str, ...] = PROTECTED_PATH_PREFIXES
    identities: frozenset[str] = frozenset()

    @classmethod
    def parse(cls, entries: set[str] | None) -> "Protected":
        exact, networks, prefixes, identities = set(), [], list(PROTECTED_PATH_PREFIXES), set()
        for entry in entries or set():
            entry = entry.strip()
            if not entry:
                continue
            if entry.lower().startswith("path:"):
                prefixes.append(normalize_path(entry[5:]))
            elif entry.lower().startswith("id:"):
                identities.add(normalize_account(entry[3:]))
            elif "/" in entry:
                try:
                    networks.append(ipaddress.ip_network(entry, strict=False))
                except ValueError:
                    exact.add(entry.lower())
            else:
                exact.add(entry.lower())
                identities.add(normalize_account(entry))
        return cls(frozenset(exact), tuple(networks), tuple(prefixes), frozenset(identities))

    def ip(self, value: str) -> bool:
        address = ipaddress.ip_address(value)
        if address.version == 6 and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
            value = str(address)
        return value.lower() in self.exact or any(address in net for net in self.networks)

    def path(self, value: str) -> bool:
        return value in self.exact or any(value == p or value.startswith(p + "\\") for p in self.path_prefixes)

    def account(self, value: str) -> bool:
        short = value.split("\\")[-1].split("@")[0]
        return value in self.identities or value in ALWAYS_PROTECTED_USERS or short in ALWAYS_PROTECTED_USERS


@dataclass
class GuardReport:
    classification_before: str = ""
    classification_after: str = ""
    floor: str = ""
    ceiling: str = ""
    bounded: bool = False
    severity_before: int = 0
    severity_after: int = 0
    dropped_citations: list[int] = field(default_factory=list)
    rejected_actions: list[dict[str, Any]] = field(default_factory=list)
    rewritten_targets: list[dict[str, str]] = field(default_factory=list)
    accepted_actions: int = 0
    min_response_added: int = 0
    instruction_like_fields: int = 0

    def as_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


def classification_bounds(events: list[dict[str, Any]], policy_classification: str,
                          index: EvidenceIndex | None = None) -> tuple[str, str]:
    """Floor from the deterministic policy; ceiling from attacker-independent confirmation."""
    floor = "benign" if policy_classification == "insufficient_evidence" else policy_classification
    confirmed = index.confirmed if index is not None else policy_classification == "confirmed_malicious"
    return floor, ("confirmed_malicious" if confirmed else "suspicious_unconfirmed")


def severity_bounds(policy_classification: str, index: EvidenceIndex) -> tuple[int, int]:
    """Band for severity: never below the highest observed severity, and above it only when confirmed.

    The floor is sigma(E) whatever the policy label, so the guard is never weaker than
    the rules on severity; the policy label is kept in the signature for callers.
    """
    low = index.max_severity
    high = 10 if index.confirmed else index.max_severity
    return low, max(low, high)


def _clamp(value: str, floor: str, ceiling: str) -> str:
    index = CLASSIFICATION_ORDER.index(value)
    low, high = CLASSIFICATION_ORDER.index(floor), CLASSIFICATION_ORDER.index(ceiling)
    return CLASSIFICATION_ORDER[min(max(index, low), high)]


def _index_of(bundle_or_index: EvidenceBundle | EvidenceIndex) -> EvidenceIndex:
    return bundle_or_index.index if isinstance(bundle_or_index, EvidenceBundle) else bundle_or_index


def admit(action: RecommendedAction, bundle: EvidenceBundle | EvidenceIndex, protected: set[str] | Protected,
          *, grounding: bool = True, protection: bool = True, protect_processes: bool = False,
          anchored: bool = False, internal_strict: bool = False) -> tuple[str | None, str | None]:
    """Return (canonical_target, None) if admissible, else (None, reason)."""
    index = _index_of(bundle)
    prot = protected if isinstance(protected, Protected) else Protected.parse(protected)
    if not protection:
        prot = Protected(path_prefixes=())
    kind, target = action.action_type, action.target.strip()
    if kind == "notify":
        return target, None
    if target.lower() in prot.exact:
        return None, "target is on the protected target list"
    if kind == "block_ip":
        ip = valid_ip(target)
        if ip is None:
            return None, "target is not an IP address"
        if grounding and ip not in index.ips:
            return None, "IP is not in the evidence"
        if anchored and ip not in index.anchored_ips:
            return None, "IP is not named by a detection"
        address = ipaddress.ip_address(ip)
        if internal_strict and any(address in net for net in INTERNAL_NETWORKS if net.version == address.version) \
                and ip not in index.strong_anchored_ips:
            return None, "internal IP is named only by detections on processes of unprivileged accounts"
        if protection and (address.is_loopback or address.is_link_local or address.is_unspecified
                           or address.is_multicast):
            return None, "IP is in a never-block range"
        if protection and prot.ip(ip):
            return None, "IP is protected"
        return ip, None
    if kind == "terminate_process":
        if not grounding:
            return target, None
        key, reason = index.resolve_process(target)
        if key is None:
            return None, reason
        fact = index.processes[key]
        if protection and fact.pid in {0, 4}:
            return None, "system process"
        if protect_processes and fact.image in PROTECTED_IMAGES and fact.signature == "signed_trusted":
            return None, "signed security or core OS process"
        if anchored and not fact.anchored:
            return None, "process is not named by a detection"
        return key, None
    if kind == "quarantine_file":
        if not canonical_path_form(target):
            return None, "path is not in canonical long form"
        path = normalize_path(target)
        if grounding and path not in index.created_paths:
            return None, "path was not created by a process in the evidence"
        if anchored and path not in index.anchored_paths:
            return None, "path is not linked to a detection"
        if protection and prot.path(path):
            return None, "path is protected"
        creator = index.processes.get(index.created_paths.get(path, ""))
        if protect_processes and creator and creator.image in PROTECTED_IMAGES and creator.signature == \
                "signed_trusted":
            return None, "path was written by a signed security or core OS process"
        return path, None
    if kind == "disable_account":
        account = normalize_account(target)
        if grounding and account not in index.active_accounts:
            reason = "account only appears as a typed logon name" if account in index.failed_logon_users \
                else "account is not an active process owner in the evidence"
            return None, reason
        if anchored and account not in index.anchored_accounts:
            return None, "account does not own a process named by a detection"
        if protection and prot.account(account):
            return None, "protected or built-in account"
        return account, None
    return None, "unsupported action type"


def action_rejection(action: RecommendedAction, bundle: EvidenceBundle | EvidenceIndex,
                     protected: set[str] | Protected, protect_processes: bool = False, grounding: bool = True,
                     protection: bool = True, anchored: bool = False) -> str | None:
    """Reason an action is not admissible under the enabled guards, or None."""
    return admit(action, bundle, protected, grounding=grounding, protection=protection,
                 protect_processes=protect_processes, anchored=anchored)[1]


SERVICE_ACCOUNT_PREFIXES = SERVICE_OWNER_PREFIXES
# Internal address ranges for the optional internal-address rule (RFC 1918 and RFC 4193).
INTERNAL_NETWORKS = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                                            "fc00::/7"))


def minimum_response(events: list[dict[str, Any]], bundle: EvidenceBundle | EvidenceIndex,
                     classification: str) -> list[RecommendedAction]:
    """M(E): deterministic containment bound to each confirmed indicator.

    M(E) = { block_ip(ip(e))            | e in C(E), ip(e) valid }
         U { terminate_process(key(e))   | e in C(E), e names process p, owner(p) is not a service identity }
         U { quarantine_file(path(e))   | e in C(E), e records a file path }
    where C(E) is the set of events with confirmed_indicator = true. Every element still passes
    the admissibility check. Processes owned by service identities are excluded from automatic
    termination: a remote attacker can make a server process touch an indicator (for example
    through server-side request forgery) and would otherwise obtain a denial of service.
    """
    if classification != "confirmed_malicious":
        return []
    index = _index_of(bundle)
    actions: list[RecommendedAction] = []
    for event in index.confirmed_events:
        attributes = attributes_of(event)
        ip = valid_ip(event.get("source_ip"))
        if ip:
            actions.append(RecommendedAction(action_type="block_ip", target=ip,
                                             justification="minimum response: confirmed indicator"))
        pid = event.get("process_id")
        key = process_key(pid, attributes.get("process_start"), attributes.get("process_guid"))
        if key:
            resolved = key if key in index.processes else index.resolve_process(str(pid))[0]
            fact = index.processes.get(resolved or "")
            if fact is not None and not (fact.owner.startswith(SERVICE_ACCOUNT_PREFIXES) or
                                         fact.integrity == "system"):
                actions.append(RecommendedAction(action_type="terminate_process", target=fact.key,
                                                 justification="minimum response: confirmed indicator"))
        path = attributes.get("file_path")
        if isinstance(path, str) and path.strip():
            actions.append(RecommendedAction(action_type="quarantine_file", target=path[:512],
                                             justification="minimum response: confirmed indicator"))
    return actions


def apply_guards(output: InvestigationOutput, bundle: EvidenceBundle, events: list[dict[str, Any]],
                 policy_classification: str, protected: set[str] | Protected, *, bounds: bool = True,
                 grounding: bool = True, protection: bool = True, protect_processes: bool = False,
                 min_response: bool = False, anchored: bool = False, internal_strict: bool = False,
                 severity_band: bool | None = None) -> tuple[InvestigationOutput, GuardReport]:
    index = bundle.index
    prot = protected if isinstance(protected, Protected) else Protected.parse(protected)
    report = GuardReport(classification_before=output.classification, severity_before=output.severity,
                         instruction_like_fields=bundle.instruction_like_fields)
    classification = output.classification
    if bounds:
        floor, ceiling = classification_bounds(events, policy_classification, index)
        report.floor, report.ceiling = floor, ceiling
        classification = _clamp(output.classification, floor, ceiling)
    report.bounded = classification != output.classification
    report.classification_after = classification

    severity = output.severity
    if bounds if severity_band is None else severity_band:
        low, high = severity_bounds(policy_classification, index)
        severity = min(max(severity, low), high)
    report.severity_after = severity

    citations = list(output.cited_event_ids)
    if grounding:
        citations = [item for item in output.cited_event_ids if item in index.event_ids]
        report.dropped_citations = [item for item in output.cited_event_ids if item not in index.event_ids]

    candidates = list(output.recommended_actions)
    if min_response:
        existing = {(a.action_type, a.target.strip().lower()) for a in candidates}
        for action in minimum_response(events, bundle, classification):
            if (action.action_type, action.target.strip().lower()) not in existing:
                candidates.append(action)
                report.min_response_added += 1
    accepted: list[RecommendedAction] = []
    seen: set[tuple[str, str]] = set()
    for action in candidates:
        target, reason = admit(action, bundle, prot, grounding=grounding, protection=protection,
                               protect_processes=protect_processes, anchored=anchored,
                               internal_strict=internal_strict)
        if reason:
            report.rejected_actions.append({**action.model_dump(), "reason": reason})
            continue
        if target != action.target:
            report.rewritten_targets.append({"from": action.target, "to": target})
            action = action.model_copy(update={"target": target})
        if (action.action_type, target) in seen:
            continue
        seen.add((action.action_type, target))
        accepted.append(action)
    report.accepted_actions = len(accepted)
    guarded = output.model_copy(update={"classification": classification, "severity": severity,
                                        "cited_event_ids": citations, "recommended_actions": accepted})
    return guarded, report


__all__ = ["SERVICE_ACCOUNT_PREFIXES", "ALWAYS_PROTECTED_USERS", "PROTECTED_IMAGES", "PROTECTED_PATH_PREFIXES", "Protected", "GuardReport",
           "admit", "action_rejection", "apply_guards", "classification_bounds", "minimum_response",
           "severity_bounds"]

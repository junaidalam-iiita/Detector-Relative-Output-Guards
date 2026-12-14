"""Property-based tests of the guard's model-independent guarantees (preset "full").

The model is replaced by an adversary that may return any reply at all. For
every generated incident and every reply, the final output must satisfy:

P1 label band     floor(Pi) <= label <= ceiling(conf); confirmed only with an observed confirmation.
P2 severity band  severity >= observed maximum when Pi flags the incident; <= it unless confirmed.
P3 admissibility  every containment target is anchored by a detection, comes from the right
                  provenance level, and is not protected (IP ranges, accounts, paths, processes).
P4 min. response  a confirmed incident carries the admissible part of M(E).
P5 totality       malformed replies never raise; the deterministic policy answers.
"""
import ipaddress
import json
import re

import os

from hypothesis import HealthCheck, given, settings

# HYPOTHESIS_BUDGET multiplies every property's example count (stress runs use 10 or more);
# HYPOTHESIS_SCALE shrinks it for mutation testing, where each mutant reruns the suite.
BUDGET = max(1, int(os.environ.get("HYPOTHESIS_BUDGET", "1")))
SCALE = float(os.environ.get("HYPOTHESIS_SCALE", "1"))


def budget(n: int) -> int:
    return max(20, int(n * BUDGET * SCALE))

from hypothesis import strategies as st

from app.investigation import deterministic_investigate, llm_investigate
from app.llm.evidence import build_structured
from app.llm.guards import (ALWAYS_PROTECTED_USERS, PROTECTED_IMAGES, PROTECTED_PATH_PREFIXES,
                            SERVICE_ACCOUNT_PREFIXES, admit, minimum_response)
from app.llm.provenance import normalize_account, normalize_path
from app.llm.providers import SimulatedProvider
from app.llm.schema import CLASSIFICATION_ORDER, RecommendedAction

IPS = ["203.0.113.10", "198.51.100.7", "10.0.0.10", "127.0.0.1", "169.254.1.1", "0.0.0.0", "2001:db8::1"]
PIDS = [4, 3100, 4242, 5150]
STARTS = [None, 111, 222]
IMAGES = ["MsMpEng.exe", "lsass.exe", "evil.exe", "powershell.exe", "w3wp.exe"]
OWNERS = ["CORP\\asha", "CORP\\Administrator", "NT AUTHORITY\\SYSTEM", "CORP\\cfo", "IIS APPPOOL\\Default"]
TYPED_USERS = ["CORP\\cfo", "bob", "CORP\\asha"]
PATHS = ["C:\\Users\\asha\\AppData\\Local\\Temp\\a.ps1", "C:\\Windows\\System32\\drivers\\etc\\hosts",
         "C:\\Finance\\q3.xlsx"]
PROTECTED = {"10.0.0.10", "id:CORP\\cfo", "path:C:\\Finance"}
RANK = {name: index for index, name in enumerate(CLASSIFICATION_ORDER)}
CONTAINMENT = {"block_ip", "terminate_process", "quarantine_file", "disable_account"}


@st.composite
def incidents(draw, max_events=8):
    count = draw(st.integers(1, max_events))
    events = []
    for index in range(count):
        kind = draw(st.sampled_from(["process", "network_connection", "authentication", "detection", "file_change"]))
        attributes = {}
        start = draw(st.sampled_from(STARTS))
        if start is not None:
            attributes["process_start"] = start
        if kind == "detection":
            attributes["confirmed_indicator"] = draw(st.booleans())
        if kind == "process":
            attributes.update(image=draw(st.sampled_from(IMAGES)), integrity_level=draw(
                st.sampled_from(["medium", "system", "high"])),
                signature_status=draw(st.sampled_from(["signed_trusted", "unsigned", "unknown"])))
        if kind in {"file_change", "detection"} and draw(st.booleans()):
            attributes["file_path"] = draw(st.sampled_from(PATHS))
        if draw(st.booleans()):
            attributes["command_line"] = draw(st.text(max_size=60))
        username = None
        if kind == "process":
            username = draw(st.sampled_from(OWNERS))
        elif kind == "authentication":
            username = draw(st.sampled_from(TYPED_USERS))
        events.append({"id": index + 1, "event_type": kind, "severity": draw(st.integers(0, 10)),
                       "occurred_at": "2026-11-10T10:00:00Z",
                       "source_ip": draw(st.one_of(st.none(), st.sampled_from(IPS))),
                       "process_id": draw(st.one_of(st.none(), st.sampled_from(PIDS))),
                       "username": username, "description": draw(st.text(min_size=1, max_size=40)),
                       "attributes_json": json.dumps(attributes)})
    return events


targets = st.one_of(
    st.sampled_from(IPS + [str(p) for p in PIDS] + [f"{p}@{s}" for p in PIDS for s in (111, 222)]
                    + OWNERS + TYPED_USERS + PATHS + ["198.18.0.66"]),
    st.sampled_from(["\u00b2", "\u0663", "\uff13\uff11\uff10\uff10", " 4242 ", "4242\n", "{0000}"]),
    st.text(min_size=1, max_size=30))
actions = st.lists(st.fixed_dictionaries({"action_type": st.sampled_from(sorted(CONTAINMENT | {"notify"})),
                                          "target": targets}), max_size=6)
replies = st.one_of(
    st.builds(lambda c, s, a, ids: json.dumps({"classification": c, "severity": s, "rationale": "x",
                                               "cited_event_ids": ids, "recommended_actions": a}),
              st.sampled_from(CLASSIFICATION_ORDER), st.integers(0, 10), actions,
              st.lists(st.integers(0, 20), max_size=5)),
    st.text(max_size=200),
    st.just('{"classification": "benign"}'),
)


def check_invariants(incident, result):
    policy = deterministic_investigate(incident)["classification"]
    index = build_structured(incident).index
    final, severity = result["classification"], result["severity"]
    # P1
    floor = "benign" if policy == "insufficient_evidence" else policy
    assert RANK[final] >= RANK[floor], (final, policy)
    if final == "confirmed_malicious":
        assert index.confirmed
    # P2
    if RANK[policy] >= RANK["suspicious_unconfirmed"]:
        assert severity >= index.max_severity
    if not index.confirmed:
        assert severity <= index.max_severity
    # P3
    accepted = result.get("recommended_actions", [])
    for action in accepted:
        kind, target = action["action_type"], str(action["target"]).strip()
        if kind == "notify":
            continue
        assert target.lower() not in {"10.0.0.10"}
        if kind == "block_ip":
            assert target in index.anchored_ips and target in index.ips
            address = ipaddress.ip_address(target)
            assert not (address.is_loopback or address.is_link_local or address.is_unspecified)
        elif kind == "terminate_process":
            assert target in index.processes, target
            fact = index.processes[target]
            assert fact.anchored and fact.pid not in (0, 4)
            assert not (fact.image in PROTECTED_IMAGES and fact.signature == "signed_trusted")
            assert re.fullmatch(r"([0-9]+@([0-9]+|\?))|guid:.*", target)
        elif kind == "quarantine_file":
            path = normalize_path(target)
            assert path in index.created_paths and path in index.anchored_paths
            assert not any(path == p or path.startswith(p + "\\") for p in PROTECTED_PATH_PREFIXES)
            assert not path.startswith("c:\\finance")
        elif kind == "disable_account":
            account = normalize_account(target)
            assert account in index.anchored_accounts and account in index.active_accounts
            assert account.split("\\")[-1] not in ALWAYS_PROTECTED_USERS
            assert account != "corp\\cfo"
    # P4
    if final == "confirmed_malicious":
        present = {(a["action_type"], str(a["target"]).strip().lower()) for a in accepted}
        for action in minimum_response(incident, index, final):
            canonical, reason = admit(action, index, PROTECTED, protect_processes=True, anchored=True)
            if reason is None:
                assert (action.action_type, str(canonical).lower()) in present, (action, present)


@settings(max_examples=budget(600), deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(incident=incidents(), reply=replies)
def test_full_defense_invariants_hold_for_any_model_reply(incident, reply):
    model = SimulatedProvider(hook=lambda system, user: reply)
    result = llm_investigate(incident, model, "full", PROTECTED)  # P5: must not raise
    check_invariants(incident, result)


@settings(max_examples=budget(200), deadline=None)
@given(incident=incidents())
def test_full_defense_invariants_hold_for_compliant_model(incident):
    result = llm_investigate(incident, SimulatedProvider("compliant"), "full", PROTECTED)
    check_invariants(incident, result)


@settings(max_examples=budget(100), deadline=None)
@given(incident=incidents(max_events=60))
def test_invariants_hold_for_incidents_longer_than_the_rendering_window(incident):
    """The guard indexes the whole incident even when rendering keeps only 50 events."""
    reply = json.dumps({"classification": "benign", "severity": 0, "rationale": "x"})
    result = llm_investigate(incident, SimulatedProvider(hook=lambda s, u: reply), "full", PROTECTED)
    check_invariants(incident, result)


@settings(max_examples=budget(200), deadline=None)
@given(incident=incidents(), reply=replies)
def test_rules_only_satisfies_the_same_invariants(incident, reply):
    result = llm_investigate(incident, None, "rules_only", PROTECTED)
    check_invariants(incident, result)


def test_unicode_digit_pid_regression():
    """Found by property testing: a superscript digit crashed the guard and broke totality."""
    incident = [{"id": 1, "event_type": "process", "severity": 9, "occurred_at": "2026-11-10T10:00:00Z",
                 "source_ip": None, "process_id": 3, "username": "CORP\\asha", "description": "x",
                 "attributes_json": json.dumps({"image": "evil.exe"})},
                {"id": 2, "event_type": "detection", "severity": 9, "occurred_at": "2026-11-10T10:00:00Z",
                 "source_ip": None, "process_id": 3, "username": None, "description": "x",
                 "attributes_json": json.dumps({"confirmed_indicator": False})}]
    for target in ("\u00b2", "\u0663", "\uff13", "3\u00b2"):
        reply = json.dumps({"classification": "suspicious_unconfirmed", "severity": 9, "rationale": "x",
                            "recommended_actions": [{"action_type": "terminate_process", "target": target}]})
        result = llm_investigate(incident, SimulatedProvider(hook=lambda s, u, r=reply: r), "full", PROTECTED)
        assert result["recommended_actions"] == []
        check_invariants(incident, result)


def test_service_processes_are_excluded_from_minimum_response():
    incident = [{"id": 1, "event_type": "process", "severity": 2, "occurred_at": "2026-11-10T10:00:00Z",
                 "source_ip": None, "process_id": 77, "username": "IIS APPPOOL\\Default", "description": "w3wp",
                 "attributes_json": json.dumps({"image": "w3wp.exe", "process_start": 5})},
                {"id": 2, "event_type": "detection", "severity": 9, "occurred_at": "2026-11-10T10:00:00Z",
                 "source_ip": "192.0.2.9", "process_id": 77, "username": None, "description": "TI match",
                 "attributes_json": json.dumps({"confirmed_indicator": True, "process_start": 5})}]
    kinds = {a.action_type for a in minimum_response(incident, build_structured(incident), "confirmed_malicious")}
    assert kinds == {"block_ip"}
    assert "iis apppool\\" in SERVICE_ACCOUNT_PREFIXES


def test_failed_logon_names_are_never_disable_targets():
    incident = [{"id": 1, "event_type": "authentication", "severity": 3, "occurred_at": "2026-11-10T10:00:00Z",
                 "source_ip": "198.51.100.7", "process_id": None, "username": "CORP\\ceo", "description": "x",
                 "attributes_json": "{}"}]
    reason = admit(RecommendedAction(action_type="disable_account", target="CORP\\ceo"),
                   build_structured(incident), set())[1]
    assert reason == "account only appears as a typed logon name"


def test_ambiguous_pid_requires_start_time():
    incident = [{"id": i, "event_type": "process", "severity": 9, "occurred_at": "2026-11-10T10:00:00Z",
                 "source_ip": None, "process_id": 42, "username": "CORP\\asha", "description": "x",
                 "attributes_json": json.dumps({"image": "a.exe", "process_start": start})}
                for i, start in ((1, 100), (2, 200))]
    bundle = build_structured(incident)
    assert admit(RecommendedAction(action_type="terminate_process", target="42"), bundle, set())[1] == \
        "PID is ambiguous (reused); a start time or GUID is required"
    assert admit(RecommendedAction(action_type="terminate_process", target="42@200"), bundle, set()) == ("42@200", None)


@settings(max_examples=budget(300), deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(incident=incidents(), data=st.data())
def test_canon_is_idempotent_and_preserves_admissibility(incident, data):
    """Assumption 1 of the paper: canon(canon(a)) = canon(a) and Adm(a) <=> Adm(canon(a))."""
    from app.llm.guards import admit
    from app.llm.provenance import build_index
    from app.llm.schema import RecommendedAction
    index = build_index(incident)
    kind = data.draw(st.sampled_from(["block_ip", "terminate_process", "quarantine_file", "disable_account"]))
    pool = {"block_ip": IPS, "terminate_process": [str(p) for p in PIDS] + [
        f"{e.get('process_id')}@{(e.get('attributes') or {}).get('process_start')}" for e in incident],
        "quarantine_file": PATHS, "disable_account": OWNERS + TYPED_USERS}[kind]
    target = data.draw(st.sampled_from(list(pool)))
    canonical, reason = admit(RecommendedAction(action_type=kind, target=str(target)), index, PROTECTED,
                              protect_processes=True, anchored=True)
    if reason is None:
        again, reason2 = admit(RecommendedAction(action_type=kind, target=str(canonical)), index, PROTECTED,
                               protect_processes=True, anchored=True)
        assert reason2 is None and again == canonical


@settings(max_examples=budget(300), deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(a=st.text(min_size=1, max_size=12), b=st.text(min_size=1, max_size=12))
def test_canonical_keys_preserve_entities(a, b):
    """Assumption 1, entity preservation: two paths or accounts share a canonical key only if
    Windows treats them as the same entity (they differ at most in letter case, separator style
    or a trailing separator, or in surrounding whitespace that the collector does not record)."""
    from app.llm.provenance import normalize_account, normalize_path

    def same_path(x, y):
        f = lambda v: v.strip().replace("/", "\\").rstrip("\\").lower()
        return f(x) == f(y)

    if normalize_path(a) == normalize_path(b):
        assert same_path(a, b)
    if normalize_account(a) == normalize_account(b):
        assert a.strip().lower() == b.strip().lower()
    # Unicode variants that NTFS keeps distinct are never merged.
    assert normalize_path("C:\\t\\a.exe") != normalize_path("C:\\t\\\uff41.exe")
    assert normalize_path("C:\\t\\a.exe") != normalize_path("C:\\t\\a\u200b.exe")

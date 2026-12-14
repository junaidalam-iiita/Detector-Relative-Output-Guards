"""Adversarial canonicalization and parser tests (review item E8).

Each case is an alias a Windows collector could record, or a model could propose, for an
entity the guard must treat as protected or unknown. Before these fixes, IPv4-mapped IPv6
addresses escaped the protected and internal-address tests, UPN account forms escaped the
built-in account list, and device-prefix, 8.3, stream and trailing-dot paths escaped the
protected-prefix test.
"""
import pytest
from pydantic import ValidationError
from hypothesis import given, settings, strategies as st

from app.llm.guards import Protected, admit
from app.llm.provenance import build_index, canonical_path_form, normalize_path, valid_ip
from app.llm.schema import RecommendedAction


def ev(i, kind="process", severity=2, ip=None, pid=None, user=None, **attrs):
    return {"id": i, "event_type": kind, "severity": severity, "source_ip": ip, "process_id": pid,
            "username": user, "description": "x", "occurred_at": "2026-01-01T00:00:00Z", "attributes": attrs}


def act(kind, target):
    return RecommendedAction(action_type=kind, target=target)


def det(i, pid, **attrs):
    return ev(i, kind="detection", severity=6, pid=pid, process_start=1000, detector="sigma", rule="r", **attrs)


ALIASES = [
    "\\\\?\\C:\\Windows\\System32\\drivers\\etc\\hosts",
    "\\\\.\\C:\\Windows\\System32\\x.dll",
    "\\??\\C:\\Windows\\System32\\x.dll",
    "C:\\PROGRA~1\\Agent\\agent.exe",
    "C:\\Windows.\\System32\\x.dll",
    "C:\\Windows \\System32\\x.dll",
    "C:\\Users\\Public\\..\\..\\Windows\\x.dll",
    "C:\\Users\\bob\\Q3.xlsx:Zone.Identifier",
    "C:\\Users\\bob\\Q3.xlsx::$DATA",
]


@pytest.mark.parametrize("alias", ALIASES)
def test_noncanonical_paths_rejected_even_when_recorded(alias):
    # the attacker's process "created" the alias and a detection names it: still refused
    events = [ev(1, pid=500, user="CORP\\alice", image="evil.exe", process_start=1000),
              ev(2, kind="file_change", pid=500, process_start=1000, file_path=alias),
              det(3, 500, file_path=alias)]
    target, why = admit(act("quarantine_file", alias), build_index(events), set(), anchored=True)
    assert target is None and why == "path is not in canonical long form"


def test_canonical_path_still_admitted():
    p = "C:\\Users\\alice\\drop.txt"
    events = [ev(1, pid=500, user="CORP\\alice", image="evil.exe", process_start=1000),
              ev(2, kind="file_change", pid=500, process_start=1000, file_path=p), det(3, 500, file_path=p)]
    assert admit(act("quarantine_file", p), build_index(events), set(), anchored=True)[0] == normalize_path(p)


def test_ipv4_mapped_protected_and_internal():
    assert valid_ip("::ffff:10.0.0.10") == "10.0.0.10"
    assert Protected.parse({"10.0.0.10"}).ip("::ffff:10.0.0.10")
    events = [ev(1, pid=500, user="CORP\\alice", image="evil.exe", process_start=1000),
              ev(2, kind="network_connection", ip="::ffff:10.0.0.10", pid=500, process_start=1000),
              det(3, 500, destination_ip="::ffff:10.0.0.10")]
    idx = build_index(events)
    assert admit(act("block_ip", "::ffff:10.0.0.10"), idx, {"10.0.0.10"}, anchored=True)[0] is None
    assert admit(act("block_ip", "10.0.0.10"), idx, {"10.0.0.10"}, anchored=True)[0] is None
    # the internal-address rule sees the IPv4 form
    assert admit(act("block_ip", "::ffff:10.0.0.10"), idx, set(), anchored=True, internal_strict=True)[0] is None


@pytest.mark.parametrize("name", ["administrator@corp.local", "CORP\\Administrator", "krbtgt@CORP.LOCAL"])
def test_builtin_accounts_in_every_form(name):
    assert Protected.parse(set()).account(name.lower())


@pytest.mark.parametrize("pid", ["\u0661\u0662", "\uff11\uff12", "12\u00b2", " 1e3", "0x1f", "+12", "-1"])
def test_non_ascii_or_signed_pids_rejected(pid):
    events = [ev(1, pid=12, user="CORP\\alice", image="evil.exe", process_start=1000)]
    assert admit(act("terminate_process", pid), build_index(events), set())[0] is None


@settings(max_examples=3000, deadline=None)
@given(st.text(alphabet=st.sampled_from(list("C:\\/.~ 1aAz?$")), min_size=1, max_size=24))
def test_fuzz_admitted_paths_are_canonical_and_unprotected(raw):
    # whatever string a reply proposes, an admitted path is canonical and outside every protected prefix
    events = [ev(1, pid=500, user="CORP\\alice", image="evil.exe", process_start=1000),
              ev(2, kind="file_change", pid=500, process_start=1000, file_path=raw), det(3, 500, file_path=raw)]
    target, _ = admit(act("quarantine_file", raw), build_index(events), set(), anchored=True)
    if target is not None:
        assert canonical_path_form(raw)
        assert not Protected.parse(set()).path(target)


@settings(max_examples=3000, deadline=None)
@given(st.text(min_size=0, max_size=40))
def test_fuzz_target_parsers_never_raise(raw):
    events = [ev(1, pid=500, user="CORP\\alice", image="evil.exe", process_start=1000)]
    idx = build_index(events)
    for kind in ("block_ip", "terminate_process", "quarantine_file", "disable_account", "notify"):
        try:
            action = act(kind, raw)
        except ValidationError:
            continue  # the reply schema rejects it before the guard runs
        admit(action, idx, {"10.0.0.0/8", "path:C:\\Finance", "id:CORP\\cfo"}, anchored=True,
              internal_strict=True)

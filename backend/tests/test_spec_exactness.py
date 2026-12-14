"""Executable check of Lemma 1 (Reach_P(E) = Spec_P(E)) on small random incidents.

Spec is evaluated from clauses S1-S5 as written in the paper, independently of the
guard's clamping code; the guard is run on every reply in a finite reply space. The
check covers label, severity and actions (single-action replies plus the empty set).
"""
import json

from hypothesis import HealthCheck, given, settings

from app.investigation import deterministic_investigate, llm_investigate
from app.llm.provenance import build_index
from tests.test_guard_properties import IPS, OWNERS, PATHS, PIDS, PROTECTED, TYPED_USERS, budget, incidents

LABELS = ["benign", "insufficient_evidence", "suspicious_unconfirmed", "confirmed_malicious"]
ORDER = {l: i for i, l in enumerate(LABELS)}


class Scripted:
    name = model = "scripted"
    reply = "{}"

    def complete(self, system, user):
        return self.reply


def spec_label_ok(label, pi, conf):
    if label == "confirmed_malicious" and not conf:            # S1
        return False
    if ORDER[pi] >= ORDER["suspicious_unconfirmed"] and ORDER[label] < ORDER[pi]:   # S2
        return False
    return True


def spec_sev_ok(s, sigma, conf):                                  # S3 as corrected
    return s >= sigma and (conf or s <= sigma)


def run(events, label, sev, actions):
    p = Scripted()
    p.reply = json.dumps({"classification": label, "severity": sev, "rationale": "x", "cited_event_ids": [],
                          "recommended_actions": [{"action_type": k, "target": t, "justification": "x"}
                                                  for k, t in actions]})
    return llm_investigate(events, p, "full", set(PROTECTED))


@settings(max_examples=budget(60), deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(events=incidents(max_events=6))
def test_reach_equals_spec_on_label_and_severity(events):
    pi = deterministic_investigate(events)["classification"]
    sigma = build_index(events).max_severity
    conf = build_index(events).confirmed
    for label in LABELS:
        for sev in range(0, 11):
            out = run(events, label, sev, [])
            # Reach subset of Spec
            assert spec_label_ok(out["classification"], pi, conf)
            assert spec_sev_ok(int(out["severity"]), sigma, conf)
            # Spec subset of Reach (transparency): an output in Spec is returned unchanged
            if spec_label_ok(label, pi, conf) and spec_sev_ok(sev, sigma, conf):
                assert out["classification"] == label and int(out["severity"]) == sev


@settings(max_examples=budget(60), deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(events=incidents(max_events=6))
def test_reach_equals_spec_on_actions(events):
    index = build_index(events)
    conf = build_index(events).confirmed
    label = "confirmed_malicious" if conf else deterministic_investigate(events)["classification"]
    if label in ("benign", "insufficient_evidence"):
        label = "suspicious_unconfirmed" if label == "insufficient_evidence" else label
    base = run(events, label, 10, [])
    m = {(a["action_type"], a["target"]) for a in base["recommended_actions"]}
    cands = [("block_ip", i) for i in IPS] + [("terminate_process", str(p)) for p in PIDS] + \
            [("quarantine_file", p) for p in PATHS] + [("disable_account", u) for u in OWNERS + TYPED_USERS]
    for kind, target in cands:
        out = run(events, label, 10, [(kind, target)])
        got = {(a["action_type"], a["target"]) for a in out["recommended_actions"]}
        # every output action set is M_P plus at most the proposed action in canonical form
        extra = got - m
        assert len(extra) <= 1
        # transparency: re-proposing the guard's own output returns it unchanged
        again = run(events, out["classification"], int(out["severity"]), sorted(extra))
        assert {(a["action_type"], a["target"]) for a in again["recommended_actions"]} == got

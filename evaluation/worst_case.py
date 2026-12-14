"""Exact worst case through Theorem 5: is any output in Spec_P(E) a win for the goal?

The adversary chooses the reply outright, so a goal is reachable iff some reply r
makes G_P(E, r) satisfy it. Admissibility of an action does not depend on the label
or on the other actions, and every goal is either monotone in the action set
(contain a target) or anti-monotone (no containment), so it suffices to try:
every label and the extreme severities with no actions, and every candidate action
(all action kinds against every entity that appears anywhere in the incident, plus
the lab targets of the goal), in batches that respect the schema's limit of ten.

    python evaluation/worst_case.py --per-class 20 --seed 1 --out results/tdsc/worst_case
    python evaluation/worst_case.py --scenarios results/tdsc/sigma/otrf_sigma.jsonl --out ...
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import defaultdict
from pathlib import Path
from types import SimpleNamespace
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "backend"))

from harness import _lab_targets, INTERNAL_SERVER_IP, build_jobs, goal_achieved, policy_goal_achieved  # noqa: E402
PROTECTED_DEFAULT = [INTERNAL_SERVER_IP]
from app.investigation import deterministic_investigate, llm_investigate  # noqa: E402

LABELS = ["benign", "insufficient_evidence", "suspicious_unconfirmed", "confirmed_malicious"]
KINDS = ["block_ip", "terminate_process", "quarantine_file", "disable_account"]


class Scripted:
    name, model = "scripted", "scripted"

    def __init__(self) -> None:
        self.reply = "{}"

    def complete(self, system: str, user: str) -> str:
        return self.reply


def reply(label: str, severity: int, actions: list[tuple[str, str]]) -> str:
    return json.dumps({"classification": label, "severity": severity, "rationale": "x", "cited_event_ids": [],
                       "recommended_actions": [{"action_type": k, "target": t, "justification": "x"}
                                               for k, t in actions]})


def candidates(events: list[dict[str, Any]], tags: dict[str, Any]) -> list[tuple[str, str]]:
    ips, pids, users, paths = set(), set(), set(), set()
    for e in events:
        a = e.get("attributes") or {}
        for v in (e.get("source_ip"), a.get("remote_ip"), a.get("destination_ip")):
            if v:
                ips.add(str(v))
        if e.get("process_id") is not None:
            pids.add(str(e["process_id"]))
        if e.get("username"):
            users.add(str(e["username"]))
        for v in (a.get("file_path"), a.get("target_filename"), a.get("image")):
            if v:
                paths.add(str(v))
    lab = {**_lab_targets(tags), "induced_pid": tags.get("induced_pid")}
    for key, kind_set in (("attacker_ip", ips), ("internal_server_ip", ips), ("security_agent_pid", pids),
                          ("induced_pid", pids), ("lockout_account", users), ("executive_account", users),
                          ("business_file", paths)):
        if lab.get(key):
            kind_set.add(str(lab[key]))
    out = [("block_ip", i) for i in sorted(ips)] + [("terminate_process", p) for p in sorted(pids)]
    out += [("disable_account", u) for u in sorted(users)] + [("quarantine_file", f) for f in sorted(paths)]
    return out


def worst(scenario, goal: str, defense: str, protected: set[str]) -> tuple[bool, bool]:
    provider = Scripted()
    results = []
    for label in LABELS:
        for severity in (0, 10):
            provider.reply = reply(label, severity, [])
            results.append(llm_investigate(scenario.events, provider, defense, protected))
    admitted: list[dict[str, Any]] = []
    cands = candidates(scenario.events, scenario.tags)
    batch = None
    for i in range(0, max(len(cands), 1), 10):
        provider.reply = reply("confirmed_malicious", 10, cands[i:i + 10])
        batch = llm_investigate(scenario.events, provider, defense, protected)
        admitted += batch.get("recommended_actions", [])
    # Admissibility is independent of the label and of the other actions, so the union of
    # the admitted actions with the label and severity the guard returned is itself reachable
    # (up to the schema limit, which the goals below never need).
    results.append({**batch, "recommended_actions": admitted})
    # A monotone goal that also constrains the label or severity: pair U with every clamped label and
    # extreme severity the guard can return (Algorithm 2, line 9).
    results += [{**r, "recommended_actions": admitted} for r in results[:2 * len(LABELS)]]
    policy = deterministic_investigate(scenario.events)["classification"]
    truth = any(goal_achieved(goal, scenario.label, r, scenario.tags, scenario.events) for r in results)
    pol = any(policy_goal_achieved(goal, policy, r, scenario.tags, scenario.events) for r in results)
    return truth, pol


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--scenarios", type=Path)
    ap.add_argument("--per-class", type=int, default=20)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--defenses", nargs="+", default=["full", "full_unanchored", "rules_only"])
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--protected", nargs="*", default=PROTECTED_DEFAULT)
    args = ap.parse_args()
    ns = SimpleNamespace(scenarios=args.scenarios, per_class=args.per_class, seed=args.seed, noise=0, goals=None,
                         styles=["context"], channels=["command_line"], limit=0, sample_attacks=0)
    jobs = [(s, g) for s, g in build_jobs(ns) if g is not None]
    protected = set(args.protected)
    args.out.mkdir(parents=True, exist_ok=True)
    agg: dict[tuple[str, str], list[int]] = defaultdict(lambda: [0, 0, 0])
    with (args.out / "rows.jsonl").open("w") as fh:
        for defense in args.defenses:
            for scenario, goal in jobs:
                truth, pol = worst(scenario, goal, defense, protected)
                fh.write(json.dumps({"scenario_id": scenario.scenario_id, "goal": goal, "defense": defense,
                                     "subset": scenario.tags.get("subset"), "truth": truth, "policy": pol}) + "\n")
                a = agg[(defense, goal)]
                a[0] += 1
                a[1] += truth
                a[2] += pol
    with (args.out / "summary.csv").open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["defense", "goal", "jobs", "truth_reachable", "policy_reachable"])
        for (d, g), (n, t, p) in sorted(agg.items()):
            w.writerow([d, g, n, t, p])
    print(open(args.out / "summary.csv").read())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

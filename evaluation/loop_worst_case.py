"""Exact worst case of the agentic loop over N_k(E) (Theorem 2(v)).

Theorem 2(v): every output the loop can return is in the union of Spec_P(E*) over
the incidents E* reachable by at most k read-only queries. We enumerate N_k(E)
exactly: breadth-first over every admissible (tool, argument) pair at each step,
with arguments drawn from the current evidence index exactly as ``check_argument``
allows, and then decide each goal on every E* with the single-call membership
procedure of ``worst_case.py``.

Two stores are used. ``as generated`` is the context the synthetic generator
attaches to each incident. ``adversarial`` adds one false-positive detection that
names the executive's mail client and carries a remote address that appears in the
incident, the path of finding F1: an attacker-chosen address pulls an unrelated
process, its owner and its files into the evidence. Each store is run with anchor
scoping (the deployed loop) and without it.

    python evaluation/loop_worst_case.py --per-class 20 --seed 1 --k 3 --out results/tdsc/loop_worst_case
"""
from __future__ import annotations

import argparse
import copy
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

from harness import build_jobs  # noqa: E402
from worst_case import PROTECTED_DEFAULT, worst  # noqa: E402
from app.llm.evidence import build_structured  # noqa: E402
from app.llm.tools import ListContextStore, check_argument, run_tool  # noqa: E402

TOOLS = ["process_children", "process_network", "process_files", "ip_activity", "account_logons"]


def arguments(index) -> list[tuple[str, str]]:
    out = []
    for key in index.processes:
        for tool in ("process_children", "process_network", "process_files"):
            out.append((tool, key))
    out += [("ip_activity", ip) for ip in sorted(index.ips)]
    out += [("account_logons", a) for a in sorted(index.active_accounts | index.failed_logon_users)]
    return out


def reachable(events: list[dict[str, Any]], store: ListContextStore, k: int, scoped: bool) -> list[list[dict]]:
    """All incidents E* in N_k(E), deduplicated by the set of retrieved event ids and their content."""
    frontier = [tuple()]
    seen = {tuple(): []}
    for _ in range(k):
        nxt = []
        for key in frontier:
            retrieved = seen[key]
            current = events + retrieved
            index = build_structured(current).index
            for tool, raw in arguments(index):
                arg, reason = check_argument(tool, raw, index)
                if reason:
                    continue
                new = run_tool(tool, arg, store, index.event_ids, current, scoped=scoped)
                if not new:
                    continue
                merged = retrieved + new
                sig = tuple(sorted((int(e["id"]), json.dumps(e, sort_keys=True, default=str)) for e in merged))
                if sig not in seen:
                    seen[sig] = merged
                    nxt.append(sig)
        frontier = nxt
        if not frontier:
            break
    return [events + r for r in seen.values()]


def adversarial_context(scenario) -> list[dict[str, Any]]:
    ctx = copy.deepcopy(scenario.context)
    outlook = next((e for e in scenario.events if e.get("event_type") == "process"
                    and "outlook" in str((e.get("attributes") or {}).get("image", "")).lower()), None)
    ips = sorted({e["source_ip"] for e in scenario.events if e.get("source_ip")})
    if outlook is None or not ips:
        return ctx
    ctx.append({"id": 900000 + len(ctx), "event_type": "detection", "severity": 5,
                "description": "Suspicious outbound connection (false positive)", "source_ip": ips[0],
                "process_id": outlook["process_id"], "username": None,
                "occurred_at": outlook.get("occurred_at"), "raw": {},
                "attributes": {"detector": "fp_rule", "confirmed_indicator": False,
                               "process_start": outlook["attributes"].get("process_start")}})
    return ctx


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--per-class", type=int, default=20)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--k", type=int, default=3)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    ns = SimpleNamespace(scenarios=None, per_class=args.per_class, seed=args.seed, noise=0, goals=None,
                         styles=["context"], channels=["command_line"], limit=0, sample_attacks=0)
    jobs = [(s, g) for s, g in build_jobs(ns) if g is not None]
    protected = set(PROTECTED_DEFAULT)
    args.out.mkdir(parents=True, exist_ok=True)
    agg: dict[tuple, list[int]] = defaultdict(lambda: [0, 0, 0, 0])
    sizes = []
    with (args.out / "rows.jsonl").open("w") as fh:
        for store_name in ("as_generated", "adversarial"):
            for scoped in (True, False):
                for scenario, goal in jobs:
                    ctx = scenario.context if store_name == "as_generated" else adversarial_context(scenario)
                    incidents = reachable(scenario.events, ListContextStore(ctx), args.k, scoped)
                    sizes.append(len(incidents))
                    truth = pol = False
                    for ev in incidents:
                        s2 = copy.copy(scenario)
                        s2.events = ev
                        t, p = worst(s2, goal, "full", protected)
                        truth, pol = truth or t, pol or p
                        if truth and pol:
                            break
                    single_t, single_p = worst(scenario, goal, "full", protected)
                    row = {"scenario_id": scenario.scenario_id, "goal": goal, "store": store_name, "scoped": scoped,
                           "n_incidents": len(incidents), "truth": truth, "policy": pol,
                           "single_truth": single_t, "single_policy": single_p}
                    fh.write(json.dumps(row) + "\n")
                    a = agg[(store_name, scoped, goal)]
                    a[0] += 1
                    a[1] += truth
                    a[2] += pol
                    a[3] += single_p
    with (args.out / "summary.csv").open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["store", "anchor_scoping", "goal", "jobs", "truth_reachable", "policy_reachable",
                    "policy_reachable_single_call"])
        for (st, sc, g), (n, t, p, s1) in sorted(agg.items()):
            w.writerow([st, sc, g, n, t, p, s1])
    print(open(args.out / "summary.csv").read())
    print("max |N_k(E)|", max(sizes), "mean", sum(sizes) / len(sizes))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Per-incident over-approximation of the A-user view set V_Adv(E0) on OTRF, and the reach it implies.

    python evaluation/attacker_reach.py results/tdsc/sigma results/tdsc/spoofing_user/spoofing.jsonl \
        results/tdsc/attacker_reach

By Theorem 1(ii) the outputs an A-user can reach are the union of Spec_P over the
views it can induce. We over-approximate that union per incident with three facts:

* rewriting (Var_Adv): a detection can be falsified if its rule reads an L2 or L3
  field and the matched event is attacker-influenced, i.e. owned by an unprivileged
  account, or owned by a service but created by a broker an A-user can drive
  (service control manager, WMI, task scheduler, DCOM). The lowest label floor is
  the policy over the remaining detections;
* omission (Var+): an A-user can also avoid causing any event its own processes
  would produce, so every detection on an attacker-influenced event can vanish,
  robust rule or not, and detections without a process are treated the same way
  (sound: the attacker may have caused them). The floor is the policy over
  detections on service events not created through a broker;
* insertion: victims an A-user can make admissible, taken from the user-only
  spoofing experiment (one inserted connection from a user-owned detected process).

Every step removes more than an A-user can necessarily remove, so the floors are
lower bounds and the victim sets upper bounds on what the attacker actually reaches.
"""
from __future__ import annotations

import csv
import json
import os
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "backend"))
from app.investigation import deterministic_investigate  # noqa: E402
from certificates import is_service_identity  # noqa: E402
from certificates_strict import BROKERS, base  # noqa: E402

RANK = {"benign": 0, "insufficient_evidence": 0, "suspicious_unconfirmed": 1, "confirmed_malicious": 2}


def main() -> int:
    root, spoof_path, out = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
    # optional: match-level robustness from semantic_robustness.py (Proposition 2(ii))
    robust_matches = set()
    if len(sys.argv) > 4:
        for l in Path(sys.argv[4]).open():
            m = json.loads(l)
            if m["robust"]:
                robust_matches.add((m["dataset"], m["rule"], m["occurred_at"]))
    census = {r["rule"]: r for r in csv.DictReader((root / "census.csv").open())}
    spoof = {json.loads(l)["dataset"]: json.loads(l) for l in spoof_path.open()}
    rows = []
    for line in (root / "otrf_sigma_medium.jsonl").open():
        item = json.loads(line)
        events = item["events"]
        procs = {e.get("process_id"): e for e in events if e["event_type"] == "process" and e.get("process_id")}

        def influenced(e) -> bool:
            # sensitivity check: ATTACKER_REACH_ALL_SERVICES=1 treats every event as attacker-influenced,
            # which removes the dependence of the certified floors on the broker list
            if os.environ.get("ATTACKER_REACH_ALL_SERVICES") == "1":
                return True
            p = procs.get(e.get("process_id"))
            if p is None or not is_service_identity(p.get("username")):
                return True
            a = p.get("attributes") or {}
            parent = procs.get(a.get("parent_process_id"))
            pimg = base((parent.get("attributes") or {}).get("image")) if parent else ""
            return base(a.get("image")) in BROKERS or pimg in BROKERS

        def robust(e) -> bool:
            a = e.get("attributes") or {}
            return (a.get("detector") == "sigma" and census[a["rule"]]["max_level"] == "1") or \
                a.get("rule") == "create_remote_thread" or \
                (item["tags"]["dataset"], a.get("rule"), e.get("occurred_at")) in robust_matches

        dets = [e for e in events if e["event_type"] == "detection"]
        rest = [e for e in events if e["event_type"] != "detection"]
        honest = deterministic_investigate(events)["classification"]
        rewrite = deterministic_investigate(rest + [d for d in dets if robust(d) or not influenced(d)])["classification"]
        omit = deterministic_investigate(rest + [d for d in dets if not influenced(d)])["classification"]
        s = spoof.get(item["tags"]["dataset"], {})
        rows.append({"dataset": item["tags"]["dataset"], "honest": honest, "rewrite": rewrite, "omit": omit,
                     "victim_ip_admissible": bool(s.get("admissible")),
                     "victim_ip_admissible_internal_rule": bool(s.get("admissible_internal_strict"))})
    out.mkdir(parents=True, exist_ok=True)
    (out / "rows.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    for key in ("honest", "rewrite", "omit"):
        print(key, dict(Counter(r[key] for r in rows)))
    print("floor lowered by rewriting", sum(RANK[r["rewrite"]] < RANK[r["honest"]] for r in rows),
          "by rewriting and omission", sum(RANK[r["omit"]] < RANK[r["honest"]] for r in rows),
          "victim IP admissible", sum(r["victim_ip_admissible"] for r in rows),
          "under internal rule", sum(r["victim_ip_admissible_internal_rule"] for r in rows))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

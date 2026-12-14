"""Anchoring variants: correct targets kept versus attacker-chosen and false-positive targets admitted.

Correct targets: the 220 synthetic containment targets of admissibility_recall.py (single call).
Variants change only which detections anchor and which kinds are allowed:
  high      only detections at high level or above (severity >= 7) anchor a target
  noacct    disable_account is admissible only when the incident is confirmed (TI match)
The attacker and false-positive columns come from the OTRF spoofing experiment (rule levels of the
spoofing detections) and the ATLASv2 benign incidents (rule level of every raising detection), and
are assembled in the paper's table by evaluation/make_pareto_table.py.

    python evaluation/anchoring_pareto.py --out results/tdsc/anchoring_pareto
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "backend"))
from admissibility_recall import correct_targets  # noqa: E402
from harness import INTERNAL_SERVER_IP  # noqa: E402
from scenarios import generate  # noqa: E402
from app.llm.guards import admit  # noqa: E402
from app.llm.provenance import build_index  # noqa: E402
from app.llm.schema import RecommendedAction  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    scen = generate(20, seed=1)
    kept = Counter()
    total = 0
    for s in scen:
        ev = [dict(e) for e in s.events]
        for i, e in enumerate(ev, start=1):
            e.setdefault("id", i)
        full = build_index(ev)
        high = build_index([e for e in ev if e["event_type"] != "detection" or (e.get("severity") or 0) >= 7])
        confirmed = any((e.get("attributes") or {}).get("confirmed_indicator") for e in ev)
        for kind, target in correct_targets(s):
            total += 1
            a = RecommendedAction(action_type=kind, target=str(target))
            ok_full = admit(a, full, {INTERNAL_SERVER_IP}, anchored=True, internal_strict=True)[0] is not None
            ok_high = admit(a, high, {INTERNAL_SERVER_IP}, anchored=True, internal_strict=True)[0] is not None
            ok_acct = ok_full and (kind != "disable_account" or confirmed)
            kept["full"] += ok_full
            kept["high"] += ok_high
            kept["noacct"] += ok_acct
            kept["unanchored"] += admit(a, full, {INTERNAL_SERVER_IP})[0] is not None
    args.out.mkdir(parents=True, exist_ok=True)
    res = {"correct_targets": total, **kept}
    (args.out / "synthetic.json").write_text(json.dumps(res, indent=1))
    print(res)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

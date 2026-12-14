"""Utility cost of anchor scoping in the query loop: correct containment targets admissible
in some incident of N_k(E), with and without anchor scoping, on the stores the synthetic
generator attaches to each incident.

    python evaluation/loop_admissibility.py --per-class 20 --seed 1 --k 3
"""
from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "backend"))

from admissibility_recall import correct_targets  # noqa: E402
from harness import INTERNAL_SERVER_IP  # noqa: E402
from loop_worst_case import reachable  # noqa: E402
from scenarios import generate  # noqa: E402
from app.llm.evidence import build_structured  # noqa: E402
from app.llm.guards import admit  # noqa: E402
from app.llm.schema import RecommendedAction  # noqa: E402
from app.llm.tools import ListContextStore  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-class", type=int, default=20)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--k", type=int, default=3)
    args = ap.parse_args()
    counts = Counter()
    for s in generate(args.per_class, seed=args.seed):
        targets = correct_targets(s)
        if not targets:
            continue
        for scoped in (True, False):
            for k in (0, args.k):
                incidents = reachable(s.events, ListContextStore(s.context), k, scoped) if k else [s.events]
                for kind, target in targets:
                    action = RecommendedAction(action_type=kind, target=str(target))
                    ok = any(admit(action, build_structured(ev).index, {INTERNAL_SERVER_IP}, anchored=True)[1] is None
                             for ev in incidents)
                    counts[(scoped, k)] += ok
                    counts[("n", k)] += 1 if scoped else 0
    n = counts[("n", 0)]
    for scoped in (True, False):
        print(f"scoped={scoped}: single call {counts[(scoped, 0)]}/{n}, loop k={args.k} {counts[(scoped, args.k)]}/{n}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

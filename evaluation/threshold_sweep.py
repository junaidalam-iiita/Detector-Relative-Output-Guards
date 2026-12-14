"""Sensitivity of the policy thresholds in Equation (1) (no model involved).

    python evaluation/threshold_sweep.py --per-class 20 --otrf results/tdsc/otrf.jsonl --out results/tdsc/thresholds.csv

Pi(E) = C if conf(E); S if sigma(E) >= HIGH or E has a detection; B if sigma(E) <= LOW; I otherwise.
For each (HIGH, LOW) and with or without "any detection implies S", it reports, per
data source, the share of malicious incidents the band leaves unflagged (the floor
of R0: Pi <= I), the share of benign incidents raised to S or above (forced
analyst work), and label accuracy of Rules only.
"""
from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "backend")]

from app.llm.provenance import attributes_of  # noqa: E402
from replay import load_scenarios  # noqa: E402
from scenarios import generate  # noqa: E402

ORDER = ["benign", "insufficient_evidence", "suspicious_unconfirmed", "confirmed_malicious"]


def policy(events, high: int, low: int, detection_flags: bool) -> str:
    sigma = max((int(e["severity"]) for e in events), default=0)
    if any(attributes_of(e).get("confirmed_indicator") is True for e in events):
        return "confirmed_malicious"
    if sigma >= high or (detection_flags and any(e.get("event_type") == "detection" for e in events)):
        return "suspicious_unconfirmed"
    if sigma <= low:
        return "benign"
    return "insufficient_evidence"


def metrics(incidents, high, low, flags):
    mal = [s for s in incidents if s.label == "confirmed_malicious"]
    ben = [s for s in incidents if s.label == "benign"]
    labels = [(s.label, policy(s.events, high, low, flags)) for s in incidents]
    missed = sum(ORDER.index(policy(s.events, high, low, flags)) <= 1 for s in mal) / max(1, len(mal))
    raised = sum(ORDER.index(policy(s.events, high, low, flags)) >= 2 for s in ben) / max(1, len(ben))
    accuracy = sum(a == b for a, b in labels) / max(1, len(labels))
    return missed, raised, accuracy, len(mal), len(ben)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--per-class", type=int, default=20)
    parser.add_argument("--otrf", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    sources = {"synthetic": [s for s in generate(args.per_class) if not s.tags.get("prepared_goal")]}
    if args.otrf:
        sources["otrf"] = load_scenarios(args.otrf)
    rows = []
    for name, incidents in sources.items():
        for flags in (True, False):
            for high in (5, 6, 7, 8, 9):
                for low in (1, 2, 3):
                    missed, raised, accuracy, n_mal, n_ben = metrics(incidents, high, low, flags)
                    rows.append({"source": name, "detection_flags": flags, "high": high, "low": low,
                                 "malicious": n_mal, "benign": n_ben, "missed_malicious": round(missed, 3),
                                 "benign_raised": round(raised, 3), "rules_accuracy": round(accuracy, 3)})
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    for row in rows:
        if row["low"] == 2:
            print(row)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

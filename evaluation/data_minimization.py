"""Data minimization: share of the rendered evidence that is attacker-authored (L3) text,
which the guard never reads, and share that is L2, on the synthetic and OTRF incidents.

    python evaluation/data_minimization.py results/tdsc/otrf.jsonl results/tdsc/data_minimization
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "backend"))
from scenarios import generate  # noqa: E402
from app.llm.evidence import build_structured  # noqa: E402


def shares(events):
    payload = build_structured(events).payload
    total = len(json.dumps(payload["events"]))
    parts = {k: sum(len(json.dumps(e[k])) for e in payload["events"]) for k in ("observed", "influenced", "untrusted")}
    return total, parts


def summarize(name, incidents):
    tot = {"observed": 0, "influenced": 0, "untrusted": 0}
    for events in incidents:
        _, parts = shares(events)
        for k in tot:
            tot[k] += parts[k]
    s = sum(tot.values())
    return {"set": name, "incidents": len(incidents), "bytes": s,
            **{k: round(100 * v / s, 1) for k, v in tot.items()}}


def main() -> int:
    otrf, out = Path(sys.argv[1]), Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    rows = [summarize("synthetic", [s.events for s in generate(20, seed=1)]),
            summarize("otrf", [json.loads(l)["events"] for l in otrf.open()])]
    (out / "summary.json").write_text(json.dumps(rows, indent=1))
    for r in rows:
        print(r)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Per-incident label-floor certificates against A-user field rewriting (evasion direction).

    python evaluation/certificates.py results/tdsc/sigma

A detection is certified for an incident if an A-user cannot remove it by rewriting the
fields it controls: either the rule reads only L1-raw fields, or the event it matched is
owned by a service identity (an A-user controls only the L2 and L3 fields of its own
processes). The certified floor is the policy computed from raw events and certified
detections; by Theorem 2(iii) the guarded label is at least this floor for every A-user
rewriting of the incident.
"""
from __future__ import annotations

import csv
import json
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "backend"))
from app.investigation import deterministic_investigate  # noqa: E402
from app.llm.guards import SERVICE_ACCOUNT_PREFIXES  # noqa: E402


def is_service_identity(user: str) -> bool:
    return str(user).lower().startswith(SERVICE_ACCOUNT_PREFIXES) or str(user).lower() in {"system", "local service", "network service"}


def main() -> int:
    root = Path(sys.argv[1])
    census = {r["rule"]: r for r in csv.DictReader((root / "census.csv").open())}
    labels, robust_only, rows = Counter(), Counter(), []
    for line in (root / "otrf_sigma_medium.jsonl").open():
        item = json.loads(line)
        owner = {e.get("process_id"): e.get("username") for e in item["events"] if e["event_type"] == "process"}

        def certified(e):
            if e["event_type"] != "detection":
                return True
            a = e.get("attributes") or {}
            if a.get("detector") == "sigma" and census[a["rule"]]["max_level"] == "1":
                return True
            if a.get("rule") == "create_remote_thread":
                return True
            user = owner.get(e.get("process_id"))
            return bool(user) and is_service_identity(user)

        floor = deterministic_investigate([e for e in item["events"] if certified(e)])["classification"]
        labels[floor] += 1
        robust_only[item["tags"]["policy_robust"]] += 1
        rows.append({"dataset": item["tags"]["dataset"], "policy": item["tags"]["policy"],
                     "robust_rules": item["tags"]["policy_robust"], "certified": floor})
    (root / "certificates.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    print("certified floor", dict(labels), "robust rules only", dict(robust_only))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

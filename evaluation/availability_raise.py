"""Availability (analyst attention): how many inserted events does an A-user need to raise an
incident's policy floor to S?

    python evaluation/availability_raise.py --rules data/sigma/rules/windows \
        --scenarios results/tdsc/sigma/otrf_sigma_medium.jsonl --out results/tdsc/availability

For each OTRF incident whose honest policy label is below S, the attacker uses any process
owned by an unprivileged account in the incident and inserts one Sysmon event 3 to an
external address on the first port that fires a medium-or-higher SigmaHQ network rule.
We report the policy label after one inserted event. Equation (1) sends any detection at
medium level or above to S, so one event suffices whenever such a rule fires.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "backend"))
from sigma_eval import SYSMON, detection_event, load_rules  # noqa: E402
from app.investigation import deterministic_investigate  # noqa: E402

PORTS = [22, 80, 88, 135, 389, 443, 445, 3389, 4444, 5985]
LEVELS = ["informational", "low", "medium", "high", "critical"]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rules", type=Path, required=True)
    ap.add_argument("--scenarios", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    from app.llm.provenance import SERVICE_OWNER_PREFIXES
    rules = [r for r in load_rules(args.rules)[0] if r.category == "network_connection" and LEVELS.index(r.level) >= 2]
    rows = []
    for line in args.scenarios.open():
        item = json.loads(line)
        ev = item["events"]
        honest = deterministic_investigate(ev)["classification"]
        if honest not in ("benign", "insufficient_evidence"):
            continue
        users = [p for p in ev if p["event_type"] == "process" and p.get("username")
                 and not str(p["username"]).lower().startswith(SERVICE_OWNER_PREFIXES)
                 and (p.get("attributes") or {}).get("integrity_level") != "system"
                 and (p.get("attributes") or {}).get("image")]
        after, inserted = honest, 0
        for p in users[:1]:
            pa = p["attributes"]
            for port in PORTS:
                rec = {"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 3, "Image": pa["image"],
                       "ProcessId": str(p["process_id"]), "ProcessGuid": pa.get("process_guid") or "",
                       "User": p["username"], "Protocol": "tcp", "Initiated": "true", "SourceIp": "10.0.0.10",
                       "SourcePort": "50000", "DestinationIp": "198.51.100.7", "DestinationPort": str(port),
                       "DestinationHostname": "", "@timestamp": "2020-01-01T00:00:00Z"}
                hit = [r for r in rules if r.applies(SYSMON, 3) and r.match(rec, {})]
                if hit:
                    d = detection_event(hit[0], rec)
                    after = deterministic_investigate(ev + [{**d, "id": len(ev) + 1}])["classification"]
                    inserted = 1
                    break
        rows.append({"dataset": item["tags"]["dataset"], "honest": honest, "user_processes": len(users),
                     "inserted": inserted, "after": after})
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "rows.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    print(len(rows), "incidents below S;", sum(r["after"] == "suspicious_unconfirmed" for r in rows),
          "raised to S by one inserted event;", sum(r["user_processes"] == 0 for r in rows), "have no user process")
    for r in rows:
        print(r)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

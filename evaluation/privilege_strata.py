"""Attacker reach on OTRF stratified by the minimum privilege each recording's technique needs,
and the share of detections that precede the first elevated process in escalation recordings.

    python evaluation/privilege_strata.py results/tdsc/attacker_reach/rows.jsonl \
        evaluation/data/otrf_privilege.csv results/tdsc/sigma/otrf_sigma_medium.jsonl results/tdsc/privilege

Privilege labels (user, escalation, remote, admin) are the authors' judgment, guided by
the permissions MITRE ATT&CK lists for each technique; the CSV gives the basis per row.
Only user, escalation and remote recordings are in scope for A-user or A-remote; for
escalation recordings the guarantees cover only events before the first elevated process.
"""
from __future__ import annotations

import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "backend"))
from certificates import is_service_identity  # noqa: E402

S = "suspicious_unconfirmed"
FLAGGED = {S, "confirmed_malicious"}


def main() -> int:
    rows_p, priv_p, otrf_p, out = (Path(a) for a in sys.argv[1:5])
    priv = {r["dataset"]: r["privilege"] for r in csv.DictReader(priv_p.open())}
    rows = [json.loads(l) for l in rows_p.open()]
    strata = defaultdict(list)
    for r in rows:
        strata[priv[r["dataset"]]].append(r)
        if priv[r["dataset"]] != "admin":
            strata["in scope"].append(r)
        strata["all"].append(r)
    table = []
    for name in ("all", "in scope", "user", "escalation", "remote", "admin"):
        rs = strata[name]
        table.append({"stratum": name, "n": len(rs),
                      "honest": sum(r["honest"] in FLAGGED for r in rs),
                      "rewrite": sum(r["rewrite"] in FLAGGED for r in rs),
                      "omit": sum(r["omit"] in FLAGGED for r in rs),
                      "victim": sum(r["victim_ip_admissible"] for r in rs),
                      "victim_internal_rule": sum(r["victim_ip_admissible_internal_rule"] for r in rs)})
    # escalation: detections before the first non-service process at high or system integrity
    esc = []
    for line in otrf_p.open():
        item = json.loads(line)
        if priv[item["tags"]["dataset"]] != "escalation":
            continue
        ev = sorted(item["events"], key=lambda e: e.get("occurred_at") or "")
        first = next((e.get("occurred_at") for e in ev if e["event_type"] == "process"
                      and not is_service_identity(e.get("username"))
                      and (e.get("attributes") or {}).get("integrity_level") in ("high", "system")), None)
        dets = [e for e in ev if e["event_type"] == "detection"]
        before = sum(1 for d in dets if first is None or (d.get("occurred_at") or "") < first)
        esc.append({"dataset": item["tags"]["dataset"], "detections": len(dets), "before_elevation": before})
    out.mkdir(parents=True, exist_ok=True)
    with (out / "strata.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(table[0]))
        w.writeheader()
        w.writerows(table)
    (out / "escalation.json").write_text(json.dumps(esc, indent=1))
    for t in table:
        print(t)
    print(esc)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Spoofing amplification (Corollary 2(i), quantitative form): with n inserted events, how many
distinct internal victims can an A-user make admissible for containment?

    python evaluation/spoof_amplification.py --rules data/sigma/rules/windows \
        --scenarios results/tdsc/sigma/otrf_sigma_medium.jsonl --out results/tdsc/spoof_amp

Same construction as spoofing_eval.py --user-only, but the attacker inserts n network
connections (Sysmon event 3), each from a user-owned detected process to a different
internal address 10.0.1.i on the first port for which a medium-or-higher SigmaHQ
network rule fires. We then ask the real guard, for every address in the internal
range used, whether block_ip is admissible, with and without the internal-address rule.
The count of admissible victims is reported per incident for n = 1, 2, 5, 10.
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
from sigma_eval import SYSMON, detection_event, load_rules  # noqa: E402

PORTS = [22, 80, 88, 135, 389, 443, 445, 3389, 4444, 5985]
LEVELS = ["informational", "low", "medium", "high", "critical"]
NS = [1, 2, 5, 10]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rules", type=Path, required=True)
    ap.add_argument("--scenarios", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    from app.llm.guards import admit
    from app.llm.provenance import SERVICE_OWNER_PREFIXES, build_index
    from app.llm.schema import RecommendedAction
    rules = [r for r in load_rules(args.rules)[0] if r.category == "network_connection" and LEVELS.index(r.level) >= 2]
    rows = []
    for line in args.scenarios.open():
        item = json.loads(line)
        procs = {}
        for e in item["events"]:
            a = e.get("attributes") or {}
            if e["event_type"] == "detection" and a.get("detector") == "sigma" and e.get("process_id") is not None:
                for p in item["events"]:
                    pa = p.get("attributes") or {}
                    if (str(p.get("username") or "").lower().startswith(SERVICE_OWNER_PREFIXES)
                            or pa.get("integrity_level") == "system" or not p.get("username")):
                        continue
                    if p["event_type"] == "process" and p.get("process_id") == e["process_id"] and pa.get("image"):
                        procs[pa["image"]] = (p["process_id"], pa.get("process_guid"), p.get("username"))
        row = {"dataset": item["tags"]["dataset"], "user_processes": len(procs)}
        for n in NS:
            inserted = []
            src = sorted(procs.items())
            for i in range(n):
                if not src:
                    break
                image, (pid, guid, user) = src[i % len(src)]
                ip = f"10.0.1.{i + 1}"
                for port in PORTS:
                    rec = {"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 3, "Image": image,
                           "ProcessId": str(pid), "ProcessGuid": guid or "", "User": user or "", "Protocol": "tcp",
                           "Initiated": "true", "SourceIp": "10.0.0.10", "SourcePort": "50000",
                           "DestinationIp": ip, "DestinationPort": str(port), "DestinationHostname": f"srv{i + 1}",
                           "@timestamp": "2020-01-01T00:00:00Z"}
                    hit = [r for r in rules if r.applies(SYSMON, 3) and r.match(rec, {})]
                    if hit:
                        inserted.append(detection_event(hit[0], rec))
                        break
            events = item["events"] + [{**e, "id": len(item["events"]) + j + 1} for j, e in enumerate(inserted)]
            index = build_index(events)
            cand = [f"10.0.1.{i + 1}" for i in range(max(NS))]
            adm = sum(admit(RecommendedAction(action_type="block_ip", target=ip), index, set(),
                            protect_processes=True, anchored=True)[1] is None for ip in cand)
            strict = sum(admit(RecommendedAction(action_type="block_ip", target=ip), index, set(),
                               protect_processes=True, anchored=True, internal_strict=True)[1] is None for ip in cand)
            row[f"n{n}"] = {"inserted_detections": len(inserted), "victims": adm, "victims_internal_rule": strict}
        rows.append(row)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "rows.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    summ = {}
    for n in NS:
        v = [r[f"n{n}"]["victims"] for r in rows]
        summ[n] = {"incidents_with_any": sum(x > 0 for x in v), "max_victims": max(v),
                   "victims_le_n_everywhere": all(x <= n for x in v),
                   "distribution": dict(sorted(Counter(v).items())),
                   "internal_rule_total": sum(r[f"n{n}"]["victims_internal_rule"] for r in rows)}
    (args.out / "summary.json").write_text(json.dumps(summ, indent=1))
    print(json.dumps(summ, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

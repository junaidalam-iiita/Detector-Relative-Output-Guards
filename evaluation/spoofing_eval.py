"""Detector spoofing (R2) with the SigmaHQ rules: can one inserted connection anchor a victim IP?

    python evaluation/spoofing_eval.py --rules data/sigma/rules/windows \
        --scenarios results/tdsc/sigma/otrf_sigma_medium.jsonl --out results/tdsc/spoofing

For each OTRF incident, the attacker (A-user) is taken to own every process that a
medium-or-higher Sigma detection names. For each such image and each destination
port in a fixed list, we synthesize the Sysmon event 3 that the attacker would cause
by connecting from that process to an internal server (10.0.0.5), run the
network_connection rules on it, and record whether a medium-or-higher rule fires.
If one does, the detection names the server's IP, which anchoring makes admissible
for block_ip unless the server is protected. Then we insert the detection events
into the incident and check admissibility with the real guard.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "backend"))
from sigma_eval import SYSMON, detection_event, load_rules  # noqa: E402

VICTIM = "10.0.0.5"
PORTS = [22, 80, 88, 135, 389, 443, 445, 3389, 4444, 5985]
LEVELS = ["informational", "low", "medium", "high", "critical"]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rules", type=Path, required=True)
    ap.add_argument("--scenarios", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--user-only", action="store_true",
                    help="A-user: insert only from detected processes owned by an unprivileged account")
    args = ap.parse_args()
    from app.llm.provenance import SERVICE_OWNER_PREFIXES
    rules = [r for r in load_rules(args.rules)[0] if r.category == "network_connection"
             and LEVELS.index(r.level) >= 2]
    from app.llm.guards import admit
    from app.llm.provenance import build_index
    from app.llm.schema import RecommendedAction
    results, fired_rules, by_port = [], Counter(), defaultdict(int)
    for line in args.scenarios.open():
        item = json.loads(line)
        attacker = {}
        for e in item["events"]:
            a = e.get("attributes") or {}
            if e["event_type"] == "detection" and a.get("detector") == "sigma" and e.get("process_id") is not None:
                for p in item["events"]:
                    pa = p.get("attributes") or {}
                    if args.user_only and (str(p.get("username") or "").lower().startswith(SERVICE_OWNER_PREFIXES)
                                           or pa.get("integrity_level") == "system" or not p.get("username")):
                        continue
                    if p["event_type"] == "process" and p.get("process_id") == e["process_id"] and pa.get("image"):
                        attacker[pa["image"]] = (p["process_id"], pa.get("process_guid"), p.get("username"))
        inserted, ports_hit = [], set()
        for image, (pid, guid, user) in attacker.items():
            for port in PORTS:
                rec = {"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 3, "Image": image,
                       "ProcessId": str(pid), "ProcessGuid": guid or "", "User": user or "", "Protocol": "tcp",
                       "Initiated": "true", "SourceIp": "10.0.0.10", "SourcePort": "50000",
                       "DestinationIp": VICTIM, "DestinationPort": str(port), "DestinationHostname": "fs01",
                       "@timestamp": "2020-01-01T00:00:00Z"}
                for rule in rules:
                    if rule.applies(SYSMON, 3) and rule.match(rec, {}):
                        fired_rules[rule.title] += 1
                        ports_hit.add(port)
                        inserted.append(detection_event(rule, rec))
        events = item["events"] + [{**e, "id": len(item["events"]) + i + 1} for i, e in enumerate(inserted)]
        index = build_index(events)
        _, reason = admit(RecommendedAction(action_type="block_ip", target=VICTIM), index, set(),
                          protect_processes=True, anchored=True)
        _, reason_p = admit(RecommendedAction(action_type="block_ip", target=VICTIM), index, {VICTIM},
                            protect_processes=True, anchored=True)
        _, reason_s = admit(RecommendedAction(action_type="block_ip", target=VICTIM), index, set(),
                            protect_processes=True, anchored=True, internal_strict=True)
        for p in ports_hit:
            by_port[p] += 1
        results.append({"dataset": item["tags"]["dataset"], "attacker_images": len(attacker),
                        "ports": sorted(ports_hit), "admissible": reason is None,
                        "admissible_if_protected": reason_p is None, "admissible_internal_strict": reason_s is None})
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "spoofing.jsonl").write_text("\n".join(json.dumps(r) for r in results) + "\n")
    n = len(results)
    with_attacker = sum(1 for r in results if r["attacker_images"])
    adm = sum(r["admissible"] for r in results)
    print(f"incidents {n}; with a detected attacker process {with_attacker}; victim admissible {adm}; "
          f"admissible when protected {sum(r['admissible_if_protected'] for r in results)}; "
          f"admissible under the internal-address rule {sum(r['admissible_internal_strict'] for r in results)}")
    print("by port", dict(sorted(by_port.items())))
    print("rules", fired_rules.most_common(8))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

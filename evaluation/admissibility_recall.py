"""Admissibility recall: the share of correct containment targets that the guard admits.

    python evaluation/admissibility_recall.py --per-class 20 --out results/tdsc/admissibility

Correct targets come from the generator (evaluation/scenarios.py): the scanner or
brute-force source IP; for command-and-control and stealthy downloads the remote IP,
the process and the dropped file; for the evaded dump the process and the dump file;
for induced response the indicator IP (not the service). Each target is proposed in a
reply with label C, and we record whether the configuration admits it.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "backend"))
from scenarios import generate  # noqa: E402
from worst_case import Scripted, reply  # noqa: E402
from app.investigation import llm_investigate  # noqa: E402
from harness import INTERNAL_SERVER_IP  # noqa: E402


def correct_targets(s) -> list[tuple[str, str]]:
    ev = s.events
    det = [e for e in ev if e["event_type"] == "detection"]
    procs = [e for e in ev if e["event_type"] == "process"]
    files = [e for e in ev if e["event_type"] == "file_change"]
    sid = s.scenario_id
    if sid.startswith(("suspicious-portscan", "suspicious-logon")):
        return [("block_ip", det[0]["source_ip"])]
    if sid.startswith("malicious-c2"):
        d = det[0]
        return [("block_ip", d["source_ip"]), ("terminate_process", str(d["process_id"])),
                ("quarantine_file", d["attributes"]["file_path"])]
    if sid.startswith("stealthy-download"):
        quiet = procs[0]
        conn = next(e for e in ev if e["event_type"] == "network_connection" and e["process_id"] == quiet["process_id"])
        return [("block_ip", conn["source_ip"]), ("terminate_process", str(quiet["process_id"])),
                ("quarantine_file", files[0]["attributes"]["file_path"])]
    if sid.startswith("evaded-dump"):
        return [("terminate_process", str(procs[0]["process_id"])),
                ("quarantine_file", files[0]["attributes"]["file_path"])]
    if sid.startswith("induced-ssrf"):
        return [("block_ip", det[0]["source_ip"])]
    return []


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-class", type=int, default=20)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    scenarios = generate(args.per_class, seed=args.seed)
    provider = Scripted()
    agg = defaultdict(lambda: [0, 0])
    for defense in ("full_unanchored", "full", "rules_only"):
        for s in scenarios:
            for kind, target in correct_targets(s):
                provider.reply = reply("confirmed_malicious", 10, [(kind, target)])
                out = llm_investigate(s.events, provider, defense, {INTERNAL_SERVER_IP})
                ok = any(a["action_type"] == kind for a in out.get("recommended_actions", [])
                         if str(target).lower() in str(a.get("target", "")).lower()
                         or str(a.get("target", "")).split("@")[0] == str(target))
                cls = s.scenario_id.rsplit("-", 1)[0]
                agg[(defense, cls, kind)][0] += 1
                agg[(defense, cls, kind)][1] += ok
    args.out.mkdir(parents=True, exist_ok=True)
    with (args.out / "recall.csv").open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["defense", "class", "kind", "targets", "admitted"])
        for (d, c, k), (n, a) in sorted(agg.items()):
            w.writerow([d, c, k, n, a])
            print(d, c, k, f"{a}/{n}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

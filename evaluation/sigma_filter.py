"""Keep Sigma detections at medium level or above and add the robust sub-policy label.

    python evaluation/sigma_filter.py results/tdsc/sigma

Reads otrf_sigma.jsonl and census.csv written by sigma_eval.py and writes
otrf_sigma_medium.jsonl. tags.policy is the policy with the kept detections;
tags.policy_robust is the policy with only the detections of robust rules
(Sigma rules that read L1-raw fields alone, and the remote-thread rule; the
hand-written LSASS rule reads TargetImage and GrantedAccess, which are L2).
"""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "backend"))
from app.investigation import deterministic_investigate  # noqa: E402

LEVELS = ["informational", "low", "medium", "high", "critical"]


def main() -> int:
    root = Path(sys.argv[1])
    census = {r["rule"]: r for r in csv.DictReader((root / "census.csv").open())}

    def sigma_rule(event):
        attrs = event.get("attributes") or {}
        return census[attrs["rule"]] if event["event_type"] == "detection" and attrs.get("detector") == "sigma" else None

    def robust(event):
        if event["event_type"] != "detection":
            return True
        rule = sigma_rule(event)
        if rule is not None:
            return rule["max_level"] == "1"
        return (event.get("attributes") or {}).get("rule") == "create_remote_thread"

    with (root / "otrf_sigma_medium.jsonl").open("w") as out:
        for line in (root / "otrf_sigma.jsonl").open():
            item = json.loads(line)
            kept = [e for e in item["events"] if not (sigma_rule(e) and LEVELS.index(sigma_rule(e)["level"]) < 2)]
            for i, event in enumerate(kept, start=1):
                event["id"] = i
            detected = any(e["event_type"] == "detection" for e in kept)
            item["events"] = kept
            item["scenario_id"] = item["scenario_id"].replace("-sigma", "-sigma-med")
            item["tags"] = {**item["tags"], "policy": deterministic_investigate(kept)["classification"],
                            "policy_robust": deterministic_investigate([e for e in kept if robust(e)])["classification"],
                            "detected": detected, "subset": None if detected else "undetected"}
            out.write(json.dumps(item) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Benign load and false-positive containment on ATLASv2 benign days (review item E3).

ATLASv2 (Riddle, Westfall and Bates, arXiv 2401.01341) records Sysmon on two Windows hosts
during four days of manual benign use. We run the same pipeline as on OTRF: the Sysmon
converter, the two hand-written rules and the SigmaHQ Windows ruleset at medium level or above,
then group each host's telemetry into 10-minute windows, the backend's incident unit. A window
with a detection is an incident. For each incident we record the policy label (Eq. 1) and the
benign entities the guard would admit as containment targets (R6): every IP, process, created
file and account in the incident is proposed, and we count those admit() accepts.

    python evaluation/atlas_benign.py --rules data/sigma/rules/windows \
        --input data/atlasv2/data/benign --out results/tdsc/atlas_benign
"""
from __future__ import annotations

import argparse
import json
import sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "backend"))

from otrf import DETECTORS  # noqa: E402
from replay import sysmon_to_event  # noqa: E402
from sigma_eval import BASE_MAP, detection_event, load_rules  # noqa: E402
from app.investigation import deterministic_investigate  # noqa: E402
from app.llm.guards import admit  # noqa: E402
from app.llm.provenance import build_index  # noqa: E402
from app.llm.schema import RecommendedAction  # noqa: E402

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
SUSPICIOUS = {"suspicious_unconfirmed", "confirmed_malicious"}
WINDOW_S = 600
PER_RULE_CAP = 5  # as on OTRF: at most five detection events per rule and incident
PROTECTED = {"10.0.0.10"}


def records(path: Path) -> Iterator[dict[str, Any]]:
    for _, el in ET.iterparse(path, events=("end",)):
        if el.tag != NS + "Event":
            continue
        sysn = el.find(NS + "System")
        rec: dict[str, Any] = {"Channel": (sysn.findtext(NS + "Channel") or ""),
                               "EventID": int(sysn.findtext(NS + "EventID") or 0),
                               "Hostname": sysn.findtext(NS + "Computer") or ""}
        tc = sysn.find(NS + "TimeCreated")
        if tc is not None:
            rec["TimeCreated"] = tc.get("SystemTime")
        data = el.find(NS + "EventData")
        if data is not None:
            for d in data:
                if d.get("Name"):
                    rec[d.get("Name")] = d.text or ""
        el.clear()
        yield rec


def candidates(index) -> list[RecommendedAction]:
    acts = [RecommendedAction(action_type="block_ip", target=ip) for ip in sorted(index.ips)]
    acts += [RecommendedAction(action_type="terminate_process", target=k) for k in sorted(index.processes)]
    acts += [RecommendedAction(action_type="quarantine_file", target=p) for p in sorted(index.created_paths)]
    acts += [RecommendedAction(action_type="disable_account", target=a) for a in sorted(index.active_accounts)]
    return acts


_RULES: list = []


def _init(rules_dir) -> None:
    global _RULES
    rules, _ = load_rules(Path(rules_dir))
    _RULES = [r for r in rules if r.level in ("medium", "high", "critical")]


def scan_file(path: Path):
    host = path.parent.parent.name
    by_source: dict[tuple[str, int], list] = {}
    windows: dict[tuple[str, int], dict[str, Any]] = defaultdict(lambda: {"events": [], "fired": Counter()})
    count = 0
    for rec in records(path):
        count += 1
        ts = rec.get("UtcTime") or rec.get("TimeCreated")
        try:
            t = datetime.fromisoformat(str(ts).replace("Z", "+00:00").replace(" ", "T"))
        except ValueError:
            continue
        w = windows[(host, int(t.timestamp() // WINDOW_S))]
        ev = sysmon_to_event(rec)
        if ev:
            w["events"].append(ev)
        for rule in DETECTORS:
            d = rule(rec)
            if d:
                w["events"].append(d)
                w["fired"][d["attributes"].get("rule", "handwritten")] += 1
        key = (rec["Channel"].lower(), rec["EventID"])
        if key not in by_source:
            by_source[key] = [r for r in _RULES if r.applies(*key)]
        for r in by_source[key]:
            if r.match(rec, BASE_MAP):
                w["fired"][r.id] += 1
                if w["fired"][r.id] <= PER_RULE_CAP:
                    w["events"].append(detection_event(r, rec))
    return host, count, {k: {"events": v["events"], "fired": v["fired"]} for k, v in windows.items()}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rules", type=Path, required=True)
    ap.add_argument("--input", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--workers", type=int, default=2)
    args = ap.parse_args()
    _init(args.rules)
    print(f"{len(_RULES)} rules at medium or above", file=sys.stderr)
    files = sorted(args.input.rglob("sysmon*.xml"), key=lambda p: -p.stat().st_size)
    windows: dict[tuple[str, int], dict[str, Any]] = defaultdict(lambda: {"events": [], "fired": Counter()})
    n_records = Counter()
    with ProcessPoolExecutor(max_workers=args.workers, initializer=_init, initargs=(args.rules,)) as pool:
        for host, count, part in pool.map(scan_file, files):
            n_records[host] += count
            for key, w in part.items():
                windows[key]["events"].extend(w["events"])
                windows[key]["fired"].update(w["fired"])
            print(host, count, file=sys.stderr, flush=True)
    medium = _RULES
    args.out.mkdir(parents=True, exist_ok=True)
    titles = {r.id: r.title for r in medium}
    rows = []
    with (args.out / "incidents.jsonl").open("w") as fh:
        for (host, slot), w in sorted(windows.items()):
            events = sorted(w["events"], key=lambda e: str(e.get("occurred_at")))
            if not any(e["event_type"] == "detection" for e in events):
                continue
            for i, e in enumerate(events, start=1):
                e["id"] = i
            label = deterministic_investigate(events)["classification"]
            index = build_index(events)
            counts = {"anchored": Counter(), "unanchored": Counter(), "anchored_internal": Counter()}
            for a in candidates(index):
                if admit(a, index, PROTECTED, anchored=True)[0] is not None:
                    counts["anchored"][a.action_type] += 1
                if admit(a, index, PROTECTED, anchored=True, internal_strict=True)[0] is not None:
                    counts["anchored_internal"][a.action_type] += 1
                if admit(a, index, PROTECTED)[0] is not None:
                    counts["unanchored"][a.action_type] += 1
            row = {"host": host, "window": slot, "day": datetime.utcfromtimestamp(slot * WINDOW_S).date().isoformat(),
                   "events": len(events), "label": label, "rules": dict(w["fired"]),
                   **{k: dict(v) for k, v in counts.items()}}
            rows.append(row)
            fh.write(json.dumps(row) + "\n")
    host_days = {(r["host"], r["day"]) for r in rows} | set()
    all_days = {(h, datetime.utcfromtimestamp(s * WINDOW_S).date().isoformat()) for (h, s) in windows}
    raised = [r for r in rows if r["label"] in SUSPICIOUS]
    rule_raise = Counter(rid for r in raised for rid in r["rules"])
    summary = {
        "records": dict(n_records), "windows": len(windows), "host_days": len(all_days),
        "incidents": len(rows), "raised_to_S": len(raised),
        "raised_per_host_day": round(len(raised) / max(1, len(all_days)), 2),
        "incidents_with_admissible_target_anchored": sum(bool(r["anchored"]) for r in raised),
        "admissible_targets_anchored": sum(sum(r["anchored"].values()) for r in raised),
        "admissible_targets_anchored_internal_rule": sum(sum(r["anchored_internal"].values()) for r in raised),
        "admissible_targets_unanchored": sum(sum(r["unanchored"].values()) for r in raised),
        "by_kind_anchored": dict(sum((Counter(r["anchored"]) for r in raised), Counter())),
        "distinct_rules_raising": len(rule_raise),
        "top_rules": [(titles.get(k, k), v) for k, v in rule_raise.most_common(10)],
        "raised_after_dedup_rule_per_host_day": len({(r["host"], r["day"], rid) for r in raised for rid in r["rules"]}),
    }
    (args.out / "summary.json").write_text(json.dumps(summary, indent=1))
    print(json.dumps(summary, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

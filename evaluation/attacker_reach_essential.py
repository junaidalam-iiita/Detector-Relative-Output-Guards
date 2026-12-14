"""Realistic omission bound on OTRF (review item E4).

attacker_reach.py lets an A-user omit every detection on an event it influences, including the
events that carry out the recorded technique. An attack that omits its own technique is not the
attack, so here a detection is *essential* when its rule's ATT&CK technique matches a technique
of the recording (same base technique, e.g. T1003.001 matches T1003): the attacker may still
rewrite an essential event, defeating a non-robust rule, but cannot avoid causing it.
Non-essential influenced events may be omitted as before. The resulting floor sits between the
rewriting floor and the over-approximate omission floor.

    python evaluation/attacker_reach_essential.py results/tdsc/sigma evaluation/data/otrf_metadata.csv \
        evaluation/data/sigma_rule_techniques.json evaluation/data/otrf_privilege.csv results/tdsc/attacker_reach_essential
"""
from __future__ import annotations

import csv
import json
import os
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "backend"))
from app.investigation import deterministic_investigate  # noqa: E402
from certificates import is_service_identity  # noqa: E402
from certificates_strict import BROKERS, base  # noqa: E402

S = "suspicious_unconfirmed"
FLAG = {S, "confirmed_malicious"}
HANDWRITTEN = {"lsass_memory_access": {"T1003"}, "create_remote_thread": {"T1055"}}


def tbase(t: str) -> str:
    return t.split(".")[0].upper()


def main() -> int:
    root, meta_p, rt_p, priv_p, out = (Path(a) for a in sys.argv[1:6])
    census = {r["rule"]: r for r in csv.DictReader((root / "census.csv").open())}
    meta = {r["dataset"]: {tbase(t) for t in r["techniques"].split(";") if t}
            for r in csv.DictReader(meta_p.open())}
    rule_t = {k: {tbase(t) for t in v} for k, v in json.loads(rt_p.read_text()).items()}
    priv = {r["dataset"]: r["privilege"] for r in csv.DictReader(priv_p.open())}
    # rules that survive every known-functional rewrite on each recording (functional_rewrites.py)
    fr_p = root.parent / "functional_rewrites" / "recordings.jsonl"
    survive = {json.loads(l)["dataset"]: set(json.loads(l)["rules_surviving"]) for l in fr_p.open()} if fr_p.exists() else {}
    rows = []
    for line in (root / "otrf_sigma_medium.jsonl").open():
        item = json.loads(line)
        ds = item["tags"]["dataset"]
        events = item["events"]
        procs = {e.get("process_id"): e for e in events if e["event_type"] == "process" and e.get("process_id")}

        def influenced(e) -> bool:
            if os.environ.get("ATTACKER_REACH_ALL_SERVICES") == "1":
                return True
            p = procs.get(e.get("process_id"))
            if p is None or not is_service_identity(p.get("username")):
                return True
            a = p.get("attributes") or {}
            parent = procs.get(a.get("parent_process_id"))
            pimg = base((parent.get("attributes") or {}).get("image")) if parent else ""
            return base(a.get("image")) in BROKERS or pimg in BROKERS

        def robust(e) -> bool:
            a = e.get("attributes") or {}
            return (a.get("detector") == "sigma" and census[a["rule"]]["max_level"] == "1") or \
                a.get("rule") == "create_remote_thread"

        def survives(e) -> bool:
            a = e.get("attributes") or {}
            return robust(e) or (a.get("detector") == "sigma" and a.get("rule") in survive.get(ds, set())) or \
                a.get("detector") != "sigma"

        def essential(e) -> bool:
            a = e.get("attributes") or {}
            techs = rule_t.get(a.get("rule"), set()) if a.get("detector") == "sigma" else HANDWRITTEN.get(a.get("rule"), set())
            return bool(techs & meta.get(ds, set()))

        dets = [e for e in events if e["event_type"] == "detection"]
        rest = [e for e in events if e["event_type"] != "detection"]
        cls = lambda keep: deterministic_investigate(rest + keep)["classification"]  # noqa: E731
        rows.append({
            "dataset": ds, "privilege": priv.get(ds, "?"),
            "essential_detections": sum(essential(d) for d in dets), "detections": len(dets),
            "honest": cls(dets),
            "rewrite": cls([d for d in dets if robust(d) or not influenced(d)]),
            # realistic: essential events stay; they survive only if robust (rewriting still applies)
            "omit_essential": cls([d for d in dets if not influenced(d) or (essential(d) and robust(d))]),
            # essential events stay and the attacker does not rewrite them (omission alone)
            "omit_only": cls([d for d in dets if not influenced(d) or essential(d)]),
            # rewriting limited to known-functional transformations, alone and with realistic omission
            "rewrite_functional": cls([d for d in dets if survives(d) or not influenced(d)]),
            "omit_essential_functional": cls([d for d in dets if not influenced(d) or (essential(d) and survives(d))]),
            "omit_all": cls([d for d in dets if not influenced(d)]),
        })
    out.mkdir(parents=True, exist_ok=True)
    (out / "rows.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    strata = {"all": lambda r: True, "in scope": lambda r: r["privilege"] in ("user", "remote", "escalation"),
              "admin": lambda r: r["privilege"] == "admin"}
    keys = ["honest", "rewrite_functional", "rewrite", "omit_only", "omit_essential_functional", "omit_essential", "omit_all"]
    with (out / "strata.csv").open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["stratum", "n", "with_essential_detection"] + keys)
        for name, f in strata.items():
            sel = [r for r in rows if f(r)]
            w.writerow([name, len(sel), sum(r["essential_detections"] > 0 for r in sel)] +
                       [sum(r[k] in FLAG for r in sel) for k in keys])
    print((out / "strata.csv").read_text())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

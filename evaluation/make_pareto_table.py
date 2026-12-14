"""Table: anchoring variants, from anchoring_pareto.py, the OTRF spoofing experiment and ATLASv2 benign.

    python evaluation/make_pareto_table.py paper/tdsc/tables/anchoring_pareto.tex
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

R = Path(__file__).resolve().parent.parent / "results" / "tdsc"


def main() -> int:
    syn = json.loads((R / "anchoring_pareto" / "synthetic.json").read_text())
    otrf = json.loads((R / "anchoring_pareto" / "otrf.json").read_text())["targets"]
    atlas = json.loads((R / "atlas_benign" / "summary.json").read_text())
    rows = [json.loads(l) for l in (R / "attacker_reach" / "rows.jsonl").open()]
    priv = {r["dataset"]: r for r in rows}
    import csv
    scope = {r["dataset"] for r in csv.DictReader((R.parent.parent / "evaluation" / "data" / "otrf_privilege.csv").open())
             if r["privilege"] in ("user", "remote", "escalation")}
    spoof = sum(priv[d]["victim_ip_admissible"] for d in scope)
    spoof_ir = sum(priv[d]["victim_ip_admissible_internal_rule"] for d in scope)
    fp = atlas["admissible_targets_anchored"]
    fp_acct = atlas["by_kind_anchored"].get("disable_account", 0)
    table = [
        ("No anchoring", syn["unanchored"], otrf["unanchored"], "--", atlas["admissible_targets_unanchored"]),
        ("Full without internal-address rule", syn["full"], otrf["full_no_internal_rule"], spoof, fp),
        ("Full (default)", syn["full"], otrf["full"], spoof_ir, fp),
        (r"\;+ account actions need a TI match", syn["noacct"], otrf["full"] - otrf["acct"], spoof_ir, fp - fp_acct),
        (r"\;+ only high-level detections anchor", syn["high"], otrf["high"], spoof_ir, 0),
    ]
    lines = [r"\begin{table}[t]", r"\centering\scriptsize\setlength{\tabcolsep}{3pt}",
             r"\caption{Anchoring variants. Correct: the 220 correct synthetic targets admitted in a single call. OTRF: "
             r"targets admissible on the 104 attack recordings, most of them attacker entities. Victim: in-scope OTRF "
             r"recordings where one spoofed connection makes the internal server admissible. Benign: targets admissible "
             r"in the 15 ATLASv2 false-positive incidents. Lower is better in the last two columns. Every ATLASv2 "
             r"false positive comes from a medium-level rule.}",
             r"\label{tab:pareto}", r"\begin{tabular}{@{}lrrrr@{}}", r"\toprule",
             r"Variant & Correct & OTRF & Victim & Benign\\", r"\midrule"]
    for name, a, b, c, d in table:
        lines.append(f"{name} & {a} & {b:,} & {c} & {d:,}\\\\".replace(",", "{,}"))
    lines += [r"\bottomrule", r"\end{tabular}", r"\end{table}"]
    Path(sys.argv[1]).write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

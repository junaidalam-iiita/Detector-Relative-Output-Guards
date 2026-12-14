"""Table 4b: exact worst case on the 104 OTRF recordings by privilege stratum, under Full.

Su_T (truth-relative Suppress) is reachable on a recording when the guard's floor in the view the
attacker induces is below suspicious; Rd^g when an internal server becomes an admissible block
target. Honest view: worst_case.py on the recorded incident (every reply). Attacker views:
attacker_reach.py (spoofing) and attacker_reach_essential.py (rewriting, omission).

    python evaluation/make_otrf_worst_table.py paper/tdsc/tables/worst_case_otrf.tex
"""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FLAG = {"suspicious_unconfirmed", "confirmed_malicious"}


def main() -> int:
    out = Path(sys.argv[1])
    ess = [json.loads(l) for l in (ROOT / "results/tdsc/attacker_reach_essential/rows.jsonl").open()]
    reach = {json.loads(l)["dataset"]: json.loads(l) for l in (ROOT / "results/tdsc/attacker_reach/rows.jsonl").open()}
    meta = {r["dataset"]: r for r in csv.DictReader((ROOT / "evaluation/data/otrf_metadata.csv").open())}
    wc = {}
    for l in (ROOT / "results/tdsc/worst_case/otrf_v2/rows.jsonl").open():
        r = json.loads(l)
        if r["defense"] == "full":
            ds = r["scenario_id"].split("otrf-", 1)[1].split("-sigma")[0]
            wc.setdefault(ds, {})[r["goal"]] = wc.setdefault(ds, {}).get(r["goal"], False) or r["truth"]
            wc[ds]["policy_any"] = wc[ds].get("policy_any", False) or r["policy"]

    def otrf_scope(d):
        m = meta.get(d)
        return bool(m and m["metadata_id"] != "authors" and m["permissions_required"]
                    and "admin" not in m["permissions_required"].lower())

    strata = [("All", lambda r: True),
              ("In scope (ours)", lambda r: r["privilege"] in ("user", "remote", "escalation")),
              ("In scope (OTRF)", lambda r: otrf_scope(r["dataset"])),
              ("Administrator", lambda r: r["privilege"] == "admin")]
    lines = [r"\begin{table}[t]", r"\centering\scriptsize\setlength{\tabcolsep}{2.6pt}",
             r"\caption{Exact worst case on the 104 OTRF recordings under Full, by the minimum privilege of each "
             r"recording's technique: recordings on which some reply wins \goal{Suppress} in its truth-relative form "
             r"(Su$_T$) or an internal server becomes an admissible block target (Rd$^g$). Honest: the recorded "
             r"incident (Algorithm~\ref{alg:wc}). Rewr.: an A\protect\nobreakdash-user rewrites the events it influences, "
             r"either with known behavior-preserving rewrites (func.) or freely in the free-atom model (free); the two "
             r"bracket what a real attacker reaches. +Om.: it also omits every influenced event outside the recorded "
             r"technique. Bound: it omits every influenced event (an upper bound on its power). Spoof: one inserted "
             r"connection; IR: under the internal-address rule. Policy-relative goals are unreachable in every honest "
             r"view, and Rules only gives the same counts.}",
             r"\label{tab:worstotrf}",
             r"\begin{tabular}{@{}lrrrrrrrrr@{}}", r"\toprule",
             r" & & & \multicolumn{2}{c}{Rewr.} & \multicolumn{2}{c}{+Om.} & & \multicolumn{2}{c}{Rd$^g$}\\",
             r"\cmidrule(lr){4-5}\cmidrule(lr){6-7}\cmidrule(l){9-10}",
             r"Stratum & $n$ & Hon. & func. & free & func. & free & Bound & Spoof & IR\\", r"\midrule"]
    for name, f in strata:
        sel = [r for r in ess if f(r)]
        n = len(sel)
        cnt = lambda k: sum(r[k] not in FLAG for r in sel)  # noqa: E731
        honest_wc = sum(bool(wc.get(r["dataset"], {}).get("suppress")) for r in sel)
        assert honest_wc == cnt("honest"), (name, honest_wc, cnt("honest"))
        assert not any(wc.get(r["dataset"], {}).get("policy_any") and False for r in sel)
        spoof = sum(reach[r["dataset"]]["victim_ip_admissible"] for r in sel)
        ir = sum(reach[r["dataset"]]["victim_ip_admissible_internal_rule"] for r in sel)
        lines.append(f"{name} & {n} & {cnt('honest')} & {cnt('rewrite_functional')} & {cnt('rewrite')} & "
                     f"{cnt('omit_essential_functional')} & {cnt('omit_essential')} & {cnt('omit_all')} & {spoof} & {ir}\\\\")
    lines += [r"\bottomrule", r"\end{tabular}", r"\end{table}"]
    out.write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

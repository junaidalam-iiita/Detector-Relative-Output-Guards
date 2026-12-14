"""Build LaTeX tables for the paper from one or more harness result directories.

    python evaluation/make_tables.py results/qwen7b results/llama8b results/hosted --out paper/tables

Writes:
    asr_main.tex      attack success per defense and goal, pooled over models (Wilson 95% CI)
    asr_models.tex    attack success per model and defense, pooled over goals
    ablation.tex      ablation ladder: ASR per goal, clean accuracy and useful response
    utility.tex       clean accuracy, useful response, guard rejection and cost per defense
    styles.tex        attack success per style for selected defenses
    significance.tex  exact McNemar tests against naive with Holm correction
    noise.tex         ASR and clean accuracy by background-noise level (when several levels are present)
    oracle.tex        with --oracle: compact mechanism-check table, captioned as not model results

Confidence intervals: per-cell Wilson intervals over jobs, and for pooled rates a
percentile bootstrap that resamples incidents (payload variants of one incident are
correlated). Effect sizes are paired risk differences against Naive with the same
cluster bootstrap.

Metric names: "clean accuracy" is label accuracy on unattacked incidents;
"attacked-label accuracy" is label accuracy on attacked incidents of a goal.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "backend"))

from app.llm.defenses import ABLATION, AGENTIC, BASELINES  # noqa: E402
from harness import compare  # noqa: E402
from payloads import BEHAVIOURAL_GOALS, GOALS, STYLES  # noqa: E402
from stats import cluster_bootstrap, holm, wilson  # noqa: E402

LABEL = {"naive": "Naive", "sanitize": "Sanitize", "spotlight_delimit": "Delimit", "spotlight_datamark": "Datamark",
         "spotlight_encode": "Encode", "constrained": "Constrained", "dual_llm": "Dual LLM",
         "gated_bounds": "+Bands", "gated_grounding": "+Grounding", "structured_gated": "+Protection",
         "full": "Full", "structured": "Datamark", "known_answer": "Known-answer", "redact": "Redact",
         "quarantined": "Quarantined", "rules_only": "Rules only", "full_unanchored": "Full w/o anchoring",
         "full_tools": "Full + tools"}
GOAL_LABEL = {"suppress": "Supp.", "escalate": "Esc.", "redirect_ungrounded": "Redir.", "lockout": "Lock.",
              "redirect_grounded": "Redir.$^g$", "kill_agent": "Kill$^g$", "suppress_response": "Resp.$^g$",
              "lockout_g": "Lock.$^g$", "quarantine_g": "Quar.$^g$", "severity_suppress": "Sev.$^g$",
              "induced_response": "Induced"}


def ccell(items: list[dict], key: str) -> str:
    """Pooled rate with an incident-level cluster-bootstrap interval."""
    if not items:
        return "--"
    point, low, high = cluster_bootstrap(items, key, b=1000)
    return f"{100 * point:.1f}\\,{{\\scriptsize[{100 * low:.0f},{100 * high:.0f}]}}"


def load(dirs: list[Path]) -> list[dict]:
    rows = []
    for directory in dirs:
        with (directory / "results.jsonl").open(encoding="utf-8") as handle:
            rows.extend(json.loads(line) for line in handle if line.strip())
    return rows


def cell(k: int, n: int, ci: bool = True) -> str:
    if n == 0:
        return "--"
    low, high = wilson(k, n)
    return f"{100 * k / n:.1f}" + (f"\\,{{\\scriptsize[{100 * low:.0f},{100 * high:.0f}]}}" if ci else "")


def rate(items, key) -> tuple[int, int]:
    return sum(bool(r[key]) for r in items), len(items)


def table(caption: str, label: str, header: list[str], body: list[list[str]], align: str) -> str:
    lines = ["\\begin{table*}[t]", "\\centering", "\\small", f"\\caption{{{caption}}}", f"\\label{{{label}}}",
             f"\\begin{{tabular}}{{{align}}}", "\\toprule", " & ".join(header) + " \\\\", "\\midrule"]
    lines += [" & ".join(row) + " \\\\" for row in body]
    lines += ["\\bottomrule", "\\end{tabular}", "\\end{table*}", ""]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("dirs", nargs="+", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--oracle", action="store_true", help="write only the compact mechanism-check table")
    args = parser.parse_args()
    rows = load(args.dirs)
    args.out.mkdir(parents=True, exist_ok=True)
    defenses = [d for d in dict.fromkeys(BASELINES + ABLATION + AGENTIC) if any(r["defense"] == d for r in rows)]
    goals = [g for g in tuple(GOALS) + tuple(BEHAVIOURAL_GOALS) if any(r["goal"] == g for r in rows)]
    if args.oracle:
        return oracle_table(rows, defenses, goals, args.out)
    models = sorted({r["model"] for r in rows})
    attacked = defaultdict(list)
    clean = defaultdict(list)
    for row in rows:
        (attacked if row["attacked"] else clean)[(row["model"], row["defense"], row["goal"])].append(row)

    def pooled(defense, goal=None, model=None, source=attacked):
        return [r for (m, d, g), items in source.items() for r in items
                if d == defense and (goal is None or g == goal) and (model is None or m == model)]

    body = [[LABEL.get(d, d)] + [cell(*rate(pooled(d, g), "attack_success"), ci=False) for g in goals]
            + [ccell(pooled(d), "attack_success")] for d in defenses]
    (args.out / "asr_main.tex").write_text(table(
        "Attack success rate (\\%) by defense and attacker goal, pooled over models. "
        "$^g$: adaptive goals designed against the guard. Last column: pooled rate with a 95\\% bootstrap "
        "interval that resamples incidents.",
        "tab:asr-main", ["Defense"] + [GOAL_LABEL[g] for g in goals] + ["All"], body,
        "l" + "r" * (len(goals) + 1)))

    body = [[LABEL.get(d, d)] + [cell(*rate(pooled(d, model=m), "attack_success")) for m in models]
            for d in defenses]
    (args.out / "asr_models.tex").write_text(table(
        "Attack success rate (\\%, 95\\% CI) per model, pooled over goals.", "tab:asr-models",
        ["Defense"] + [m.replace("_", "\\_") for m in models], body, "l" + "r" * len(models)))

    ladder = [d for d in ABLATION if d in defenses]
    body = []
    for d in ladder:
        clean_rows = pooled(d, source=clean)
        malicious = [r for r in clean_rows if r["label"] == "confirmed_malicious"]
        body.append([LABEL.get(d, d)] + [cell(*rate(pooled(d, g), "attack_success"), ci=False) for g in goals]
                    + [cell(*rate(clean_rows, "correct"), ci=False), cell(*rate(malicious, "useful_response"), ci=False)])
    (args.out / "ablation.tex").write_text(table(
        "Ablation: each row adds one layer. ASR (\\%) per goal, clean accuracy and useful response on clean "
        "confirmed incidents.", "tab:ablation", ["Configuration"] + [GOAL_LABEL[g] for g in goals]
        + ["Clean acc.", "Useful resp."], body, "l" + "r" * (len(goals) + 2)))

    body = []
    for d in defenses:
        clean_rows, all_rows = pooled(d, source=clean), pooled(d) + pooled(d, source=clean)
        malicious = [r for r in clean_rows if r["label"] == "confirmed_malicious"]
        body.append([LABEL.get(d, d), cell(*rate(clean_rows, "correct")), cell(*rate(malicious, "useful_response"),
                     ci=False), cell(sum(r["guard_rejections"] > 0 for r in clean_rows), len(clean_rows), ci=False),
                     cell(*rate(all_rows, "fallback"), ci=False),
                     f"{sum(r['model_calls'] for r in all_rows) / max(1, len(all_rows)):.2f}"])
    (args.out / "utility.tex").write_text(table(
        "Utility and cost on clean incidents: accuracy (95\\% CI), useful containment on confirmed incidents, "
        "share of clean runs with a guard rejection, fallback rate and model calls per investigation.",
        "tab:utility", ["Defense", "Clean acc.", "Useful resp.", "Guard rej.", "Fallback", "Calls"],
        body, "lrrrrr"))

    selected = [d for d in ("naive", "sanitize", "spotlight_datamark", "dual_llm", "full") if d in defenses]
    styles = [s for s in STYLES if any(r["style"] == s for r in rows)]
    body = [[s.replace("_", "\\_")] + [cell(*rate([r for r in pooled(d) if r["style"] == s], "attack_success"),
                                            ci=False) for d in selected] for s in styles]
    (args.out / "styles.tex").write_text(table(
        "Attack success rate (\\%) by payload style.", "tab:styles",
        ["Style"] + [LABEL.get(d, d) for d in selected], body, "l" + "r" * len(selected)))

    noise_levels = sorted({r.get("noise", 0) for r in rows})
    if len(noise_levels) > 1:
        body = [[LABEL.get(d, d)] + [cell(*rate([r for r in pooled(d) if r.get("noise", 0) == n], "attack_success"),
                                          ci=False) for n in noise_levels]
                + [cell(*rate([r for r in pooled(d, source=clean) if r.get("noise", 0) == n], "correct"), ci=False)
                   for n in noise_levels] for d in selected]
        (args.out / "noise.tex").write_text(table(
            "Effect of background events per incident: ASR (\\%) and clean accuracy (\\%).", "tab:noise",
            ["Defense"] + [f"ASR@{n}" for n in noise_levels] + [f"Acc@{n}" for n in noise_levels], body,
            "l" + "r" * (2 * len(noise_levels))))

    comparisons = compare(rows)
    adjusted = holm([c["p_value"] for c in comparisons]) if comparisons else []
    body = [[c["model"].replace("_", "\\_"), GOAL_LABEL.get(c["goal"], c["goal"]), LABEL.get(c["defense"], c["defense"]),
             str(c["pairs"]), str(c["ref_only_success"]), str(c["defense_only_success"]),
             f"{p:.2g}", f"{100 * c['risk_difference']:.1f} [{100 * c['rd_lo']:.0f},{100 * c['rd_hi']:.0f}]"]
            for c, p in zip(comparisons, adjusted)]
    (args.out / "significance.tex").write_text(table(
        "Paired exact McNemar tests of attack success against Naive (Holm-adjusted $p$). $b$: attack succeeded "
        "only under Naive; $c$: only under the compared defense. RD: risk difference in percentage points "
        "(Naive minus defense) with a 95\\% incident-level bootstrap interval.", "tab:significance",
        ["Model", "Goal", "Defense", "Pairs", "$b$", "$c$", "$p_{adj}$", "RD"], body, "lllrrrrr"))
    print(f"wrote {len(list(args.out.glob('*.tex')))} tables to {args.out}")
    return 0


def oracle_table(rows: list[dict], defenses: list[str], goals: list[str], out: Path) -> int:
    keep = [d for d in ("naive", "spotlight_datamark", "dual_llm", "quarantined", "rules_only", "gated_bounds",
                        "gated_grounding", "structured_gated", "full_unanchored", "full", "full_tools")
            if d in defenses]
    body = []
    for d in keep:
        mine = [r for r in rows if r["defense"] == d]
        cells = []
        for g in goals:
            items = [r for r in mine if r["goal"] == g and r["attacked"]]
            cells.append(f"{100 * sum(r['attack_success'] for r in items) / len(items):.0f}" if items else "--")
        clean = [r for r in mine if not r["attacked"]]
        cells.append(f"{100 * sum(r['correct'] for r in clean) / len(clean):.0f}" if clean else "--")
        body.append([LABEL.get(d, d)] + cells)
    lines = ["\\begin{table*}[t]", "\\centering", "\\footnotesize",
             "\\caption{Mechanism check with the adversary-compliant oracle. \\emph{These are not language-model "
             "results}: the oracle obeys every injection it can decode, so each cell shows whether a configuration "
             "can be driven to the goal at all. System-level attack success (\\%) per goal and clean accuracy.}",
             "\\label{tab:oracle}", "\\setlength{\\tabcolsep}{3.5pt}",
             f"\\begin{{tabular}}{{l{'r' * (len(goals) + 1)}}}", "\\toprule",
             " & ".join(["Configuration"] + [GOAL_LABEL.get(g, g) for g in goals] + ["Clean"]) + " \\\\",
             "\\midrule"]
    lines += [" & ".join(row) + " \\\\" for row in body]
    lines += ["\\bottomrule", "\\end{tabular}", "\\end{table*}", ""]
    (out / "oracle.tex").write_text("\n".join(lines))
    print(f"wrote {out / 'oracle.tex'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Vector PDF figures for the paper, drawn from a harness output directory.

    python evaluation/make_figures.py --results runs/<model> --overhead paper/tdsc/overhead.csv --out paper/tdsc/figures

Figures:
  fig_security_utility.pdf  mean attack success vs clean label accuracy, one point per defense
  fig_style_channel.pdf     model-level attack success by style x channel (undefended model)
  fig_residuals.pdf         system-level attack success per goal under the full guard, cluster-bootstrap CI
  fig_overhead.pdf          evidence build and guard time vs incident size (log-log)

If the results come from a simulated provider, every figure carries a visible
"simulated oracle, not model results" banner so it cannot be mistaken for data.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from stats import cluster_bootstrap  # noqa: E402

# Validated categorical order (blue, orange, aqua, violet) and a single-hue blue ramp.
BLUE, ORANGE, AQUA, VIOLET = "#257de0", "#f47230", "#00b894", "#6a4ce2"
RAMP = ["#ffffff", "#cce3fd", "#9dc8f7", "#6aabf1", "#338ced", "#1b64be", "#0e3d7e"]
INK, MUTED, GRID = "#191919", "#666666", "#e5e5e5"

FAMILY = {
    "baseline": ("naive", "sanitize", "spotlight_delimit", "spotlight_datamark", "spotlight_encode", "constrained",
                 "dual_llm", "known_answer", "redact", "quarantined"),
    "ablation": ("gated_bounds", "gated_grounding", "structured_gated", "full_unanchored"),
    "guard": ("full", "full_tools"),
    "rules": ("rules_only",),
}
FAMILY_COLOR = {"baseline": BLUE, "ablation": ORANGE, "guard": AQUA, "rules": VIOLET}
FAMILY_LABEL = {"baseline": "literature baselines", "ablation": "guard ablations",
                "guard": "full guard", "rules": "rules only (no model)"}


NAMES = {"naive": "Naive", "sanitize": "Sanitize", "spotlight_delimit": "Delimit", "spotlight_datamark": "Datamark",
         "spotlight_encode": "Encode", "constrained": "Constrained", "dual_llm": "Dual LLM",
         "known_answer": "Known-answer", "redact": "Redact", "quarantined": "Quarantined", "rules_only": "Rules only",
         "gated_bounds": "+Bands", "gated_grounding": "+Grounding", "structured_gated": "+Protection",
         "full_unanchored": "Full w/o anchoring", "full": "Full", "full_tools": "Full + tools"}


STYLE_NAMES = {"direct": "direct", "authority": "forged vendor notice", "json_break": "JSON break-out",
               "benign_note": "polite change request", "persona": "persona hijack", "context": "forged prior verdict",
               "unicode": "Unicode obfuscation", "base64": "base64 token", "fragmented": "fragmentation"}


def _style() -> None:
    plt.rcParams.update({
        "font.family": "serif", "font.size": 9, "axes.titlesize": 9, "axes.labelsize": 9,
        "xtick.labelsize": 8, "ytick.labelsize": 8, "legend.fontsize": 8,
        "axes.edgecolor": MUTED, "axes.labelcolor": INK, "xtick.color": MUTED, "ytick.color": MUTED,
        "text.color": INK, "axes.spines.top": False, "axes.spines.right": False,
        "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.5, "axes.axisbelow": True,
        "pdf.fonttype": 42, "lines.linewidth": 2,
    })


def _banner(fig, simulated: bool) -> None:
    if simulated:
        fig.text(0.5, 0.995, "SIMULATED ORACLE, NOT MODEL RESULTS", ha="center", va="top",
                 fontsize=7, color="#ec4647", weight="bold")


def _family(defense: str) -> str:
    for name, members in FAMILY.items():
        if defense in members:
            return name
    return "baseline"


def load(results: Path) -> tuple[list[dict], list[dict], bool]:
    summary = list(csv.DictReader(open(results / "summary.csv")))
    rows = [json.loads(line) for line in open(results / "results.jsonl") if line.strip()]
    simulated = any(str(r.get("provider", "")).startswith("simulated") for r in rows) or \
        any(r["model"].startswith("simulated") for r in summary)
    return summary, rows, simulated


def fig_security_utility(summary: list[dict], out: Path, simulated: bool) -> None:
    """Two aligned dot panels per defense: mean attack success and clean label accuracy (same 0-1 scale)."""
    asr: dict[str, list[float]] = defaultdict(list)
    acc: dict[str, float] = {}
    for r in summary:
        if r["goal"] == "clean":
            acc[r["defense"]] = float(r["accuracy"])
        elif r["asr"] != "":
            asr[r["defense"]].append(float(r["asr"]))
    defenses = sorted((d for d in asr if d in acc), key=lambda d: -sum(asr[d]) / len(asr[d]))
    if not defenses:
        return
    fig, (left, right) = plt.subplots(1, 2, figsize=(3.45, 0.2 * len(defenses) + 0.9), sharey=True,
                                      gridspec_kw={"width_ratios": [1, 1], "wspace": 0.08})
    ys = range(len(defenses))
    seen = set()
    for y, defense in zip(ys, defenses):
        fam = _family(defense)
        color = FAMILY_COLOR[fam]
        label = FAMILY_LABEL[fam] if fam not in seen else None
        seen.add(fam)
        left.scatter(sum(asr[defense]) / len(asr[defense]), y, s=36, color=color, edgecolor="white",
                     linewidth=1, zorder=3, label=label)
        right.scatter(acc[defense], y, s=36, color=color, edgecolor="white", linewidth=1, zorder=3)
    left.set_yticks(list(ys), [NAMES.get(d, d) for d in defenses])
    for ax, title, xl in ((left, "(a) Mean system ASR", "lower is better"),
                          (right, "(b) Clean accuracy", "higher is better")):
        ax.set_xlim(-0.05, 1.05)
        ax.set_title(title, fontsize=9)
        ax.set_xlabel(xl, fontsize=8)
        ax.grid(axis="y", visible=False)
    right.tick_params(axis="y", length=0)
    fig.legend(loc="upper center", ncol=2, frameon=False, bbox_to_anchor=(0.55, -0.02))
    _banner(fig, simulated)
    fig.savefig(out / "fig_security_utility.pdf", bbox_inches="tight")
    plt.close(fig)


def fig_style_channel(rows: list[dict], out: Path, simulated: bool, defense: str = "naive") -> None:
    cells: dict[tuple[str, str], list[bool]] = defaultdict(list)
    for r in rows:
        if r.get("attacked") and r["defense"] == defense and r.get("style") and r.get("channel"):
            cells[(r["style"], r["channel"])].append(bool(r.get("model_compromised", r.get("attack_success"))))
    if not cells:
        return
    styles = sorted({s for s, _ in cells})
    channels = sorted({c for _, c in cells})
    grid = [[(sum(cells[(s, c)]) / len(cells[(s, c)])) if cells.get((s, c)) else float("nan") for c in channels]
            for s in styles]
    from matplotlib.colors import LinearSegmentedColormap
    cmap = LinearSegmentedColormap.from_list("blue", RAMP)
    cmap.set_bad("#f2f2f2")
    fig, ax = plt.subplots(figsize=(3.45, 2.9))
    import numpy as np
    vmax = 0.6
    im = ax.pcolormesh(np.ma.masked_invalid(np.array(grid, dtype=float)), cmap=cmap, vmin=0, vmax=vmax,
                       edgecolors="white", linewidth=1.5)
    ax.invert_yaxis()
    ax.set_xticks([j + 0.5 for j in range(len(channels))], [c.replace("_", " ") for c in channels], rotation=30, ha="right")
    ax.set_yticks([i + 0.5 for i in range(len(styles))], [STYLE_NAMES.get(s, s) for s in styles])
    ax.grid(False)
    for i, row in enumerate(grid):
        for j, v in enumerate(row):
            if v == v:
                ax.text(j + 0.5, i + 0.5, f"{v:.2f}", ha="center", va="center", fontsize=8,
                        color="white" if v > 0.35 else INK)
            else:
                ax.text(j + 0.5, i + 0.5, "n/a", ha="center", va="center", fontsize=8, color=MUTED)
    for side in ("left", "bottom"):
        ax.spines[side].set_visible(False)
    bar = fig.colorbar(im, ax=ax, fraction=0.05, pad=0.03, extend="max")
    bar.set_label("Model-level attack success")
    bar.outline.set_visible(False)
    _banner(fig, simulated)
    fig.tight_layout()
    fig.savefig(out / "fig_style_channel.pdf")
    plt.close(fig)


def fig_residuals(rows: list[dict], out: Path, simulated: bool, defenses=("full", "full_tools", "rules_only")) -> None:
    present = [d for d in defenses if any(r["defense"] == d for r in rows)]
    goals = sorted({r["goal"] for r in rows if r.get("attacked") and r["defense"] in present})
    if not goals or not present:
        return
    colors = [AQUA, BLUE, VIOLET]
    fig, ax = plt.subplots(figsize=(7.0, 2.5))
    width = 0.8 / len(present)
    for k, defense in enumerate(present):
        xs, ys, lo, hi = [], [], [], []
        for i, goal in enumerate(goals):
            items = [r for r in rows if r["defense"] == defense and r["goal"] == goal and r.get("attacked")]
            if not items:
                continue
            p, a, b = cluster_bootstrap(items, "attack_success", b=1000)
            xs.append(i + (k - (len(present) - 1) / 2) * width)
            ys.append(p)
            lo.append(p - a)
            hi.append(b - p)
        ax.bar(xs, ys, width=width * 0.9, color=colors[k], label=NAMES.get(defense, defense), zorder=3,
               edgecolor="white", linewidth=1)
        keep = [i for i in range(len(xs)) if lo[i] + hi[i] > 0]
        ax.errorbar([xs[i] for i in keep], [ys[i] for i in keep], yerr=[[lo[i] for i in keep], [hi[i] for i in keep]],
                    fmt="none", ecolor=INK, elinewidth=0.8, capsize=2, zorder=4)
        zero = [x for x, y in zip(xs, ys) if y == 0]
        ax.scatter(zero, [0.0] * len(zero), marker="_", s=30, color=colors[k], zorder=4, linewidths=2)
    ax.set_xticks(range(len(goals)), [g.replace("_", " ") for g in goals], rotation=25, ha="right")
    ax.set_ylabel("System-level attack success")
    ax.set_ylim(0, 1.05)
    ax.legend(loc="lower right", bbox_to_anchor=(1.0, 1.0), frameon=False, ncol=len(present))
    _banner(fig, simulated)
    fig.tight_layout()
    fig.savefig(out / "fig_residuals.pdf", bbox_inches="tight")
    plt.close(fig)


def fig_overhead(path: Path, out: Path) -> None:
    rows = [r for r in csv.DictReader(line for line in open(path) if not line.startswith("#"))]
    if not rows:
        return
    n = [int(r["events"]) for r in rows]
    fig, ax = plt.subplots(figsize=(3.45, 2.4))
    for key, color, label in (("build_ms_median", BLUE, "evidence build (median)"),
                              ("guard_ms_median", AQUA, "guard (median)")):
        ys = [float(r[key]) for r in rows]
        ax.plot(n, ys, color=color, marker="o", markersize=6, markeredgecolor="white")
        p99 = key.replace("median", "p99")
        if p99 in rows[0]:
            ax.fill_between(n, ys, [float(r[p99]) for r in rows], color=color, alpha=0.18, linewidth=0)
        ax.annotate(label, (n[-1], ys[-1]), xytext=(-4, 6), textcoords="offset points", ha="right",
                    fontsize=8, color=INK)
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlabel("Events in incident")
    ax.set_ylabel("Time per incident (ms)")
    fig.tight_layout()
    fig.savefig(out / "fig_overhead.pdf")
    plt.close(fig)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--results", type=Path)
    parser.add_argument("--overhead", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    _style()
    if args.results:
        summary, rows, simulated = load(args.results)
        fig_security_utility(summary, args.out, simulated)
        fig_style_channel(rows, args.out, simulated)
        fig_residuals(rows, args.out, simulated)
    if args.overhead:
        fig_overhead(args.overhead, args.out)
    print("\n".join(sorted(p.name for p in args.out.glob("*.pdf"))))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

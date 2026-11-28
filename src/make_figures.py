"""
make_figures.py
---------------
Draws the milestone figures from the saved result files.

Usage
    python src/make_figures.py      (run baselines.py and risk_tests.py first)
"""

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
FIG = RESULTS / "figures"

BLUE, ORANGE, AQUA = "#257de0", "#f47230", "#00b894"
TEXT, MUTED, GRID = "#191919", "#666666", "#e6e6e6"

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 11, "text.color": TEXT,
    "axes.edgecolor": MUTED, "axes.labelcolor": TEXT, "xtick.color": MUTED,
    "ytick.color": MUTED, "axes.spines.top": False, "axes.spines.right": False,
    "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.8,
    "axes.axisbelow": True, "figure.dpi": 150,
})


def finish(ax, title, subtitle):
    ax.set_title(title, loc="left", fontsize=13, fontweight="bold", pad=24)
    ax.text(0, 1.02, subtitle, transform=ax.transAxes, fontsize=10, color=MUTED)


def label_end(ax, x, y, text, color_marker, dy=0):
    ax.annotate(text, (x, y), xytext=(8, dy), textcoords="offset points",
                va="center", fontsize=10, color=TEXT)


def fig_recall_vs_chunk(r):
    d = r["test1a_dataset_trained"]
    ks = [int(k) for k in d]
    rule = [d[str(k)]["rule_recall"] * 100 for k in ks]
    rf = [d[str(k)]["forest_recall"] * 100 for k in ks]
    fig, ax = plt.subplots(figsize=(8, 4.6))
    ax.plot(ks, rule, color=BLUE, lw=2, marker="o", ms=7, label="Baseline A: threshold rule")
    ax.plot(ks, rf, color=ORANGE, lw=2, marker="s", ms=7, label="Baseline B: per-query Random Forest")
    ax.axvline(63, color=MUTED, lw=1, ls=":")
    ax.text(62, 8, "dataset's attack\n(full 63-char pieces)", ha="right", fontsize=9, color=MUTED)
    label_end(ax, ks[2], rule[2], "Rule catches none\nbelow 24 characters", BLUE, dy=14)
    ax.set_xticks(ks)
    ax.set_xlabel("Characters of stolen data per DNS query")
    ax.set_ylabel("Queries detected (%)")
    ax.set_ylim(-3, 105)
    ax.legend(loc="center right", frameon=False, bbox_to_anchor=(0.98, 0.5))
    finish(ax, "Detection falls as the attacker sends smaller pieces",
           "Baselines trained on the dataset, tested on 2,000 synthetic queries per size")
    fig.tight_layout()
    fig.savefig(FIG / "fig1_recall_vs_piece_size.png")
    plt.close(fig)


def fig_gate_vs_speed(r):
    d = r["test2_slow_and_small"]
    series = [("63", BLUE, "o", "63 chars (dataset's attack)"),
              ("16", ORANGE, "s", "16 chars per query"),
              ("8", AQUA, "^", "8 chars per query")]
    fig, ax = plt.subplots(figsize=(8, 4.6))
    for k, color, marker, name in series:
        xs = [float(i) for i in d[k]]
        ys = [d[k][i]["caught_or_escalated"] * 100 for i in d[k]]
        ax.plot(xs, ys, color=color, lw=2, marker=marker, ms=7, label=name)
        ax.annotate(name.split(" (")[0], (xs[-1], ys[-1]), xytext=(8, 0),
                    textcoords="offset points", va="center", fontsize=10)
    ax.set_xscale("log")
    ax.set_xticks([0.5, 2, 5, 15, 30, 60, 120, 300])
    ax.set_xticklabels(["0.5 s", "2 s", "5 s", "15 s", "30 s", "1 min", "2 min", "5 min"])
    ax.minorticks_off()
    ax.set_xlim(0.4, 700)
    ax.set_xlabel("Time between attacker queries (slower →)")
    ax.set_ylabel("Attack windows caught or escalated (%)")
    ax.set_ylim(-3, 105)
    ax.legend(loc="center left", frameon=False, bbox_to_anchor=(0.5, 0.55))
    finish(ax, "The hybrid method misses attacks that are slow and small",
           "Share of 100-query windows containing attack traffic that the hybrid method flags")
    fig.tight_layout()
    fig.savefig(FIG / "fig2_hybrid_vs_attack_speed.png")
    plt.close(fig)


def fig_importance(b):
    imp = b["baseline_B_random_forest"]["feature_importance"]
    names = {"upper_ratio": "Share of capital letters", "entropy": "Entropy (randomness)",
             "qname_len": "Query name length", "longest_label_len": "Longest label length",
             "digit_ratio": "Share of digits", "special_ratio": "Share of symbols"}
    items = sorted(imp.items(), key=lambda kv: kv[1])
    fig, ax = plt.subplots(figsize=(8, 3.8))
    ax.barh([names[k] for k, _ in items], [v * 100 for _, v in items], color=BLUE, height=0.55)
    for i, (_, v) in enumerate(items):
        ax.text(v * 100 + 0.6, i, f"{v * 100:.1f}%", va="center", fontsize=10)
    ax.set_xlabel("Importance in the Random Forest (%)")
    ax.grid(axis="y", visible=False)
    ax.set_xlim(0, max(imp.values()) * 100 * 1.18)
    finish(ax, "What Baseline B relies on",
           "Feature importance of the per-query Random Forest")
    fig.tight_layout()
    fig.savefig(FIG / "fig3_feature_importance.png")
    plt.close(fig)


def main():
    FIG.mkdir(parents=True, exist_ok=True)
    risk = json.loads((RESULTS / "risk_test_results.json").read_text())
    base = json.loads((RESULTS / "baseline_results.json").read_text())
    fig_recall_vs_chunk(risk)
    fig_gate_vs_speed(risk)
    fig_importance(base)
    print("figures written to", FIG)


if __name__ == "__main__":
    main()

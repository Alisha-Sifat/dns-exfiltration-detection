"""
final_figures.py
----------------
Draws the final-report figures from results/final_trials.csv and final_summary.json.

Usage
    python src/final_figures.py      (run experiments.py first)
"""

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
FIG = RESULTS / "figures"

BLUE, ORANGE, AQUA, PURPLE = "#257de0", "#f47230", "#00b894", "#9b5de5"
TEXT, MUTED, GRID = "#191919", "#666666", "#e6e6e6"
DET = {"rule": ("Rule (existing)", BLUE, "o"),
       "hybrid": ("Hybrid method (existing)", ORANGE, "s"),
       "per_query_plus": ("Retrained per-query", PURPLE, "^"),
       "proposed": ("Proposed (behavioral)", AQUA, "D")}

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


def fig_detection_vs_speed(t):
    """8-character pieces: detection rate as the attacker slows down."""
    sub = t[t.chunk == 8]
    xs = sorted(sub.interval.unique())
    fig, ax = plt.subplots(figsize=(8, 4.8))
    for det, (name, color, marker) in DET.items():
        ys = [sub[sub.interval == x][f"{det}_detected"].mean() * 100 for x in xs]
        # Retrained per-query sits on top of Proposed at 100%: dash it so both show.
        style = dict(lw=2, marker=marker, ms=7)
        if det == "per_query_plus":
            style = dict(lw=2.5, ls=(0, (6, 4)), marker=marker, ms=7)
        elif det == "proposed":
            style = dict(lw=2, marker=marker, ms=8)
        ax.plot(xs, ys, color=color, label=name, **style)
    ax.set_xscale("log")
    ax.set_xticks(xs)
    ax.set_xticklabels(["0.5 s", "2 s", "5 s", "15 s", "30 s", "1 min", "2 min", "5 min"])
    ax.minorticks_off()
    ax.set_xlabel("Time between attacker lookups (slower →)")
    ax.set_ylabel("Attacks detected (%)")
    ax.set_ylim(-4, 108)
    ax.legend(loc="center right", frameon=False, fontsize=9.5)
    finish(ax, "Only the proposed and retrained detectors catch slow, small attacks",
           "8 characters of data per lookup; 90-minute attacks in benign traffic")
    # note the overlap
    ax.annotate("Proposed and retrained\nboth catch 100%", (xs[3], 100), xytext=(0, -34),
                textcoords="offset points", fontsize=9, color=MUTED, ha="center")
    fig.tight_layout()
    fig.savefig(FIG / "final_fig1_detection_vs_speed.png")
    plt.close(fig)


def fig_false_alarms(summary):
    """The trade-off: false alarms per hour on three kinds of attack-free traffic."""
    fa = summary["false_alarms_per_hour"]
    simple = next(v for k, v in fa.items() if "benign_2" in k)
    synth = next(v for k, v in fa.items() if "realistic" in k)
    real = next((v for k, v in fa.items() if "user" in k), None)
    dets = ["rule", "hybrid", "per_query_plus", "proposed"]
    labels = [DET[d][0].replace(" (existing)", "").replace(" (behavioral)", "") for d in dets]
    groups = [("Dataset benign", simple, BLUE), ("Synthetic realistic (CDN, ads)", synth, ORANGE)]
    if real:
        groups.append(("Your real browsing traffic", real, AQUA))
    x = np.arange(len(dets))
    n = len(groups)
    w = 0.8 / n
    fig, ax = plt.subplots(figsize=(8.4, 4.8))
    for i, (name, vals, color) in enumerate(groups):
        bars = ax.bar(x + (i - (n - 1) / 2) * w, [vals[d] for d in dets], w, color=color, label=name)
        for bar in bars:
            h = bar.get_height()
            ax.text(bar.get_x() + bar.get_width() / 2, h + 0.2, f"{h:g}", ha="center", fontsize=9)
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=10)
    ax.set_ylabel("False alarms per hour")
    ax.set_ylim(0, 14.5)
    ax.grid(axis="x", visible=False)
    ax.legend(loc="upper left", frameon=False, fontsize=9.5)
    finish(ax, "Retrained per-query floods the admin; proposed stays silent",
           "Alerts raised on attack-free traffic, per hour (lower is better)")
    fig.tight_layout()
    fig.savefig(FIG / "final_fig2_false_alarms.png")
    plt.close(fig)


def fig_time_to_detect(t):
    """Honest behavioral result: slower attacks take longer to catch.

    Detection time depends only on attack SPEED (time to reach the 5th subdomain),
    not on piece size, so all piece sizes give the same curve - we draw one line.
    """
    sub = t[t.proposed_detected]
    g = sub.groupby("interval")["proposed_minutes_to_detect"].median()
    fig, ax = plt.subplots(figsize=(8, 4.8))
    ax.plot(g.index, g.values, color=AQUA, lw=2.5, marker="D", ms=8)
    for x, y in zip(g.index, g.values):
        ax.annotate(f"{y:g} min", (x, y), xytext=(0, 10), textcoords="offset points",
                    ha="center", fontsize=9, color=TEXT)
    ax.set_xscale("log")
    ax.set_xticks([0.5, 2, 5, 15, 30, 60, 120, 300])
    ax.set_xticklabels(["0.5 s", "2 s", "5 s", "15 s", "30 s", "1 min", "2 min", "5 min"])
    ax.minorticks_off()
    ax.set_xlabel("Time between attacker lookups (slower →)")
    ax.set_ylabel("Time to first alert (minutes)")
    ax.set_ylim(-1, 24)
    finish(ax, "The proposed detector alerts soon after a sustained pattern appears",
           "Median time from the attack's start to the first alert (all piece sizes)")
    fig.tight_layout()
    fig.savefig(FIG / "final_fig3_time_to_detect.png")
    plt.close(fig)


def fig_importance(summary):
    imp = summary["behavior_feature_importance"]
    names = {
        "unique_subs_600s": "Different subdomains (10 min)",
        "mean_query_score_600s": "Avg. per-lookup suspicion (10 min)",
        "max_query_score_600s": "Max per-lookup suspicion (10 min)",
        "unique_subs_3600s": "Different subdomains (1 h)",
        "sub_chars_600s": "Hidden characters (10 min)",
        "queries_3600s": "Lookups to domain (1 h)",
        "sub_chars_3600s": "Hidden characters (1 h)",
        "sub_chars_60s": "Hidden characters (1 min)",
        "queries_600s": "Lookups to domain (10 min)",
        "client_share_600s": "Share of client's lookups (10 min)",
    }
    items = [(names.get(k, k), v) for k, v in imp.items() if v >= 0.03][::-1]
    fig, ax = plt.subplots(figsize=(8, 4.2))
    ax.barh([n for n, _ in items], [v * 100 for _, v in items], color=BLUE, height=0.6)
    for i, (_, v) in enumerate(items):
        ax.text(v * 100 + 0.3, i, f"{v * 100:.0f}%", va="center", fontsize=10)
    ax.set_xlabel("Importance in the behavioral model (%)")
    ax.grid(axis="y", visible=False)
    ax.set_xlim(0, max(v for _, v in items) * 100 * 1.18)
    finish(ax, "What the behavioral model relies on",
           "Different subdomains to one domain is the strongest single signal")
    fig.tight_layout()
    fig.savefig(FIG / "final_fig4_feature_importance.png")
    plt.close(fig)


def main():
    FIG.mkdir(parents=True, exist_ok=True)
    t = pd.read_csv(RESULTS / "final_trials.csv")
    summary = json.loads((RESULTS / "final_summary.json").read_text())
    fig_detection_vs_speed(t)
    fig_false_alarms(summary)
    fig_time_to_detect(t)
    fig_importance(summary)
    print("final figures written to", FIG)


if __name__ == "__main__":
    main()

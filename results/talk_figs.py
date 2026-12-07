#!/usr/bin/env python3
"""Slide-sized figures for the M3 final presentation.

    python results/talk_figs.py results/chameleon-m3/run/results/reputation-m3.jsonl \
        results/reputation/reputation-m3.jsonl results/reputation/reputation-m3-only-C4.jsonl \
        --out results/m3-120k/talk

The first file is the full-scale (120,000-tenant) grid; the rest are the
6,000-tenant grid (a later file replaces runs with the same policy, attacker
and seed). Each figure carries one message and is drawn at the size it is shown
on a 1920x1080 slide, so its text stays at least 24 px tall there. The paper's
figures come from analyze_m3.py; this script reuses its loader and statistics.
"""
import argparse
import csv
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import analyze_m3 as m3  # noqa: E402
import matplotlib.pyplot as plt  # noqa: E402

INK, INK2, GRID = "#1e2a4a", "#4a5568", "#d9e2ec"
SEG = "#eda100"        # Segmented's slot in the paper figures
FULL, SMALL = "#1c5cab", "#8a94a6"
# Ordinal blue ramp (dataviz reference palette, steps 250..650) for warm-up
# length, gray for the low-and-slow arm.
ARM_RAMP = ["#86b6ef", "#5598e7", "#2a78d6", "#1c5cab", "#104281"]
LOWSLOW = "#a3a9b5"
HOURS = [("C5-1h", 1), ("C5-6h", 6), ("C5-1d", 24), ("C5-7d", 168)]
DPI = 200


def setup():
    plt.rcParams.update({
        "font.family": ["Arial", "DejaVu Sans"], "font.size": 18,
        "axes.edgecolor": INK2, "axes.labelcolor": INK, "xtick.color": INK2, "ytick.color": INK2,
        "xtick.labelsize": 18, "ytick.labelsize": 18, "axes.labelsize": 19, "legend.fontsize": 18,
    })


def canvas(w_px, h_px):
    """A figure that is w_px x h_px when shown on the slide (rendered at 2x)."""
    fig, ax = plt.subplots(figsize=(w_px / 100, h_px / 100))
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    ax.yaxis.grid(True, color=GRID, lw=1)
    ax.set_axisbelow(True)
    return fig, ax


def save(fig, out, name):
    os.makedirs(out, exist_ok=True)
    fig.savefig(os.path.join(out, name + ".png"), dpi=DPI, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    print("wrote", os.path.join(out, name + ".png"))


def hour_axis(ax):
    ax.set_xscale("log")
    ax.set_xticks([h for _, h in HOURS])
    ax.set_xticklabels(["1 h", "6 h", "1 day", "7 days"])
    ax.minorticks_off()
    ax.set_xlim(0.7, 240)
    ax.set_xlabel("Warm-up length before each burst")


def fig_warmup(g, out):
    """RQ2: on Segmented, the 7-day warm-up out-earns naive churn at full scale."""
    fig, ax = canvas(1000, 600)
    hour_axis(ax)
    c2, c2ci, _ = m3.agg(g, "segmented", "C2", "hitsPer1k")
    ax.axhspan(c2 - c2ci, c2 + c2ci, color=INK2, alpha=0.10, lw=0)
    ax.axhline(c2, color=INK2, lw=2, ls="--")
    ax.text(0.75, c2 + c2ci + 2, f"C2 naive multi-account: {c2:.1f}", color=INK2, fontsize=18, va="bottom")
    xs, ms, lo, hi = [], [], [], []
    for k, h in HOURS:
        m, ci, _ = m3.agg(g, "segmented", k, "hitsPer1k")
        xs.append(h)
        ms.append(m)
        lo.append(m - ci)
        hi.append(m + ci)
    ax.fill_between(xs, lo, hi, color=SEG, alpha=0.22, lw=0)
    ax.plot(xs, ms, color=SEG, lw=4, marker="o", ms=11, markeredgecolor="white", markeredgewidth=2)
    for x, m in zip(xs, ms):
        ax.text(x, m + 4, f"{m:.1f}", ha="center", va="bottom", color=INK, fontsize=19, fontweight="bold")
    ax.set_ylim(0, 85)
    ax.set_ylabel("Hits per 1,000 IP-hours")
    save(fig, out, "talk_warmup")


def fig_scale(full, small, out):
    """Interpretation: the 6,000-tenant grid hid the payoff (warm-up cost does not shrink with the burst)."""
    fig, ax = canvas(1000, 600)
    hour_axis(ax)
    ax.axhline(1, color=INK2, lw=2, ls="--")
    ax.text(0.75, 1.04, "break-even with naive churn (C2)", color=INK2, fontsize=18, va="bottom")
    for g, color, label in ((full, FULL, "120,000 tenants, 60-IP bursts"), (small, SMALL, "6,000 tenants, 3-IP bursts")):
        c2 = m3.agg(g, "segmented", "C2", "hitsPer1k")[0]
        xs = [h for _, h in HOURS]
        ys = [m3.agg(g, "segmented", k, "hitsPer1k")[0] / c2 for k, _ in HOURS]
        ax.plot(xs, ys, color=color, lw=4, marker="o", ms=11, markeredgecolor="white", markeredgewidth=2, label=label)
        ax.text(xs[-1] * 1.12, ys[-1], f"{ys[-1]:.2f}×", color=INK, fontsize=19, fontweight="bold", va="center")
    ax.set_ylim(0, 1.7)
    ax.set_ylabel("Efficiency relative to C2 (×)")
    ax.legend(frameon=False, loc="upper left", bbox_to_anchor=(0, 1.02))
    save(fig, out, "talk_scale")


def fig_accounts(g, out):
    """Interpretation: naive churn overtakes the 7-day attack once it has enough accounts."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "chameleon-m1", "accounts.csv")
    with open(path, encoding="utf-8") as f:
        pts = {int(r["accounts"]): float(r["segmented_hits_per_1k_ip_hours"]) for r in csv.DictReader(f)
               if r["workload"] == "synthetic"}
    fig, ax = canvas(800, 483)
    m, ci, _ = m3.agg(g, "segmented", "C5-7d", "hitsPer1k")
    ax.axvspan(120, 150, color=GRID, alpha=0.9, lw=0)
    ax.axhspan(m - ci, m + ci, color=FULL, alpha=0.16, lw=0)
    ax.axhline(m, color=FULL, lw=4)
    ax.plot(list(pts), list(pts.values()), color=SMALL, lw=4, marker="o", ms=6)
    ax.text(0.95, m + 6, f"7-day warm-up,\n100 accounts: {m:.1f}", color=FULL, fontsize=18, fontweight="bold", va="bottom")
    ax.text(0.95, 136, "naive churn,\nby number of accounts", color=INK2, fontsize=18, va="center")
    ax.text(112, 188, "crossing: 120–150", color=INK, fontsize=18, ha="right", va="top")
    for n, dx, dy, ha in ((100, 0.84, 1, "right"), (1000, 1.0, 6, "center"), (10000, 1.0, 7, "center")):
        ax.text(n * dx, pts[n] + dy, f"{pts[n]:.0f}", color=INK, fontsize=19, fontweight="bold", ha=ha,
                va="top" if dy < 0 else "bottom")
    ax.set_xscale("log")
    ax.set_xticks([1, 10, 100, 1000, 10000])
    ax.set_xticklabels(["1", "10", "100", "1,000", "10,000"])
    ax.minorticks_off()
    ax.set_xlim(0.8, 14000)
    ax.set_ylim(0, 190)
    ax.set_xlabel("Naive attacker's accounts")
    ax.set_ylabel("Hits per 1,000 IP-hours")
    save(fig, out, "talk_accounts")


def fig_adaptive(g, out):
    """RQ2: what the adaptive (bandit) attacker settles on under each policy."""
    pols = [("fifo", "LRU"), ("random", "Random"), ("tagged", "Tagged"), ("segmented", "Segmented"),
            ("segrec-0.5-alloc", "SR in-flight"), ("segrec-0.8-rel", "SR release")]
    names = ["No warm-up", "1 h", "6 h", "1 day", "7 days", "1 day, low-and-slow"]
    colors = ARM_RAMP + [LOWSLOW]
    fig, ax = canvas(1560, 560)
    ax.yaxis.grid(False)
    ax.xaxis.grid(True, color=GRID, lw=1)
    rows = []
    for p, label in pols:
        rs = [r for r in g.get((p, "C4"), []) if r.get("arms")]
        sh = [sum((r["arms"][j].get("lastQuarterShare") or 0) for r in rs) / len(rs) for j in range(6)]
        rows.append((label, sh))
    for i, (label, sh) in enumerate(rows):
        left = 0
        for j, s in enumerate(sh):
            ax.barh(i, s * 100, left=left, color=colors[j], edgecolor="white", linewidth=2, height=0.66,
                    label=names[j] if i == 0 else None)
            if s >= 0.12:
                ax.text(left + s * 50, i, f"{s * 100:.0f}%", ha="center", va="center", fontsize=17,
                        color="white" if j >= 2 else INK, fontweight="bold")
            left += s * 100
    ax.set_yticks(range(len(rows)))
    ax.set_yticklabels([r[0] for r in rows], color=INK)
    ax.invert_yaxis()
    ax.set_xlim(0, 100)
    ax.set_xlabel("Share of the adaptive attacker's choices in the last quarter of the attack (%)")
    ax.legend(ncol=6, frameon=False, loc="lower left", bbox_to_anchor=(0, 1.0), handlelength=1.2,
              columnspacing=1.2, fontsize=17)
    save(fig, out, "talk_adaptive")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("full")
    ap.add_argument("small", nargs="+")
    ap.add_argument("--out", default=os.path.join("results", "m3-120k", "talk"))
    a = ap.parse_args()
    setup()
    full = m3.cells(m3.read([a.full]))
    small = m3.cells(m3.read(a.small))
    fig_warmup(full, a.out)
    fig_scale(full, small, a.out)
    fig_adaptive(full, a.out)
    fig_accounts(full, a.out)


if __name__ == "__main__":
    main()

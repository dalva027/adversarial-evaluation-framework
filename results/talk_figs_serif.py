#!/usr/bin/env python3
"""The two charts on the talk's slides 7 and 9, in the plain serif style the deck uses.

    python results/talk_figs_serif.py results/chameleon-m3/run/results/reputation-m3.jsonl

Same data as talk_figs.py (which draws the earlier versions); only the look differs.
"""
import argparse
import csv
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import analyze_m3 as m3  # noqa: E402
import matplotlib.pyplot as plt  # noqa: E402

INK, RUST, BLUE, GREY, GRID = "#1B1B1B", "#C7522A", "#2E6FB0", "#555555", "#D9D9D9"
PX = 72 / 100  # points per slide pixel at 100 dpi


def canvas(w, h):
    plt.rcParams.update({"font.family": "serif", "font.serif": ["DejaVu Serif"]})
    fig, ax = plt.subplots(figsize=(w / 100, h / 100))
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_linewidth(1.4)
    ax.grid(True, color=GRID, lw=1.2)
    ax.set_axisbelow(True)
    ax.tick_params(labelsize=26 * PX, width=1.4, length=6)
    return fig, ax


def save(fig, out, name):
    fig.tight_layout(pad=0.4)
    fig.savefig(os.path.join(out, name + ".png"), dpi=200, facecolor="white")
    plt.close(fig)
    print("wrote", os.path.join(out, name + ".png"))


def warmup(g, out):
    hours = [("C5-1h", 1), ("C5-6h", 6), ("C5-1d", 24), ("C5-7d", 168)]
    fig, ax = canvas(900, 640)
    c2, ci2, _ = m3.agg(g, "segmented", "C2", "hitsPer1k")
    ax.axhspan(c2 - ci2, c2 + ci2, color=GREY, alpha=0.12, lw=0)
    ax.axhline(c2, color=GREY, lw=2, ls="--")
    ax.text(0.78, c2 + ci2 + 1.5, f"C2 naive multi-account: {c2:.1f}", color=GREY, fontsize=25 * PX, va="bottom")
    pts = [(h,) + m3.agg(g, "segmented", k, "hitsPer1k")[:2] for k, h in hours]
    ax.fill_between([p[0] for p in pts], [p[1] - p[2] for p in pts], [p[1] + p[2] for p in pts], color=RUST, alpha=0.15, lw=0)
    ax.plot([p[0] for p in pts], [p[1] for p in pts], color=RUST, lw=2.6, marker="o", ms=8)
    for h, m, _ in pts:
        ax.text(h, m + 4, f"{m:.1f}", ha="center", va="bottom", color=INK, fontsize=26 * PX)
    ax.set_xscale("log")
    ax.set_xticks([h for _, h in hours])
    ax.set_xticklabels(["1 h", "6 h", "1 day", "7 days"])
    ax.minorticks_off()
    ax.set_xlim(0.7, 260)
    ax.set_ylim(0, 85)
    ax.set_xlabel("Warm-up length before each burst", fontsize=25 * PX)
    ax.set_ylabel("Hits per 1,000 IP-hours", fontsize=27 * PX)
    save(fig, out, "talk_warmup_serif")


def accounts(g, out):
    with open(os.path.join(HERE, "chameleon-m1", "accounts.csv"), encoding="utf-8") as f:
        pts = {int(r["accounts"]): float(r["segmented_hits_per_1k_ip_hours"]) for r in csv.DictReader(f)
               if r["workload"] == "synthetic"}
    fig, ax = canvas(820, 520)
    m, ci, _ = m3.agg(g, "segmented", "C5-7d", "hitsPer1k")
    ax.axvspan(120, 150, color=GRID, alpha=0.9, lw=0)
    ax.axhspan(m - ci, m + ci, color=BLUE, alpha=0.15, lw=0)
    ax.axhline(m, color=BLUE, lw=2.6)
    ax.plot(list(pts), list(pts.values()), color=GREY, lw=2.6, marker="o", ms=5)
    ax.text(0.95, m + 5, f"7-day warm-up,\n100 accounts: {m:.1f}", color=BLUE, fontsize=25 * PX, va="bottom")
    ax.text(0.95, 140, "naive churn,\nby number of accounts", color=GREY, fontsize=25 * PX, va="center")
    ax.text(112, 201, "crossing: 120–150", color=INK, fontsize=25 * PX, ha="right", va="top")
    for n, dx, dy, ha in ((100, 0.84, 1, "right"), (1000, 1.0, 6, "center"), (10000, 1.0, 7, "center")):
        ax.text(n * dx, pts[n] + dy, f"{pts[n]:.0f}", color=INK, fontsize=26 * PX, ha=ha, va="bottom")
    ax.set_xscale("log")
    ax.set_xticks([1, 10, 100, 1000, 10000])
    ax.set_xticklabels(["1", "10", "100", "1,000", "10,000"])
    ax.minorticks_off()
    ax.set_xlim(0.8, 15000)
    ax.set_yticks([0, 50, 100, 150, 200])
    ax.set_ylim(0, 205)
    ax.set_xlabel("Naive attacker's accounts", fontsize=25 * PX)
    ax.set_ylabel("Hits per 1,000 IP-hours", fontsize=27 * PX)
    save(fig, out, "talk_accounts_serif")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("full")
    ap.add_argument("--out", default=os.path.join(HERE, "m3-120k", "talk"))
    a = ap.parse_args()
    g = m3.cells(m3.read([a.full]))
    warmup(g, a.out)
    accounts(g, a.out)


if __name__ == "__main__":
    main()

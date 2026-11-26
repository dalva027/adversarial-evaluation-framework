"""Analyse and plot the reputation-adversary experiment.

Reads the JSONL written by cmd/reputation-experiment (one JSON-marshalled
Simulator per line) and produces:

  - a printed summary table (naive vs. reputation, per policy), and
  - a multi-page PDF report (default results/reputation_report.pdf) with:
      Fig 1  per-policy bars: latent-config yield, hits per IP-hour, poison rate
             (naive baseline vs. the best reputation configuration)
      Fig 2  latent-config yield vs. warm-up duration, per policy
             (only when the sweep has more than one warm-up duration)
      Fig 3  Segmented timer CDF, naive vs. reputation
             (only when timer CDFs were recorded; needs -segmented pool runs)

Usage (from the repo root):

    python results/plot_reputation.py results/reputation/reputation-full.jsonl
    python results/plot_reputation.py                 # default quick-grid path
    python results/plot_reputation.py IN.jsonl -o OUT.pdf

The script reads only OverallStats, so it does not depend on the simulator's
internal layout. The harness annotates each line with attacker/policy/params,
and both agents expose comparable metrics (the naive agent's IP-hours are the
analytic estimate the harness stored as estimatedIPHours).
"""
import argparse
import json
import os
import sys

import numpy as np
from matplotlib import pyplot as plt
from matplotlib.backends.backend_pdf import PdfPages

POLICY_ORDER = ["random", "fifo", "tagged", "segmented"]
POLICY_LABEL = {"random": "Random", "fifo": "LRU", "tagged": "Tagged", "segmented": "Segmented"}
NAIVE_COLOR = "#7f7f7f"
REP_COLOR = "#d62728"


def read_records(path):
    """Yield one normalised record per simulation line."""
    recs = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            recs.append(normalise(json.loads(line)))
    return recs


def _num(d, key):
    v = d.get(key)
    return v if isinstance(v, (int, float)) else None


def _ratio(n, d):
    if n is None or not d:
        return None
    return n / d


def normalise(sim):
    o = sim.get("OverallStats") or {}
    rec = {
        "attacker": o.get("attacker"),
        "policy": o.get("policy"),
        "accounts": o.get("numAccounts"),
        "warmupDays": o.get("warmupDays"),
        "warmupIPs": o.get("warmupIPs"),
    }
    if rec["attacker"] == "reputation":
        r = o.get("reputationAdversary") or {}
        rec["allocations"] = _num(r, "exploitAllocations")
        rec["latentConfYield"] = _num(r, "latentConfYield")
        rec["uniqueYield"] = _num(r, "uniqueYield")
        rec["poisonRate"] = _num(r, "poisonRate")
        rec["ipHours"] = _num(r, "totalIPHours")
        rec["lcPerIPHour"] = _num(r, "latentConfsPerIPHour")
        rec["newLatentConfs"] = _num(r, "newLatentConfs")
        rec["segCDF"] = o.get("reputationAdversarySegmentCDF")
    else:  # naive
        a = o.get("adversary") or {}
        created = _num(a, "totalCreated")
        nlc = _num(a, "newLatentConfs")
        nu = _num(a, "newUniques")
        rec["allocations"] = created
        rec["latentConfYield"] = _ratio(nlc, created)
        rec["uniqueYield"] = _ratio(nu, created)
        rec["poisonRate"] = _ratio(_num(a, "adversaryBenignExploitedAllocs"),
                                   _num(a, "adversaryBenignAllocs"))
        iph = _num(o, "estimatedIPHours")
        rec["ipHours"] = iph
        rec["lcPerIPHour"] = _ratio(nlc, iph)
        rec["newLatentConfs"] = nlc
        rec["segCDF"] = o.get("adversarySegmentCDF")
    return rec


def best_reputation(recs, policy, metric="latentConfYield"):
    """The reputation record with the highest `metric` for this policy."""
    cands = [r for r in recs if r["attacker"] == "reputation" and r["policy"] == policy
             and r.get(metric) is not None]
    return max(cands, key=lambda r: r[metric]) if cands else None


def naive_for(recs, policy):
    """The naive record for this policy (highest-accounts one if several)."""
    cands = [r for r in recs if r["attacker"] == "naive" and r["policy"] == policy]
    return max(cands, key=lambda r: r.get("accounts") or 0) if cands else None


def fmt(v, pct=False):
    if v is None:
        return "-"
    return f"{100 * v:.3f}%" if pct else f"{v:.4g}"


def print_table(recs):
    policies = [p for p in POLICY_ORDER if any(r["policy"] == p for r in recs)]
    print("\nSummary (naive baseline vs. best reputation configuration)\n")
    hdr = f"{'policy':<10}{'attacker':<12}{'LC yield':>12}{'LC/IP-hour':>14}{'poison':>12}{'config':>22}"
    print(hdr)
    print("-" * len(hdr))
    for p in policies:
        n = naive_for(recs, p)
        if n:
            ncfg = f"acct={n.get('accounts')}"
            print(f"{POLICY_LABEL.get(p, p):<10}{'naive':<12}"
                  f"{fmt(n['latentConfYield'], True):>12}{fmt(n['lcPerIPHour']):>14}"
                  f"{fmt(n['poisonRate'], True):>12}{ncfg:>22}")
        b = best_reputation(recs, p)
        if b:
            cfg = f"acct={b.get('accounts')} warm={b.get('warmupDays')}d x{b.get('warmupIPs')}"
            print(f"{POLICY_LABEL.get(p, p):<10}{'reputation':<12}"
                  f"{fmt(b['latentConfYield'], True):>12}{fmt(b['lcPerIPHour']):>14}"
                  f"{fmt(b['poisonRate'], True):>12}{cfg:>22}")
    print()


def bar_panel(ax, recs, metric, title, pct):
    policies = [p for p in POLICY_ORDER if any(r["policy"] == p for r in recs)]
    x = np.arange(len(policies))
    naive_vals = [(naive_for(recs, p) or {}).get(metric) for p in policies]
    rep_vals = [(best_reputation(recs, p) or {}).get(metric) for p in policies]
    scale = 100 if pct else 1
    nv = [v * scale if v is not None else 0 for v in naive_vals]
    rv = [v * scale if v is not None else 0 for v in rep_vals]
    ax.bar(x - 0.2, nv, 0.4, label="naive", color=NAIVE_COLOR)
    ax.bar(x + 0.2, rv, 0.4, label="reputation (best)", color=REP_COLOR)
    ax.set_xticks(x)
    ax.set_xticklabels([POLICY_LABEL.get(p, p) for p in policies], rotation=20)
    ax.set_title(title)
    ax.grid(axis="y", color="0.9")


def fig_bars(recs):
    fig, axes = plt.subplots(1, 3, figsize=(10, 3.4))
    bar_panel(axes[0], recs, "latentConfYield", "Latent-config yield (%)", True)
    bar_panel(axes[1], recs, "lcPerIPHour", "Latent-config hits per IP-hour", False)
    bar_panel(axes[2], recs, "poisonRate", "Poison rate (%)", True)
    axes[0].legend(loc="upper left", fontsize=8)
    fig.suptitle("Reputation adversary vs. naive baseline, by policy", fontweight="bold")
    fig.tight_layout()
    return fig


def fig_warmup(recs):
    warmups = sorted({r["warmupDays"] for r in recs
                      if r["attacker"] == "reputation" and r["warmupDays"] is not None})
    if len(warmups) < 2:
        return None
    fig, ax = plt.subplots(figsize=(5, 3.6))
    for p in [p for p in POLICY_ORDER if any(r["policy"] == p for r in recs)]:
        ys = []
        for w in warmups:
            cands = [r for r in recs if r["attacker"] == "reputation" and r["policy"] == p
                     and r["warmupDays"] == w and r.get("latentConfYield") is not None]
            ys.append(max((r["latentConfYield"] for r in cands), default=np.nan) * 100
                      if cands else np.nan)
        ax.plot(warmups, ys, marker="o", label=POLICY_LABEL.get(p, p))
        n = naive_for(recs, p)
        if n and n.get("latentConfYield") is not None:
            ax.axhline(n["latentConfYield"] * 100, ls=":", lw=0.8, color="0.6")
    ax.set_xlabel("Warm-up duration (days)")
    ax.set_ylabel("Best latent-config yield (%)")
    ax.set_title("Does a longer warm-up help?\n(dotted = naive baseline per policy)")
    ax.legend(fontsize=8)
    ax.grid(color="0.9")
    fig.tight_layout()
    return fig


def fig_segment_cdf(recs):
    n = naive_for(recs, "segmented")
    b = best_reputation(recs, "segmented")
    series = []
    if n and n.get("segCDF"):
        series.append(("naive", n["segCDF"], NAIVE_COLOR))
    if b and b.get("segCDF"):
        series.append(("reputation", b["segCDF"], REP_COLOR))
    if not series:
        return None
    fig, ax = plt.subplots(figsize=(5, 3.6))
    for label, cdf, color in series:
        xs = np.sort(np.array(cdf, dtype=float)) / 3600.0  # seconds -> hours
        ys = np.linspace(0, 1, len(xs))
        ax.plot(xs, ys, label=label, color=color)
    ax.set_xlabel("Segmented timer of exploited IP (hours)")
    ax.set_ylabel("CDF")
    ax.set_title("Segmented: are exploited IPs long-lived?\n(further right = longer-lived, more config)")
    ax.legend(fontsize=8)
    ax.grid(color="0.9")
    fig.tight_layout()
    return fig


def main():
    ap = argparse.ArgumentParser(description="Plot the reputation-adversary experiment.")
    ap.add_argument("input", nargs="?", default="results/reputation/reputation-quick.jsonl",
                    help="input .jsonl from cmd/reputation-experiment")
    ap.add_argument("-o", "--out", default="results/reputation_report.pdf",
                    help="output PDF path")
    args = ap.parse_args()

    if not os.path.exists(args.input):
        sys.exit(f"input not found: {args.input}\n"
                 f"Run the harness first: go run ./cmd/reputation-experiment -dryrun=false")

    recs = read_records(args.input)
    if not recs:
        sys.exit(f"no records in {args.input}")
    print(f"read {len(recs)} simulations from {args.input}")
    print_table(recs)

    figs = [fig_bars(recs), fig_warmup(recs), fig_segment_cdf(recs)]
    figs = [f for f in figs if f is not None]
    with PdfPages(args.out) as pdf:
        for f in figs:
            pdf.savefig(f)
            plt.close(f)
    print(f"wrote {args.out} ({len(figs)} figure page(s))")


if __name__ == "__main__":
    main()

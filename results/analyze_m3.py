#!/usr/bin/env python3
"""Analyse the M3 adversarial-evaluation grids (cmd/reputation-experiment).

    python results/analyze_m3.py --pilot results/reputation/reputation-pilot.jsonl
    python results/analyze_m3.py results/reputation/reputation-m3.jsonl [more.jsonl ...]

Several JSONL files may be given; a run in a later file replaces the run with
the same policy, attacker and seed in an earlier one (used to re-run one class,
e.g. -only C4, without repeating the whole grid).

The pilot mode prints the Segmented-Recent variant sweep (alpha x decay mode).
The main mode aggregates every policy x attacker cell over its seeds (mean and
95% confidence interval, Student t), writes results/m3/summary.csv and
results/m3/tables.md, and draws the figures into results/m3/figs/ as PNG and
PDF. It reads only OverallStats.
"""
import argparse
import collections
import csv
import json
import math
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

# Reference categorical palette (dataviz skill, light mode). Slots are assigned
# to policies in a fixed order: the paper's four, then Segmented-Recent variants.
SLOTS = ["#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4", "#008300", "#6250d6", "#e34948"]
BASE_POLICIES = [("fifo", "LRU"), ("random", "Random"), ("tagged", "Tagged"), ("segmented", "Segmented")]
POLICIES = list(BASE_POLICIES)  # extended with the Segmented-Recent variants found in the data
COLOR = {}
ARM_COLORS = SLOTS[:6]
INK, INK2, GRID = "#0b0b0b", "#52514e", "#e4e3df"

CLASS_ORDER = ["C1", "C2", "C3", "C5-1h", "C5-6h", "C5-1d", "C5-7d", "C6-1x1", "C6-1x3", "C4"]
CLASS_LABEL = {
    "none": "benign only", "C1": "C1 naive", "C2": "C2 multi-account", "C3": "C3 reputation (1 acct)",
    "C5-1h": "C5 coord. 1 h", "C5-6h": "C5 coord. 6 h", "C5-1d": "C5 coord. 1 d", "C5-7d": "C5 coord. 7 d",
    "C6-1x1": "C6 low-slow 1", "C6-1x3": "C6 low-slow 3", "C4": "C4 adaptive",
}
T95 = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571, 6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262}


def pkey(policy):
    return policy


def segrec_label(p):
    """segrec-0.8-rel -> 'SR release a=0.8'; segrec-0.5-alloc -> 'SR in-flight a=0.5'."""
    _, alpha, mode = p.split("-")
    return f"SR {'in-flight' if mode == 'alloc' else 'release'} α={alpha}"


def set_policies(recs):
    found = {r["policy"] for r in recs}
    variants = sorted(p for p in found if p.startswith("segrec"))
    POLICIES[:] = [x for x in BASE_POLICIES if x[0] in found] + [(v, segrec_label(v)) for v in variants]
    COLOR.clear()
    for i, (p, _) in enumerate(BASE_POLICIES + [(v, "") for v in variants]):
        COLOR[p] = SLOTS[i]


def segrecs():
    return [p for p, _ in POLICIES if p.startswith("segrec")]


def num(d, k):
    v = (d or {}).get(k)
    return float(v) if isinstance(v, (int, float)) else None


def ratio(n, d):
    return None if n is None or not d else n / d


def normalise(sim):
    o = sim.get("OverallStats") or {}
    r = {k: o.get(k) for k in ("policy", "attackerKey", "class", "attacker", "seed",
                               "warmupHours", "exploitIPs", "exploitWindowMinutes", "numAccounts")}
    kind = r["attacker"]
    if kind in ("reputation", "adaptive"):
        a = o.get("reputationAdversary") or {}
        r["allocs"] = num(a, "exploitAllocations")
        r["hits"] = num(a, "newLatentConfs")
        r["ipHours"] = num(a, "totalIPHours")
        r["warmupShare"] = ratio(num(a, "warmupIPHours"), num(a, "totalIPHours"))
        r["poison"] = num(a, "poisonRate")
    elif kind == "naive":
        a = o.get("adversary") or {}
        r["allocs"] = num(a, "totalCreated")
        r["hits"] = num(a, "newLatentConfs")
        r["ipHours"] = num(o, "estimatedIPHours")
        r["warmupShare"] = 0.0
        r["poison"] = ratio(num(a, "adversaryBenignExploitedAllocs"), num(a, "adversaryBenignAllocs"))
    if kind != "none":
        r["yield"] = ratio(r.get("hits"), r.get("allocs"))
        h = ratio(r.get("hits"), r.get("ipHours"))
        r["hitsPer1k"] = None if h is None else 1000 * h
    for ag in o.get("agentAllocs") or []:
        if ag.get("type") == "autoscale":
            r["benignExposure"] = ag.get("exposureMeasured")
            r["benignExposureAll"] = ag.get("exposure")
    det = o.get("detector") or {}
    for m in det.get("perThreshold") or []:
        k = m["k"]
        r[f"recall@{k:g}"] = m.get("recall")
        r[f"fpr@{k:g}"] = m.get("fpr")
        r[f"precision@{k:g}"] = m.get("precision")
        r[f"f1@{k:g}"] = m.get("f1")
        r[f"ttd@{k:g}"] = m.get("medianHoursToDetect")
    r["benignMaxRatio"] = det.get("benignMaxRatioPct")
    r["advMaxRatio"] = det.get("adversaryMaxRatioPct")
    r["arms"] = o.get("reputationAdversaryArms")
    r["bestArm"] = o.get("reputationAdversaryBestArm")
    return r


def read(paths):
    runs = {}
    for path in paths:
        with open(path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    r = normalise(json.loads(line))
                    runs[(r["policy"], r["attackerKey"], r["seed"])] = r
    return list(runs.values())


def mean_ci(xs):
    xs = [x for x in xs if x is not None]
    if not xs:
        return None, None, 0
    n = len(xs)
    m = sum(xs) / n
    if n < 2:
        return m, None, n
    sd = math.sqrt(sum((x - m) ** 2 for x in xs) / (n - 1))
    return m, T95.get(n - 1, 1.96) * sd / math.sqrt(n), n


def cells(recs):
    g = collections.defaultdict(list)
    for r in recs:
        g[(pkey(r["policy"]), r["attackerKey"])].append(r)
    return g


def agg(g, policy, key, metric):
    return mean_ci([r.get(metric) for r in g.get((policy, key), [])])


def fmt(m, ci, pct=False, digits=2):
    if m is None:
        return "-"
    s = 100 if pct else 1
    body = f"{m * s:.{digits}f}"
    if ci is not None:
        body += f" ± {ci * s:.{digits}f}"
    return body + ("%" if pct else "")


def style(ax):
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(INK2)
    ax.tick_params(colors=INK2, labelsize=8)
    ax.yaxis.grid(True, color=GRID, lw=0.6)
    ax.set_axisbelow(True)


def save(fig, outdir, name):
    os.makedirs(outdir, exist_ok=True)
    for ext in ("png", "pdf"):
        fig.savefig(os.path.join(outdir, f"{name}.{ext}"), dpi=220, bbox_inches="tight")
    plt.close(fig)


# ---------------------------------------------------------------- pilot mode
def pilot(recs):
    g = cells(recs)
    pols = sorted({r["policy"] for r in recs}, key=lambda p: (p != "segmented", p))
    byp = collections.defaultdict(dict)
    for r in recs:
        byp[r["policy"]][r["attackerKey"]] = r
    base = byp["segmented"]
    print("Segmented-Recent variant sweep (one seed; yield = new latent-config hits per exploit allocation)\n")
    print("| Policy | C5-1d yield | C5-7d yield | C6-1x1 yield | C5-1d hits/1k IP-h | benign exposure | vs Segmented |")
    print("|---|---|---|---|---|---|---|")
    for p in pols:
        d = byp[p]

        def y(k, m="yield"):
            return (d.get(k) or {}).get(m)
        be = y("none", "benignExposure")
        rel = None if be is None or not base.get("none") else be / base["none"]["benignExposure"] - 1
        print(f"| {p} | {fmt(y('C5-1d'), None, True)} | {fmt(y('C5-7d'), None, True)} | "
              f"{fmt(y('C6-1x1'), None, True)} | {fmt(y('C5-1d', 'hitsPer1k'), None)} | "
              f"{fmt(be, None, True, 3)} | {'-' if rel is None else f'{rel * 100:+.1f}%'} |")
    del g


# ----------------------------------------------------------------- main mode
def write_summary(g, outdir):
    metrics = ["yield", "hitsPer1k", "allocs", "hits", "ipHours", "warmupShare", "poison",
               "benignExposure", "benignExposureAll"] + \
              [f"{m}@{k}" for m in ("recall", "fpr", "precision", "f1", "ttd") for k in (2, 3, 5, 10, 20, 50, 100)]
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "summary.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["policy", "attacker", "n"] + [c for m in metrics for c in (m, m + "_ci95")])
        for (p, k), rs in sorted(g.items()):
            row = [p, k, len(rs)]
            for m in metrics:
                mu, ci, _ = mean_ci([r.get(m) for r in rs])
                row += ["" if mu is None else f"{mu:.6g}", "" if ci is None else f"{ci:.6g}"]
            w.writerow(row)


def tables(g, outdir):
    lines = []
    pols = [p for p, _ in POLICIES]
    head = "| Attacker | " + " | ".join(lbl for _, lbl in POLICIES) + " |"
    sep = "|---|" + "---|" * len(POLICIES)
    for metric, title, pct, dig in [("yield", "Latent-configuration yield per exploit allocation", True, 2),
                                    ("hitsPer1k", "Hits per 1,000 IP-hours", False, 1),
                                    ("poison", "Poison rate (benign allocations on an attacker-held address)", True, 2)]:
        lines += [f"### {title} (mean ± 95% CI)", "", head, sep]
        for k in CLASS_ORDER:
            lines.append(f"| {CLASS_LABEL[k]} | " + " | ".join(fmt(*agg(g, p, k, metric)[:2], pct, dig) for p in pols) + " |")
        lines.append("")
    lines += ["### Benign tenants' latent-configuration exposure during the attack window (mean ± 95% CI)", "",
              head, sep]
    for k in ["none"] + CLASS_ORDER:
        lines.append(f"| {CLASS_LABEL[k]} | " + " | ".join(fmt(*agg(g, p, k, "benignExposure")[:2], True, 3) for p in pols) + " |")
    lines.append("")
    lines += ["### Detector on Segmented: recall per class and benign false-positive rate", "",
              "| k | " + " | ".join(CLASS_LABEL[k] for k in CLASS_ORDER) + " | benign FPR |",
              "|---|" + "---|" * (len(CLASS_ORDER) + 1)]
    for kk in (2, 3, 5, 10, 20, 50, 100):
        row = [fmt(*agg(g, "segmented", k, f"recall@{kk}")[:2], True, 0) for k in CLASS_ORDER]
        row.append(fmt(*agg(g, "segmented", "none", f"fpr@{kk}")[:2], True, 2))
        lines.append(f"| {kk} | " + " | ".join(row) + " |")
    lines.append("")
    with open(os.path.join(outdir, "tables.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print("\n".join(lines))


def grouped_bars(g, keys, metric, ylabel, pct, outdir, name, policies=None):
    policies = policies or [p for p, _ in POLICIES]
    lbl = dict(POLICIES)
    n = len(policies)
    width = 0.8 / n
    fig, ax = plt.subplots(figsize=(7.2, 3.0))
    style(ax)
    for i, p in enumerate(policies):
        xs, ms, cis = [], [], []
        for j, k in enumerate(keys):
            m, ci, _ = agg(g, p, k, metric)
            if m is None:
                continue
            s = 100 if pct else 1
            xs.append(j - 0.4 + width * (i + 0.5))
            ms.append(m * s)
            cis.append((ci or 0) * s)
        ax.bar(xs, ms, width * 0.9, color=COLOR[p], label=lbl[p], edgecolor="white", linewidth=0.5,
               yerr=cis, error_kw=dict(ecolor=INK2, elinewidth=0.8, capsize=1.5))
    ax.set_xticks(range(len(keys)))
    ax.set_xticklabels([CLASS_LABEL[k] for k in keys], rotation=20, ha="right", fontsize=8, color=INK)
    ax.set_ylabel(ylabel, fontsize=9, color=INK)
    ax.legend(fontsize=7.5, ncol=n, frameon=False, loc="upper left", bbox_to_anchor=(0, 1.13))
    save(fig, outdir, name)


def fig_warmup(g, outdir):
    hours = [("C5-1h", 1), ("C5-6h", 6), ("C5-1d", 24), ("C5-7d", 168)]
    fig, ax = plt.subplots(figsize=(4.6, 3.0))
    style(ax)
    for p in ["random", "segmented"] + segrecs():
        xs, ms, lo, hi = [], [], [], []
        for k, h in hours:
            m, ci, _ = agg(g, p, k, "hitsPer1k")
            if m is None:
                continue
            xs.append(h)
            ms.append(m)
            lo.append(m - (ci or 0))
            hi.append(m + (ci or 0))
        ax.plot(xs, ms, color=COLOR[p], lw=2, marker="o", ms=4, label=dict(POLICIES)[p])
        ax.fill_between(xs, lo, hi, color=COLOR[p], alpha=0.15, lw=0)
        m2, _, _ = agg(g, p, "C2", "hitsPer1k")
        if m2 is not None:
            ax.axhline(m2, color=COLOR[p], lw=1, ls="--")
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xticks([1, 6, 24, 168])
    ax.set_xticklabels(["1 h", "6 h", "1 d", "7 d"])
    ax.set_xlabel("Warm-up length per cycle (C5, 100 accounts)", fontsize=9, color=INK)
    ax.set_ylabel("Hits per 1,000 IP-hours (log)", fontsize=9, color=INK)
    ax.text(1.0, 1.0, "dashed: C2 naive churn on the same policy", transform=ax.transAxes,
            ha="right", va="bottom", fontsize=7, color=INK2)
    ax.legend(fontsize=7, frameon=False, loc="upper left", bbox_to_anchor=(1.0, 1.0))
    save(fig, outdir, "fig_efficiency_vs_warmup")


def fig_detector(g, outdir):
    ks = [2, 3, 5, 10, 20, 50, 100]
    # C3 and C5-1d run the same per-account schedule, so their curves coincide.
    show = [("C3", 0, "C3 1 acct / C5 1 d (identical)"), ("C5-7d", 2, None), ("C6-1x3", 3, None),
            ("C6-1x1", 4, None), ("C4", 5, None)]
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(7.2, 2.8))
    for ax in (a1, a2):
        style(ax)
        ax.set_xscale("log")
        ax.set_xticks(ks)
        ax.set_xticklabels([str(k) for k in ks])
        ax.set_xlabel("Threshold k (lifetime / recent hold time)", fontsize=8.5, color=INK)
    for k, ci, label in show:
        ys = [agg(g, "segmented", k, f"recall@{kk}")[0] for kk in ks]
        pts = [(x, y * 100) for x, y in zip(ks, ys) if y is not None]
        if pts:
            a1.plot(*zip(*pts), color=ARM_COLORS[ci], lw=2, marker="o", ms=3.5, label=label or CLASS_LABEL[k])
    a1.set_ylabel("Recall (% of attacker accounts)", fontsize=8.5, color=INK)
    fig.legend(*a1.get_legend_handles_labels(), fontsize=7, frameon=False, ncol=3,
               loc="upper center", bbox_to_anchor=(0.5, -0.05))
    ys = [agg(g, "segmented", "none", f"fpr@{kk}")[0] for kk in ks]
    pts = [(x, y * 100) for x, y in zip(ks, ys) if y is not None]
    if pts:
        a2.plot(*zip(*pts), color=INK2, lw=2, marker="o", ms=3.5)
    a2.set_yscale("log")
    a2.set_ylabel("Benign false-positive rate (%)", fontsize=8.5, color=INK)
    save(fig, outdir, "fig_detector")


def fig_adaptive(g, outdir):
    pols = [p for p, _ in POLICIES]
    rows = []
    arm_names = None
    for p in pols:
        rs = g.get((p, "C4"), [])
        shares = None
        for r in rs:
            arms = r.get("arms") or []
            if not arms:
                continue
            if arm_names is None:
                arm_names = []
                for a in arms:
                    w = "no warm-up" if not a["warmupHours"] else (
                        f"{a['warmupHours']:g} h" if a["warmupHours"] < 24 else f"{a['warmupHours'] / 24:g} d")
                    b = f"{a['exploitIPs']}x{a['exploitWindowMinutes']:g} min"
                    arm_names.append(f"{w}, {b}")
            v = [a.get("lastQuarterShare") or 0 for a in arms]
            shares = v if shares is None else [x + y for x, y in zip(shares, v)]
        if shares:
            rows.append((dict(POLICIES)[p], [x / len(rs) for x in shares]))
    if not rows:
        return
    fig, ax = plt.subplots(figsize=(7.2, 2.4))
    style(ax)
    ax.yaxis.grid(False)
    ax.xaxis.grid(True, color=GRID, lw=0.6)
    for i, (lbl, sh) in enumerate(rows):
        left = 0
        for j, s in enumerate(sh):
            ax.barh(i, s * 100, left=left, color=ARM_COLORS[j], edgecolor="white", linewidth=1,
                    label=arm_names[j] if i == 0 else None, height=0.6)
            left += s * 100
    ax.set_yticks(range(len(rows)))
    ax.set_yticklabels([r[0] for r in rows], fontsize=8, color=INK)
    ax.invert_yaxis()
    ax.set_xlim(0, 100)
    ax.set_xlabel("Adaptive attacker: share of its strategy choices in the last quarter of the attack (%)", fontsize=8.5, color=INK)
    ax.legend(fontsize=6.5, ncol=3, frameon=False, loc="upper left", bbox_to_anchor=(0, 1.32))
    save(fig, outdir, "fig_adaptive_arms")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("jsonl", nargs="+")
    ap.add_argument("--pilot", action="store_true")
    ap.add_argument("--out", default=os.path.join("results", "m3"))
    a = ap.parse_args()
    recs = read(a.jsonl)
    print(f"{len(recs)} runs from {len(a.jsonl)} file(s)")
    if a.pilot:
        pilot(recs)
        return
    set_policies(recs)
    g = cells(recs)
    write_summary(g, a.out)
    tables(g, a.out)
    figs = os.path.join(a.out, "figs")
    main_keys = ["C1", "C2", "C3", "C5-1d", "C5-7d", "C6-1x1", "C4"]
    grouped_bars(g, main_keys, "yield", "Latent-config yield (%)", True, figs, "fig_yield_by_class")
    grouped_bars(g, main_keys, "hitsPer1k", "Hits per 1,000 IP-hours", False, figs, "fig_efficiency_by_class")
    grouped_bars(g, ["none"] + main_keys, "benignExposure", "Benign exposure (%)", True, figs,
                 "fig_benign_exposure", policies=["random", "segmented"] + segrecs())
    fig_warmup(g, figs)
    fig_detector(g, figs)
    fig_adaptive(g, figs)
    print(f"\nwrote {a.out}/summary.csv, tables.md and figures in {figs}")


if __name__ == "__main__":
    main()

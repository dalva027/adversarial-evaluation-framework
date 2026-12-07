#!/usr/bin/env python3
"""Summarise the full-scale reproduction of EIPSim's own evaluation (Milestone 1).

    python -X utf8 results/m1_summary.py

Reads the raw results in results/chameleon-m1/figs/*.jsonl.gz (789 simulations of
the unmodified artifact on Chameleon) and writes, beside them:

    runs.csv        one row per simulation
    reductions.csv  reduction against a 10,000-account attacker, with the paper's
                    value where its text gives one
    accounts.csv    attacker yield per policy and number of accounts, at the
                    paper's standard utilisation, with Segmented's hits per 1,000
                    IP-hours (60 addresses held for 720 hours)

The reductions are checked against the LaTeX macros the artifact's own figs.py
printed on the node (run/figs_stdout.txt).
"""
import csv
import gzip
import json
import os
import re

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "chameleon-m1")
UTIL = {"synthetic": 90, "borg": 95}       # the paper's standard pool utilisation
# Pauley et al., NDSS 2025, Section IV-D: synthetic workload, unlimited accounts.
PAPER = {("segmented", "random"): 83.8, ("tagged", "random"): 46.0, ("segmented", "tagged"): 70.1}
POLICIES = ["fifo", "random", "tagged", "segmented"]
PAIRS = [("segmented", "random"), ("tagged", "random"), ("segmented", "tagged")]


def load(name):
    with gzip.open(os.path.join(HERE, "figs", name + ".jsonl.gz"), "rt", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def write(name, header, rows):
    with open(os.path.join(HERE, name), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)
    print(f"{name}: {len(rows)} rows")


def main():
    runs, adv = [], {}
    for workload, prefix in (("synthetic", "syn"), ("borg", "borg")):
        for exp in ("benign", "adv"):
            for r in load(f"{prefix}-{exp}"):
                o = r["OverallStats"]
                a = o.get("adversary") or {}
                runs.append([f"{prefix}-{exp}", workload, r["Policy"]["Type"], o["targetAllocRatio"], r["TotalIPs"],
                             o.get("maxUsedIPs"), o.get("numAdversaryTenants", ""), "", o["allocated"], o["latentConf"],
                             a.get("totalCreated", ""), a.get("newLatentConfs", ""), a.get("totalUniques", ""),
                             a.get("adversaryBenignAllocs", ""), a.get("adversaryBenignExploitedAllocs", "")])
                if a:
                    adv[workload, r["Policy"]["Type"], o["targetAllocRatio"], o["numAdversaryTenants"]] = a
    for r in load("segmented_multipliers"):
        o, a = r["OverallStats"], r["OverallStats"]["adversary"]
        runs.append(["segmented_multipliers", "synthetic", r["Policy"]["Type"], o.get("targetAllocRatio", ""), r["TotalIPs"],
                     o.get("maxUsedIPs"), o.get("numAdversaryTenants", ""), o["multiplier"], o["allocated"], o["latentConf"],
                     a["totalCreated"], a["newLatentConfs"], a["totalUniques"], a.get("adversaryBenignAllocs", ""),
                     a.get("adversaryBenignExploitedAllocs", "")])
    assert len(runs) == 789, len(runs)
    write("runs.csv", ["experiment", "workload", "policy", "utilisation_pct", "pool_size", "peak_used", "attacker_accounts",
                       "multiplier", "allocations", "allocations_with_config", "attacker_allocations", "attacker_new_configs",
                       "attacker_unique_ips", "benign_releases_seen", "benign_releases_on_attacker_ips"], runs)

    def y(w, p, n, key="newLatentConfs"):
        a = adv[w, p, UTIL[w], n]
        return 100 * a[key] / a["created"]

    stdout = open(os.path.join(HERE, "run", "figs_stdout.txt"), encoding="utf-8").read()
    rows = []
    for w, short in (("synthetic", "syn"), ("borg", "borg")):
        for new, old in PAIRS:
            v = round(100 * (1 - y(w, new, 10000) / y(w, old, 10000)), 1)
            m = re.search(rf"best{short}mtadv{new}newLatentConfsImprovementOver{old}}}{{\\SI{{([\d.]+)}}", stdout)
            assert m and abs(float(m.group(1)) - v) < 0.051, (w, new, old, v)
            rows.append([w, new, old, f"{v:.1f}", PAPER[new, old] if w == "synthetic" else ""])
            print(f"  {w}: {new} vs {old} {v:.1f}% (paper {rows[-1][-1] or 'not given'})")
    write("reductions.csv", ["workload", "new", "old", "reproduced_pct", "paper_pct"], rows)

    rows = []
    for w in UTIL:
        for n in sorted({k[3] for k in adv if k[0] == w and k[2] == UTIL[w]}):
            hits = adv[w, "segmented", UTIL[w], n]["newLatentConfs"]
            rows.append([w, n] + [f"{y(w, p, n):.2f}" for p in POLICIES] +
                        [f"{1000 * hits / (60 * 720):.1f}" if w == "synthetic" else ""])
    write("accounts.csv", ["workload", "accounts"] + [p + "_pct" for p in POLICIES] + ["segmented_hits_per_1k_ip_hours"], rows)


if __name__ == "__main__":
    main()

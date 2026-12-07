#!/usr/bin/env python3
"""Checks behind the paper's text that analyze_m3.py does not tabulate.

    python -X utf8 results/extra_checks.py results/chameleon-m3/run/results/reputation-m3.jsonl

1. Unfinished warm-ups. The reputation adversary books an address's IP-hours when
   the address is released, so a warm-up still in progress when a run ends is not
   in totalIPHours. This recomputes each fixed-schedule attacker's efficiency on
   Segmented with those open warm-ups charged in full. The schedule is
   deterministic (account k of n starts at k/n of a cycle), so the open hours
   follow from it; the same schedule also predicts the warm-up hours the run did
   book, which is checked against the recorded value. Adaptive runs (C4) choose
   their schedule at run time, so they get a lower bound: every cycle in progress
   is charged its arm's full warm-up.
2. Segmented timers on the addresses each attacker received (the mechanism).
3. Detector ratios: each account's largest lifetime/recent ratio.
4. The adaptive attacker's choices, counted by cycles and by accounts.
"""
import json
import math
import statistics
import sys

T95 = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571, 6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262}
DAY = 86400
FIXED = ["C3", "C5-1h", "C5-6h", "C5-1d", "C5-7d", "C6-1x1", "C6-1x3"]
POLICIES = ["fifo", "random", "tagged", "segmented", "segrec-0.8-rel", "segrec-0.5-alloc"]
ARMS = ["none", "1 h", "6 h", "1 d", "7 d", "low-and-slow"]
mean = statistics.mean


def mean_ci(xs):
    if len(xs) < 2:
        return mean(xs), 0.0
    return mean(xs), T95[len(xs) - 1] * statistics.stdev(xs) / math.sqrt(len(xs))


def schedule(o):
    """(completed warm-ups, IP-hours of open warm-ups) for one fixed-schedule run."""
    warm = round(o["warmupHours"] * 3600)
    cycle = warm + round(o["exploitWindowMinutes"] * 60)
    end = (o["measureDays"] + math.ceil(o["warmupHours"] / 24)) * DAY  # measured from the attack start
    done = open_seconds = 0
    for k in range(o["numAccounts"]):
        t = cycle * k // o["numAccounts"]
        while t < end:
            if t + warm + 1 > end:
                open_seconds += end - t
                break
            done += 1
            t += cycle + 1
    return done, open_seconds / 3600


def unfinished(of):
    c2, c2_ci = mean_ci([1000 * o["adversary"]["newLatentConfs"] / o["estimatedIPHours"] for o in of("segmented", "C2")])
    print("## Unfinished warm-ups (Segmented, hits per 1,000 IP-hours)\n")
    print(f"C2: {c2:.1f} ± {c2_ci:.1f}, interval {c2 - c2_ci:.1f} to {c2 + c2_ci:.1f}\n")
    print("| Attacker | Booked warm-up IP-h (schedule) | Open warm-up IP-h | Share of total | As booked | vs C2 | "
          "Open charged | vs C2 | Interval | Separate from C2 |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    for key in FIXED:
        rs = of("segmented", key)
        if not rs:
            continue
        done, extra = schedule(rs[0])
        rep = [o["reputationAdversary"] for o in rs]
        booked, predicted = mean([r["warmupIPHours"] for r in rep]), done * rs[0]["warmupHours"]
        assert abs(booked - predicted) / booked < 0.002, (key, booked, predicted)
        total = mean([r["totalIPHours"] for r in rep])
        e, e_ci = mean_ci([1000 * r["newLatentConfs"] / r["totalIPHours"] for r in rep])
        f, f_ci = mean_ci([1000 * r["newLatentConfs"] / (r["totalIPHours"] + extra) for r in rep])
        apart = "yes" if f - f_ci > c2 + c2_ci or f + f_ci < c2 - c2_ci else "no"
        print(f"| {key} | {booked:,.0f} ({predicted:,.0f}) | {extra:,.0f} | {100 * extra / total:.1f}% | "
              f"{e:.1f} ± {e_ci:.1f} | {e / c2:.2f}× | {f:.1f} ± {f_ci:.1f} | {f / c2:.2f}× | "
              f"{f - f_ci:.1f} to {f + f_ci:.1f} | {apart} |")
    pairs = []
    for o in of("segmented", "C4"):
        rep = o["reputationAdversary"]
        extra = sum((a["starts"] - a["pulls"]) * a["warmupHours"] for a in o["reputationAdversaryArms"])
        pairs.append((1000 * rep["newLatentConfs"] / rep["totalIPHours"],
                      1000 * rep["newLatentConfs"] / (rep["totalIPHours"] + extra)))
    if pairs:
        (e, e_ci), (f, f_ci) = mean_ci([a for a, _ in pairs]), mean_ci([b for _, b in pairs])
        print(f"| C4 | | at most one full warm-up per account | | {e:.1f} ± {e_ci:.1f} | {e / c2:.2f}× | "
              f"at least {f:.1f} ± {f_ci:.1f} | {f / c2:.2f}× | | |")


def timers(of):
    print("\n## Segmented timers on the addresses received (hours; negative = already run out)\n")
    print("| Policy | Attacker | Median | 90th percentile | Timer still running |")
    print("|---|---|---|---|---|")
    for p in ("segmented", "segrec-0.8-rel"):
        for a in ["C2"] + FIXED:
            rs = of(p, a)
            key = "adversarySegmentCDF" if a == "C2" else "reputationAdversarySegmentCDF"
            if not rs or key not in rs[0]:
                continue
            q = lambda f: mean([sorted(o[key])[int(f * (len(o[key]) - 1))] for o in rs]) / 3600  # noqa: E731
            running = mean([sum(x > 0 for x in o[key]) / len(o[key]) for o in rs])
            print(f"| {p} | {a} | {q(.5):.1f} | {q(.9):.1f} | {100 * running:.0f}% |")


def ratios(of):
    print("\n## Largest lifetime/recent hold ratio per account (Segmented)\n")
    print("| Run | Honest accounts | Honest p50 | p99 | p99.9 | Largest per run | Attacker accounts p50 | p99 |")
    print("|---|---|---|---|---|---|---|---|")
    for a in ["none"] + FIXED + ["C4"]:
        d = [o["detector"] for o in of("segmented", a)]
        if not d:
            continue
        b = [x["benignMaxRatioPct"] for x in d]
        adv = [x["adversaryMaxRatioPct"] for x in d if x.get("adversaryMaxRatioPct")]
        tail = f"{mean([x['p50'] for x in adv]):.1f} | {mean([x['p99'] for x in adv]):.1f}" if adv else "- | -"
        print(f"| {a} | {mean([x['benignAccounts'] for x in d]):,.0f} | {mean([x['p50'] for x in b]):.1f} | "
              f"{mean([x['p99'] for x in b]):.1f} | {mean([x['p999'] for x in b]):.0f} | "
              f"{min(x['max'] for x in b):.0f} to {max(x['max'] for x in b):.0f} | {tail} |")


def adaptive(of):
    print("\n## Adaptive attacker: share by cycles started in the last quarter / by accounts at the end (%)\n")
    print("| Policy | " + " | ".join(ARMS) + " |")
    print("|---|" + "---|" * len(ARMS))
    for p in POLICIES:
        rs = [o["reputationAdversaryArms"] for o in of(p, "C4")]
        if rs:
            print(f"| {p} | " + " | ".join(
                f"{100 * mean([r[i].get('lastQuarterShare') or 0 for r in rs]):.0f} / "
                f"{100 * mean([r[i]['accountShareAtEnd'] for r in rs]):.0f}" for i in range(len(ARMS))) + " |")


def main():
    runs = [json.loads(line)["OverallStats"] for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
    of = lambda p, a: [o for o in runs if o["policy"] == p and o["attackerKey"] == a]  # noqa: E731
    print("Generated by results/extra_checks.py; do not edit by hand.\n")
    for part in (unfinished, timers, ratios, adaptive):
        part(of)


if __name__ == "__main__":
    main()

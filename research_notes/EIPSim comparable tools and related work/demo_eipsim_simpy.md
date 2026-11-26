# Hands-on demos: EIPSim and SimPy (first-hand results, run 2026-10-10)

These notes record what was actually run on the report author's machine. Everything under
"Observed" was measured or seen directly. Machine: Windows 11, 16 logical CPUs, Go 1.27.0,
Python 3.12.10. Timings in the tool sections were taken while other builds were running on
the same machine; the "Quiet-machine timings" section at the end repeats them with nothing
else running and should be preferred.

## Common case study

Both tools run the same scenario, taken from the repository's `cmd/walkthrough/main.go`:

- 5,000 benign autoscaling tenants. Each tenant has a peak IP count drawn log-uniformly from
  2 to 30, a random floor below that, and a random daily demand curve (24-term Fourier
  series sampled in 48 half-hour slots). Each tenant re-evaluates its demand once per half
  hour and allocates or releases addresses to match. Mean tenant lifetime 365 days.
- Step 1 (calibration): benign tenants alone on an oversized Random pool for 3 days to
  measure peak demand including the 30-minute reuse cooldown. Pool size = peak / 0.90.
- Step 2: 20 simulated days. From day 15 an attacker holds up to 60 addresses at once,
  each for 10 minutes, then releases and re-requests. The attacker uses either 1 account or
  rotates across 100 accounts (a new account every 60 allocations).
- When a benign tenant releases an address there is a 10% chance it leaves "latent
  configuration" behind, which expires after an exponentially distributed time whose mean
  equals how long the address was held.
- Policies compared: FIFO (called LRU in the paper), Random (30-minute cooldown), Tagged,
  Segmented.
- Metrics: attacker allocations; distinct addresses the attacker obtained ("unique IPs");
  attacker allocations that were a new address still carrying another tenant's
  configuration ("latent-conf hits", and hit rate = hits / allocations); share of benign
  releases after the attack began whose address the attacker had held ("benign got adv IP",
  the poison rate).

## Tool 0: EIPSim (the tool under study)

### How it is used

EIPSim has no command-line front end or configuration file. It is a Go library: an
experiment is a small Go program (or Go test) that builds a simulator, adds agents and a
policy, runs it, and reads the statistics maps. The essential calls, from
`cmd/walkthrough/main.go`:

```go
p := policies.NewSegmentedPool(1, false)          // or NewFIFOPool / NewRandomPool / NewTaggedPool
s := simulator.NewSimulator(poolSize, p, 1)        // pool size, policy, 1-second time step
s.MaxTime = 20 * types.Day
s.StatCollectionInterval = types.Hour
s.LatentConfProbability = 0.1
s.AddAgent(&agents.AutoscaleAgent{NumTenants: 5000, MaxWait: 600, NMax: 30, NMin: 2,
    BaseAgent: agents.BaseAgent{Type: "autoscale"}, TenantChurn: 365 * types.Day})
s.AddAgent(&agents.AdversarialAgent{MaxIPs: 60, HoldDuration: 10 * types.Minute, MaxPerCycle: 10,
    StartTime: 15 * types.Day, AllocationsPerTenant: 60, MaxTenants: 100,
    BaseAgent: agents.BaseAgent{Type: "adversary"}})
s.ProcessAll()
adv := s.OverallStats["adversary"].(map[string]interface{})   // totalCreated, totalUniques, newLatentConfs, ...
```

### Commands and output (observed)

```
go build ./...                 # clean, no warnings; two third-party dependencies
go run ./cmd/walkthrough
```

Output saved in `comparison/eipsim/walkthrough_output.txt`:

```
STEP 1  calibration: 5000 benign tenants need peak 35784 IPs -> pool size 39760 (90% target utilisation) [0s]

STEP 2  20 days simulated, adversary active from day 15 (60 IPs held 10 min each)

     policy  adv accts  adv allocs  unique IPs  latent-conf hits  hit rate  avg prev owners  benign got adv IP  runtime
       fifo          1       43080       21448              2679    6.219%                1              39.7%       1s
       fifo        100       43080       21384              2698    6.263%                1              39.5%       1s
     random          1       43080       20935              2830    6.569%                1              39.7%       1s
     random        100       43080       21033              2834    6.578%                1              39.8%       1s
  segmented          1       43080         240                 3    0.007%                0               0.0%       2s
  segmented        100       43080        5583               326    0.757%                0               6.9%       2s
     tagged          1       43080         240                17    0.039%                1               0.0%       1s
     tagged        100       43080       14526              1489    3.456%                1              23.3%       1s

STEP 3  hourly stats, random pool / 1 account, around adversary start:
   hour  free IPs  allocs/hr  conf hits/hr  adv new uniques/hr
    357      5660       1466           308                   -
    358      5164       1521           332                   -
    359      4806       1480           312                   -
    360      4712       1343           298                   -
    361      4663       1595           353                 350
    362      4783       1550           313                 316
    363      5075       1475           279                 283
    364      5489       1394           273                 308
```

### Observed facts about EIPSim

- Size: 1,180 non-blank, non-comment lines of Go for the library (policies 295, agents 473,
  simulator/types/util 412). The walkthrough driver is another 106 lines.
- Speed: each 20-day, 5,000-tenant, ~40k-address simulation took 1 to 2 seconds; all eight ran
  concurrently as goroutines.
- Larger run from this repository's log (`results/figdata.log`, 2026-09-28): 445
  simulations of 180 to 210 simulated days each at 5,000 tenants finished in about 10.5
  minutes on 16 workers.
- Paper-scale requirement as stated in the README (not measured here): about 64 vCPU-hours
  for the full evaluation and a recommended 4 GB of memory per vCPU, with 120,000 tenants
  and pools of about 2 million addresses.
- Not repeatable run to run despite a fixed random seed (`rand.NewSource(0)`): the same
  command on 2026-09-28 gave 20,687 unique IPs for fifo / 1 account
  (`results/walkthrough.txt`); today it gave 21,448. Cause by code inspection: the Random
  and Segmented policies and the autoscale agent's release path choose elements by Go map
  iteration order, which Go randomises per run.
- Fixed one-second time step: the main loop visits every simulated second (1,728,000 ticks
  for 20 days) and calls every agent each tick, whether or not anything happens.
- Pool exhaustion is fatal: policies `panic` when no address is free (for example
  `panic("IP pool ran out of addresses")` in `policies/random.go`). There is no notion of
  a request waiting or being refused.
- The real-world trace (Google Borg clusterdata-2019, pre-processed to
  `eval/borg_collections_normalized.csv.zst`) is stored in Git LFS. In this checkout it is
  a 134-byte pointer to a 232,655,634-byte object, so the Borg experiments could not be run
  without pulling it.
- A latent-configuration counting quirk (`types/ipinfo.go`, `HasConfig`): an expired entry
  is deleted but still counted as a hit on that call, so each leftover configuration is
  counted at least once regardless of expiry. This is upstream behaviour.
- Documentation is the README plus code comments. Statistics are untyped
  `map[string]interface{}` values that have to be type-asserted by the caller.
- No packet, routing, DNS or VM model: an "IP" is an integer, a tenant is an integer ID.

## Tool: SimPy 4.1.2

### What SimPy is, as used

A pure-Python process-based discrete-event simulation library. It supplies a clock and
event queue (`simpy.Environment`), processes written as Python generator functions that
suspend with `yield env.timeout(...)`, and shared-resource primitives (`Resource`,
`Container`, `Store`, `FilterStore`, `PriorityStore`). It has no cloud, network or
address-pool concepts of its own.

### Setup (observed)

```
python -m venv venv && venv\Scripts\pip install simpy      # a few seconds; one pure-Python package
```

### Demo 1: built-in primitives only (`comparison/simpy/hello_pool.py`, 64 lines)

`simpy.Store` is a FIFO queue, so it is an LRU address pool with no extra code:

```python
def tenant(env, name, pool, arrive, hold, log):
    yield env.timeout(arrive)
    ip = yield pool.get()                  # blocks if the pool is empty
    log.append(f"t={env.now:>3}s  {name} gets     {ip}")
    yield env.timeout(hold)
    yield pool.put(ip)
    log.append(f"t={env.now:>3}s  {name} releases {ip}")

env = simpy.Environment()
pool = simpy.Store(env)
pool.items = [f"10.0.0.{i}" for i in range(1, 5)]
env.process(tenant(env, "alice", pool, 0, 30, log))   # ...and bob, attacker x3, carol
env.run()
```

Output (`comparison/simpy/hello_pool_output.txt`):

```
Part 1: simpy.Store as a FIFO (LRU) address pool
t=  0s  alice gets     10.0.0.1
t=  5s  bob gets     10.0.0.2
t= 15s  bob releases 10.0.0.2
t= 20s  attacker gets     10.0.0.3
t= 25s  attacker releases 10.0.0.3
t= 26s  attacker gets     10.0.0.4
t= 30s  alice releases 10.0.0.1
t= 31s  attacker releases 10.0.0.4
t= 32s  attacker gets     10.0.0.2
t= 37s  attacker releases 10.0.0.2
t= 40s  carol gets     10.0.0.3
t= 60s  carol releases 10.0.0.3
free at end, oldest first: ['10.0.0.1', '10.0.0.4', '10.0.0.2', '10.0.0.3']

Part 2: FilterStore with 40,000 addresses: 0.99 ms per filtered get()
        at ~750,000 allocations per run that is about 12 minutes of lookups alone
```

Reading it: the attacker's third request at t=32 receives 10.0.0.2, the address bob released
at t=15, and carol at t=40 receives 10.0.0.3, which the attacker held at t=20 to 25. That is
address reuse in both directions in a dozen lines. Part 2 shows the limit of the built-in
primitives: `FilterStore.get(filter)` scans the item list linearly, so a policy that needs
"this tenant's own previous address" (Tagged) or "the best of 50 samples" (Segmented)
cannot be built on it at realistic pool sizes.

### Demo 2: the full case study (`comparison/simpy/ippool_sim.py`)

A port of the EIPSim scenario: 383 lines in total, 282 of them code. Only 17 lines touch
the SimPy API or the environment object; the rest is plain Python for the four policies,
the per-address bookkeeping, the latent-configuration model and the report table. Tenants
and attacker "slots" are SimPy processes:

```python
def slot(self, env, pool, k):            # one of the attacker's 60 concurrent holds
    yield env.timeout(self.start + k // 3)
    while True:
        account = ADV_BASE_ID + (self.created // ADV_ALLOCS_PER_ACCOUNT) % self.accounts
        ip = pool.allocate(account)
        ...
        yield env.timeout(ADV_HOLD + 1)   # hold for 10 minutes
        pool.release(ip, account, benign=False)
        yield env.timeout(1)
```

Command and output (`comparison/simpy/ippool_sim_output.txt`):

```
python ippool_sim.py

STEP 1  calibration: 5000 benign tenants need peak 36040 IPs -> pool size 40044 (90% target utilisation) [2s]

STEP 2  20 days simulated, adversary active from day 15 (60 IPs held 10 min each)

     policy  adv accts  adv allocs  unique IPs  latent-conf hits  hit rate  benign got adv IP  all allocs  runtime
       fifo          1       43080       22695              2954    6.857%              37.2%      690731      14s
       fifo        100       43080       22695              2954    6.857%              37.2%      690731      14s
     random          1       43080       22244              3072    7.131%              35.7%      710591      15s
     random        100       43080       22244              3072    7.131%              35.7%      710591      14s
  segmented          1       43080         240                 4    0.009%               0.0%      711341      20s
  segmented        100       43080        4190               246    0.571%               2.8%      711028      21s
     tagged          1       43080         240                22    0.051%               0.0%      690731      15s
     tagged        100       43080       14873              1553    3.605%              24.8%      690731      16s

total wall time 23s
```

A second run produced byte-identical numbers (only the timing columns differed).

A smaller run (`--tenants 500`) failed with `ValueError: empty range for randrange()` in
the Random policy: the pool (3,884 addresses, 388 spare) was exhausted once the 60-address
attacker started. This is the same condition that makes EIPSim panic; it is a property of
the scenario at small scale, not of SimPy.

### EIPSim versus the SimPy port on the same scenario (observed)

| Metric | Policy / accounts | EIPSim | SimPy port | Difference |
|---|---|---|---|---|
| Calibrated peak demand (IPs) | n/a | 35,784 | 36,040 | +0.7% |
| Attacker allocations | all | 43,080 | 43,080 | identical |
| Unique IPs | FIFO / 1 | 21,448 | 22,695 | +5.8% |
| Unique IPs | Random / 1 | 20,935 | 22,244 | +6.3% |
| Unique IPs | Tagged / 1 | 240 | 240 | identical |
| Unique IPs | Tagged / 100 | 14,526 | 14,873 | +2.4% |
| Unique IPs | Segmented / 1 | 240 | 240 | identical |
| Unique IPs | Segmented / 100 | 5,583 | 4,190 | -25% |
| Latent-conf hit rate | FIFO / 1 | 6.22% | 6.86% | +0.64 pt |
| Latent-conf hit rate | Random / 1 | 6.57% | 7.13% | +0.56 pt |
| Latent-conf hit rate | Tagged / 100 | 3.46% | 3.61% | +0.15 pt |
| Latent-conf hit rate | Segmented / 100 | 0.757% | 0.571% | -0.19 pt |
| Poison rate | FIFO / 1 | 39.7% | 37.2% | -2.5 pt |
| Poison rate | Tagged / 100 | 23.3% | 24.8% | +1.5 pt |
| Poison rate | Segmented / 100 | 6.9% | 2.8% | -4.1 pt |
| Run time per simulation | FIFO, Random, Tagged | 1 s | 14 to 16 s | about 15x slower |
| Run time per simulation | Segmented | 2 s | 20 to 21 s | about 10x slower |
| Repeatable with a fixed seed | n/a | no | yes | n/a |

Interpretation (the author's, not a measurement):

- The policy ranking is the same in both tools: Random and FIFO are worst and
  indistinguishable from each other; Tagged stops a single-account attacker (240 addresses =
  60 held + 180 in the 30-minute cooldown) but not a 100-account attacker; Segmented stops
  the single-account attacker and cuts the 100-account attacker to a fraction of Tagged.
- An independent re-implementation landing within about 6% on FIFO, Random and Tagged is
  evidence that EIPSim's results follow from the stated model rather than from an
  implementation accident.
- Segmented differs more (25% fewer unique IPs in the port). A likely cause, not verified:
  EIPSim samples its 50 candidate addresses by walking a Go map from a random starting
  point, whereas the port draws 50 uniformly random free addresses. Either way the
  conclusion (Segmented far below Tagged for the multi-account attacker) is unchanged.

### Observed facts about SimPy

- Install is one `pip install`, no compiler, no configuration; first working model in minutes.
- SimPy contributed the clock, event queue and coroutine-style processes. Everything
  domain-specific (policies, per-address state, statistics, latent configuration, the
  workload generator, the result table) had to be written: 282 code lines for this port
  versus EIPSim's 1,180-line library plus 106-line driver, though the port omits EIPSim's
  trace-replay agent, JSON output, time-series statistics and duration CDFs.
- The model is event-driven: a tenant sleeps until its next half-hourly re-evaluation, so
  idle simulated seconds cost nothing. EIPSim's loop pays for every second.
- Even so, the port was roughly 10 to 15 times slower per simulation than EIPSim, as
  expected for interpreted Python versus compiled Go.
- Built-in stores are FIFO, priority or linear-scan filter only (0.99 ms per filtered
  `get()` at 40,000 items), so the built-in primitives did not help with policy logic.
- Results were bit-for-bit repeatable with a fixed seed.
- A single simulation is single-threaded; the eight scenario runs were parallelised with
  `concurrent.futures.ProcessPoolExecutor` (one OS process each).
- No built-in statistics collection, trace readers, or output format.

## Quiet-machine timings and a 20,000-tenant scale probe (observed, 2026-10-10, nothing else running)

Total wall-clock for the whole 5,000-tenant case study (calibration plus eight simulations):

| Tool | Total wall-clock | Per simulation | Notes |
|---|---|---|---|
| EIPSim (`walkthrough.exe`, pre-built) | 2.1 s | 1 to 2 s | eight goroutines in one process |
| SimPy port (`ippool_sim.py`) | 22.0 s | 13 to 20 s | eight OS processes |

This third EIPSim run again gave different numbers (fifo / 1 account: 21,557 unique IPs;
earlier runs 20,687 and 21,448), while the SimPy port gave byte-identical results a third time.

Scale probe at 20,000 benign tenants (pool about 160,800 addresses, 20 simulated days, the
same 60-address attacker from day 15). EIPSim was run with
`go run ./cmd/walkthrough-scaled -tenants 20000` (the "unscaled" attacker rows are the same
scenario); the port with `python ippool_sim.py --tenants 20000`. Outputs are saved as
`comparison/eipsim/walkthrough_scaled_20000_output.txt` and
`comparison/simpy/ippool_sim_20000_output.txt`.

| Metric | Policy / accounts | EIPSim | SimPy port | Difference |
|---|---|---|---|---|
| Calibrated peak demand (IPs) | n/a | 144,703 | 144,753 | +0.03% |
| Attacker allocations | all | 43,080 | 43,080 | identical |
| Unique IPs | FIFO / 1 | 35,424 | 35,494 | +0.2% |
| Unique IPs | Random / 1 | 34,788 | 35,640 | +2.4% |
| Unique IPs | Tagged / 1 | 240 | 240 | identical |
| Unique IPs | Tagged / 100 | 24,216 | 24,302 | +0.4% |
| Unique IPs | Segmented / 1 | 241 | 241 | identical |
| Unique IPs | Segmented / 100 | 8,264 | 7,239 | -12% |
| Latent-conf hit rate | FIFO / 1 | 10.17% | 10.14% | -0.03 pt |
| Latent-conf hit rate | Random / 1 | 10.90% | 10.55% | -0.35 pt |
| Latent-conf hit rate | Tagged / 100 | 5.04% | 5.19% | +0.15 pt |
| Latent-conf hit rate | Segmented / 100 | 0.796% | 0.460% | -0.34 pt |
| Poison rate | FIFO / 1 | 14.2% | 12.6% | -1.6 pt |
| Poison rate | Tagged / 100 | 8.5% | 8.6% | +0.1 pt |
| Poison rate | Segmented / 100 | 1.3% | 0.4% | -0.9 pt |
| Run time per simulation | FIFO, Random, Tagged | 7 to 10 s | 87 to 98 s | about 10x slower |
| Run time per simulation | Segmented | 12 s | 115 to 116 s | about 10x slower |
| Total wall-clock | n/a | 24.4 s for 24 simulations on 16 workers | 125 s for 8 simulations on 8 processes | n/a |

At this larger scale the two implementations agree more closely than at 5,000 tenants
(FIFO and Tagged within 0.4% on unique IPs), and the speed gap stays at roughly one order of
magnitude. Both tools scaled roughly linearly in tenant count from 5,000 to 20,000 (EIPSim
1 to 2 s to 7 to 12 s; SimPy 13 to 20 s to 87 to 116 s).

The same EIPSim run also shows the effect of attacker size relative to the pool, using the
repository's own `walkthrough-scaled` driver: with the attacker shrunk in proportion to the
tenant population (10 addresses instead of 60, 7,180 allocations), Random and FIFO give the
attacker a 96 to 97% unique yield and a 2.7 to 2.8% poison rate, against 81 to 82% and 14 to
15% for the unscaled 60-address attacker. Absolute values therefore depend on how large the
attacker is relative to the pool; the policy ranking does not change.

## What the report author did with EIPSim before this comparison (from the repository)

- Reproduced the paper's synthetic-trace experiments at reduced scale with a new driver,
  `cmd/figdata`: 5,000 benign tenants instead of 120,000 (pool about 40,000 addresses instead
  of about 2 million), same policies and parameter grids, 445 simulations in about 10.5
  minutes on 16 workers (log dated 2026-09-28), and regenerated the paper's synthetic figures
  with `eval/figs.py` into an annotated PDF (`results/make_report.py`).
- Did not run the Borg-trace experiments (the trace is a Git LFS pointer in the checkout) or
  the performance benchmark.
- Wrote `cmd/walkthrough` (a fixed small demo) and `cmd/walkthrough-scaled` (shrinks the
  attacker in proportion to the tenant population so its footprint relative to the pool
  matches the paper's setup).
- For this comparison: re-implemented the model on SimPy (`comparison/simpy`), built a
  CloudSim Plus case study (`comparison/cloudsimplus`) and an ns-3 DHCP case study
  (`comparison/ns3`), each documented in its own demo notes file.
- The CloudSim Plus and ns-3 demos were each re-run independently after they were written;
  every non-timing figure in their captured output was reproduced exactly.

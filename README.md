# Adversarial evaluation of reputation-based cloud IP allocation

CSCI 5306 individual graduate research project, Fall 2026. It reproduces EIPSim (Pauley et al., "Secure IP Address Allocation at Cloud Scale", NDSS 2025) and extends it to answer one question: *can reputation-based cloud IP allocation mechanisms be systematically manipulated, and how can cloud providers detect and mitigate strategic adversaries without relying on account rotation?*

This repository is the EIPSim artifact plus the project's additions. The upstream README follows below.

## What was added

| Component | Where |
|---|---|
| Reputation adversary: single-account, coordinated, low-and-slow and adaptive (bandit) attackers | `agents/reputationAdversaryAgent.go` |
| Passive per-account warm-up detector | `agents/warmupDetectorAgent.go` |
| Segmented-Recent, a recency-weighted Segmented in two variants | `policies/segmented.go` (`RecencyAlpha = 0` is the original policy) |
| Per-agent metrics, measurement window and per-run seed | `simulator/simulator.go`, `simulator/stats.go` |
| Fix: expired configuration was counted as a live hit | `types/ipinfo.go` |
| Experiment harness | `cmd/reputation-experiment/` |
| Analysis and figures | `results/m1_summary.py`, `results/analyze_m3.py`, `results/extra_checks.py`, `results/talk_figs.py` |
| Testbed notebooks | `notebooks/chameleon_eipsim_reproduction.ipynb` (reproduction), `notebooks/chameleon_m3_framework.ipynb` (framework) |
| Milestone 1 driver and walk-throughs | `cmd/figdata/`, `cmd/walkthrough/`, `cmd/walkthrough-scaled/` |

The evaluation suite (`eval/`), the autoscale and trace agents, the naive adversary, and the LRU, Random and Tagged policies are upstream code.

## Requirements

- Go 1.21 or later (the full-scale run used 1.23.4).
- Python 3.12 with `pip install -r requirements.txt` for the analysis.
- No dataset. The project's experiments use EIPSim's synthetic tenants. Only `eval/borg_trace_test.go` and `notebooks/chameleon_eipsim_reproduction.ipynb` need the Borg trace (see the note in the upstream README below).

## Check the code

```
go build ./...
go test ./agents ./policies ./types -count=1
go test ./policies -run ForgetsWarmup -v -count=1
```

The last command prints both policies' scores as a warm-up is forgotten.

## Two-attacker demo (about 30 s on 16 threads)

```
go run ./cmd/reputation-experiment -grid m3 -only C2,C5-7d -tenants 6000 -out demo "-dryrun=false"
python -X utf8 results/analyze_m3.py --out demo/m3 demo/reputation-m3-only-C2_C5-7d.jsonl
```

Expect a yield on Segmented under 0.5% for C2 and about 11% for C5-7d. A fixed seed does not fix the output, because Go randomises map iteration, so values move a little between runs.

## Reproduce the results

The harness prints its plan and runs nothing unless `-dryrun=false` is given. The quotes around it are for PowerShell.

1. **The paper's own suite at full scale** (the Milestone 1 reproduction: 789 simulations including the Borg trace, 7 h 26 min on 96 threads with 76 GiB): run `notebooks/chameleon_eipsim_reproduction.ipynb` in Chameleon's Jupyter. It clones the unmodified artifact itself. `python -X utf8 results/m1_summary.py` then summarises the raw results and checks them against the artifact's own output.

2. **The framework's grid at full scale** (120,000 tenants, 330 runs, about 4 h on 96 threads with 58 GiB of memory). Run `notebooks/chameleon_m3_framework.ipynb` in Chameleon's Jupyter, or on any large machine:

   ```
   go run ./cmd/reputation-experiment -grid m3 -tenants 120000 -seeds 5 -segrec 0.8:rel,0.5:alloc -workers 46 -out full "-dryrun=false"
   ```

3. **6,000-tenant runs**: the one-seed pilot that chose the Segmented-Recent variants, the robustness grid (660 runs, about 21 min on 16 threads) and its C4 re-run:

   ```
   go run ./cmd/reputation-experiment -grid pilot -tenants 6000 -out rerun "-dryrun=false"
   go run ./cmd/reputation-experiment -grid m3 -tenants 6000 -seeds 10 -out rerun "-dryrun=false"
   go run ./cmd/reputation-experiment -grid m3 -tenants 6000 -seeds 10 -only C4 -out rerun "-dryrun=false"
   ```

4. **Analysis** of the runs in this repository:

   ```
   python -X utf8 results/analyze_m3.py results/chameleon-m3/run/results/reputation-m3.jsonl --out results/m3-120k
   python -X utf8 results/analyze_m3.py results/reputation/reputation-m3.jsonl results/reputation/reputation-m3-only-C4.jsonl --out results/m3
   python -X utf8 results/analyze_m3.py --pilot results/reputation/reputation-pilot.jsonl
   python -X utf8 results/extra_checks.py results/chameleon-m3/run/results/reputation-m3.jsonl
   ```

| Results | Where |
|---|---|
| Full-scale reproduction of the paper's suite (Milestone 1): raw results, figures, logs, executed notebook (account identifiers removed) | `results/chameleon-m1/` |
| Full-scale framework run: raw JSONL, environment, logs and executed notebook (account identifiers removed) | `results/chameleon-m3/` |
| Full-scale framework summary, tables and figures | `results/m3-120k/` |
| 6,000-tenant runs: raw JSONL and logs | `results/reputation/` |
| 6,000-tenant summary, tables and figures | `results/m3/` |
| First pass of the reproduction at 5,000 tenants: log and figures | `results/figdata.log`, `results/eipsim_figures.pdf` |

## Headline results (full scale)

- **Reproduction:** against a 10,000-account attacker, Segmented cuts latent-configuration yield by 83.5% relative to Random (paper: 83.8%) and Tagged by 46.6% (paper: 46.0%).

On the Segmented policy, mean of five seeds, against naive churn with the same 100 accounts:

- A seven-day warm-up before each burst raises the attacker's yield 9.6-fold over naive multi-account churn (0.74% to 7.14%).
- It earns 1.46 times the hits per IP-hour, or 1.33 times when warm-ups still in progress at the end of the run are charged too. With more than about 150 accounts, plain rotation earns more per IP-hour (reproduction, single runs).
- Segmented-Recent cuts that attack by 9% while more than doubling naive churn's yield: a trade-off, not a defence.
- The detector at k = 50 flags every seven-day account at a 0.41% false-positive rate and 0.13 precision, and nothing else in the grid earns significantly more per IP-hour than that churn. It cannot see rotation.

## Limitations

Tenants are synthetic, the reputation attackers use at most 100 accounts, and they were not run on the Borg trace (the artifact's own attacker was). IP-hours stand in for cost. Detector flags are scored but not acted on. At 6,000 tenants the attacker's bursts shrink but its warm-ups do not, so that grid is a robustness check and not the headline.

---

# EIPSim (README FROM SC)

EIPSim is a flexible simulator for cloud IP address pools. It allows simulation using both synthetic client behaviors (drawn from random distributions) and real-world traces (e.g., from Google's `clusterdata-2019` dataset).

# Requirements/Dependencies

*Note:* This repository does not include the Google Borg trace (`eval/borg_collections_normalized.csv.zst`). The upstream EIPSim artifact (https://github.com/ExpSecLab/eipsim, tag `ndss-artifact`) ships it via [Git LFS](https://git-lfs.com/). Only `eval/borg_trace_test.go` and `notebooks/chameleon_eipsim_reproduction.ipynb` need it, and that notebook clones the upstream repository itself. The reputation-manipulation framework (`cmd/reputation-experiment`, `notebooks/chameleon_m3_framework.ipynb`) uses synthetic tenants and does not need the trace.

EIPSim can run on any recent amd64 or arm64 CPU. Go tests are run in parallel; we recommend 4GB of memory per vCPU (Our tests were performed on an AWS `m6i.4xlarge` with 16 vCPU and 64GB memory). If you have insufficient memory, you can change the number of parallel jobs using the `-parallel n` flag.

EIPSim requires Go 1.18 or later. Dependencies (tools for decompressing input data) can be installed using

    go get ./...

Figure generation code relies on Python 3 and Matplotlib. This can be installed with

    pip3 install matplotlib

EIPSim can also be run using the included `Dockerfile`:

    docker build -t eipsim .
    docker run -it eipsim bash

# Reproducing Paper Results

All eval results from the paper are packaged as Go tests. They can be run as follows:

    go test -v ./eval/...  -bench . -timeout 10h

All tests take roughly 64 vCPU-hours to run (highly parallelizable).

Results will be stored as `.jsonl` files in the `eval/figs` directory. All figures can then be produced using

    cd eval && python3 figs.py

# Implementation Details

While the the scale of cloud computing as astronomical, the allocation of IP addresses occurs and can be simulated independently. While the space of these addresses is still quite large (~16M) for the largest AWS cloud region, this is still within the realm of exact simulation. To this end, EIPSim simulates concrete tenant and cloud provider behavior at IP- and second-level granularity.

Within this architecture, *Agents* perform the behavior of tenants, either by simulating tenant behavior or by replaying allocation traces from a previous run of the simulator or from actual tenants. The simulator fulfills IP allocation requests from these agents by referring to implementations of an *IP pool policy*. Each agent has the ability to allocate IPs under multiple tenant IDs, and the simulator treats these allocations as though they come from different tenants. While processing allocations, the simulator records statistics on the lifecycle of addresses, associated latent configuration, and adversarial objectives. Importantly, while these results are aggregated across addresses and tenants, they are a product of granular simulation of each tenant IP allocation.

## Tenant Agents

EIPSim relies on tenant agents (See `agents` folder) to perform the allocations of tenants. At each time-step (1s) the simulator allows each agent to perform actions. Benign behaviors can be simulated by one of two agents:

* The *benign tenant agent* simulates the allocation behavior of tenants scaling cloud resources. For each tenant managed by the agent, and at each time-step, the agent checks if the tenant should allocate or release IP addresses, and passes these actions back to the simulator.
* The *file agent* allows loading of tenant behaviors from a time-series file. This file contains the timestamps and tenant IDs of each IP allocation and release from either a previous run of EIPSim or recorded from a live cloud environment.


The *adversarial agent* is a specialized agent designed to simulate and analyze the behavior of a single- or multi-tenant adversary. The adversarial agent performs allocations exactly as it would on a real system (except that allocation requests are passed to the simulator instead of a cloud provider), and proceeds in several steps:

1. The agent requests IP addresses from the provider up to some quota (the maximum number of IPs it will hold at once). It records previous tenants and latent configuration associated with these for analysis (in reality an adversary would listen for network traffic or search DNS databases to identify these).
2. The agent holds these IPs for a fixed duration. In EIPSim, this is accomplished by performing no action when called by the simulator during this time.
3. The agent releases IPs that have been held for the specified duration back to the pool.
4. In the case of a multi-tenant adversary, new IPs are allocated under new tenant IDs. After a maximum tenant ID is reached, the adversary loops back to the initial tenant, simulating an adversary with access to only a fixed number of tenants.

While the techniques employed by the adversary could be performed by any cloud customer, the adversarial agent has access to the internal data structures of the simulator to be able to record time-series data on the functioning of the pool. For instance, when the agent allocates IP addresses it can access the list of previous tenants associated with that address (as this is used by our analysis). 

## Allocation Policies

When the simulator receives a request for an IP address from a tenant, it forwards it to an allocation policy (See `policies` folder) for servicing. While the simulator tracks what IP addresses are in use at any time, it is ultimate up to the policy to determine which free IP address is allocated to a given tenant. The policy receives the tenant ID associated with each allocation, but is not told the agent performing the request, or if the tenant is adversarial. The policy must also service all requests, though it may return any free IP for a given request.

The policy contains data structures that can track the history of a given IP address. For instance, the Segmented policy tracks the most recent tenant ID for each IP, the cooldown time, and the average allocation durations of tenants. When a tenant requests an IP address, it heuristically samples available IPs that best conform to the policy based on this data.

## Extending the EIPSim Framework
EIPSim supports expansion to new policies, behaviors, and adversaries as academics and practitioners continue to study cloud IP allocation. EIPSim defines `interface`s between components, and new components can be added either as part of the EIPSim package, or within a separate program that uses EIPSim as a library. EIPSim provides convenience functions to ease in the development of new components: for example, our studied allocation policies were implemented in an average of 71 lines of code, and new parameter sweep tests can be built on top of EIPSim in around 70 lines of code. We expect that, by encouraging the development of new components on top of our framework, the community can reach a unified means to compare threat models and defenses. EIPSim also supports allocation traces collected by cloud providers through custom agents. Practitioners can directly read allocations as tuples of $(T, t_a, t_r)$ and use EIPSim to simulate adversarial and pool behavior.

# Paper Reference

```
@inproceedings{pauley_secure_2025,
  address   = {San Diego, CA},
  title     = {Secure {IP} {Address} {Allocation} at {Cloud} {Scale}},
  booktitle = {2025 {Network} and {Distributed} {Systems} {Security} {Symposium} ({NDSS})},
  publisher = {Internet Society},
  author    = {Pauley, Eric and Domico, Kyle and Hoak, Blaine and Sheatsley, Ryan and Burke, Quinn and Beugin, Yohan and Kirda, Engin and McDaniel, Patrick},
  month     = feb,
  year      = {2025}
}
```
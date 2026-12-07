# Milestone 1 reproduction at full scale (Chameleon, 2026-11-23 to 24)

The EIPSim artifact's complete, unmodified evaluation suite (tag `ndss-artifact`, commit `433e04a`) at the paper's scale: 789 simulations, 445 on the synthetic workload with 120,000 tenants and 344 on the Borg trace (SHA-256 verified), plus the simulator-speed benchmark. One `compute_cascadelake_r` node at CHI@UC, 46 simulations at a time, 7 h 26 min of wall time, 289 CPU-hours, 76 GiB peak memory, Go 1.23.4. All tests passed. A first pass during Milestone 1 used 5,000 tenants (`results/figdata.log`).

| Path | Contents |
|---|---|
| `chameleon_eipsim_reproduction.executed.ipynb` | `notebooks/chameleon_eipsim_reproduction.ipynb` as executed, with its outputs |
| `figs/*.jsonl.gz` | Raw results, one JSON line per simulation (compressed from 302 MB) |
| `figs/*.pdf`, `figs/fourier.csv`, `figs/perf-100d.tex` | Figures and speed table as the artifact's own code wrote them |
| `run/` | Command, environment record, Go test log, time, `figs.py` output, figures as PNG |
| `runs.csv`, `accounts.csv`, `reductions.csv` | Summaries written by `results/m1_summary.py` |

Account identifiers (user name, project, lease, server and host IDs, node addresses, MAC address and SSH host key fingerprint) were replaced in the notebook and in `run/metadata.json`; the raw results contain none. The notebook's last cell, which releases the lease, failed because the kernel had been restarted; it produces no results.

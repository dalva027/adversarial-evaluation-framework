# Full-scale run on Chameleon (2026-11-26)

The 330-simulation grid behind the paper's full-scale results: 120,000 tenants, 964,107 addresses, 5 seeds, commit `5bc3cf8`, one `compute_cascadelake_r` node at CHI@UC, 4 h 06 min of wall time.

| Path | Contents |
|---|---|
| `chameleon_m3_framework.executed.ipynb` | `notebooks/chameleon_m3_framework.ipynb` as executed, with its outputs |
| `run/results/reputation-m3.jsonl` | Raw results, one JSON line per simulation |
| `run/metadata.json`, `run/time.txt`, `run/command` | Hardware, software versions, commit, command line, wall time and peak memory |
| `run/grid.log`, `run/analysis.txt` | Harness and analysis logs |
| `run/m3/` | Summary, tables and figures as produced on the node |

Account identifiers were replaced in the notebook and in `metadata.json`: the Chameleon user name and project, lease and server IDs, node IP addresses and the SSH host key fingerprint. Nothing else differs from the downloaded run; every other file is a byte-for-byte copy.

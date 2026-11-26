# Tools landscape: what could be used instead of (or alongside) EIPSim

Research date: 2026-10-10. Repository statistics (stars, forks, last commit, release tags) were read from the GitHub / GitLab / PyPI / Maven Central public APIs on that date; the human-readable page for each is linked. "Source reading" means I downloaded the file and read it; nothing in this note was compiled or executed.

Baseline facts about EIPSim used for comparison throughout:

- Repo: Go, BSD-3-Clause, 2 stars, 0 forks, created 2024-07-02, last commit 2024-08-25 ("Paper reference"), last push 2024-09-05 — [GitHub](https://github.com/MadSP-McDaniel/eipsim)
- Requirements and run command quoted from the README: "EIPSim requires Go 1.18 or later", traces ship via Git LFS, `go get ./...`, then `go test -v ./eval/...  -bench . -timeout 10h`; "All tests take roughly 64 vCPU-hours to run (highly parallelizable)"; "EIPSim simulates concrete tenant and cloud provider behavior at IP- and second-level granularity"; "our studied allocation policies were implemented in an average of 71 lines of code" — [EIPSim README](https://github.com/MadSP-McDaniel/eipsim/blob/main/README.md)
- Scalability (paper Table I, IP Scan Segmentation, 100 simulated days, one CPU thread): 100 IPs 500 ms; 1k 530 ms; 10k 2 s; 100k 14 s; 1M IPs 187 s (22 M allocations, 120k allocs/s); 10M IPs 2.3 ks (220 M allocations, 97k allocs/s) — [NDSS 2025 paper PDF](https://www.ndss-symposium.org/wp-content/uploads/2025-374-paper.pdf)

---

## 1. Is there any other open-source simulator built specifically for cloud/public IP pool allocation, IP reuse, elastic-IP churn, DHCP/IPAM pool behaviour or address-hopping defences? Does code exist for the Pauley et al. S&P 2022 simulation?

### Takeaway
I found no other public simulator built for cloud public-IP pool allocation; EIPSim appears to be the only one. The S&P 2022 simulation code was not released: the group's companion repository for that paper contains only traffic-analysis and figure code. The closest things in scope that the current shortlist misses are (a) ISC Kea, a production DHCP server with selectable address-allocation strategies and a bundled load generator, and (b) the INET DHCP server for OMNeT++, which is the direct counterpart of the ns-3 DHCP model.

### Cited Findings

**S&P 2022 simulation**
- The S&P 2022 paper evaluated IP Tagging by simulation: "We perform a brief experiment simulating policies on a cloud IP address pool. Simulated tenant agents allocate and deallocate IPs from the pool randomly up to a quota." Parameters reported: 673k IPs, 100k tenants with a new quota drawn every 10 minutes, an adversary holding IPs for 10 minutes with a quota of 60; policies compared were random, LRU and IP Tagging. No code-availability statement was found in the text examined (first 100,000 of 123,714 characters of the arXiv HTML; the final ~24k characters, mostly references/appendix, were not read) — [arXiv 2204.05122 via ar5iv](https://ar5iv.labs.arxiv.org/html/2204.05122)
- A companion repo exists: `MadSP-McDaniel/cloud-squatting`, described as "Analysis and figures for 'Measuring and Mitigating the Risk of IP Reuse on Public Clouds'", Python, 0 stars, created and last pushed 2024-08-18. Its README says "This repository contains analysis and figure code for measuring the traffic observed on public cloud IPs and determining prevalence of potential latent configuration." The full file tree (106 entries) is an `ipwatch/analysis` package of pcap passes (aws_traffic, blocklists, capture_stats, figures, Snort rule sets, tshark rules, small C++ pcap utilities); there is no pool, policy, tenant or simulator module, and `figures.py` contains no occurrence of "simulat", "tagging", "pool", "tenant", "policy" or "quota" — [cloud-squatting repo](https://github.com/MadSP-McDaniel/cloud-squatting)
- The research group's GitHub organisation lists 8 public repos (tessera, rebound, rebound-sample-workloads, pac, dmt, bfs, eipsim, cloud-squatting); only the last two concern IP reuse — [MadSP-McDaniel repositories](https://github.com/orgs/MadSP-McDaniel/repositories)
- The NDSS 2025 paper positions EIPSim as the released implementation and re-implements the earlier policies: "the RANDOM policy is implemented in practice by cloud providers [6], [7], and the LRU and TAGGED policies were proposed by a prior work [7]"; "we release both our models and policies as open source for use by providers" — [NDSS 2025 paper PDF](https://www.ndss-symposium.org/wp-content/uploads/2025-374-paper.pdf)

**Searches for other purpose-built simulators**
- GitHub repository search for "elastic ip simulator" returned 3 repos, of which only EIPSim is relevant (the other two are a protein-receptor simulator and a Verilog core) — [GitHub search](https://github.com/search?q=elastic+ip+simulator&type=repositories)
- GitHub repository searches for "ip address pool simulator", "ip reuse cloud simulation" and "ip allocation policy simulator" returned 0 repositories; "dhcp pool simulator" returned 1 unrelated coursework repo — [GitHub search](https://github.com/search?q=ip+address+pool+simulator&type=repositories)

**Nearest neighbours found**
- ISC Kea (production DHCPv4/v6 server, C++, 757 stars, last push 2026-10-09) has a pluggable-by-configuration address allocator: "A server function called an 'allocator' is responsible in Kea for finding an available address"; "The Kea DHCPv4 server provides configuration parameters to select different allocators at the global, shared-network, and subnet levels", selected with `"allocator": "random"`, `"iterative"` or `"flq"`. Documentation currently compares four: Iterative, Random, Free Lease Queue, Shared FLQ — [Kea ARM source, dhcp4-srv.rst](https://github.com/isc-projects/kea/blob/master/doc/sphinx/arm/dhcp4-srv.rst)
- Kea iterative allocator: "It remembers the last offered address and offers this address, increased by one, to the next client." Random allocator: "uses a uniform randomization function to select offered addresses from subnet pools ... In addition, it improves the server's resilience against attacks based on allocation predictability." FLQ: "tracks lease allocations and de-allocations and maintains a running list of available addresses for each address pool. It allows an available lease to be selected within a constant time" — [Kea ARM source, dhcp4-srv.rst](https://github.com/isc-projects/kea/blob/master/doc/sphinx/arm/dhcp4-srv.rst)
- The allocators were introduced in Kea 2.4.0: "Kea now supports three allocation strategies: iterative, random, and FLQ"; the random allocator "is somewhat slower but provides great resistance against scanning attacks, in particular when vast address space is available, such as in IPv6" — [Kea 2.4.0 release notes](https://ftp.isc.org/isc/kea/2.4.0/Kea-2.4.0-ReleaseNotes.txt)
- Kea ships a workload generator: "perfdhcp - DHCP benchmarking tool" (documentation build labelled Kea 3.3.3-git) — [perfdhcp man page](https://kea.readthedocs.io/en/latest/man/perfdhcp.8.html)
- INET (OMNeT++) has a `DhcpServer` module with parameters `numReservedAddresses` ("Number of addresses to skip at the start of the network's address range"), `maxNumClients`, `leaseTime`, `gateway`, `startTime` — [INET DhcpServer.ned](https://github.com/inet-framework/inet/blob/master/src/inet/applications/dhcp/DhcpServer.ned)
- INET's address choice is hard-coded in `DhcpServer::getAvailableLease`: honour the client's requested address if valid and not leased; otherwise loop `for (unsigned int i = 0; i < maxNumOfClients; i++)` from `ipAddressStart` upward and return the first lease that "exists but not allocated (e.g. expired or released)" or does not yet exist — i.e. lowest free address first — [INET DhcpServer.cc](https://github.com/inet-framework/inet/blob/master/src/inet/applications/dhcp/DhcpServer.cc)
- `niallrmurphy/simlir` simulates the IANA to RIR to LIR address-allocation hierarchy as a timeline-based discrete-event simulation; Python 2.4+ with the IPy library, GPL-2.0, 0 stars, single push on 2015-02-15; run with `./simulation.py`; the README warns "DO NOT BELIEVE ANY DATE THIS PROGRAM TELLS YOU" — [simlir](https://github.com/niallrmurphy/simlir)
- `MoeBuTa/MTDSimTime` is "A time-based simulator used for evaluating Moving Target Defence (MTD) techniques"; its `environment.yml` pins `simpy==4.0.1`, `networkx==2.5.1`, `python=3.9.13`; the related MTDSim branch is run as `python -m mtdnetwork.run -m IPShuffle -n 50 -e 10 -s 5 -l 3 results.json`; 3 stars, last push 2023-09-19, no licence detected by GitHub — [MTDSimTime](https://github.com/MoeBuTa/MTDSimTime)

### Inferences
- "No other purpose-built simulator exists" is a negative result from web search plus seven GitHub repository-search queries; it cannot rule out unpublished or differently named code, but nothing surfaced under the obvious terms, and the EIPSim authors themselves cite no comparable simulator.
- The S&P 2022 simulation should be described in the report as unreleased and superseded by EIPSim (which re-implements Random, LRU and Tagged), not as an independent comparison point.
- Kea is the nearest real-world analogue of EIPSim's "pluggable pool policy" idea: it is an address pool with three to four selectable strategies, one of them (random) explicitly motivated by resistance to allocation-predictability/scanning attacks, and it comes with a load generator. It is an emulation target rather than a simulator, runs in wall-clock time, and models DHCP leases bound to client identifiers rather than cloud tenants, so it complements rather than replaces a simulator.
- INET's lowest-free-address-first rule and Kea's iterative allocator are, in EIPSim terms, close to the worst case for latent-configuration exposure (a just-released low address is the next one handed out), which makes either a useful "naive baseline" illustration.
- MTDSimTime and simlir are topically adjacent (address shuffling defence; registry-level allocation) but small, dormant, and model different problems; they merit a sentence, not a demo.

### Gaps
- I did not read the last ~24k characters of the S&P 2022 arXiv text, nor the IEEE camera-ready version; a code link there cannot be fully excluded, though the companion repo's contents make it unlikely.
- I did not contact the authors or search Zenodo for an S&P 2022 artifact. The NDSS 2025 artifact is on Zenodo (DOI 10.5281/zenodo.13698654 per the paper's reference list) but I did not open it.
- Kea's current stable version number/date was not verified (a search hit titled "Announcing Kea 3.2, a new stable version" was seen but not opened; the ISC FTP directory lists up to 3.3.2).
- I found no simulator specifically for IPAM pool behaviour (NetBox, AWS VPC IPAM, OpenStack Neutron IPAM drivers are management systems, and I did not research them).

---

## 2. Per-tool profiles: what each models, language, licence, version, maintenance, policy plug-in mechanism, trace replay, scalability, limitations

### Takeaway
None of the eleven named tools models public IP addresses as an allocatable, history-carrying resource. They split into cloud resource simulators with pluggable VM/task placement (CloudSim, CloudSim Plus, OpenDC, iCanCloud, GreenCloud), general distributed-system or DES kernels (SimGrid, SimPy), packet-level network simulators that happen to contain a DHCP model (ns-3, OMNeT++/INET), and scheduler test-beds (kube-scheduler-simulator, Google's Omega simulator). Only CloudSim Plus ships Google-trace readers, and those target the 2011 trace, not clusterdata-2019.

### Cited Findings

**CloudSim (Cloudslab/cloudsim)**
- Java; 1,023 stars, 585 forks; last commit 2026-01-10; latest release "CloudSim v7.0.1" published 2025-08-04 (7.0.0 on 2025-02-05) — [CloudSim releases](https://github.com/Cloudslab/cloudsim/releases)
- Requires JDK 21 and Maven; build with `mvn clean install`; run an example with `mvn exec:java -pl modules/cloudsim-examples/ -Dexec.mainClass=org.cloudbus.cloudsim.examples.CloudSimExample1` — [CloudSim README](https://github.com/Cloudslab/cloudsim/blob/master/README.md)
- README feature list includes "modeling and simulation of large scale Cloud Computing data centers", "virtualized server hosts, with customizable policies for provisioning host resources to Virtual Machines", application containers, energy-aware resources, "data center network topologies and message-passing applications", federated clouds, and "Support for user-defined policies for allocation of hosts to Virtual Machines and policies for allocation of host resources to Virtual Machines" — [CloudSim README](https://github.com/Cloudslab/cloudsim/blob/master/README.md)
- Licence is unclear from the repo: GitHub detects no licence and there is no LICENSE file at the root; the core source header reads "Licence: GPL - http://www.gnu.org/copyleft/gpl.html" — [CloudSim.java](https://github.com/Cloudslab/cloudsim/blob/master/modules/cloudsim/src/main/java/org/cloudbus/cloudsim/core/CloudSim.java)
- Indicative speed, from the CloudSim Plus project's own (self-described as not "scientifically valid") comparison on a dual-core i7-4558U with 8 GB: CloudSim 4.0.0 took 23.9 min to simulate 1 datacenter, 20,000 hosts, 40,000 VMs, 50,000 cloudlets with the Simple (worst-fit) policy — [CloudSim Plus performance.md](https://github.com/cloudsimplus/cloudsimplus/blob/master/docs/performance.md)

**CloudSim Plus (cloudsimplus/cloudsimplus)**
- Java; GPL-3.0; 490 stars, 214 forks; last commit 2026-08-06 (a dependency bump); latest release v8.5.7 "Overall documentation review and update" published 2025-07-01; master is 9.0.0-SNAPSHOT — [CloudSim Plus releases](https://github.com/cloudsimplus/cloudsimplus/releases)
- Maven Central's latest published artifact is 8.5.7 (metadata lastUpdated 2025-07-01) — [Maven Central metadata](https://repo1.maven.org/maven2/org/cloudsimplus/cloudsimplus/maven-metadata.xml)
- Policy plug-in: `VmAllocationPolicy` interface with `setFindHostForVmFunction(BiFunction<VmAllocationPolicy, Vm, Optional<Host>>)`; shipped policies Simple (worst-fit), BestFit, FirstFit, Random, RoundRobin, BatchPlacementUnderloadedHosts plus a `migration` sub-package — [allocationpolicies package](https://github.com/cloudsimplus/cloudsimplus/tree/master/src/main/java/org/cloudsimplus/allocationpolicies)
- Trace replay: "Create simulations from Google Cluster Data trace files", linking to ClusterData2011_2; reader classes are `GoogleTaskEventsTraceReader`, `GoogleMachineEventsTraceReader`, `GoogleTaskUsageTraceReader`; no 2019-format reader appears in the directory listing — [traces/google package](https://github.com/cloudsimplus/cloudsimplus/tree/master/src/main/java/org/cloudsimplus/traces/google)
- Scalability figures (same informal benchmark): 20,000 hosts / 40,000 VMs / 50,000 cloudlets in 15.7 min (Simple), 15.7 min (BestFit) and 1.3 min (FirstFit) on CloudSim Plus 4.3.4 — [performance.md](https://github.com/cloudsimplus/cloudsimplus/blob/master/docs/performance.md)
- Documented limitation: the Simple and BestFit policies have worst-case O(N) host selection and "Such an implementation is not appropriate for large scale scenarios" — [VmAllocationPolicySimple.java](https://github.com/cloudsimplus/cloudsimplus/blob/master/src/main/java/org/cloudsimplus/allocationpolicies/VmAllocationPolicySimple.java)

**OpenDC (atlarge-research/opendc)**
- Kotlin; MIT; 131 stars, 72 forks; last commit 2026-10-08; newest version tag v2.4u ("Added separate Website", 2026-05-21), preceded by v2.4t (2026-05-12), v2.4g "Performance Improvements" (2025-12-07), v2.4f "GPUs and workflows" (2025-08-19) — [OpenDC releases](https://github.com/atlarge-research/opendc/releases)
- "OpenDC is a free and open-source platform for cloud datacenter simulation. It models compute workloads, scheduling policies, power consumption, carbon emissions, and failures using a discrete-event simulation engine." — [OpenDC docs index](https://github.com/atlarge-research/opendc/blob/master/docs/index.md)
- Policies are declared in the experiment JSON (`allocationPolicies`): type `prefab` (a built-in scheduler chosen by name, default `Mem`), type `filter` (a list of host filters, a list of weighers, and `subsetSize`, the "Number of top-ranked hosts to randomly pick the placement from"), or type `timeshift` (carbon-aware deferral) — [allocation-scheduling.md](https://github.com/atlarge-research/opendc/blob/master/docs/reference/input/allocation-scheduling.md)
- Trace replay: a workload is a "Path to the workload trace directory (a set of Parquet files)" of type `ComputeWorkload`, with optional `sampleFraction` — [workload.md](https://github.com/atlarge-research/opendc/blob/master/docs/reference/input/workload.md)
- The current tree's trace modules are only `opendc-trace-api`, `opendc-trace-parquet`, `opendc-trace-testkit` (no Google-format reader) — [opendc-trace directory](https://github.com/atlarge-research/opendc/tree/master/opendc-trace)

**SimGrid**
- C++ core with S4U (C++ and Python) and SMPI interfaces; "SimGrid is a Free Software distributed under the LGPL-2.1-only license"; documentation is for version 4.1 — [SimGrid docs](https://simgrid.org/doc/latest/)
- v4.1 released 2025-11-11 (v4.0 2025-03-11, v3.36 2024-09-09); GitHub mirror has 197 stars, 99 forks, last push 2026-10-10 — [SimGrid releases](https://github.com/simgrid/simgrid/releases)
- "SimGrid is a framework to simulate distributed computer systems"; there is no built-in allocation-policy interface: "The interaction with SimGrid is done by writing programs with the exposed functions to build your own simulator" — [SimGrid docs](https://simgrid.org/doc/latest/)
- Project claims: "SimGrid's simulation models and their implementations are fast and have low memory footprint" and its models "have been theoretically and experimentally evaluated and validated" — [simgrid.org](https://simgrid.org/)

**iCanCloud**
- "iCanCloud is a simulation platform aimed at modeling and simulating cloud computing systems"; the OMNeT++ catalogue lists it against OMNeT++ 4 / INET 2 and gives the install command `opp_env install icancloud-latest` — [OMNeT++ model catalogue](https://omnetpp.org/download-items/iCanCloud.html)
- Last SourceForge update 2015-02-17; latest file `iCanCloud_v1.0_20150216.tgz`; registered 2011-11-30; about 1 download per week — [SourceForge](https://sourceforge.net/projects/icancloudsim/)

**GreenCloud**
- "a sophisticated packet-level simulator for energy-aware cloud computing data centers with a focus on cloud communications", "an extension of the well-known NS2 network simulator", released under the GPL; latest download v2.1.2 as tarball or VM image; site copyright range 2010–2017 — [GreenCloud site](https://greencloud.gforge.uni.lu/)

**ns-3**
- "ns-3 is a discrete-event network simulator, targeted primarily for research and educational use"; "ns-3 is free software, licensed under the GNU GPLv2 license" — [nsnam.org About](https://www.nsnam.org/about/)
- Latest release ns-3.49, dated October 7, 2026 — [ns-3.49 release page](https://www.nsnam.org/releases/ns-3-49/)
- "ns-3 releases are made two or three times per year" — [ns-3 releases](https://www.nsnam.org/releases/)
- Primary repo on GitLab: 274 stars, 845 forks, last activity 2026-10-10; C++ — [GitLab nsnam/ns-3-dev](https://gitlab.com/nsnam/ns-3-dev)
- GitHub mirror: 564 stars, 673 forks, last push 2026-10-08 — [GitHub mirror](https://github.com/nsnam/ns-3-dev-git)

**OMNeT++ / INET**
- OMNeT++ 6.4.0 published 2026-05-07 (a 6.4.0 "AI & LLM Technology Preview" pre-release followed on 2026-05-27); 760 stars — [OMNeT++ releases](https://github.com/omnetpp/omnetpp/releases)
- Licence: Academic Public License; "Permission is hereby granted to use the Program free of charge for any noncommercial purpose, including teaching and research at universities"; commercial use requires a separate licence — [OMNeT++ licence](https://omnetpp.org/intro/license)
- INET 4.7.0 published 2026-07-07 (4.6.0 on 2026-02-20); 532 stars, 531 forks, last push 2026-10-09 — [INET releases](https://github.com/inet-framework/inet/releases)
- INET's DHCP server file carries `SPDX-License-Identifier: LGPL-3.0-or-later` — [DhcpServer.ned](https://github.com/inet-framework/inet/blob/master/src/inet/applications/dhcp/DhcpServer.ned)

**SimPy**
- "SimPy is a process-based discrete-event simulation framework based on standard Python"; "SimPy is released under the MIT License"; stated limits: "Though it is theoretically possible to do continuous simulations with SimPy, it has no features that help you with that. Also, SimPy is not really required for simulations with a fixed step size and where your processes don't interact with each other or with shared resources." — [SimPy README](https://gitlab.com/team-simpy/simpy/-/blob/master/README.rst)
- Latest PyPI release 4.1.2, uploaded 2026-05-24 (previous: 4.1.1 on 2023-11-13, 4.1.0 on 2023-11-06); requires Python >= 3.8 — [PyPI simpy](https://pypi.org/project/simpy/)
- Source lives on GitLab: 122 stars, 84 forks, last activity 2026-07-14 — [GitLab team-simpy/simpy](https://gitlab.com/team-simpy/simpy)

**kubernetes-sigs/kube-scheduler-simulator**
- Go; Apache-2.0; 1,101 stars, 172 forks; latest release simulator/v0.4.0 published 2024-11-09; last commit 2025-09-21 — [releases](https://github.com/kubernetes-sigs/kube-scheduler-simulator/releases)
- Runs the real scheduler logic against a fake cluster: "Simulator runs with a fake cluster powered by KWOK"; pods "will be scheduled by the debuggable scheduler, and they'll get the annotations that explain how each Pod was evaluated by each scheduler plugin" — [README](https://github.com/kubernetes-sigs/kube-scheduler-simulator/blob/master/README.md)
- Getting started: `git clone git@github.com:kubernetes-sigs/kube-scheduler-simulator.git`, `cd kube-scheduler-simulator`, `make docker_up`, then "You can access the simulator in http://localhost:3000" — [README](https://github.com/kubernetes-sigs/kube-scheduler-simulator/blob/master/README.md)
- Policy plug-in via KubeSchedulerConfiguration, Scheduling Framework plugins, Extenders and a `PluginExtender`; workload input via "import resources in your cluster" and "record and replay the resources changes" — [README](https://github.com/kubernetes-sigs/kube-scheduler-simulator/blob/master/README.md)

**google/cluster-scheduler-simulator (Omega)**
- Scala; BSD-3-Clause; 173 stars, 52 forks; archived (read-only); last push 2022-06-03 — [repo](https://github.com/google/cluster-scheduler-simulator)
- It is the "lightweight" simulator from the Omega paper: it "generates synthetic cluster workloads from empirical parameter distributions ... simulates their scheduling and execution using a discrete event simulator"; it "does **not** simulate the actual execution of the tasks or variation in their runtime due to shared resources" — [README](https://github.com/google/cluster-scheduler-simulator/blob/master/README.md)
- Run with `bin/sbt run`; prerequisites listed are a JVM ("openjdk-6-jre and openjdk-6-jdk packages in mid-2013 Ubuntu"), Scala, and Python 2.6+ with matplotlib 1.0+ — [README](https://github.com/google/cluster-scheduler-simulator/blob/master/README.md)
- Trace input: "We unfortunately cannot provide the full input data used for our experiments"; for the public Google trace, "It should be straightforward to write scripts that extract the relevant data ... Although we do not provide such scripts" — [README](https://github.com/google/cluster-scheduler-simulator/blob/master/README.md)

**Other candidates noticed (not in the brief)**
- `kubernetes-sigs/kwok` ("Kubernetes WithOut Kubelet - Simulates thousands of Nodes and Clusters"): Go, Apache-2.0, 3,197 stars, last push 2026-10-10 — [kwok](https://github.com/kubernetes-sigs/kwok)
- `FC-Li/CloudSimPy` ("Datacenter job scheduling simulation framework"): Python, 256 stars, last push 2024-06-20 — [CloudSimPy](https://github.com/FC-Li/CloudSimPy)
- `alibaba/open-simulator` ("K8s cluster simulator for capacity planning"): Go, Apache-2.0, 268 stars, last push 2023-05-26 — [open-simulator](https://github.com/alibaba/open-simulator)
- `osukhoroslov/dslab`: Rust, Apache-2.0, 21 stars, last push 2025-03-15 — [dslab](https://github.com/osukhoroslov/dslab)

### Inferences
Digest of the above (my classification; "IP pool" = can it represent individual public addresses with per-address history without writing the model yourself):

| Tool | Unit simulated | IP pool? | Policy plug-in | Google trace | Alive in 2026? |
|---|---|---|---|---|---|
| EIPSim | IP x second | yes | Go interface | 2019 (bundled) | dormant since 2024-09 |
| CloudSim 7G | host / VM / cloudlet events | no | Java subclass | not verified | yes (release 2025-08) |
| CloudSim Plus | host / VM / cloudlet events | no | Java lambda or subclass | 2011 readers | commits yes; last release 2025-07 |
| OpenDC | host / task, power, carbon | no | JSON filters + weighers | own Parquet schema | yes (commits 2026-10) |
| SimGrid | actors, flow-level network | no (write it) | your own code | n/a | yes |
| iCanCloud | VM / hypervisor on OMNeT++ 4 | no | hypervisor module | n/a | no (2015) |
| GreenCloud | packets, energy (ns-2) | no | Tcl/C++ | n/a | no (site frozen 2017) |
| ns-3 | packets | DHCP leases, tiny pools | none without patching | n/a | yes (3.49, 2026-10-07) |
| OMNeT++/INET | packets | DHCP leases, tiny pools | none without patching | n/a | yes |
| SimPy | events (generic) | write it (Store) | Python code | n/a | yes (4.1.2, 2026-05) |
| kube-scheduler-simulator | pods on fake nodes | no | real scheduler plugins | n/a | slow (last commit 2025-09) |
| Omega simulator | jobs / tasks | no | Scala code | scripts not provided | archived |

- The mismatch is structural: cloud simulators treat placement as bin-packing of interchangeable capacity, whereas EIPSim's question depends on the identity and history of each address. Adapting CloudSim Plus means abusing "Host" as "IP address" (one VM per host) so that a `VmAllocationPolicy` becomes an address-selection policy.
- OpenDC is the most actively developed cloud simulator in the list and has the most declarative policy mechanism, but its filter/weigher model selects hosts by capacity attributes; expressing "least recently used" or "tagged to tenant" would need new Kotlin weighers.
- iCanCloud, GreenCloud and the Omega simulator are best treated as historical context: none has been updated in years and two depend on obsolete toolchains (OMNeT++ 4/INET 2, ns-2, openjdk-6/Python 2).

### Gaps
- OpenDC install/run commands: opendc.org returned HTTP 502 on three attempts on 2026-10-10, so I could not quote the official getting-started commands or confirm supported legacy trace formats.
- CloudSim's workload-trace support (PlanetLab traces are commonly cited) was not confirmed from the current README; CloudSim's licence is ambiguous (header says GPL; other sources I did not verify say otherwise).
- iCanCloud's licence was not shown on either page fetched. GreenCloud's v2.1.2 release date was not shown.
- SimGrid numeric scalability figures (hosts/actors) were not retrieved; the JPDC paper's HAL page blocked automated access.
- I did not find published scalability numbers for OpenDC, INET's DHCP model, or kube-scheduler-simulator.
- The Omega repo's exact archive date (a page fetch reported June 8, 2023) is not confirmed by the API, which only reports `archived: true`.

---

## 3. CloudSim Plus, ns-3 and SimPy in depth: prerequisites, first-run commands, and the pool-relevant APIs

### Takeaway
All three can be installed and run in minutes, but each has a trap for a demo: the CloudSim Plus examples repo currently tracks an unreleased 9.0.0 snapshot that needs JDK 25; ns-3's DHCP server has a fixed, non-configurable selection rule and, by my reading of the source, a lease-expiry countdown that stopped working in ns-3.47 to 3.49; SimPy has the right primitives (Store, FilterStore, PriorityStore) but `FilterStore` is a linear scan, so a per-IP pool at EIPSim scale needs care.

### Cited Findings

**CloudSim Plus: prerequisites and first run**
- Core README, opening line: "CloudSim Plus is a modern, up-to-date, full-featured and fully documented **Java 25** simulation framework." Build section of the same README: "CloudSim Plus is a Java 24 project that uses maven for build and dependency management. To build and run the project, you need JDK 24+ installed and an updated version of maven (such as 3.8.6+)." (the two statements disagree) — [CloudSim Plus README](https://github.com/cloudsimplus/cloudsimplus/blob/master/README.md)
- Examples README: "CloudSim Plus Examples is a Java 25 project that uses maven for build and dependency management. To build and run the project, you need JDK 25+ installed." — [cloudsimplus-examples README](https://github.com/cloudsimplus/cloudsimplus-examples/blob/master/README.md)
- Official commands: `git clone https://github.com/cloudsimplus/cloudsimplus-examples.git`; on Linux/macOS `./mvnw clean install` and `./mvnw dependency:resolve -Dclassifier=javadoc`; on Windows `mvnw.cmd clean install` and `mvnw.cmd dependency:resolve -Dclassifier=javadoc` — [cloudsimplus-examples README](https://github.com/cloudsimplus/cloudsimplus-examples/blob/master/README.md)
- Running: "To run some example, type the following command at a terminal inside the project's root directory: `sh bootstrap.sh package.ExampleClassName`. For instance, to run the `BasicFirstExample` you can type: `sh bootstrap.sh org.cloudsimplus.examples.BasicFirstExample`." — [cloudsimplus-examples README](https://github.com/cloudsimplus/cloudsimplus-examples/blob/master/README.md)
- What the script does: if no jar exists it runs `mvn clean install`, then `java -cp target/cloudsimplus-examples-*-with-dependencies.jar "$1"` — [bootstrap.sh](https://github.com/cloudsimplus/cloudsimplus-examples/blob/master/bootstrap.sh)
- As a dependency: Maven `<groupId>org.cloudsimplus</groupId> <artifactId>cloudsimplus</artifactId> <version>LATEST</version>`; Gradle `implementation 'org.cloudsimplus:cloudsimplus:LATEST'` — [CloudSim Plus README](https://github.com/cloudsimplus/cloudsimplus/blob/master/README.md)
- Version facts behind the trap: the examples `pom.xml` on master declares version `9.0.0-snapshot`, `maven.compiler.release` 25, and depends on `cloudsimplus` at `${project.version}`; the examples repo's newest tag is v8.0.0 and its last commit is 2025-11-13 — [examples pom.xml](https://github.com/cloudsimplus/cloudsimplus-examples/blob/master/pom.xml)
- The released 8.5.7 core was compiled with `<release>17</release>`; master is `9.0.0-SNAPSHOT` with `<release>25</release>` — [pom.xml at v8.5.7](https://github.com/cloudsimplus/cloudsimplus/blob/v8.5.7/pom.xml)

**CloudSim Plus: VmAllocationPolicy and custom host selection**
- `VmAllocationPolicy` is declared `public sealed interface VmAllocationPolicy`; it exposes `Optional<Host> findHostForVm(Vm vm)` ("Finds a suitable Host that has enough resources to place a given VM. Internally it may use a default implementation or one set in runtime") and `VmAllocationPolicy setFindHostForVmFunction(BiFunction<VmAllocationPolicy, Vm, Optional<Host>> findHostForVmFunction)` ("Sets a BiFunction that selects a Host for a given Vm") — [VmAllocationPolicy.java](https://github.com/cloudsimplus/cloudsimplus/blob/master/src/main/java/org/cloudsimplus/allocationpolicies/VmAllocationPolicy.java)
- `VmAllocationPolicyAbstract` is `public non-sealed abstract class`; it has a constructor taking the same `BiFunction`, a `final` setter, and dispatches with `findHostForVmFunction == null ? defaultFindHostForVm(vm) : findHostForVmFunction.apply(this, vm)`; subclasses implement `protected abstract Optional<Host> defaultFindHostForVm(Vm vm)` — [VmAllocationPolicyAbstract.java](https://github.com/cloudsimplus/cloudsimplus/blob/master/src/main/java/org/cloudsimplus/allocationpolicies/VmAllocationPolicyAbstract.java)
- Shipped policies and their own descriptions: Simple "chooses, as the host for a VM, that one with the fewest PEs in use. It is therefore a Worst-Fit policy"; BestFit chooses "the one with the highest number of PEs in use, which has enough free PEs"; FirstFit "finds the first Host having enough resources", best case O(1), worst case O(N); Random "finds a random Host having suitable resources"; RoundRobin "finds the next Host having suitable resources to place a given VM circularly" — [allocationpolicies package](https://github.com/cloudsimplus/cloudsimplus/tree/master/src/main/java/org/cloudsimplus/allocationpolicies)
- The README's minimal scenario notes that a datacenter "Uses a VmAllocationPolicySimple by default to allocate VMs" — [CloudSim Plus README](https://github.com/cloudsimplus/cloudsimplus/blob/master/README.md)

**ns-3: prerequisites and first run (ns-3.49 documentation)**
- Minimum tool versions: "clang++ (version 17 or greater) or g++ (version 11.1 or greater)", "python3 version >=3.10", "cmake version >=3.25" — [ns-3.49 tutorial, Getting Started](https://www.nsnam.org/docs/release/3.49/tutorial/html/getting-started.html)
- Download: `git clone https://gitlab.com/nsnam/ns-3-dev.git`; the tarball example in the 3.49 tutorial still reads `wget https://www.nsnam.org/release/ns-3.45.tar.bz2` / `tar xjf ns-3.45.tar.bz2` (stale version number in the docs) — [ns-3.49 tutorial, Getting Started](https://www.nsnam.org/docs/release/3.49/tutorial/html/getting-started.html)
- The 3.49 source archive is published as `ns-3.49.tar.bz2` on the release page — [ns-3.49 release page](https://www.nsnam.org/releases/ns-3-49/)
- Build: `./ns3 configure --build-profile=debug --enable-examples --enable-tests` then `./ns3 build`; tests: `./test.py --no-build`; first program: `./ns3 run hello-simulator` (expected output "Hello Simulator") — [ns-3.49 tutorial, Getting Started](https://www.nsnam.org/docs/release/3.49/tutorial/html/getting-started.html)
- Quick-start alternative: `./ns3 configure --enable-examples --enable-tests`, `./ns3 build`, `./test.py` — [ns-3 installation guide, Quick Start](https://www.nsnam.org/docs/installation/html/quick-start.html)
- Windows: "There are two documented ways to use ns-3 on Windows: the Windows Subsystem for Linux (WSL) or via the Msys2/MinGW64 toolchain"; "ns-3 is not fully compatible with Visual Studio IDE / MSVC compiler"; "Note that ns-3 emulation features using WSL2 are not tested/supported" — [ns-3 installation guide, Windows](https://www.nsnam.org/docs/installation/html/windows.html)

**ns-3: the DHCPv4 model in internet-apps**
- Scope per the model documentation: follows RFC 2131 and RFC 2132; supports DISCOVER, OFFER, REQUEST, ACK, NACK and BootP options 1, 50, 51, 53, 54, 58, 59, 255; "the implementation does not support the use of a DHCP Relay yet"; "One client application can be installed on only one netdevice in a node"; helper in `dhcp-helper.{h,cc}`, example `src/internet-apps/examples/dhcp-example.cc`, test `src/internet-apps/test/dhcp-test.cc` — [ns-3 model library, Internet Applications](https://www.nsnam.org/docs/models/html/internet-apps.html)
- The message-type enum contains only DHCPDISCOVER, DHCPOFFER, DHCPREQ, DHCPACK, DHCPNACK; there is no RELEASE, DECLINE or INFORM — [dhcp-header.h](https://github.com/nsnam/ns-3-dev-git/blob/master/src/internet-apps/model/dhcp-header.h)
- `DhcpServer` attributes: `LeaseTime` (default 30 s), `RenewTime` (15 s), `RebindTime` (25 s), `PoolAddresses`, `FirstAddress`, `LastAddress`, `PoolMask`, `Gateway` — [dhcp-server.cc, ns-3.49](https://gitlab.com/nsnam/ns-3-dev/-/blob/ns-3.49/src/internet-apps/model/dhcp-server.cc)
- Pool initialisation: at start the server appends every address from `m_minAddress` upward (skipping its own) with `m_availableAddresses.push_back(poolAddress)`, so the free list is in ascending order — [dhcp-server.cc, ns-3.49](https://gitlab.com/nsnam/ns-3-dev/-/blob/ns-3.49/src/internet-apps/model/dhcp-server.cc)
- Selection rule in `SendOffer`, in order: (1) if the client's hardware address is already in `m_leasedAddresses` ("We know this client from some time ago") it is offered the same address again and removed from the expired list; (2) otherwise "use an address never used before (if there is one)": `offeredAddress = m_availableAddresses.front(); m_availableAddresses.pop_front();`; (3) otherwise "there's still hope: reuse the old ones": `DhcpChaddr oldestChaddr = m_expiredAddresses.back(); m_expiredAddresses.pop_back();` and the old owner's record is erased; (4) if nothing is available no offer is sent — [dhcp-server.cc, ns-3.49](https://gitlab.com/nsnam/ns-3-dev/-/blob/ns-3.49/src/internet-apps/model/dhcp-server.cc)
- Lease expiry: `TimerHandler` reschedules itself every simulated second (`Simulator::Schedule(Seconds(1), &DhcpServer::TimerHandler, this)`), walks every entry of `m_leasedAddresses`, decrements the remaining seconds, and on reaching zero logs "Address leased state expired, address removed" and does `m_expiredAddresses.push_front(k)`. An expired address is not returned to `m_availableAddresses`; it stays bound to the old client until case (3) above reclaims it — [dhcp-server.cc, ns-3.49](https://gitlab.com/nsnam/ns-3-dev/-/blob/ns-3.49/src/internet-apps/model/dhcp-server.cc)
- Renewal: on a REQUEST from a known client the server does `(iter->second.second) += m_lease.GetSeconds();` and ACKs; an unknown or erased client gets a NACK — [dhcp-server.cc, ns-3.49](https://gitlab.com/nsnam/ns-3-dev/-/blob/ns-3.49/src/internet-apps/model/dhcp-server.cc)
- Configurability: the containers are private type aliases (`LeasedAddress = std::map<DhcpChaddr, std::pair<Ipv4Address, uint32_t>>`, `ExpiredAddress = std::list<DhcpChaddr>`, `AvailableAddress = std::list<Ipv4Address>`); the header declares no virtual selection method and no callback or attribute for the policy; the only override is `AddStaticDhcpEntry(Address macAddr, Ipv4Address addr)`, which pins an address with `PERMANENT_LEASE` — [dhcp-server.h, ns-3.49](https://gitlab.com/nsnam/ns-3-dev/-/blob/ns-3.49/src/internet-apps/model/dhcp-server.h)
- Version difference in the expiry loop: ns-3.46 and earlier iterate with `for (i = m_leasedAddresses.begin(); i != m_leasedAddresses.end(); i++)` and `i->second.second--`; ns-3.47, 3.48, 3.49 and current master use `for (auto [k, v] : m_leasedAddresses)` followed by `v.second--` — [dhcp-server.cc, ns-3.46](https://gitlab.com/nsnam/ns-3-dev/-/blob/ns-3.46/src/internet-apps/model/dhcp-server.cc); compare [dhcp-server.cc, ns-3.47](https://gitlab.com/nsnam/ns-3-dev/-/blob/ns-3.47/src/internet-apps/model/dhcp-server.cc)
- `DhcpClient` attributes `RTRS` (5 s), `Collect` (5 s), `ReRequest` (10 s), `Transactions`; trace sources `NewLease` and `ExpireLease`; on lease timeout the client schedules `RemoveAndStart`, which removes its address and restarts discovery — [dhcp-client.cc](https://github.com/nsnam/ns-3-dev-git/blob/master/src/internet-apps/model/dhcp-client.cc)
- `DhcpHelper` API: `SetClientAttribute`, `SetServerAttribute`, `InstallDhcpClient(Ptr<NetDevice>)` / `(NetDeviceContainer)`, `InstallDhcpServer(...)`, `InstallFixedAddress(...)` — [dhcp-helper.h](https://github.com/nsnam/ns-3-dev-git/blob/master/src/internet-apps/helper/dhcp-helper.h)
- Stock example: router R0 is the DHCP server at 172.30.0.12 serving pool 172.30.0.0/24 with range 172.30.0.10 to 172.30.0.15 and gateway 172.30.0.17; three clients N0, N1, N2, with N2 given a static entry 172.30.0.14 via `AddStaticDhcpEntry`; server starts at 0 s, clients at 1 s, a UDP echo client at 10 s; `stopTime = Seconds(20)` and `Simulator::Stop(stopTime + Seconds(10))`; command-line flags `verbose` and `tracing` — [dhcp-example.cc](https://github.com/nsnam/ns-3-dev-git/blob/master/src/internet-apps/examples/dhcp-example.cc)
- The example's build target is named `dhcp-example` (`build_lib_example(NAME dhcp-example ...)`) — [examples/CMakeLists.txt](https://github.com/nsnam/ns-3-dev-git/blob/master/src/internet-apps/examples/CMakeLists.txt)
- The unit test stops at 21 s and asserts only the addresses reported by the clients' `NewLease` trace; it does not exercise expiry or reuse — [dhcp-test.cc](https://github.com/nsnam/ns-3-dev-git/blob/master/src/internet-apps/test/dhcp-test.cc)
- The only ns-3 GitLab issue matching "DhcpServer" is #243 "DHCP client not robust to link change events" (closed, 2020) — [ns-3 issues search](https://gitlab.com/nsnam/ns-3-dev/-/issues/?search=DhcpServer&state=all)

**SimPy: prerequisites and first run**
- "SimPy runs on Python 3 (>= 3.8). PyPy3 is also supported."; install with `pip install simpy`; run the test suite with `py.test --pyargs simpy` — [SimPy installation docs](https://simpy.readthedocs.io/en/latest/simpy_intro/installation.html)
- README variant: `python -m pip install simpy`; tests via `python -m tox` — [SimPy README](https://gitlab.com/team-simpy/simpy/-/blob/master/README.rst)

**SimPy: primitives relevant to a pool**
- Three categories: Resources ("can be used by a limited number of processes at a time"), Containers ("model the production and consumption of a homogeneous, undifferentiated bulk"), Stores ("allow the production and consumption of Python objects") — [SimPy shared-resources guide](https://simpy.readthedocs.io/en/latest/topical_guides/resources.html)
- `Resource`: "conceptually a semaphore. Its only parameter – apart from the obligatory reference to an Environment – is its capacity"; `PriorityResource` adds integer priorities ("smaller numbers mean a higher priority"); `PreemptiveResource` adds a `preempt` flag — [SimPy shared-resources guide](https://simpy.readthedocs.io/en/latest/topical_guides/resources.html)
- `Store`: "Resource with *capacity* slots for storing arbitrary objects. By default, the *capacity* is unlimited and objects are put and retrieved from the store in a first-in first-out order." Implementation: `put` appends to `self.items`; `get` does `self.items.pop(0)` — [simpy/resources/store.py](https://gitlab.com/team-simpy/simpy/-/blob/master/src/simpy/resources/store.py)
- `FilterStore`: "supporting filtered get requests ... Get requests can be customized with a filter function to only trigger for items for which said filter function returns True"; the filter "is a function receiving one item"; note "get requests of a FilterStore won't necessarily be triggered in the same order they were issued". Implementation: `for item in self.items: if event.filter(item): self.items.remove(item)` — [simpy/resources/store.py](https://gitlab.com/team-simpy/simpy/-/blob/master/src/simpy/resources/store.py)
- `PriorityStore`: "maintains items in sorted order such that the smallest items value are retrieved first", implemented with `heappush` / `heappop`; unorderable items are wrapped in `PriorityItem` — [simpy/resources/store.py](https://gitlab.com/team-simpy/simpy/-/blob/master/src/simpy/resources/store.py)

### Inferences
- **CloudSim Plus demo path.** Because examples master depends on an unreleased `9.0.0-snapshot` core while Maven Central stops at 8.5.7, a clean `mvnw clean install` of examples master may fail to resolve the core unless CloudSim Plus master is first built and installed locally with JDK 25. The lower-risk route is a small Maven project of your own depending on `org.cloudsimplus:cloudsimplus:8.5.7`, which targets Java 17 bytecode and should run on JDK 17, 21 or 25. I did not test either path. On Windows, `bootstrap.sh` needs a POSIX shell (Git Bash) and calls `mvn`, not the wrapper.
- **CloudSim Plus policy hook.** Since the interface is sealed and the abstract class is the only non-sealed implementer, a custom policy is either a lambda passed to `setFindHostForVmFunction` on an existing policy object, or a subclass of `VmAllocationPolicyAbstract` overriding `defaultFindHostForVm`. To imitate EIPSim, model each IP as a single-PE Host and each allocation as a one-PE VM; Random and FirstFit then map directly, LRU and Tagging need the lambda to consult your own per-host release-time and last-tenant maps. This is my design suggestion, not something the project documents.
- **What ns-3's hard-coded rule amounts to in EIPSim vocabulary.** Returning clients get their old address back (a per-client stickiness resembling IP Tagging); brand-new clients get never-used addresses in ascending order (sequential); only when the pool has been fully cycled does the server hand out the address whose lease expired longest ago (FIFO/LRU over expired leases, because entries are pushed at the front and popped from the back). So the stock model is effectively "Tagged with LRU fallback", cannot be switched to Random or Segmented without editing `SendOffer`, and has no explicit release message, so churn can only come from lease expiry.
- **Probable lease-expiry defect in ns-3.47 to 3.49.** In C++, `for (auto [k, v] : map)` copies each element, so `v.second--` decrements a temporary and the stored remaining-lease value never changes. If that reading is right, server-side leases in those releases never reach zero, `m_expiredAddresses` never fills, and once the fresh addresses run out new clients get no offer. ns-3.46 and earlier use an iterator and do decrement in place. I did not compile or run this, and found no upstream issue about it. For a demo of expiry and reuse, either use ns-3.46 or change the loop to `auto& [k, v]`, and confirm empirically (shrink the pool to two or three addresses, set a short `LeaseTime`, stop one client, start a new one).
- **ns-3 scale.** The server walks every lease once per simulated second, and every allocation is a four-packet exchange over a simulated link. A pool of 1M addresses over 100 days (8.64M seconds) would mean on the order of 10^12 loop iterations before any packet processing, versus EIPSim's 187 s for the same size. ns-3 is suited to showing protocol-level behaviour on tens to hundreds of addresses, not to policy sweeps.
- **Running the ns-3 example.** The docs give the pattern `./ns3 run <program>` and the target is `dhcp-example`, so `./ns3 run dhcp-example` should work after configuring with `--enable-examples`; the official DHCP page does not print that exact line.
- **SimPy mapping.** `Store` gives a FIFO/LRU pool for free (release = `put`, allocate = `get`). `PriorityStore` keyed on release time is an explicit LRU. `FilterStore.get(lambda ip: ip.last_tenant == t)` expresses IP Tagging, with a fallback `get()` when nothing matches. Random allocation has no primitive; the simplest route is a `Store` subclass whose `_do_get` pops a random index. `Resource` and `Container` only count capacity and cannot carry per-address history, so they suit utilisation questions but not latent-configuration questions.
- **SimPy scale.** `FilterStore` scans `self.items` linearly and `list.remove` is O(n), and `Store.get` uses `list.pop(0)`, also O(n). With hundreds of thousands of free addresses and tens of millions of allocations this will be far slower than EIPSim's Go implementation unless the free set is kept in a custom structure. Being event-driven, SimPy does not need EIPSim's one-second tick, which partly offsets this.

### Gaps
- Nothing here was executed. The ns-3 expiry defect, the CloudSim Plus snapshot-dependency problem, and all performance expectations need to be confirmed hands-on.
- I did not retrieve rendered Javadoc for CloudSim Plus (javadoc.io returned only the page shell); class descriptions are from source comments on master, which may differ slightly from 8.5.7.
- I did not check whether SimPy 4.1.2 changed any Store behaviour relative to 4.1.1; the source quoted is GitLab master.
- The SimPy docs pages fetched did not display a version number.

---

## 4. Which of these tools have been used in published security evaluations?

### Takeaway
CloudSim has an established record in co-residency (co-location) attack and defence studies, where VM allocation policy is the security control, which is the closest precedent to EIPSim's "allocation policy as defence". ns-3 and OMNeT++ are used for network-attack simulation (DDoS, botnets, MANET attacks), and SimPy underlies at least one moving-target-defence simulator. I found no security study using CloudSim Plus specifically, OpenDC, or the scheduler simulators.

### Cited Findings
- CloudSim, co-residency: Y. Han, J. Chan, T. Alpcan, C. Leckie, "Using Virtual Machine Allocation Policies to Defend against Co-Resident Attacks in Cloud Computing," IEEE Transactions on Dependable and Secure Computing, DOI 10.1109/TDSC.2015.2429132. The abstract frames the co-resident attack ("malicious users build side channels and extract private information from virtual machines co-located on the same server") and solving it through allocation policy — [University of Melbourne record](https://findanexpert.unimelb.edu.au/scholarlywork/1082857-usingvirtual-machine-allocation-policies-to-defend-against-co-resident-attacksin-cloud-computing)
- The same group's earlier conference paper, "Virtual machine allocation policies against co-resident attacks in cloud computing", is indexed with an abstract stating that the authors conducted extensive experiments on the widely used simulation platform CloudSim (seen in a search-result snippet; the repository page itself returned HTTP 403) — [RMIT research repository](https://research-repository.rmit.edu.au/articles/conference_contribution/Virtual_machine_allocation_policies_against_co-resident_attacks_in_cloud_computing/27391377)
- CloudSim, co-residency: X. Wang, L. Wang, F. Miao, J. Yang, "SVMDF: A Secure Virtual Machine Deployment Framework to Mitigate Co-Resident Threat in Cloud," IEEE ISCC 2019, DOI 10.1109/ISCC47284.2019.8969721: "Extensive experiments in CloudSim have shown that CRRVA can greatly reduce the allocation co-resident threat as well as balancing the load" — [CPS-VO record](https://archive.cps-vo.org/node/66285)
- ns-3, botnet DDoS: I. Obaidat, B. Kahn, F. Tavakoli, M. Sridhar, "Creating a Large-scale Memory Error IoT Botnet Using NS3DockerEmulator," DSN 2023. Its testbed DDoSim "leverages NS3DockerEmulator's Docker and NS-3 integration to load Docker containers with actual binaries and connect them over a simulated NS-3 network" — [NC A&T publication record](https://profiles.ncat.edu/en/publications/creating-a-large-scale-memory-error-iot-botnet-using-ns3dockeremu/)
- ns-3, DDoS defence comparison: CED3, "Comparative Evaluation of DDoS Defences", a methodology whose tests were "performed via simulation using the NS-3 software executing on a high performance computing cluster" (as summarised in search results) — [Cranfield repository](https://dspace.lib.cranfield.ac.uk/handle/1826/21380)
- ns-3, IoT intrusion detection: DDoShield-IoT uses Docker containers and ns-3 to mimic IoT environments and evaluate ML-based detection of Mirai DDoS traffic (as summarised in search results) — [NC A&T publication record](https://profiles.ncat.edu/en/publications/ddoshield-iot-a-testbed-for-simulating-and-lightweight-detection-/)
- OMNeT++/INET: NETA, "NETwork Attacks (NETA) is a framework devised to simulate attacks in heterogeneous networks using OMNeT++", delivered under GPL, based on INET 2.1.0; associated paper "NETA: Evaluating the Effects of NETwork Attacks. MANETs as a Case Study" (2013) — [OMNeT++ catalogue: NETA](https://omnetpp.org/download-items/NETA.html)
- SimPy: MTDSimTime, a moving-target-defence simulator (including an IP-shuffle technique in its MTDSim lineage), pins `simpy==4.0.1` in its environment — [MTDSimTime](https://github.com/MoeBuTa/MTDSimTime)

### Inferences
- The co-residency literature is the strongest justification for including a CloudSim-family tool: it is the same research pattern as EIPSim (an attacker repeatedly requests resources hoping to land next to, or on something previously used by, a victim; the provider's allocation policy is the defence; evaluation is by simulation). The report can argue that EIPSim plays for address allocation the role CloudSim played for VM placement.
- ns-3 and OMNeT++ security work is about traffic and protocol attacks, which is a different axis from allocation-policy security; their inclusion is defensible for fidelity contrast, not for precedent in this specific problem.
- These studies used CloudSim, not CloudSim Plus; if the demo uses CloudSim Plus, the report should say it is the maintained re-engineering of the tool used in that literature rather than the tool itself.

### Gaps
- Volume, issue and pages for Han et al. (commonly cited as vol. 14, no. 1, pp. 95–108, 2017) were not shown on the record I fetched; the CloudSim statement for the Han et al. conference paper comes from a search snippet, not a page I could open.
- A search summary mentioned an "AC-MOBFD" allocation strategy evaluated on CloudSim and OpenStack (attack efficiency reduced by 37.3%, VM coverage by 24.4%), but I could not tie it to a specific paper record; treat as unverified.
- I did not verify whether Azar et al., "Co-Location-Resistant Clouds" (CCSW 2014) or Nomad (CCS 2015) used CloudSim or bespoke simulators.
- No search was done for security studies built on SimGrid, OpenDC, iCanCloud or GreenCloud; "none found" for CloudSim Plus and the scheduler simulators reflects limited searching, not an exhaustive review. The other researcher's literature notes should take precedence here.

---

## 5. Practical non-simulator tools that address the same threat (dangling DNS records pointing at released cloud IPs)

### Takeaway
The practical tools are tenant-side detectors, not provider-side defences. Only Ghostbuster (and its PyPI clones) and CloudSquatting-Catc7er target the exact EIPSim threat of A records pointing at released cloud IPs; dnsReaper, BadDNS, OWASP Domain Protect and Microsoft's script are mainly CNAME/NS/service-fingerprint takeover scanners. All are point-in-time audits of one organisation's records and none changes how the provider reallocates addresses.

### Cited Findings

**Assetnote Ghostbuster**
- Purpose: "Eliminate dangling elastic IPs by performing analysis on your resources within all your AWS accounts." It "obtains all the DNS records present in all of your AWS accounts (Route53), and can optionally take in records via CSV input, or via Cloudflare", then "iterates through all of your AWS Elastic IPs and Network Interface Public IPs" and flags "subdomains that are pointing to dangling elastic IPs (IPs you no longer own)" — [Ghostbuster README](https://github.com/assetnote/ghostbuster/blob/master/README.md)
- Run: "Installing Ghostbuster is as simple as running: `pip install ghostbuster`. The CLI tool will then be accessible via the `ghostbuster` command. This requires a Python 3.x environment."; main command `ghostbuster scan aws` with options `--profile`, `--json`, `--slackwebhook`, `--records PATH`, `--cloudflaretoken`, `--regions`, `--exclude`, `--roles`/`--autoroles` — [Ghostbuster README](https://github.com/assetnote/ghostbuster/blob/master/README.md)
- Permissions it needs: `ec2:DescribeAddresses`, `ec2:DescribeNetworkInterfaces`, `route53:ListResourceRecordSets`, `route53:ListHostedZonesByName`, `route53:GetTrafficPolicyInstance`, `route53:GetTrafficPolicy` — [Ghostbuster README](https://github.com/assetnote/ghostbuster/blob/master/README.md)
- Stated limit: "In order for this tool to be effective, it must have a complete picture of your AWS environment. If it does not have a complete picture, it will lead to false positive findings." It also notes "While AWS frequently bans accounts that are attempting to perform this attack pattern, no long term fix has been released by AWS." — [Ghostbuster README](https://github.com/assetnote/ghostbuster/blob/master/README.md)
- Status: 279 stars, 36 forks, AGPL-3.0 per GitHub, last commit 2024-09-20 (a Cloudflare 3.x compatibility fix); no GitHub releases — [Ghostbuster repo](https://github.com/assetnote/ghostbuster)
- PyPI latest is 1.0.2, uploaded 2023-03-23, with licence metadata "Apache Software License 2.0" (conflicts with the repo's AGPL-3.0) — [PyPI ghostbuster](https://pypi.org/project/ghostbuster/)

**Punk Security dnsReaper**
- "DNS Reaper is yet another sub-domain takeover tool, but with an emphasis on accuracy, speed and the number of signatures in our arsenal! We can scan around 50 subdomains per second, testing each one with over 50 takeover signatures." — [dnsReaper README](https://github.com/punk-security/dnsReaper/blob/main/README.md)
- Run: `docker run punksecurity/dnsreaper --help`, or locally `pip install -r requirements.txt` then `python main.py --help` ("minimum version of Python that dnsReaper supports is 3.9, but 3.11 is recommended"). AWS: `docker run punksecurity/dnsreaper aws --aws-access-key-id <key> --aws-access-key-secret <secret>`; single domain: `docker run -it --rm punksecurity/dnsreaper single --domain <domain>` — [dnsReaper README](https://github.com/punk-security/dnsReaper/blob/main/README.md)
- Providers: "We currently support AWS Route53, Cloudflare, and Azure"; it can run in a pipeline and "exit Non-Zero if it detects a takeover is possible"; `--enable-unlikely` enables checks "with a high false positive rate" — [dnsReaper README](https://github.com/punk-security/dnsReaper/blob/main/README.md)
- Signature set is service- and record-pattern-based, for example `_generic_cname_found_but_unregistered.py`, `_generic_cname_found_doesnt_resolve.py`, `_generic_zone_missing_on_ns.py`, `aws_ns.py`, `elastic_beanstalk.py`, `microsoft_azure.py`, `github_pages.py`; no signature file is named for elastic IPs or A-record IP ownership — [dnsReaper signatures directory](https://github.com/punk-security/dnsReaper/tree/main/signatures)
- Status: 2,223 stars, 195 forks, AGPL-3.0, latest release 2.0.3 published 2025-10-06 — [dnsReaper releases](https://github.com/punk-security/dnsReaper/releases)

**Others**
- BadDNS (Black Lantern Security): "a standalone tool and BBOT module for detecting domain/subdomain takeovers of all kinds"; install `pip install baddns`, run `baddns <target>`; modules cname, ns, mx, nsec, references, txt, zonetransfer, dmarc, mta-sts, wildcard, spf; 447 stars, last push 2026-10-09 — [BadDNS README](https://github.com/blacklanternsecurity/baddns/blob/main/README.md)
- BadDNS PyPI latest 2.5.0 uploaded 2026-10-09, requires Python >= 3.10 — [PyPI baddns](https://pypi.org/project/baddns/)
- OWASP Domain Protect: the original repo (394 stars) was archived on 2024-12-23; its README now reads "OWASP Domain Protect has moved to terraform-aws-domain-protect" and is "now available as a Terraform Module" — [domain-protect](https://github.com/domain-protect/domain-protect)
- Microsoft `Get-DanglingDnsRecords` (PowerShell): "helps you list all domains with a CNAME associated with an existing Azure resource"; covers Front Door, Blob Storage, CDN, Public IP address DNS labels, Traffic Manager, Container Instances, API Management, App Service; needs at least Reader on subscriptions and Azure Resource Graph read access. Microsoft's preventive advice includes Azure DNS alias records, which make a record an empty record set when the underlying public IP is deleted, and Defender for App Service dangling-DNS alerts (page dated 2026-07-20) — [Microsoft Learn: subdomain takeover](https://learn.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover)
- CloudSquatting-Catc7er: "a tool designed to detect potential vulnerabilities caused by dangling DNS records", covering AWS, Azure, GCP, OCI, Yandex Cloud, Linode, Cloudflare; run `python catc7er.py <DOMAIN_OR_FILE>` and refresh provider ranges with `python catc7er.py update`; 6 stars, last push 2024-10-27 — [CloudSquatting-Catc7er](https://github.com/al-sultani/CloudSquatting-Catc7er)
- PyPI also hosts lookalike packages with near-identical descriptions (`ddfr`, `dnsdefender`, `syncdns`, `ghostbusterV4`) that I did not inspect — [PyPI ddfr](https://pypi.org/project/ddfr)

### Inferences
- These tools and EIPSim sit on opposite sides of the shared-responsibility line: the scanners help a tenant find its own stale records before an attacker does; EIPSim evaluates what the provider can do so that stale records are less likely to be reachable by an attacker. A report section can present them as complementary layers rather than alternatives.
- Ghostbuster's detection logic is an inventory diff (records minus owned IPs), so it cannot see records held in DNS providers it is not given, IPs owned through accounts it cannot read, or latent configuration other than DNS (firewall allow-lists, hard-coded IPs in clients), which EIPSim's "latent configuration" abstraction does include.
- dnsReaper, BadDNS and Microsoft's script are weak fits for the released-IP case specifically: a dangling A record still resolves and often still answers (to whoever holds the address now), so fingerprint-based CNAME checks do not flag it. dnsReaper is still worth demonstrating as the most popular and best-maintained general scanner, with that limitation stated.
- A like-for-like "demo" of these tools needs live cloud credentials or a mock DNS inventory (Ghostbuster's `--records` CSV input makes a credential-light demo possible only in combination with an AWS profile), so they are better shown as command walkthroughs than as experiments.

### Gaps
- I did not verify what the successor `terraform-aws-domain-protect` detects (the original project advertised A-record/Elastic IP checks, but the archived README no longer lists features).
- The BadDNS licence is stated inconsistently (GitHub reports AGPL-3.0; the README badge says GPLv3).
- I did not test whether dnsReaper's generic signatures catch any A-record-to-released-IP case; the statement that it does not is inferred from signature file names.
- Commercial offerings (attack-surface-management products, AWS/Azure native detections beyond those quoted) were not surveyed.

---

## 6. Canonical citations

### Takeaway
Every tool except SimPy and kube-scheduler-simulator has a paper its maintainers ask users to cite; SimPy and the Kubernetes simulator should be cited as software with URL and version.

### Cited Findings
- EIPSim: E. Pauley, K. Domico, B. Hoak, R. Sheatsley, Q. Burke, Y. Beugin, E. Kirda, P. McDaniel, "Secure IP Address Allocation at Cloud Scale," 2025 Network and Distributed System Security Symposium (NDSS), Internet Society, San Diego, CA, Feb. 2025 — [EIPSim README BibTeX](https://github.com/MadSP-McDaniel/eipsim/blob/main/README.md)
- S&P 2022 predecessor: E. Pauley, R. Sheatsley, B. Hoak, Q. Burke, Y. Beugin, P. McDaniel, "Measuring and Mitigating the Risk of IP Reuse on Public Clouds," 2022 IEEE Symposium on Security and Privacy (SP), DOI 10.1109/SP46214.2022.00094 — [cloud-squatting README BibTeX](https://github.com/MadSP-McDaniel/cloud-squatting/blob/main/README.md)
- CloudSim (original): R. N. Calheiros, R. Ranjan, A. Beloglazov, C. A. F. De Rose, R. Buyya, "CloudSim: A Toolkit for Modeling and Simulation of Cloud Computing Environments and Evaluation of Resource Provisioning Algorithms," Software: Practice and Experience (SPE), Volume 41, Number 1, Pages 23-50, Wiley Press, January 2011 — [CloudSim README](https://github.com/Cloudslab/cloudsim/blob/master/README.md)
- CloudSim (current, listed first by the maintainers): R. Andreoli, J. Zhao, T. Cucinotta, R. Buyya, "CloudSim 7G: An Integrated Toolkit for Modeling and Simulation of Future Generation Cloud Computing Environments," Software: Practice and Experience, 55(6):1041–1058, June 2025 — [CloudSim README](https://github.com/Cloudslab/cloudsim/blob/master/README.md)
- CloudSim Plus: "If you are using CloudSim Plus in your research, please make sure you cite this paper: M. C. Silva Filho, R. L. Oliveira, C. C. Monteiro, P. R. M. Inácio, and M. M. Freire. CloudSim Plus: a Cloud Computing Simulation Framework Pursuing Software Engineering Principles for Improved Modularity, Extensibility and Correctness, in IFIP/IEEE International Symposium on Integrated Network Management, 2017, p. 7." DOI 10.23919/INM.2017.7987304 — [CloudSim Plus README](https://github.com/cloudsimplus/cloudsimplus/blob/master/README.md)
- OpenDC: F. Mastenbroek, G. Andreadis, S. Jounaid, W. Lai, J. Burley, J. Bosch, E. van Eyk, L. Versluis, V. van Beek, A. Iosup, "OpenDC 2.0: Convenient Modeling and Simulation of Emerging Technologies in Cloud Datacenters," 21st IEEE/ACM CCGrid, Melbourne, May 10–13, 2021, pp. 455–464, DOI 10.1109/CCGrid51090.2021.00055 — [OpenDC CITATION.cff](https://github.com/atlarge-research/opendc/blob/master/CITATION.cff)
- SimGrid: H. Casanova, A. Giersch, A. Legrand, M. Quinson, F. Suter, "Versatile, Scalable, and Accurate Simulation of Distributed Applications and Platforms," Journal of Parallel and Distributed Computing, 74(10):2899–2917, 2014 — [ORNL publication record](https://impact.ornl.gov/en/publications/versatile-scalable-and-accurate-simulation-of-distributed-applica/)
- iCanCloud: A. Núñez, J. L. Vázquez-Poletti, A. C. Caminero, G. G. Castañé, J. Carretero, I. M. Llorente, "iCanCloud: A Flexible and Scalable Cloud Infrastructure Simulator," Journal of Grid Computing, 2012 — [UC3M e-Archivo record](https://e-archivo.uc3m.es/entities/publication/85e92310-d1d5-473a-8ad8-645e228b8c25)
- GreenCloud: D. Kliazovich, P. Bouvry, S. U. Khan, "GreenCloud: a packet-level simulator of energy-aware cloud computing data centers," The Journal of Supercomputing, 62(3):1263–1283, 2012 — [ORBilu record](https://orbilu.uni.lu/handle/10993/9269)
- ns-3: G. F. Riley, T. R. Henderson, "The ns-3 Network Simulator," in Modeling and Tools for Network Simulation, Springer, 2010, DOI 10.1007/978-3-642-12331-3_2 — [DOI record](https://doi.org/10.1007/978-3-642-12331-3_2)
- OMNeT++: A. Varga, R. Hornig, "An Overview of the OMNeT++ Simulation Environment," 1st International Conference on Simulation Tools and Techniques for Communications, Networks and Systems (SIMUTools 2008), Marseille, March 2008, DOI 10.4108/ICST.SIMUTOOLS2008.3027 — [TKN literature database](https://www.tkn.tu-berlin.de/bib/varga2008overview/)
- Omega / cluster-scheduler-simulator: M. Schwarzkopf, A. Konwinski, M. Abd-El-Malek, J. Wilkes, "Omega: flexible, scalable schedulers for large compute clusters," Proceedings of the 8th European Conference on Computer Systems (EuroSys 2013) — [simulator README](https://github.com/google/cluster-scheduler-simulator/blob/master/README.md)
- SimPy: the project README and documentation give a licence and mailing list but no paper or citation request — [SimPy README](https://gitlab.com/team-simpy/simpy/-/blob/master/README.rst)
- kube-scheduler-simulator: the README names no publication — [README](https://github.com/kubernetes-sigs/kube-scheduler-simulator/blob/master/README.md)

### Inferences
- Cite SimPy as software, for example: Team SimPy, "SimPy: Discrete event simulation for Python," version 4.1.2, 2026, https://simpy.readthedocs.io. Cite kube-scheduler-simulator as: Kubernetes SIG Scheduling, "kube-scheduler-simulator," simulator/v0.4.0, 2024, with the GitHub URL.
- For CloudSim, citing both the 2011 paper (the canonical one in the literature) and the 2025 CloudSim 7G paper (the maintainers' preferred one) is the safe choice.
- If INET's DHCP server is discussed, the INET Framework is normally cited by URL and version alongside the OMNeT++ paper.

### Gaps
- iCanCloud volume/issue/pages (commonly given as 10(1):185–209) were not shown on the record I fetched.
- I did not find an nsnam.org page prescribing a citation; Riley and Henderson (2010) is the conventional one.
- The S&P 2022 BibTeX in the authors' own repo gives pages "1523--1523"; the DBLP/IEEE page range (reported elsewhere as 558–575) should be checked by the literature researcher.

---

## 7. Which three tools are the most defensible comparison points?

### Takeaway
There is no like-for-like alternative to EIPSim, so any three comparison points are comparisons along different axes; the report should say that plainly. The planned trio (SimPy, CloudSim Plus, ns-3) is defensible if framed as three abstraction levels, but two substitutions deserve serious consideration: ISC Kea is closer in scope than ns-3 on the "configurable address-allocation policy" axis, and OpenDC is a stronger representative than CloudSim Plus on maintenance and declarative policy configuration, though it lacks CloudSim Plus's Google-trace readers and the CloudSim family's security-evaluation precedent.

### Cited Findings
- Only EIPSim surfaced as a purpose-built cloud IP pool simulator in repository searches — [GitHub search](https://github.com/search?q=elastic+ip+simulator&type=repositories)
- SimPy provides FIFO, filtered and priority object stores out of the box — [simpy/resources/store.py](https://gitlab.com/team-simpy/simpy/-/blob/master/src/simpy/resources/store.py)
- CloudSim Plus allows a host-selection function to be supplied at runtime and reads Google 2011 cluster traces — [VmAllocationPolicy.java](https://github.com/cloudsimplus/cloudsimplus/blob/master/src/main/java/org/cloudsimplus/allocationpolicies/VmAllocationPolicy.java)
- CloudSim (the parent of CloudSim Plus) has been used to evaluate allocation policies as a defence against co-resident attacks — [CPS-VO record for SVMDF](https://archive.cps-vo.org/node/66285)
- ns-3 contains an actual address-leasing model, but its selection rule is fixed in `SendOffer` and the class exposes no policy hook — [dhcp-server.h, ns-3.49](https://gitlab.com/nsnam/ns-3-dev/-/blob/ns-3.49/src/internet-apps/model/dhcp-server.h)
- Kea exposes selectable allocators (`iterative`, `random`, `flq`) and documents the random one as improving "resilience against attacks based on allocation predictability" — [Kea ARM source](https://github.com/isc-projects/kea/blob/master/doc/sphinx/arm/dhcp4-srv.rst)
- OpenDC had commits two days before this research date and configures allocation through JSON filters and weighers — [OpenDC allocation-scheduling.md](https://github.com/atlarge-research/opendc/blob/master/docs/reference/input/allocation-scheduling.md)

### Inferences
Ranking by how well each supports an honest comparison with EIPSim:

1. **SimPy (keep).** The most defensible of the three, because it is the only one in which EIPSim's own model can be rebuilt faithfully: a pool as a Store, tenants and the adversary as processes, policies as different `get` disciplines. That yields a direct functional and performance comparison (same scenario, same metrics) and shows what EIPSim adds over a generic DES kernel: purpose-built per-IP state, trace agents, adversary accounting, and speed. Risk: naive `FilterStore` use will be slow at scale, which is itself a reportable result.
2. **CloudSim Plus (keep, or swap for OpenDC with a stated reason).** Defensible as the representative of cloud resource-allocation simulators: it has the same architectural idea as EIPSim (workload agents, a pluggable allocation policy, trace replay) at the VM-to-host level, and its parent tool has precedent in allocation-policy security studies. Limits to state: no notion of addresses, Google 2011 rather than 2019 traces, last release mid-2025, examples repo tracking an unreleased snapshot. OpenDC is the alternative if the report values current maintenance and declarative policies over trace readers and security precedent.
3. **ns-3 (defensible, but the weakest fit; consider Kea instead or in addition).** ns-3 is the only one of the three that models address leasing as a protocol, so it illustrates the opposite trade-off: high protocol fidelity, a single hard-coded policy, tiny pools, and no route to policy experiments without patching C++. That contrast is legitimate, but it is a contrast, not an alternative way to answer EIPSim's question. Kea plus `perfdhcp` is closer in scope on the specific axis EIPSim cares about (choosing among allocation strategies for an address pool, with a security rationale for randomisation) and is trivially demonstrable, at the cost of not being a simulator. If the brief requires three simulators, keep ns-3 and mention Kea and INET's DhcpServer as the nearest neighbours; if it allows "tools", Kea is the more informative third demo.

Things the report should state explicitly whichever trio is used:
- No public tool other than EIPSim simulates cloud public-IP reuse; the S&P 2022 simulation was never released.
- The three comparison tools differ from EIPSim and from each other in unit of simulation, so runtime numbers are not directly comparable except for the SimPy re-implementation.
- For ns-3, name the exact version used and whether the expiry loop was patched.
- Tenant-side scanners (Ghostbuster, dnsReaper) address the same threat from the other side of the shared-responsibility boundary and are complements, not competitors.

### Gaps
- This ranking is my judgement from documentation and source reading; none of the candidate demos was run. A short spike on each (especially the ns-3 expiry behaviour and the CloudSim Plus build) should precede committing to the trio.
- I did not evaluate INET's DHCP model hands-on or check how hard a Kea plus perfdhcp demo is on Windows (Docker Desktop is present on this machine, which suggests it is feasible).
- Whether the course brief requires the comparison points to be simulators, rather than tools in general, is not known to me and decides the ns-3 versus Kea question.

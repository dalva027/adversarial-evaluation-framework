# CloudSim Plus: hands-on demo for the EIPSim tools comparison

Run on 2026-10-10. Project folder: `comparison/cloudsimplus/` (a `pom.xml`, three Java files, and `output/` with unedited console captures). Every number below that is called "measured" comes from a file in `output/`; anything else is labelled as exploratory, extrapolated, or read rather than run.

## 1. Summary

- **What ran:** CloudSim Plus 8.5.7 from Maven Central, on Oracle JDK 25.0.2, built with Apache Maven 3.9.16 unpacked into a scratch folder. Nothing was installed system-wide.
- **Stock demo:** the official `BasicFirstExample` compiled and ran on the first attempt (6 s first build including downloads, 3 s per run).
- **Case study:** EIPSim's question can be expressed with one Host per IP address, one VM per allocation and the pool policy as the `VmAllocationPolicy`. Five policies ran: the built-in FirstFit, RoundRobin and Random, a custom least-recently-released policy (LRU), and a custom lowest-free-index policy.
- **Result in one line:** over 20 seeds the four policies that spread allocations (FirstFit, RoundRobin, Random, LRU) give the attacker 89-93% new hosts per allocation and poison 11-13% of later benign allocations; the lowest-free-index policy gives 6% and 2%. FirstFit and RoundRobin are identical in every run.
- **What did not map cleanly:** a VM lifetime is not enforced by `vm.setLifeTime()` alone, and the way the upstream example makes it work is slow. Run time grows with the square of the pool size.
- **Scale reached:** with the stock API calls, 8,000 hosts and 35,045 VM lifecycles took 5.6 minutes for one policy. With a 9-line custom timer entity in place of two stock mechanisms, 200,000 hosts and 877,367 VM lifecycles took 68 seconds and 1.3 GB of heap. Ten million idle hosts do not fit in the default 7.8 GB heap.

## 2. Versions and machine

| Item | Version | Note |
|---|---|---|
| CloudSim Plus | 8.5.7 | `org.cloudsimplus:cloudsimplus`, the `<release>` in Maven Central's `maven-metadata.xml`, published 2025-07-01. Class files are Java 17 (major version 61). |
| Java | Oracle JDK 25.0.2 (build 25.0.2+10-LTS-69) | Used to compile (`--release 17`) and to run. |
| Apache Maven | 3.9.16 | Binary zip from Maven Central, unpacked in a scratch folder and called by path. SHA-512 checked on the first download. |
| Maven plugins | maven-compiler-plugin 3.14.0, exec-maven-plugin 3.6.4 | Pinned in `pom.xml`. |
| Transitive libraries | logback 1.5.18, slf4j-api 2.0.17, commons-math3 3.6.1 and others | Pulled in by the single CloudSim Plus dependency. The whole local Maven cache was 14 MB (40 jars). |
| API reference read | `cloudsimplus` tag `v8.5.7`; `cloudsimplus-examples` master at commit `4394086` (2025-11-13) | Read, not built. |
| Machine | Windows 11 Pro 10.0.26200, AMD Ryzen 7 9800X3D (8 cores, 16 threads), 32 GB RAM | JVM default maximum heap 7.8 GB. MB and GB in this document are binary units, as the JVM reports them. Each simulation runs on one thread. |

## 3. Commands to reproduce

Git Bash. The three blocks are the exact scripts that produced `output/`. `SCRATCH` holds the Maven download, the Maven cache and the compiled classes, so the project folder only receives the `output/*.txt` files.

Setup (a few seconds):

```bash
# Git Bash on Windows. Nothing is installed system-wide and no setting is changed permanently.
SCRATCH="${SCRATCH:-$HOME/AppData/Local/Temp/cloudsimplus-demo}"   # any folder outside the repository
DEMO="${DEMO:-/c/Users/Damian/Desktop/devStuff/NetworkProject/project9/repro-eipsim/comparison/cloudsimplus}"
mkdir -p "$SCRATCH" && cd "$SCRATCH"
curl -sSLO https://repo1.maven.org/maven2/org/apache/maven/apache-maven/3.9.16/apache-maven-3.9.16-bin.zip
unzip -q -o apache-maven-3.9.16-bin.zip
export JAVA_HOME="/c/Program Files/Java/jdk-25.0.2"   # this shell only; Maven reads JAVA_HOME, not PATH
MVN="$SCRATCH/apache-maven-3.9.16/bin/mvn"
# Compile if needed, then start a fresh JVM on the project classpath.
# The Maven cache and the build output both stay in $SCRATCH, so no target/ folder appears in the project.
run() { "$MVN" -q -B -Dmaven.repo.local="$SCRATCH/m2repo" -Ddemo.buildDir="$SCRATCH/build" compile exec:exec -Dexec.executable="$JAVA_HOME/bin/java" "-Dexec.args=-cp %classpath $*" 2>&1; }
cd "$DEMO" && mkdir -p output
```

Both demos (about 3 minutes):

```bash
# Demo 1: stock usage (about 3 s; the first call also downloads the dependencies, about 10 s)
run demo.BasicFirstExample > output/basic_first_example.txt

# Demo 2: case study
run demo.VmLifetimeProbe > output/vm_lifetime_probe.txt                  # which release mechanism works (3 s)
run demo.IpPoolCaseStudy checkLru > output/ip_pool_case_study.txt        # stock wiring, 5 policies (about 2 min)
{ run demo.IpPoolCaseStudy arrivals=timer release=timer checkLru
  run demo.IpPoolCaseStudy arrivals=delay release=timer policies=RoundRobin
  run demo.IpPoolCaseStudy arrivals=timer release=lifetime policies=RoundRobin
} > output/ip_pool_wiring.txt                                            # same scenario, other wirings (15 s)
{ run demo.IpPoolCaseStudy arrivals=timer release=timer seeds=20
  run demo.IpPoolCaseStudy arrivals=timer release=timer seeds=20 k=20
} > output/ip_pool_seeds.txt                                             # 20 seeds, two attacker sizes (10 s)
```

Larger runs (about 10 minutes; optional):

```bash
# Larger runs (about 10 min in total; the 8,000,000-host run needs about 7 GB of free RAM)
IDLE="utilisation=0.000001 simHours=1 attackStartHour=0.2 attackEndHour=0.5 k=1 policies=LRU"   # pool objects only
{ run demo.IpPoolCaseStudy hosts=4000 k=10 policies=RoundRobin
  run demo.IpPoolCaseStudy hosts=8000 k=20 policies=RoundRobin
  run demo.IpPoolCaseStudy arrivals=timer release=timer hosts=20000 k=50
  run demo.IpPoolCaseStudy arrivals=timer release=timer hosts=20000 k=50 simHours=96 policies=LRU
  run demo.IpPoolCaseStudy arrivals=timer release=timer hosts=200000 k=500 policies=RoundRobin,LRU
  run demo.IpPoolCaseStudy arrivals=timer release=timer hosts=8000000 $IDLE
  run demo.IpPoolCaseStudy arrivals=timer release=timer hosts=10000000 $IDLE
} > output/ip_pool_scale.txt
```

Notes on the commands:

- With Maven already installed, the short form `mvn -q compile exec:exec -Dexec.executable=java "-Dexec.args=-cp %classpath demo.BasicFirstExample"` also works. It writes a `target/` folder into the project, which the form above avoids through `-Ddemo.buildDir`.
- `exec:exec` starts a separate JVM, so the wall-clock times printed by the case study do not include Maven.
- The commands were only tried in Git Bash. PowerShell quoting of `-Dexec.args` was not tried.

**Check made after these notes were written.** I copied only `pom.xml` and `src/` to an empty folder, took the setup and demo blocks from this file, and ran them with a new scratch folder (fresh Maven download, empty cache). All five output files matched the delivered ones line for line once the wall-clock and heap columns were blanked. The stock wiring took 22.1 to 24.5 s per policy in that re-run, against 21.1 to 21.8 s in the delivered capture. The short Maven form above was also run there and printed the same stock-demo output. The larger-run block was not repeated in this check.

## 4. Demo 1: stock usage

`src/main/java/demo/BasicFirstExample.java` is the upstream `BasicFirstExample` with the package name, the `main` signature and one banner line changed. It builds one datacenter with one 8-core host, two 4-core VMs and four 2-core cloudlets, submits them through one broker and prints the standard results table.

Console output, `output/basic_first_example.txt` (15 log lines in the middle omitted):

```text
Library jar: cloudsimplus-8.5.7.jar | VERSION constant: "CloudSim Plus 8.5.1" | Java 25.0.2 (Oracle Corporation)

INFO
================== Starting CloudSim Plus 8.5.1 ==================

INFO  0.00: #Datacenter 1 is starting...
INFO  Broker 2 is starting...
INFO  Entities started.
INFO  0.00: DatacenterBrokerSimple2: List of 1 datacenters(s) received.
INFO  0.00: DatacenterBrokerSimple2: Trying to create Vm 0 inside #Datacenter 1
INFO  0.00: DatacenterBrokerSimple2: Trying to create Vm 1 inside #Datacenter 1
INFO  0.00: HostSimple: Vm 0 is booting up right away in Host 0/#DC 1, since no startup delay (boot time) was set.
INFO  0.00: VmAllocationPolicySimple: Vm 0 has been allocated to Host 0/#DC 1
INFO  0.00: HostSimple: Vm 1 is booting up right away in Host 0/#DC 1, since no startup delay (boot time) was set.
INFO  0.00: VmAllocationPolicySimple: Vm 1 has been allocated to Host 0/#DC 1
[... 15 INFO lines omitted: cloudlets sent to VMs, cloudlets finished, VMs destroyed ...]
INFO  Simulation: No more future events

INFO  CloudInformationService0: Notify all CloudSim Plus entities to shutdown.

INFO
================== Simulation finished at time 20.22 ==================



                                         SIMULATION RESULTS

|Cloudlet| Status|DC|Host|Host PEs |VM|   VM PEs|CloudletLen|FinishedLen|CloudletPEs|StartTime|FinishTime|ExecTime
|--------|-------|--|----|---------|--|---------|-----------|-----------|-----------|---------|----------|--------
|      ID|       |ID|  ID|CPU cores|ID|CPU cores|         MI|         MI|  CPU cores|  Seconds|   Seconds| Seconds
|       0|SUCCESS| 1|   0|        8| 0|        4|      10000|      10000|          2|      0.1|      20.1|    20.0
|       2|SUCCESS| 1|   0|        8| 0|        4|      10000|      10000|          2|      0.1|      20.1|    20.0
|       1|SUCCESS| 1|   0|        8| 1|        4|      10000|      10000|          2|      0.1|      20.1|    20.0
|       3|SUCCESS| 1|   0|        8| 1|        4|      10000|      10000|          2|      0.1|      20.1|    20.0
```

Two things to notice in this output. The 8.5.7 jar announces itself as "CloudSim Plus 8.5.1", because the version constant in the library was not updated. The VM is placed at t=0.00 but the broker acts on it at t=0.10: the datacenter acknowledges every placement after the minimum time between events, 0.1 s by default. The same 0.1 s offset shows up in the case study (5.2).

## 5. Demo 2: the IP pool expressed as hosts

Code: `src/main/java/demo/IpPoolCaseStudy.java` and `src/main/java/demo/VmLifetimeProbe.java`.

### 5.1 Mapping

| EIPSim concept | CloudSim Plus construct | How well it fits |
|---|---|---|
| One public IP in the pool | `HostSimple` with one 1000-MIPS core and 1024 MB RAM. Every VM asks for one core and 1024 MB, so a second VM never fits. | Works. CPU, RAM, bandwidth and storage have to be given values that mean nothing for an IP address. |
| One allocation | `VmSimple` submitted through a broker | Works. |
| Holding time | `vm.setLifeTime(seconds)` | Does not work alone. See 5.2. |
| Release | VM destruction frees the host. The policy sees it in `deallocateHostForVm`, user code in `addOnHostDeallocationListener`. | Works. |
| Pool policy | `VmAllocationPolicy`: built-in classes, a lambda passed to `VmAllocationPolicySimple`, or a subclass of `VmAllocationPolicyAbstract` | Works. This is the best-fitting part. |
| Benign tenants arriving over time | `vm.setSubmissionDelay(t)` for every VM before the run starts | Works, but run time grows quadratically. See 5.5. |
| Attacker that re-requests on release | One line in the deallocation listener: `broker.submitVm(newVm)` | Works. |
| Tenant identity per request | `vm.getBroker()`. Two brokers: one for all benign tenants together, one for the attacker. | Partial. Enough to tell attacker from benign. Individual benign tenants are not modelled. |
| Latent configuration, hit rate, Tagged and Segmented policies | Not modelled | Not attempted. |

The two custom policies, copied from `IpPoolCaseStudy.java`:

```java
    /** Least-recently-released pool, the same idea as EIPSim's FIFO policy: free hosts wait in a queue. */
    static final class LruPolicy extends VmAllocationPolicyAbstract {
        private ArrayDeque<Host> free;

        @Override protected Optional<Host> defaultFindHostForVm(final Vm vm) {
            if (free == null) free = new ArrayDeque<>(getHostList());
            final Host host = free.peek();
            if (host == null || !host.isSuitableForVm(vm)) return Optional.empty();
            return Optional.of(free.poll());
        }

        @Override public void deallocateHostForVm(final Vm vm) {
            final Host host = vm.getHost();
            super.deallocateHostForVm(vm);
            free.add(host);
        }
    }

    private static VmAllocationPolicy policy(final String name, final long seed) {
        return switch (name) {
            case "FirstFit" -> new VmAllocationPolicyFirstFit();
            case "RoundRobin" -> new VmAllocationPolicyRoundRobin();
            case "Random" -> new VmAllocationPolicyRandom(new UniformDistr(0, 1, seed));
            case "LRU" -> new LruPolicy();
            // Custom policy written as a plain host-selection function: always the lowest-numbered free host.
            case "LowestIndex" -> new VmAllocationPolicySimple(
                (p, vm) -> p.<Host>getHostList().stream().filter(host -> host.isSuitableForVm(vm)).findFirst());
            default -> throw new IllegalArgumentException("Unknown policy " + name);
        };
    }
```

One address request in the stock wiring, from the same file:

```java
    /** Submits one address request: a VM that asks for a host after {@code delay} and keeps it for {@code holdSeconds}. */
    private void request(final DatacenterBroker broker, final double delay, final double holdSeconds) {
        final Vm vm = new VmSimple(MIPS, 1).setRam(1024).setBw(100).setSize(1000);
        vm.setSubmissionDelay(delay);
        vm.setLifeTime(holdSeconds);
        vm.addOnHostAllocationListener(this::onAllocated);
        vm.addOnHostDeallocationListener(this::onReleased);
        vm.addOnCreationFailureListener(info -> failed++);
        broker.submitVm(vm);
        if (releaseByTimer) return;

        // A VM lifetime alone is never enforced; it needs a cloudlet that carries the same lifetime (see VmLifetimeProbe).
        final var cloudlet = new CloudletSimple(ENDLESS_MI, 1);
        cloudlet.setSizes(1);
        cloudlet.setLifeTime(holdSeconds);
        broker.bindCloudletToVm(cloudlet, vm);
        broker.submitCloudlet(cloudlet);
    }
```

### 5.2 What blocked me: VM lifetimes

`VmLifetimeProbe` places two VMs on two hosts, at t=0 and t=900, each meant to be held 600 s, in five ways. Every probe run also sets `terminateAt(4 h)` as a safety net, which is why three of them end at 14,400 s. Output, `output/vm_lifetime_probe.txt` (four WARN lines about the termination time omitted):

```text
variant                                                            | Vm 0 placed -> destroyed       | Vm 1 placed -> destroyed       |      sim end | events
A: vm.setLifeTime(600), no cloudlet                                | t=0.1 on host 0 -> t=14400.2   | t=900.1 on host 1 -> t=14400.2 |      14400.2 |     15
B: vm.setLifeTime(600) + endless cloudlet, schedulingInterval=0    | t=0.1 on host 0 -> t=1000000000.1 | t=900.1 on host 1 -> t=1000000000.1 | 1000000900.1 |     22
C: vm.setLifeTime(600) + endless cloudlet, schedulingInterval=60   | t=0.1 on host 0 -> t=600.1     | t=900.1 on host 0 -> t=1500.1  |      14460.1 |     41
D: vm.setLifeTime(600) + cloudlet.setLifeTime(600)                 | t=0.1 on host 0 -> t=600.1     | t=900.1 on host 0 -> t=1500.1  |      14400.2 |     23
E: no lifetime; Timer entity calls vm.shutdown() after 600 s       | t=0.1 on host 0 -> t=600.1     | t=900.1 on host 0 -> t=1500.1  |      14400.2 |     17
```

- **A.** `vm.setLifeTime(600)` on a VM without cloudlets is silently ignored. The VM lives until the simulation is stopped, so the host is never released. No warning is logged.
- **B.** Adding a long-running cloudlet does not help. The VM is destroyed when the cloudlet finishes, at t = 10^9 s.
- **C.** A cloudlet plus `datacenter.setSchedulingInterval(60)` works in this probe, where 600 is a multiple of 60. The upstream example warns that a lifetime which is not a multiple of the interval overruns (not tested).
- **D.** A cloudlet that carries the same lifetime (`cloudlet.setLifeTime(600)`) works and is exact. This is what the upstream `CloudletAndVmLifeTimeExample` does. I use it as the "stock" mechanism: **every IP allocation becomes one VM plus one cloudlet**.
- **E.** No lifetime at all: a small custom entity (`Timer`, 9 lines) calls `vm.shutdown()` 600 s after the VM was placed. Also exact, and the cheapest in events.

The reason, from the 8.5.7 source: the lifetime is tested in `DatacenterBrokerAbstract.requestIdleVmDestruction`, which the library calls only when a cloudlet returns to the broker or the broker shuts down.

Row B shows a second surprise. `simulation.terminateAt(4 h)` did not stop that run at 4 hours: the clock jumped to the next queued event at 10^9 s. In an early version of the case study, `terminateAt(12 h)` likewise ended with the clock at 1.12 days (exploratory run, not captured). The final code does not call `terminateAt`; a run ends when the last VM has been released.

### 5.3 Scenario and metrics

Defaults, all changeable as `key=value` arguments:

- Pool: 2,000 hosts.
- Benign: 1,200 VMs present at t=0 (60% of the pool), then Poisson arrivals every 12 s on average for 24 simulated hours, each held 1 h + Exp(mean 3 h). The same seeded workload is used for every policy.
- Attacker: K = 5 VMs alive at once, each held 600 s and requested again the moment it is released, from hour 6 to hour 18. That is 72 rounds and 360 allocations, 18% of the pool size.
- Total: 8,820 VM lifecycles per run with seed 42. Peak pool occupancy 61.9%. No request failed for lack of a free host (`failed` is 0 in every row that reports it; the 20-seed summaries do not report it).

Metrics:

- **Attacker allocations:** attacker VMs placed.
- **Distinct hosts:** different hosts the attacker was placed on.
- **Unique yield:** distinct hosts / attacker allocations.
- **Poison rate:** of the benign VMs placed after the attack began, the share placed on a host the attacker had already used.
- **Wall-clock:** building the pool and running the simulation for one policy, inside an already started JVM.

Two checks are built in. The `self-check` column recomputes all four counts from the per-host VM history that CloudSim Plus keeps (`host.getVmCreatedList()`) and compares them with the counts made in the listeners: they agreed in all 223 runs in `output/`. With `checkLru`, `nonLruPicks` counts placements where some free host had been released earlier than the chosen one: 0 for the custom LRU policy, thousands for every other policy.

### 5.4 Results

Stock wiring, seed 42, measured (`output/ip_pool_case_study.txt`; last column from `output/ip_pool_wiring.txt`):

| Policy | Attacker allocations | Distinct hosts | Unique yield | Benign VMs after attack start | of which on an attacker-used host | Poison rate | Wall-clock, stock wiring | Wall-clock, timer wiring |
|---|---|---|---|---|---|---|---|---|
| FirstFit (built-in) | 360 | 334 | 92.8% | 5,418 | 582 | 10.7% | 21.20 s | 0.26 s |
| RoundRobin (built-in) | 360 | 334 | 92.8% | 5,418 | 582 | 10.7% | 21.07 s | 0.11 s |
| Random (built-in) | 360 | 330 | 91.7% | 5,418 | 683 | 12.6% | 21.79 s | 0.10 s |
| LRU (custom subclass) | 360 | 350 | 97.2% | 5,418 | 708 | 13.1% | 21.40 s | 0.07 s |
| LowestIndex (custom lambda) | 360 | 23 | 6.4% | 5,418 | 104 | 1.9% | 21.41 s | 0.10 s |

The timer wiring is explained in 5.5. Its metrics differ slightly from the table (FirstFit and RoundRobin 583 instead of 582 poisoned; Random 320 distinct and 656 poisoned). My explanation, which I did not confirm by tracing events: the two wirings release VMs 0.1 to 0.2 s apart, which reorders a few requests and, for Random, changes which request gets which random draw. FirstFit's 0.26 s includes JIT warm-up: it is the first policy in the JVM.

Twenty seeds (42 to 61), timer wiring, mean ± sample standard deviation, measured (`output/ip_pool_seeds.txt`):

| Policy | Distinct hosts (of 360 allocations) | Unique yield | Poison rate |
|---|---|---|---|
| FirstFit | 335.4 ± 5.9 | 93.2 ± 1.6% | 10.8 ± 0.3% |
| RoundRobin | 335.4 ± 5.9 | 93.2 ± 1.6% | 10.8 ± 0.3% |
| Random | 322.2 ± 5.3 | 89.5 ± 1.5% | 12.6 ± 0.3% |
| LRU | 325.6 ± 11.8 | 90.4 ± 3.3% | 12.3 ± 0.5% |
| LowestIndex | 22.7 ± 4.8 | 6.3 ± 1.3% | 1.7 ± 0.4% |

How to read these:

- **Use the 20-seed table for conclusions.** On seed 42 LRU looks best for the attacker (97.2%). Over 20 seeds LRU averages 90.4%, which is 2.8 points below FirstFit and RoundRobin (roughly three standard errors of the difference, treating the samples as independent) and not distinguishable from Random. Seed 42 is two standard deviations above the LRU mean.
- **FirstFit and RoundRobin are the same policy here.** They are identical on every metric in every run. The 8.5.7 source explains it: FirstFit remembers the index of the last host it used and only moves on when that host is full. With one VM per host it is always full, so FirstFit cycles through the pool exactly as RoundRobin does. CloudSim Plus's FirstFit is therefore not textbook first-fit. `LowestIndex` is.
- **LowestIndex** hands the attacker back the hosts it has just released (median time between release and reuse: 0.4 minutes, against 94 to 156 minutes for the others). The attacker sees 23 hosts in 360 allocations and few benign VMs land on them.
- **The attacker's size matters.** With K = 20 (1,440 allocations, 72% of the pool size) the same 20 seeds give 70.4 ± 3.9% for FirstFit and RoundRobin, 66.1 ± 0.8% for Random, 68.5 ± 6.1% for LRU and 6.0 ± 0.7% for LowestIndex, with poison rates of 37 to 39% (6.1% for LowestIndex); this is the second block of `output/ip_pool_seeds.txt`. I first built the scenario with K = 20 and lowered it to 5 so that the attacker's requests stay a small fraction of the pool.
- **These numbers are not comparable with EIPSim's.** The benign workload is a Poisson process, not EIPSim's autoscaling tenants. The pool has 2,000 addresses. The built-in Random policy has no cool-down, while EIPSim's Random policy (as I read `policies/random.go`) holds released addresses for 30 minutes. LRU corresponds to EIPSim's FIFO policy.

### 5.5 Wiring: the same model at very different cost

The model can be wired to the simulator in two places in two ways each. "Stock" means the mechanism the upstream examples use. "Timer" means the custom `Timer` entity from 5.2. Measured at 2,000 hosts and 8,820 VM lifecycles, RoundRobin (`output/ip_pool_case_study.txt`, `output/ip_pool_wiring.txt`):

| Benign arrivals | Release | Events | Events per VM | Wall-clock |
|---|---|---|---|---|
| `setSubmissionDelay` up front (stock) | VM + cloudlet lifetime (stock) | 88,570 | 10.0 | 21.07 s |
| Timer submits each VM at its arrival time | VM + cloudlet lifetime (stock) | 113,452 | 12.9 | 6.52 s |
| `setSubmissionDelay` up front (stock) | Timer calls `vm.shutdown()` | 42,982 | 4.9 | 0.34 s (alone in a fresh JVM) |
| Timer | Timer | 57,438 | 6.5 | 0.11 s |

The metrics are the same in all four rows apart from the one-allocation difference noted in 5.4. The stock wiring is about 190 times slower than the timer wiring.

I profiled three exploratory runs with Java Flight Recorder to see where the time goes. The figures are the share of CPU samples whose stack contains the method. These profiles are not in `output/`.

| Run profiled | Hot spot | Share | What it does |
|---|---|---|---|
| Stock wiring, 2,000 hosts (K = 20) | `DatacenterBrokerAbstract.logPostponingCloudletExecution`, called from `createWaitingCloudlets` | 63% | On every VM placement the broker walks all cloudlets still waiting for their VM and formats a log message for each, even though that log level is switched off. |
| Same run | `DatacenterSimple.updateHostsProcessing` | 33% | Every cloudlet update visits every host in the datacenter. |
| Stock arrivals + timer release, 20,000 hosts | `DatacenterBrokerAbstract.allNonDelayedVmsCreated` | 87% | On every VM placement the broker scans its whole list of VMs that have not arrived yet. |
| Timer wiring, 200,000 hosts | `HostAbstract.destroyVmInternal`, almost all of it in `ArrayList.remove` | 88.5% | By the source, every release removes the VM from the broker's list of running VMs with a linear search. |

Each of these costs grows with the pool, and each is paid once per allocation, which is why run time grows with the square of the scale.

### 5.6 Larger runs

Each larger run keeps the same proportions: 60% utilisation and K = hosts / 400. Measured (`output/ip_pool_scale.txt`; the 2,000-host rows are from 5.5):

| Wiring | Hosts | VM lifecycles | Events | Wall-clock, one policy | Heap after the run |
|---|---|---|---|---|---|
| Stock | 2,000 | 8,820 | 88,570 | 21.07 s | 25 MB |
| Stock | 4,000 | 17,638 | 175,388 | 83.42 s | 48 MB |
| Stock | 8,000 | 35,045 | 343,668 | 333.95 s | 88 MB |
| Timer | 2,000 | 8,820 | 57,438 | 0.11 s | 17 MB |
| Timer | 20,000 | 87,524 | 563,834 | 1.02 s | 138 MB |
| Timer, 96 simulated hours | 20,000 | 303,627 | 2,059,227 | 4.07 s | 422 MB |
| Timer | 200,000 | 877,367 | 5,301,297 | 68.18 s | 1,355 MB |
| Timer, pool objects only | 8,000,000 | 13 | 75 | 4.71 s | 6,914 MB |
| Timer, pool objects only | 10,000,000 | none | none | `OutOfMemoryError: Java heap space` while creating the hosts | over the 7.8 GB default |

What happened:

- **Stock wiring becomes slow first.** Run time quadruples with each doubling (21 s, 83 s, 334 s). It crosses two minutes per policy at about 5,000 hosts and 21,000 VM lifecycles (interpolated between the 4,000 and 8,000 rows). By the same law 20,000 hosts would take about 35 minutes per policy (extrapolated, not run).
- **Timer wiring is about linear up to 20,000 hosts** and then turns quadratic: 10 times the scale cost 67 times the time (1.0 s to 68 s). By that law a 2,000,000-host run would take one to two hours and, at the memory figures below, about 13 GB of heap (extrapolated, not run).
- **Custom policies written as a stream over all hosts are slow.** LowestIndex took 7.29 s at 20,000 hosts where the other four policies took 1.0 to 1.3 s.
- **Memory grows with every allocation ever made, not with concurrent allocations.** From the rows above: about 0.9 KB per idle host (6,914 MB / 8,000,000) and about 1.35 KB per VM ever created ((422 - 137) MB / 216,103 VMs). Brokers and hosts keep every VM object in their "created" lists until the run ends. The two figures predict 1,330 MB for the 200,000-host run; 1,355 MB was measured.
- **Memory bound.** Eight million idle hosts fit in the default heap. Ten million do not. A pool of 16 million addresses, the size the EIPSim README gives for the largest AWS region, would need about 13.5 GB of heap for the idle hosts alone (extrapolated). I did not try it: the machine had 9 GB of free RAM at the time.
- An earlier build of the harness, which differed in how it counted occupied hosts, took 80 to 96 s for the same 200,000-host configuration, so single wall-clock figures at that scale are rough. The 2,000-host stock runs I made took between 21 and 25 s per policy.

### 5.7 Console output

Stock wiring, `output/ip_pool_case_study.txt` (complete):

```text
Pool: 2000 hosts (one VM each). Benign: pool pre-filled to 60%, then Poisson arrivals every 12.00 s on average until hour 24, each held 1 h + Exp(3 h).
Attacker: 5 VMs alive at once, each held 600 s and re-requested on release, from hour 6 to hour 18.
Wiring: arrivals=delay release=lifetime. Seed 42.

policy           vms adv_allocs distinct yield% benign_after poisoned poison% reuse_med_min failed peak_% end_h    events  wall_s heap_MB  self-check
FirstFit        8820        360      334   92.8         5418      582    10.7         155.6      0   61.9  45.5     88570   21.20      27  history=OK nonLruPicks=6480
RoundRobin      8820        360      334   92.8         5418      582    10.7         155.6      0   61.9  45.5     88570   21.07      25  history=OK nonLruPicks=6480
Random          8820        360      330   91.7         5418      683    12.6          94.4      0   61.9  45.5     88570   21.79      25  history=OK nonLruPicks=6817
LRU             8820        360      350   97.2         5418      708    13.1         147.5      0   61.9  45.5     88570   21.40      25  history=OK nonLruPicks=0
LowestIndex     8820        360       23    6.4         5418      104     1.9           0.4      0   61.9  45.5     88570   21.41      25  history=OK nonLruPicks=7582
```

Other wirings, `output/ip_pool_wiring.txt` (complete):

```text
Pool: 2000 hosts (one VM each). Benign: pool pre-filled to 60%, then Poisson arrivals every 12.00 s on average until hour 24, each held 1 h + Exp(3 h).
Attacker: 5 VMs alive at once, each held 600 s and re-requested on release, from hour 6 to hour 18.
Wiring: arrivals=timer release=timer. Seed 42.

policy           vms adv_allocs distinct yield% benign_after poisoned poison% reuse_med_min failed peak_% end_h    events  wall_s heap_MB  self-check
FirstFit        8820        360      334   92.8         5418      583    10.8         155.6      0   61.9  45.5     57438    0.26      19  history=OK nonLruPicks=6478
RoundRobin      8820        360      334   92.8         5418      583    10.8         155.6      0   61.9  45.5     57438    0.11      17  history=OK nonLruPicks=6478
Random          8820        360      320   88.9         5418      656    12.1          93.8      0   61.9  45.5     57438    0.10      17  history=OK nonLruPicks=6817
LRU             8820        360      350   97.2         5418      708    13.1         147.5      0   61.9  45.5     57438    0.07      17  history=OK nonLruPicks=0
LowestIndex     8820        360       23    6.4         5418      104     1.9           0.4      0   61.9  45.5     57438    0.10      17  history=OK nonLruPicks=7582
Pool: 2000 hosts (one VM each). Benign: pool pre-filled to 60%, then Poisson arrivals every 12.00 s on average until hour 24, each held 1 h + Exp(3 h).
Attacker: 5 VMs alive at once, each held 600 s and re-requested on release, from hour 6 to hour 18.
Wiring: arrivals=delay release=timer. Seed 42.

policy           vms adv_allocs distinct yield% benign_after poisoned poison% reuse_med_min failed peak_% end_h    events  wall_s heap_MB  self-check
RoundRobin      8820        360      334   92.8         5418      583    10.8         155.6      0   61.9  45.5     42982    0.34      19  history=OK
Pool: 2000 hosts (one VM each). Benign: pool pre-filled to 60%, then Poisson arrivals every 12.00 s on average until hour 24, each held 1 h + Exp(3 h).
Attacker: 5 VMs alive at once, each held 600 s and re-requested on release, from hour 6 to hour 18.
Wiring: arrivals=timer release=lifetime. Seed 42.

policy           vms adv_allocs distinct yield% benign_after poisoned poison% reuse_med_min failed peak_% end_h    events  wall_s heap_MB  self-check
RoundRobin      8820        360      334   92.8         5418      582    10.7         155.6      0   61.9  45.5    113452    6.52      27  history=OK
```

Twenty seeds, `output/ip_pool_seeds.txt` (complete):

```text
Pool: 2000 hosts (one VM each). Benign: pool pre-filled to 60%, then Poisson arrivals every 12.00 s on average until hour 24, each held 1 h + Exp(3 h).
Attacker: 5 VMs alive at once, each held 600 s and re-requested on release, from hour 6 to hour 18.
Wiring: arrivals=timer release=timer. Seeds 42..61.

policy      runs adv_allocs       distinct         yield%        poison% wall_s/run  self-check
FirstFit      20        360   335.4 +- 5.9    93.2 +- 1.6    10.8 +- 0.3       0.06  20/20 OK
RoundRobin    20        360   335.4 +- 5.9    93.2 +- 1.6    10.8 +- 0.3       0.05  20/20 OK
Random        20        360   322.2 +- 5.3    89.5 +- 1.5    12.6 +- 0.3       0.05  20/20 OK
LRU           20        360  325.6 +- 11.8    90.4 +- 3.3    12.3 +- 0.5       0.05  20/20 OK
LowestIndex   20        360    22.7 +- 4.8     6.3 +- 1.3     1.7 +- 0.4       0.09  20/20 OK
Pool: 2000 hosts (one VM each). Benign: pool pre-filled to 60%, then Poisson arrivals every 12.00 s on average until hour 24, each held 1 h + Exp(3 h).
Attacker: 20 VMs alive at once, each held 600 s and re-requested on release, from hour 6 to hour 18.
Wiring: arrivals=timer release=timer. Seeds 42..61.

policy      runs adv_allocs       distinct         yield%        poison% wall_s/run  self-check
FirstFit      20       1440 1014.1 +- 55.7    70.4 +- 3.9    36.8 +- 2.5       0.07  20/20 OK
RoundRobin    20       1440 1014.1 +- 55.7    70.4 +- 3.9    36.8 +- 2.5       0.05  20/20 OK
Random        20       1440  951.9 +- 10.8    66.1 +- 0.8    38.4 +- 0.7       0.06  20/20 OK
LRU           20       1440  985.9 +- 87.2    68.5 +- 6.1    38.9 +- 4.3       0.05  20/20 OK
LowestIndex   20       1440   86.6 +- 10.5     6.0 +- 0.7     6.1 +- 0.7       0.10  20/20 OK
```

Larger runs, `output/ip_pool_scale.txt` (the last 40 lines, a Maven stack trace reporting the failed command, omitted). In the two "pool objects only" runs the header rounds the attack window of hour 0.2 to 0.5 to "hour 0 to hour 1".

```text
Pool: 4000 hosts (one VM each). Benign: pool pre-filled to 60%, then Poisson arrivals every 6.00 s on average until hour 24, each held 1 h + Exp(3 h).
Attacker: 10 VMs alive at once, each held 600 s and re-requested on release, from hour 6 to hour 18.
Wiring: arrivals=delay release=lifetime. Seed 42.

policy           vms adv_allocs distinct yield% benign_after poisoned poison% reuse_med_min failed peak_% end_h    events  wall_s heap_MB  self-check
RoundRobin     17638        720      662   91.9        10868     1135    10.4         155.6      0   61.7  50.8    175388   83.42      48  history=OK
Pool: 8000 hosts (one VM each). Benign: pool pre-filled to 60%, then Poisson arrivals every 3.00 s on average until hour 24, each held 1 h + Exp(3 h).
Attacker: 20 VMs alive at once, each held 600 s and re-requested on release, from hour 6 to hour 18.
Wiring: arrivals=delay release=lifetime. Seed 42.

policy           vms adv_allocs distinct yield% benign_after poisoned poison% reuse_med_min failed peak_% end_h    events  wall_s heap_MB  self-check
RoundRobin     35045       1440     1285   89.2        21545     2188    10.2         156.6      0   61.5  60.0    343668  333.95      88  history=OK
Pool: 20000 hosts (one VM each). Benign: pool pre-filled to 60%, then Poisson arrivals every 1.20 s on average until hour 24, each held 1 h + Exp(3 h).
Attacker: 50 VMs alive at once, each held 600 s and re-requested on release, from hour 6 to hour 18.
Wiring: arrivals=timer release=timer. Seed 42.

policy           vms adv_allocs distinct yield% benign_after poisoned poison% reuse_med_min failed peak_% end_h    events  wall_s heap_MB  self-check
FirstFit       87524       3600     3368   93.6        53781     5888    10.9         158.1      0   60.4  48.5    563834    1.33     139  history=OK
RoundRobin     87524       3600     3368   93.6        53781     5888    10.9         158.1      0   60.4  48.5    563834    1.02     138  history=OK
Random         87524       3600     3221   89.5        53781     6688    12.4          94.2      0   60.4  48.5    563834    1.04     137  history=OK
LRU            87524       3600     3489   96.9        53781     7133    13.3         148.7      0   60.4  48.5    563834    1.00     137  history=OK
LowestIndex    87524       3600      246    6.8        53781      987     1.8           0.0      0   60.4  48.5    563834    7.29     137  history=OK
Pool: 20000 hosts (one VM each). Benign: pool pre-filled to 60%, then Poisson arrivals every 1.20 s on average until hour 96, each held 1 h + Exp(3 h).
Attacker: 50 VMs alive at once, each held 600 s and re-requested on release, from hour 6 to hour 18.
Wiring: arrivals=timer release=timer. Seed 42.

policy           vms adv_allocs distinct yield% benign_after poisoned poison% reuse_med_min failed peak_% end_h    events  wall_s heap_MB  self-check
LRU           303627       3600     3489   96.9       269884    44781    16.6         159.8      0   61.0 131.1   2059227    4.07     422  history=OK
Pool: 200000 hosts (one VM each). Benign: pool pre-filled to 60%, then Poisson arrivals every 0.12 s on average until hour 24, each held 1 h + Exp(3 h).
Attacker: 500 VMs alive at once, each held 600 s and re-requested on release, from hour 6 to hour 18.
Wiring: arrivals=timer release=timer. Seed 42.

policy           vms adv_allocs distinct yield% benign_after poisoned poison% reuse_med_min failed peak_% end_h    events  wall_s heap_MB  self-check
RoundRobin    877367      36000    34687   96.4       541508    61079    11.3         156.0      0   60.7  60.4   5301297   68.18    1355  history=OK
LRU           877367      36000    34916   97.0       541508    71315    13.2         147.6      0   60.7  60.4   5301297   67.64    1361  history=OK
Pool: 8000000 hosts (one VM each). Benign: pool pre-filled to 0%, then Poisson arrivals every 1800.00 s on average until hour 1, each held 1 h + Exp(3 h).
Attacker: 1 VMs alive at once, each held 600 s and re-requested on release, from hour 0 to hour 1.
Wiring: arrivals=timer release=timer. Seed 42.

policy           vms adv_allocs distinct yield% benign_after poisoned poison% reuse_med_min failed peak_% end_h    events  wall_s heap_MB  self-check
LRU               13          2        2  100.0            3        0     0.0           NaN      0    0.0  12.8        75    4.71    6914  history=OK
Pool: 10000000 hosts (one VM each). Benign: pool pre-filled to 0%, then Poisson arrivals every 1440.00 s on average until hour 1, each held 1 h + Exp(3 h).
Attacker: 1 VMs alive at once, each held 600 s and re-requested on release, from hour 0 to hour 1.
Wiring: arrivals=timer release=timer. Seed 42.

policy           vms adv_allocs distinct yield% benign_after poisoned poison% reuse_med_min failed peak_% end_h    events  wall_s heap_MB  self-check
Exception in thread "main" java.lang.OutOfMemoryError: Java heap space
	at demo.IpPoolCaseStudy.run(IpPoolCaseStudy.java:205)
[... Maven stack trace omitted ...]
```

Columns: `vms` VM lifecycles; `adv_allocs` attacker allocations; `distinct` distinct hosts the attacker landed on; `yield%` unique yield; `benign_after` benign VMs placed after the attack began; `poisoned` those placed on an attacker-used host; `poison%` poison rate; `reuse_med_min` median minutes between a host's release and its next allocation; `failed` requests that found no host; `peak_%` peak pool occupancy; `end_h` simulated hour at which the last VM was released; `events` simulation events processed; `wall_s` wall-clock seconds; `heap_MB` used heap after a forced GC with the simulation still referenced.

## 6. Lines of code

Code lines exclude blank lines and comments.

| File | Total lines | Code lines | Content |
|---|---|---|---|
| `IpPoolCaseStudy.java` | 316 | 257 | The case study. |
| `VmLifetimeProbe.java` | 96 | 74 | The five-variant lifetime probe. |
| `pom.xml` | 46 | 39 | One dependency, two pinned plugins. |
| `BasicFirstExample.java` | 152 | 89 | Upstream example. Only the comments, the package line and `main` differ. |

Inside `IpPoolCaseStudy.java` (257 code lines):

| Part | Code lines |
|---|---|
| Package and imports | 33 |
| Model: build pool and brokers, generate workload (31), submit one VM and cloudlet (15), allocation and release listeners with the attacker loop and metric counters (26), timer-driven arrivals (8) | 80 |
| Policies: LRU subclass (14), policy factory with the LowestIndex lambda (11) | 25 |
| `Timer` entity | 9 |
| Parameters and argument parsing (32), table printing and seed statistics (48), constants (9), history self-check (19), class braces (2) | 110 |

So the model, the two custom policies and the timer are 114 code lines. Almost as much again (110) is parameters, reporting and checks; CloudSim Plus has no ready-made statistics for this kind of question.

## 7. Setup friction and time per stage

Times are wall-clock for an AI coding agent working from a terminal, taken from command timestamps. Build and run times are machine times. A person reading the same source would need much longer for the reading stages: I read two upstream examples in full, skimmed about five more, and read roughly 3,000 of the library's 50,000 lines.

| Stage | Elapsed | What went wrong |
|---|---|---|
| Find versions, download Maven (9.4 MB), check its SHA-512 | under 1 min | Nothing. |
| Clone the library (tag `v8.5.7`) and the examples to read the API | about 1 min | Both clones failed with `Filename too long`: the scratch path is 172 characters and Git on Windows stops at 260. Fixed with `git -c core.longpaths=true clone`. Maven and Java had no trouble with the same path. |
| First `mvn -v` | under 1 min | Maven reported Java 21, not 25. `JAVA_HOME` pointed at a Microsoft JDK 21 while `PATH` has Oracle JDK 25; Maven follows `JAVA_HOME`. Fixed by exporting `JAVA_HOME` in the shell. |
| Read the examples and the API source | about 4 min | The examples repository's master branch declares version `9.0.0-snapshot` and Java 25, and its tags stop at `v8.0.0`. Maven Central has no 9.0.0. So there is no examples snapshot that matches the latest release. `BasicFirstExample` needed only its `main` signature changed. |
| Write `pom.xml`, build, run the stock demo | about 2 min (first build 6 s with downloads, run 3 s) | Nothing. It compiled and ran the first time. |
| Lifetime probe | about 3 min | `vm.setLifeTime()` silently ignored (5.2). |
| First correct case-study table | about 4 min | `terminateAt` overshoot (5.2); 22 s per policy. |
| Find out why it was slow: three profiles, the alternative wirings, the seed sweep | about 15 min | Four quadratic hot spots inside the library (5.5). |
| Scale exploration | about 10 min | `OutOfMemoryError` at ten million hosts. |
| Final capture of all outputs from a fresh scratch folder | 12 min 20 s of machine time | Nothing. |

No Maven wrapper, Gradle or Docker was used.

## 8. Strengths and weaknesses

### 8.1 Observed first-hand

Strengths:

1. **Quick start.** One dependency. The first build took 6 seconds including 14 MB of downloads, and the official example ran unchanged apart from its `main` line. A library built for Java 17 ran on Java 25 without complaint.
2. **The policy plug-in point is small and has both hooks EIPSim's policies need.** LowestIndex is one lambda expression. LRU is a 14-line subclass with a method that picks a host and a method that is told about each release. For scale, EIPSim's own FIFO policy file is 28 lines of Go.
3. **Listeners cover the rest.** Placement, release and creation-failure listeners on each VM were enough for every metric, and the attacker's "request again on release" is one line.
4. **Built-in history made an independent check cheap.** Every host keeps the list of VMs it ever hosted, with broker and start time. Recomputing the metrics from it took 19 lines and agreed in all 223 runs.
5. **Deterministic.** Same seed, same numbers, on every repeat and across both arrival wirings. Seeded exponential and uniform distributions are included.
6. **Extensible without touching the library.** A 9-line custom entity was enough to bypass both slow stock mechanisms.
7. **The source is readable and tagged per release.** Every surprise in this document could be explained by reading it, and a standard Java profiler pointed at the exact methods.
8. **The stock demo explains itself.** The event log and the results table show what the simulator did.

Weaknesses:

1. **`vm.setLifeTime()` does nothing on its own, without any warning.** A VM lifetime needs a cloudlet that carries the same lifetime, so every IP allocation costs a VM object, a cloudlet object and about ten events.
2. **The stock way to express this model is slow and quadratic.** 21 s for 8,820 allocations on 2,000 hosts, 334 s for 35,045 on 8,000. Following the upstream examples leads straight to this route.
3. **Even the fast wiring is quadratic beyond about 20,000 hosts**, because every release searches a list of all running VMs.
4. **Memory is never given back during a run.** About 1.35 KB per VM ever created and 0.9 KB per idle host. Ten million hosts exceed the default heap before the simulation starts.
5. **Log message strings are built even when logging is off.** That accounted for 63% of the stock run time. Left at the default INFO level, the library prints several lines per VM.
6. **The model is compute-centric.** An IP address has to be given CPU, RAM, bandwidth and storage. There is no pool object, no cool-down and no pool statistics. Over 40% of the case-study code is parameters, reporting and checks.
7. **Policy names can mislead.** FirstFit behaves exactly like RoundRobin when hosts hold one VM.
8. **`terminateAt()` did not stop the clock at the requested time** when the next event lay beyond it.
9. **Rough edges in versioning.** The 8.5.7 jar reports 8.5.1. The examples repository targets an unreleased version.
10. **A fixed 0.1 s delay** separates a placement from the listener that reports it. It is harmless against a 600 s hold but it makes results differ slightly between wirings.

### 8.2 Read in the source, not exercised

- When no host is free the broker retries VM creation every 5 s, up to 5 times, and `processVmCreationFailure` then shuts the broker down. This is how I read the code; my pool never filled, so I have not seen what exhaustion does to a run.
- `VmAllocationPolicySimple` and `VmAllocationPolicyBestFit` scan all hosts on every request, like my LowestIndex lambda.
- Tenant-aware policies look possible, because the host-selection function receives the `Vm` and `vm.getBroker()` identifies the requester. I used `vm.getBroker()` in listeners and in the self-check, not inside a policy. One broker per benign tenant was not tried.
- The source tree has packages for network topologies, power models, VM migration, autoscaling, fault injection and trace readers. None was used.

### 8.3 Stated in the project's documentation, not tested

- The README calls CloudSim Plus "a modern, up-to-date, full-featured and fully documented Java 17 simulation framework" and lists, among others, multi-cloud VM migration, power-aware simulation, vertical and horizontal VM scaling, Google cluster trace readers, host fault injection and parallel execution of several simulations.
- The README says it supports "large scale Cloud computing data centers" and that it outperforms CloudSim 4. The linked `docs/performance.md` reports single runs with 20,000 hosts, 40,000 VMs and 50,000 cloudlets taking 1.3 to 15.7 minutes on CloudSim Plus 4.3.4 on a dual-core personal computer, and says itself that the figures "aren't scientifically valid".
- The Javadoc describes FirstFit, RoundRobin and Random as best case O(1), worst case O(N) per request, and `VmAllocationPolicySimple` as "not appropriate for large scale scenarios".
- The Javadoc of `setLifeTime` says the lifetime "must be larger than" the datacenter's scheduling interval. It does not say that a cloudlet is required.
- Requirements per the README: JDK 17+ and Maven 3.8.6+. Licence: GPLv3.

## 9. Not done or not verified

- Tagged and Segmented policies, per-tenant identity for benign tenants, latent configuration and EIPSim's hit-rate metric were not implemented.
- Pool exhaustion was never triggered.
- Nothing larger than 200,000 hosts was simulated. The 20,000-host stock run, the 2,000,000-host run and the 16-million-host pool are extrapolations.
- The profiles in 5.5 come from exploratory runs and are not reproduced by the commands in section 3. To repeat one, add `-XX:StartFlightRecording=filename=run.jfr,settings=profile` before `-cp` in `-Dexec.args` and read the result with `jfr print --stack-depth 64 --events jdk.ExecutionSample run.jfr`.
- The upstream examples repository was read, not built.
- EIPSim itself was not run for these notes. Statements about it come from its README and from reading `policies/fifo.go` and `policies/random.go`.
- Wall-clock figures are single runs on one machine. The 8,000-host stock run was made once; the other larger configurations were run two or three times while exploring, with the delivered figures taken from the final capture.

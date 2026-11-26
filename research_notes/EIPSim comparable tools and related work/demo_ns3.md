# ns-3 hands-on demo (packet-level comparison point for EIPSim)

Built and run on 2026-10-10 by Claude (AI coding agent) in one session, on the Windows 11 host through Docker Desktop. "I" below means that session. Statements are first-hand (run in the container, or read in the source of the release I built) unless they are marked as source-only, documentation-only or extrapolated.

Deliverables are in `comparison/ns3/`:

| file | what it is |
|---|---|
| `Dockerfile` | Ubuntu 24.04 + ns-3.49, 11 modules, examples on, plus the case study |
| `ip-reuse.cc` | the case study (goes to `scratch/ip-reuse.cc`) |
| `01-dhcp-server-expiry-fix.patch` | one-line fix, without it the ns-3.49 server never expires a lease |
| `02-dhcp-server-random-selection.patch` | adds an `AddressSelection` attribute with a `Random` policy |
| `run-demos.sh` | runs both demos inside the container and writes `output/` |
| `output/` | captured console output and per-lease CSV logs from the last run |

## 1. Headline findings

1. **Stock ns-3.49 DHCP never reuses an address.** The server's lease countdown loop decrements a copy (`for (auto [k, v] : m_leasedAddresses)`, `dhcp-server.cc:186`), so no lease ever expires. In the case study the pool of 64 handed out exactly 64 leases and the other 136 client identities got nothing. Changing `auto` to `auto&` fixes it. Unmodified ns-3.46.1, which still has the old iterator loop, expires leases correctly and gives the same case-study result as 3.49 plus the fix (same metrics, same event count).
2. **The server's selection policy is hard-coded**: same address for a known client, else the lowest never-used address, else the lease that expired longest ago. That is EIPSim's FIFO/LRU. No attribute, callback or trace source changes it. A Random policy took a 43-line C++ patch.
3. **Random versus stock made little difference.** Busy pool, 10 seeds: attacker unique yield 0.531 versus 0.540, benign leases on attacker-held addresses 52.7 versus 52.2 of 120. Lightly loaded pool: yield 0.575 versus 0.626, benign exposure unchanged.
4. **Cost grows with the square of the client count** on a shared LAN: 50 clients 0.06 s, 500 clients 3 s, 2,000 clients 47 s, 5,000 clients 337 s, each for 30 simulated minutes. Memory is modest, about 33 KB per node.
5. **An address-reuse run crashes ns-3 without a workaround** (stale ARP entry at the server, then `NS_FATAL` in the old holder's IP stack). Present in 3.46.1 too.

## 2. Versions, image, build time

| item | value |
|---|---|
| ns-3 | 3.49, released 2026-10-07 (latest release on nsnam.org on 2026-10-10), tarball `https://www.nsnam.org/releases/ns-3.49.tar.bz2`, SHA-256 `81c9eb08...e47b4d68` (as downloaded; I found no published checksum on the release page) |
| base image | `ubuntu:24.04` (Ubuntu 24.04.5 LTS, digest `sha256:534baea6...`) |
| compiler / tools | g++ 13.3.0, CMake 3.28.3, Ninja 1.11.1, Python 3.12.3 |
| build profile | `release` (`-O3 -DNDEBUG -std=c++23`) with `--enable-logs --enable-asserts --enable-examples` |
| modules built | applications, bridge, core, csma, csma-layout, internet, internet-apps, network, point-to-point, stats, traffic-control (4 requested, 7 added by the build system) |
| image size | 973 MB on disk, 249 MB compressed (`docker image ls`: DISK USAGE / CONTENT SIZE). `/opt/ns-3` is 217 MB of it, the toolchain under `/usr` 454 MB |
| build time, from scratch (`--no-cache`) | 1 min 58 s total: apt 22 s, download and unpack 6.5 s, configure + compile 593 targets 72 s, case study 3 s, image export 14 s |
| host | Docker Desktop (Engine 29.4.2), Linux containers, 16 CPUs, 16 GB |

## 3. Reproduce

From `comparison/ns3`. The run takes about 7 minutes (413 s when I last ran it), 5.6 of them in the 5,000-client step.

PowerShell:

```powershell
docker build -t eipsim-compare-ns3 .
docker run --rm -v "${PWD}\output:/out" eipsim-compare-ns3 /opt/demo/run-demos.sh /out
```

Git Bash:

```bash
docker build -t eipsim-compare-ns3 .
MSYS_NO_PATHCONV=1 docker run --rm -v "$(pwd -W)/output:/out" eipsim-compare-ns3 /opt/demo/run-demos.sh /out
```

Add `-e SCALES="1 10 40"` before the image name to skip the 5,000-client step. Both forms were run after these notes were written: PowerShell with the defaults (the files now in `output/`), Git Bash with `-e SCALES="1 10 40"`.

The image contains an unpatched ns-3. `run-demos.sh` applies the two patches inside the throw-away container it runs in, so the image stays stock. The same steps by hand (I ran this sequence through `bash -c` rather than an interactive shell):

```bash
docker run --rm -it eipsim-compare-ns3 bash
./ns3 run "dhcp-example --verbose=1"                      # demo 1
./ns3 run "ip-reuse --scale=4"                            # demo 2 on the unpatched library
patch -p1 < /opt/demo/01-dhcp-server-expiry-fix.patch && ./ns3 build
./ns3 run "ip-reuse --scale=4 --leaseLog=/tmp/leases.csv"
patch -p1 < /opt/demo/02-dhcp-server-random-selection.patch && ./ns3 build
./ns3 run "ip-reuse --scale=4 --policy=random"
./ns3 run "ip-reuse --help"                               # all options
```

## 4. Demo 1: stock `dhcp-example`

`src/internet-apps/examples/dhcp-example.cc` (190 lines): three DHCP clients, a server and a router on a CSMA LAN, plus a UDP echo through the router. Run as shipped it prints nothing at all. The example's own `--verbose=1` switch turns on `LOG_LEVEL_ALL`, which is a function-call trace without timestamps (`output/dhcp-example_verbose.txt`, 158 lines; pointer values shortened here):

```
DhcpServer:AddStaticDhcpEntry(0x..., 01-06-00:00:00:00:00:03, 172.30.0.14)
Added a static lease for 00:00:00:00:00:03:00:00:00:00:00:00:00:00:00:00 -> 172.30.0.14
DhcpServer:StartApplication(0x...)
Adding 172.30.0.10 to the pool
Adding 172.30.0.11 to the pool
Adding 172.30.0.13 to the pool
Adding 172.30.0.14 to the pool
Adding 172.30.0.15 to the pool
...
DhcpServer:SendOffer(0x..., 0x..., (type=^@), 03-06-00:00:00:00:44:00)
DHCP DISCOVER from: 0.0.0.0 source port: 68
DHCP OFFER Offered Address: 172.30.0.10
```

The readable form comes from the `NS_LOG` environment variable, no recompile needed (`output/dhcp-example_info.txt`, 65 lines; columns are simulated time, node id, message):

```
$ NS_LOG="DhcpServer=info|prefix_time|prefix_node:DhcpClient=info|prefix_time|prefix_node:..." ./ns3 run dhcp-example
+0.000000000s -1 Added a static lease for 00:00:00:00:00:03:00:00:00:00:00:00:00:00:00:00 -> 172.30.0.14
+1.000000000s 0 DHCP DISCOVER sent
+1.000000000s 1 DHCP DISCOVER sent
+1.000000000s 2 DHCP DISCOVER sent
+1.002464000s 3 DHCP DISCOVER from: 0.0.0.0 source port: 68
+1.002464000s 3 DHCP OFFER Offered Address: 172.30.0.10
+1.007717000s 3 DHCP DISCOVER from: 0.0.0.0 source port: 68
+1.007717000s 3 DHCP OFFER Offered Address: 172.30.0.11
+1.013165000s 3 DHCP DISCOVER from: 0.0.0.0 source port: 68
+1.013165000s 3 DHCP OFFER Offered Address: 172.30.0.14
+6.007460200s 3 DHCP REQUEST from: 0.0.0.0 source port: 68 - refreshed addr: 172.30.0.10
+6.009925200s 0 DHCP ACK received
+6.009925200s 0 Current DHCP Server is 172.30.0.12
...
+10.000000000s 1 At time +10s client sent 1024 bytes to 172.30.1.2 port 9
+10.015605200s 5 At time +10.0156s server received 1024 bytes from 172.30.0.11 port 49153
+10.036210400s 1 At time +10.0362s client received 1024 bytes from 172.30.1.2 port 9
```

Observations:

- The 5 s gap between OFFER and REQUEST is the client's `Collect` attribute (wait for offers from other servers). The example stops at 20 s with a 30 s lease, so it never shows a renewal, an expiry or a reused address.
- The verbose log carries raw control bytes: `DhcpHeader` prints the message type as a character. `run-demos.sh` pipes that file through `cat -v`, hence `(type=^@)`.
- The log says `Adding 172.30.0.14 to the pool` after `.14` was registered as a static lease. By my reading of the source the static entry is registered before the free list exists, so `.14` is also in the dynamic free list. I did not run enough clients to see whether it gets handed out twice.

## 5. Demo 2: address reuse in a DHCP pool

### 5.1 Scenario (`ip-reuse.cc`)

One CSMA LAN (1 Gbps, 10 us), one `DhcpServer` at 10.0.0.1 with pool 10.0.0.2 upward, `LeaseTime` 30 s, `RenewTime` 15 s, `RebindTime` 26.25 s, client `Collect` 0.5 s, 1,800 simulated seconds.

- Benign: each client joins at a uniformly random time, holds for 300 s plus or minus 25 % (renewing every 15 s), then stops.
- Attacker: a new identity at a fixed interval starting at t = 60 s. Each identity is a separate node and CSMA device, so a new MAC and a new DHCP `chaddr`. It holds for 5 s, then stops and never comes back.
- Case study size (`--scale=4`): pool 64, 120 benign clients, 80 attacker identities (one every 21 s), 201 nodes.
- Logging: `DhcpClient` trace source `NewLease`, connected with `MakeBoundCallback`, one CSV row per lease: `time_s,node,role,address,attacker_held_before`.

```
time_s,node,role,address,attacker_held_before
10.797,67,benign,10.0.0.2,0
25.769,86,benign,10.0.0.3,0
50.099,21,benign,10.0.0.4,0
53.179,101,benign,10.0.0.5,0
60.500,121,attacker,10.0.0.6,0
...
895.055,78,benign,10.0.0.37,1
900.500,161,attacker,10.0.0.21,0
```

### 5.2 How `DhcpServer` picks an address and what expiry does

Read in `src/internet-apps/model/dhcp-server.cc` and `.h` of ns-3.49 (421 + 123 lines). The server keeps three private containers: `m_leasedAddresses` (map: client chaddr to address and remaining seconds), `m_availableAddresses` (list of never-used addresses, filled in ascending order from `FirstAddress` to `LastAddress` at start, minus the server's own), and `m_expiredAddresses` (list of chaddrs whose lease ran out).

On a DISCOVER (`SendOffer`, lines 240-330), in this order:

| # | condition | address offered | how I know |
|---|---|---|---|
| 1 | the chaddr already has a record, active or expired | the same address again | source only (lines 252-266); no identity returns in my scenario |
| 2 | never-used addresses remain | the lowest one (`front()` of the ascending list) | source (270-275) and observed: 10.0.0.2, .3, .4, ... in join order |
| 3 | otherwise, an expired lease exists | the one that expired longest ago (`back()`; expiry does `push_front`), and the old owner's record is erased | source (277-286) and observed: in a pool of 4 the fifth to eighth clients got .2, .3, .4, .5 again |
| 4 | nothing free | no OFFER is sent and nothing is logged about it; the client retries DISCOVER every 5 s (`RTRS`) | source (289) and observed as clients that never got an address |

Expiry (`TimerHandler`, lines 181-202): a timer fires every simulated second and decrements every lease's remaining seconds. At zero the chaddr goes to the front of `m_expiredAddresses`. The record stays in the lease map until rule 3 gives the address to someone else. An address never returns to the never-used list.

Three things about the countdown, all first-hand:

- **In ns-3.49 it does not count down.** Line 186 is `for (auto [k, v] : m_leasedAddresses)`, a structured binding by value, so `v.second--` changes a copy. Unpatched: the log line "Address leased state expired" never appears and the pool only ever hands out its never-used addresses. With `auto&` (patch 01) it works. The same loop is in the 3.47 and 3.48 tags and in `master` as fetched on 2026-10-10 (source read only, not built). 3.46.1 has an iterator loop; I built it and expiry works there unmodified. The upstream test `dhcp-test.cc` only checks that three clients get their expected address within 20 s. Two keyword searches of the ns-3 GitLab issue tracker found no report of this; that search was not exhaustive.
- **The lease is set to `LeaseTime` at OFFER (line 291) and every ACK adds another `LeaseTime` (line 350, `+=`) instead of resetting it.** Measured with `LeaseTime` = 10 s and renewals every 5 s: a client that never renews has its address freed 20 s after the offer; a client that held for 100 s had it freed 110 s after it left; one that held for 200 s, 210 s after it left. So a renewing client's address stays reserved for roughly hold time plus one lease after it is gone.
- **There is no release.** `DhcpHeader` knows five message types (DISCOVER, OFFER, REQ, ACK, NACK), and the server handles only DISCOVER and REQ. `DhcpClient::StopApplication` removes the address from the interface and closes the socket without telling the server.

Can the policy be changed without a patch? No. `--PrintAttributes=ns3::DhcpServer` lists `LeaseTime`, `RenewTime`, `RebindTime`, `PoolAddresses`, `FirstAddress`, `LastAddress`, `PoolMask`, `Gateway`. The server has no trace source and no callback, and the selection logic is inline in a private method. Least-recently-used is what the stock code already does (rule 2 then rule 3). Random needed `02-dhcp-server-random-selection.patch`: 43 lines added and 2 removed in `dhcp-server.cc` and `.h`. It adds an `AddressSelection` attribute (`FreshThenOldest`, the default, or `Random`); `Random` draws uniformly over never-used plus expired addresses. The module rebuild after applying it took 5 to 7 s (15 files, because a header changed).

EIPSim's Tagged and Segmented policies need a tenant identity that survives across allocations. DHCP's only identity is the chaddr, which the attacker changes every time, so rule 1 is the nearest thing and does nothing against this attacker. I did not attempt those two policies.

### 5.3 What could not be expressed cleanly

| wanted | what ns-3 offers | what I did |
|---|---|---|
| stop a client mid-lease | `Application::SetStopTime`; `DhcpClient::StopApplication` cancels timers, removes the address, closes the socket. Nothing is sent, the default route stays, no `ExpireLease` trace fires | used as is |
| release an address | nothing (no DHCPRELEASE in the model) | not implemented. An attacker address comes back 2 x `LeaseTime` after the offer whatever the hold time, so the lease time, not the hold time, limits the churn rate |
| fresh identity per attempt | identity is the device MAC | one node + CSMA device + IP stack per identity, all created before `Simulator::Run`. Not tried: creating nodes at run time, or changing the MAC of one node and restarting its client (the source suggests a stopped `DhcpClient` cannot be restarted cleanly: it closes its socket but keeps the pointer, and `StartApplication` only creates a socket when the pointer is null) |
| any reuse at all | broken in 3.49 | patch 01 |
| reuse without a crash | see 5.4 | 8-line workaround in `ip-reuse.cc` |
| another policy | no hook | patch 02 |
| pool occupancy over time | no trace source on the server | not measured; everything is inferred from client-side `NewLease` traces and `NS_LOG` text |

### 5.4 The crash

Once expiry worked, the full-size runs died part-way through. In the case-study configuration, at simulated t = 800 s:

```
msg="index 0 out of bounds", +800.306726458s 53 file=/opt/ns-3/src/internet/model/ipv4-interface.cc, line=340
NS_FATAL, terminating
```

Traced with `NS_LOG` on `Ipv4L3Protocol`, `ArpL3Protocol` and `DhcpServer`:

1. Client A holds an address and renews; the server answers renewals by unicast, so it has an ARP entry address -> A's MAC.
2. A stops. Later the server expires the lease and gives the address to client B.
3. B's first renewal arrives. `Ipv4L3Protocol::Receive` refreshes the ARP entry for the packet's source IP without looking at the MAC (`ipv4-l3-protocol.cc:606-618`), so the long-timed-out entry for A becomes valid again. ns-3 ARP does not learn from B's ARP request and `DhcpClient` sends no gratuitous ARP.
4. The server's ACK goes to A's MAC. A has no address any more but still has the default route the DHCP client installed, and IP forwarding is on by default on every node. A tries to forward the packet, asks its address-less interface for address 0, and aborts the whole simulation.

Workaround in `ip-reuse.cc`: in the `NewLease` callback, remove the server's ARP entry for that address, standing in for the ARP announcement a real client would send. `--arpAnnounce=0` turns the workaround off and reproduces the crash. The same crash happens on unmodified 3.46.1.

### 5.5 Results

Case study, `--scale=4`, `RngRun=1` (`output/ip-reuse_output.txt`):

| build | attacker leases | distinct addresses | unique yield | benign leases | benign leases on an address the attacker held before | identities never served | wall-clock |
|---|---|---|---|---|---|---|---|
| unpatched ns-3.49 | 24 | 24 | 1.000 | 40 | 0 | 80 benign, 56 attacker | 1.23 s |
| + patch 01, stock policy | 80 | 43 | 0.537 | 120 | 53 | 0 | 0.51 s |
| + patch 02, `--policy=random` | 80 | 41 | 0.512 | 120 | 50 | 0 | 0.55 s |

The unpatched row is the pool handing out its 64 addresses once and then going silent. Its yield of 1.000 is an artefact of that.

Ten seeds per policy (`--RngRun=1..10`; the seed changes the benign arrival schedule and the random draws):

| pool load | policy | attacker distinct (mean of 80 leases) | unique yield, mean (min - max) | benign leases on attacker-held address (mean) |
|---|---|---|---|---|
| busy: 120 benign | stock | 43.2 | 0.540 (0.500 - 0.588) | 52.2 of 120 |
| busy: 120 benign | random | 42.5 | 0.531 (0.487 - 0.588) | 52.7 of 120 |
| light: 32 benign (`--nBenign=8`) | stock | 50.1 | 0.626 (0.588 - 0.637) | 11.5 of 32 |
| light: 32 benign (`--nBenign=8`) | random | 46.0 | 0.575 (0.487 - 0.625) | 12.3 of 32 |

Reading: in the busy pool the two policies are indistinguishable at 10 seeds. In the lightly loaded pool Random gave the attacker about 4 fewer distinct addresses out of 80 leases, with overlapping ranges. Benign exposure did not move in either. A likely reason is that few addresses are free at any moment, so the policy has little to choose from, but I could not measure the free-list length (no server trace source), so treat that as a guess. Small pool, one LAN, 10 seeds: this shows the patch works and which way the numbers lean, not a policy evaluation.

Trimmed console output:

```
### A. unpatched ns-3 3.49
ip-reuse: policy=stock pool=64 lease=30.000s benignHold=300.000s attackerHold=5.000s attackerGap=21.000s simTime=1800.000s scale=4 RngRun=1
  nodes on the LAN                      : 201 (1 server + 120 benign + 80 attacker identities)
  benign leases                         : 40 (80 benign clients never got an address)
  attacker leases                       : 24 (56 attacker identities never got an address)
  attacker distinct addresses           : 24 of 64 in the pool
  attacker unique yield (distinct/leases): 1.000
  benign leases on attacker-held address: 0 of 40
  events executed                       : 1379759
  wall-clock setup / run / total (s)    : 0.015 / 1.218 / 1.233

### B. with 01-dhcp-server-expiry-fix.patch (stock selection policy)
patching file src/internet-apps/model/dhcp-server.cc
(rebuilt in 2 s, 1 files recompiled)
  benign leases                         : 120 (0 benign clients never got an address)
  attacker leases                       : 80 (0 attacker identities never got an address)
  attacker distinct addresses           : 43 of 64 in the pool
  attacker unique yield (distinct/leases): 0.537
  benign leases on attacker-held address: 53 of 120
  client-side lease expiries            : 0
  events executed                       : 1200876
  wall-clock setup / run / total (s)    : 0.015 / 0.497 / 0.512
  peak RSS (MB)                         : 29.0

### C. how long the server keeps an address after the client is gone
# one client, LeaseTime=10 s, joins at t=5 s, stops after 'hold' seconds
hold=5 s:
+5.000012320s DHCP OFFER Offered Address: 10.0.0.2
+25.000000000s Address leased state expired, address removed IP address 10.0.0.2
hold=100 s:
+5.000012320s DHCP OFFER Offered Address: 10.0.0.2
+215.000000000s Address leased state expired, address removed IP address 10.0.0.2

### E. with 02-dhcp-server-random-selection.patch
(rebuilt in 5 s, 15 files recompiled)
ip-reuse: policy=random pool=64 ...
  attacker distinct addresses           : 41 of 64 in the pool
  attacker unique yield (distinct/leases): 0.512
  benign leases on attacker-held address: 50 of 120

mean of 10 seeds, stock : attacker distinct 43.2, unique yield 0.540 (min 0.500, max 0.588), benign leases on attacker-held address 52.2 of 120
mean of 10 seeds, random: attacker distinct 42.5, unique yield 0.531 (min 0.487, max 0.588), benign leases on attacker-held address 52.7 of 120
```

### 5.6 Scale probe

Same program with patch 01, stock policy. `--scale` multiplies clients and pool; the simulated window stays at 1,800 s. Wall-clock and peak memory are from `/usr/bin/time` around the simulation binary (`output/scale-probe_output.txt`).

| clients (benign + attacker) | pool | events | wall-clock | peak RSS | events per client |
|---|---|---|---|---|---|
| 50 (30 + 20) | 16 | 85,593 | 0.06 s | 24 MB | 1,712 |
| 500 (300 + 200) | 160 | 7,387,825 | 2.95 s | 40 MB | 14,776 |
| 2,000 (1,200 + 800) | 640 | 117,896,098 | 47.4 s | 88 MB | 58,948 |
| 5,000 (3,000 + 2,000) | 1,600 | 731,712,398 | 337.0 s | 182 MB | 146,342 |

- Events grow with the square of the client count (x4 clients gives x16.0 events, x2.5 gives x6.2), and wall-clock follows at 2.2 to 2.5 million events per second for the three larger steps. The reason is in `CsmaChannel::TransmitEnd`: every frame is scheduled for delivery to every device on the channel, including clients that have not joined yet or have already left, and the number of frames is itself proportional to the client count.
- Memory grows linearly, about 33 KB per node (node, CSMA device, IPv4 stack; IPv6 was switched off).
- By 5,000 clients one 30-minute scenario already takes more than five minutes on this machine. Extrapolating the measured square law, not run: 125,000 clients, which is what a 40,000-address pool at this load would need, would be about 4.6 x 10^11 events, more than two days of wall-clock for half an hour of simulated time, and about 4 GB.
- These timings include logging hooks and asserts. One-off check with both compiled out (`--disable-logs --disable-asserts`): 2,000 clients took 35.5 s instead of about 47 s, measured once while another job was running. Same results and event count.
- Not tried: a bridged or routed topology instead of one shared segment, the MPI build, or the optimized profile.

## 6. Lines of code written

| file | lines | of which code |
|---|---|---|
| `ip-reuse.cc` | 288 | 228 |
| `run-demos.sh` | 113 | 80 |
| `Dockerfile` | 47 | 25 |
| `01-dhcp-server-expiry-fix.patch` | 11 | +1 / -1 |
| `02-dhcp-server-random-selection.patch` | 98 | +43 / -2 |

About 330 lines of code that I wrote, 228 of them C++ against the ns-3 API, plus 44 added and 3 removed lines inside ns-3.

## 7. Setup friction and time per stage

Elapsed times are for this automated session. The machine-bound stages (builds, runs) would take anyone the same time. The reading, coding and debugging stages were fast because an AI agent did them; someone new to ns-3 should expect those to take hours.

| stage | elapsed (approx.) | what happened |
|---|---|---|
| find the release, pick modules | 3 min | nsnam.org lists 3.49, released three days earlier. Had to read four `CMakeLists.txt` files to learn that `dhcp-example` needs csma, point-to-point and applications. The module's other three examples need wifi, aodv or nix-vector-routing and were left out without any message |
| first image build | 2 min | worked first time |
| stock example | 2 min | ran first time, printed nothing; needed `--verbose=1`, then `NS_LOG` for a readable log |
| read DHCP server, client, helper, header, example | 5 min, overlapping the build | about 1,800 lines |
| first version of `ip-reuse.cc` | 2 min | compiled first time (3 s incremental build) |
| lease expiry never happens | 2 min | spotted the by-value loop while reading the source; a pool-of-4 probe confirmed it (clients 5 to 8 got nothing); one-line fix, 1.5 s rebuild |
| reservation and random-policy patch | 3 min | measured the 2 x lease and hold + lease reservation; patch compiled first time |
| crash on the first full run | 4 min | a 25-frame backtrace, most frames several hundred characters of template names; the lease CSV was empty because the abort lost the unflushed file; a 15 MB protocol log pinned it on the stale ARP entry |
| seeds, scale runs, run script | 6 min | `./ns3 run --command-template` passes the template through Python's `%`, so `/usr/bin/time -f "%e"` raised `TypeError` until written `%%e` |
| ns-3.46.1 cross-check | 2 min | 52 s build in a throw-away container; `ip-reuse.cc` compiled unchanged |
| from-scratch rebuild, final runs | 2 min + 7 min per run | no problems. The 5,000-client step took 405 s, 325 s and 337 s on three runs (the first with other jobs on the machine) |

Things that did not go wrong: the Docker build, module selection, Git Bash paths (with `MSYS_NO_PATHCONV=1`), bind mounts, and API drift between 3.46.1 and 3.49 for the calls I used.

## 8. Strengths and weaknesses, first-hand

Strengths:

- Build is easy and quick for a subset: 11 modules and their examples in 72 s on 16 cores, and a one-file library change rebuilds in 2 s.
- Real protocol machinery comes for free. The run exercised DHCP discovery and renewal, ARP and CSMA, and it surfaced an interaction (address moves to a new MAC, peer keeps a stale neighbour entry) that an allocation-only simulator cannot show.
- Instrumentation without touching the library on the client side: one trace source and about 20 lines gave the per-lease log; attributes and `CommandLine` gave every scenario parameter and `--RngRun` seeds.
- `NS_LOG` gives time-stamped, per-node protocol logs from an environment variable. It is how I confirmed the expiry bug and traced the crash.
- Deterministic: the same seed gave identical event counts on every repeat, and 3.49 plus the fix matched 3.46.1 exactly (1,200,876 events, same metrics).
- The source is readable and small enough to audit: the DHCP server is one 421-line `.cc` file.
- Fatal errors carry simulated time, node id, file and line.

Weaknesses:

- Wrong level of abstraction for the EIPSim question. An address pool is a side effect of a LAN protocol model: every identity costs a node, a device and an IP stack, and every allocation costs a four-packet exchange delivered to every node.
- The DHCP model is thin and, in 3.49, broken for this use: leases never expire, renewals extend the reservation cumulatively, there is no release, and the stock test does not cover any of it.
- Nothing about allocation is pluggable or observable: policy is inline private code, the server has no trace source, and pool state can only be inferred.
- Scale: square-law cost on a shared segment, seconds at 500 clients, minutes at 5,000, for 30 simulated minutes. EIPSim's pools of tens of thousands to millions of addresses over months are out of reach by several orders of magnitude.
- Time resolution is fixed by the model: the server ticks once per simulated second over every lease, and lease times are whole seconds.
- A plain scenario crashed the simulator and needed knowledge of the ARP cache to work around.
- The feedback loop is C++: edit, compile, run; errors arrive as long template backtraces; the stock example is silent by default and release-type builds strip logging unless asked.
- No concepts of tenant, account or cloud region. Roles, taint tracking and metrics were all mine to write.

## 9. From documentation only, not verified here

- Supported toolchains per the 3.49 release notes: g++ 11.1 or later, clang 17 or later, CMake 3.25 or later, Python 3.10 or later; native Windows builds through MSYS2 or MSVC. I only built on Ubuntu in Docker.
- Python bindings (cppyy) and MPI-based distributed simulation exist as configure options. Neither was enabled.
- `dhcp-example --tracing=1` should write pcap files. Not run.
- The release notes describe much larger models (Wi-Fi, 3GPP channel models, Zigbee, 6LoWPAN). None were built.
- ns-3's wider reputation (large user community, validated models, visualisation tools) is general knowledge, not something this session checked.

## 10. Not verified, and other caveats

- The lease-expiry bug was observed on 3.49 and its absence on 3.46.1. For 3.47, 3.48 and `master` I only read the source.
- Rule 1 of the selection logic (a returning client gets its old address) is from the source; no client returns in my scenario.
- Whether the bug or the ARP crash is already reported upstream: two keyword searches found nothing; I did not search further or file anything.
- The 3.46.1 cross-check and the no-logs/no-asserts timing were one-off runs in throw-away containers and are not part of `run-demos.sh`. Commands used:

```bash
# 3.46.1 (inside a container from the image, with comparison/ns3 mounted at /work)
curl -fsSL -o t.tar.bz2 https://www.nsnam.org/releases/ns-3.46.1.tar.bz2 && tar xjf t.tar.bz2 && cd ns-3.46.1
cp /work/ip-reuse.cc scratch/
./ns3 configure -G Ninja --build-profile=release --enable-logs --enable-asserts --enable-modules="internet-apps;csma" && ./ns3 build
./ns3 run "ip-reuse --scale=4"

# no logs, no asserts (inside a container from the image)
patch -p1 < /opt/demo/01-dhcp-server-expiry-fix.patch
./ns3 configure -G Ninja --build-profile=release --disable-logs --disable-asserts --enable-examples --enable-modules="internet-apps;csma;point-to-point;applications" && ./ns3 build
./ns3 run "ip-reuse --scale=40 --oneLine=1"
```

- Wall-clock figures are single runs on a shared desktop machine. Counts (leases, addresses, events) are exact and repeat.
- The benign and attacker workloads are invented for the demo and are not calibrated to EIPSim's tenant model, so the yield numbers are not comparable with EIPSim's in absolute terms.

package demo;

import ch.qos.logback.classic.Level;
import org.cloudsimplus.allocationpolicies.VmAllocationPolicy;
import org.cloudsimplus.allocationpolicies.VmAllocationPolicyAbstract;
import org.cloudsimplus.allocationpolicies.VmAllocationPolicyFirstFit;
import org.cloudsimplus.allocationpolicies.VmAllocationPolicyRandom;
import org.cloudsimplus.allocationpolicies.VmAllocationPolicyRoundRobin;
import org.cloudsimplus.allocationpolicies.VmAllocationPolicySimple;
import org.cloudsimplus.brokers.DatacenterBroker;
import org.cloudsimplus.brokers.DatacenterBrokerSimple;
import org.cloudsimplus.cloudlets.CloudletSimple;
import org.cloudsimplus.core.CloudSimEntity;
import org.cloudsimplus.core.CloudSimPlus;
import org.cloudsimplus.core.Simulation;
import org.cloudsimplus.core.events.SimEvent;
import org.cloudsimplus.datacenters.DatacenterSimple;
import org.cloudsimplus.distributions.ExponentialDistr;
import org.cloudsimplus.distributions.UniformDistr;
import org.cloudsimplus.hosts.Host;
import org.cloudsimplus.hosts.HostSimple;
import org.cloudsimplus.listeners.VmHostEventInfo;
import org.cloudsimplus.resources.Pe;
import org.cloudsimplus.resources.PeSimple;
import org.cloudsimplus.util.Log;
import org.cloudsimplus.vms.Vm;
import org.cloudsimplus.vms.VmSimple;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * EIPSim's question expressed in CloudSim Plus.
 *
 * Mapping: one public IP = one Host that fits exactly one VM; one IP allocation = one VM that is
 * held for a fixed time; the pool policy = the Datacenter's VmAllocationPolicy; a tenant class =
 * a DatacenterBroker ("benign" for all ordinary tenants together, "attacker" for the adversary).
 *
 * Arguments are key=value pairs. The two that change how the model is wired, not what it models:
 *   arrivals=delay    benign VMs are all submitted up front with vm.setSubmissionDelay(t)   (default, stock idiom)
 *   arrivals=timer    a custom Timer entity submits each benign VM when its arrival time comes
 *   release=lifetime  vm.setLifeTime(h) plus a cloudlet with the same lifetime              (default, stock idiom)
 *   release=timer     the Timer entity calls vm.shutdown() h seconds after the VM was placed
 * Others: hosts, k, hold, simHours, attackStartHour, attackEndHour, utilisation, benignMeanHoldHours,
 * benignMinHoldHours, seed, seeds, policies, checkLru.
 */
public class IpPoolCaseStudy {
    private static final double MIPS = 1000;
    private static final long ENDLESS_MI = 1_000_000_000_000L; // 10^9 s of work on one core
    private static final int TIMER_TAG = 9_000;                // any int not used by CloudSimTag
    private static final String[] COLUMNS = {"vms", "adv_allocs", "distinct", "yield%", "benign_after", "poisoned",
        "poison%", "reuse_med_min", "failed", "peak_%", "end_h", "events", "wall_s", "heap_MB"};
    private static final String[] FORMATS = {"%.0f", "%.0f", "%.0f", "%.1f", "%.0f", "%.0f",
        "%.1f", "%.1f", "%.0f", "%.1f", "%.1f", "%.0f", "%.2f", "%.0f"};
    private static final String ROW = "%-11s %8s %10s %8s %6s %12s %8s %7s %13s %6s %6s %5s %9s %7s %7s  %s%n";
    private static final int ALLOCS = 1, DISTINCT = 2, YIELD = 3, POISON = 6, WALL = 12;

    /** Runs callbacks at chosen simulation times. CloudSim Plus has no ready-made "call me at time t". */
    static final class Timer extends CloudSimEntity {
        private final Runnable onStart;
        Timer(final Simulation simulation, final Runnable onStart) { super(simulation); this.onStart = onStart; }
        @Override protected void startInternal() { onStart.run(); } // events can only be scheduled once the simulation runs
        @Override public void processEvent(final SimEvent evt) {
            if (evt.getTag() == TIMER_TAG && evt.getData() instanceof Runnable action) action.run();
        }
        void after(final double delay, final Runnable action) { schedule(this, delay, TIMER_TAG, action); }
    }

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

    // Scenario parameters
    private final int hosts, k;
    private final double simEnd, attackStart, attackEnd, hold, utilisation, meanHold, minHold;
    private final long seed;
    private final boolean arrivalsByTimer, releaseByTimer, checkLru;

    // State of one run
    private CloudSimPlus simulation;
    private DatacenterBroker benign, attacker;
    private Timer timer;
    private double[] lastRelease;
    private long[] releaseSeq;
    private long releases, events;
    private final BitSet busy = new BitSet(), attackerHosts = new BitSet();
    private final List<Double> reuseGaps = new ArrayList<>();
    private int vms, attackerAllocs, benignAfter, poisoned, failed, occupied, peak, nonLruPicks;
    private String selfCheck;

    private IpPoolCaseStudy(final Map<String, String> opt, final int seedOffset) {
        hosts = (int) num(opt, "hosts", 2000);
        k = (int) num(opt, "k", 5);
        simEnd = 3600 * num(opt, "simHours", 24);
        attackStart = 3600 * num(opt, "attackStartHour", 6);
        attackEnd = 3600 * num(opt, "attackEndHour", 18);
        hold = num(opt, "hold", 600);
        utilisation = num(opt, "utilisation", 0.6);
        meanHold = 3600 * num(opt, "benignMeanHoldHours", 4);
        minHold = 3600 * num(opt, "benignMinHoldHours", 1);
        seed = (long) num(opt, "seed", 42) + seedOffset;
        arrivalsByTimer = "timer".equals(opt.getOrDefault("arrivals", "delay"));
        releaseByTimer = "timer".equals(opt.getOrDefault("release", "lifetime"));
        checkLru = opt.containsKey("checkLru");
    }

    private static double num(final Map<String, String> opt, final String key, final double fallback) {
        return opt.containsKey(key) ? Double.parseDouble(opt.get(key)) : fallback;
    }

    public static void main(final String[] args) {
        Log.setLevel(Level.WARN);
        final var opt = new HashMap<String, String>();
        for (final String arg : args) {
            final String[] kv = arg.split("=", 2);
            opt.put(kv[0], kv.length > 1 ? kv[1] : "true");
        }

        final var s = new IpPoolCaseStudy(opt, 0);
        final int seeds = (int) num(opt, "seeds", 1);
        System.out.printf("Pool: %d hosts (one VM each). Benign: pool pre-filled to %.0f%%, then Poisson arrivals every "
                + "%.2f s on average until hour %.0f, each held %.0f h + Exp(%.0f h).%n", s.hosts, 100 * s.utilisation,
            s.meanHold / (s.utilisation * s.hosts), s.simEnd / 3600, s.minHold / 3600, (s.meanHold - s.minHold) / 3600);
        System.out.printf("Attacker: %d VMs alive at once, each held %.0f s and re-requested on release, from hour %.0f "
                + "to hour %.0f.%n", s.k, s.hold, s.attackStart / 3600, s.attackEnd / 3600);
        System.out.printf("Wiring: arrivals=%s release=%s. Seed%s.%n%n", s.arrivalsByTimer ? "timer" : "delay",
            s.releaseByTimer ? "timer" : "lifetime", seeds == 1 ? " " + s.seed : "s %d..%d".formatted(s.seed, s.seed + seeds - 1));

        final var cells = new Object[COLUMNS.length + 2];
        cells[0] = "policy";
        System.arraycopy(COLUMNS, 0, cells, 1, COLUMNS.length);
        cells[cells.length - 1] = "self-check";
        if (seeds == 1) System.out.printf(ROW, cells);
        else System.out.printf("%-11s %4s %10s %14s %14s %14s %10s  %s%n", "policy", "runs", "adv_allocs",
            "distinct", "yield%", "poison%", "wall_s/run", "self-check");

        for (final String name : opt.getOrDefault("policies", "FirstFit,RoundRobin,Random,LRU,LowestIndex").split(",")) {
            final var runs = new ArrayList<double[]>();
            int ok = 0;
            for (int i = 0; i < seeds; i++) {
                final var study = new IpPoolCaseStudy(opt, i);
                runs.add(study.run(name));
                if (study.selfCheck.startsWith("history=OK") && !(name.equals("LRU") && study.nonLruPicks > 0)) ok++;
                if (seeds > 1) continue;
                cells[0] = name;
                for (int c = 0; c < COLUMNS.length; c++) cells[c + 1] = FORMATS[c].formatted(runs.get(0)[c]);
                cells[cells.length - 1] = study.selfCheck;
                System.out.printf(ROW, cells);
            }
            if (seeds > 1) System.out.printf("%-11s %4d %10.0f %14s %14s %14s %10.2f  %d/%d OK%n", name, seeds,
                mean(runs, ALLOCS), meanSd(runs, DISTINCT), meanSd(runs, YIELD), meanSd(runs, POISON), mean(runs, WALL), ok, seeds);
        }
    }

    private static double mean(final List<double[]> runs, final int column) {
        return runs.stream().mapToDouble(r -> r[column]).average().orElse(Double.NaN);
    }

    /** Mean and sample standard deviation over the runs, as "mean +- sd". */
    private static String meanSd(final List<double[]> runs, final int column) {
        final double mean = mean(runs, column);
        final double var = runs.stream().mapToDouble(r -> (r[column] - mean) * (r[column] - mean)).sum() / (runs.size() - 1);
        return "%.1f +- %.1f".formatted(mean, Math.sqrt(var));
    }

    private double[] run(final String policyName) {
        final long wallStart = System.nanoTime();
        simulation = new CloudSimPlus();
        simulation.addOnEventProcessingListener(evt -> events++);

        final var hostList = new ArrayList<Host>(hosts);
        for (int i = 0; i < hosts; i++)
            hostList.add(new HostSimple(1024, 1000, 10_000, List.<Pe>of(new PeSimple(MIPS))));
        new DatacenterSimple(simulation, hostList, policy(policyName, seed));
        benign = new DatacenterBrokerSimple(simulation, "benign");
        attacker = new DatacenterBrokerSimple(simulation, "attacker");
        lastRelease = new double[hosts];
        releaseSeq = new long[hosts];

        // Benign tenants: an initial population with residual holding times, then Poisson arrivals.
        final var gap = new ExponentialDistr(meanHold / (utilisation * hosts), seed);
        final var extraHold = new ExponentialDistr(meanHold - minHold, seed + 1);
        for (int i = 0; i < utilisation * hosts; i++) request(benign, 0, Math.max(60, extraHold.sample()));
        if (!arrivalsByTimer)
            for (double t = gap.sample(); t < simEnd; t += gap.sample()) request(benign, t, minHold + extraHold.sample());
        timer = new Timer(simulation, () -> { if (arrivalsByTimer) nextArrival(gap, extraHold); });

        // Attacker: k addresses requested when the attack starts; each release triggers a new request (see onReleased).
        for (int i = 0; i < k; i++) request(attacker, attackStart, hold);

        // No terminateAt(): the run ends by itself when the last VM has been released.
        final double endClock = simulation.start();
        final double wallSeconds = (System.nanoTime() - wallStart) / 1e9;

        System.gc();
        final double heapMb = (Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory()) / 1048576.0;
        reuseGaps.sort(null);
        final double medianGapMin = reuseGaps.isEmpty() ? Double.NaN : reuseGaps.get(reuseGaps.size() / 2) / 60;
        selfCheck = checkAgainstHostHistory(hostList);
        return new double[] {vms, attackerAllocs, attackerHosts.cardinality(),
            100.0 * attackerHosts.cardinality() / Math.max(1, attackerAllocs), benignAfter, poisoned,
            100.0 * poisoned / Math.max(1, benignAfter), medianGapMin, failed, 100.0 * peak / hosts, endClock / 3600,
            events, wallSeconds, heapMb};
    }

    /** arrivals=timer: waits for the next arrival time, submits that VM, then repeats. */
    private void nextArrival(final ExponentialDistr gap, final ExponentialDistr extraHold) {
        final double wait = gap.sample();
        if (simulation.clock() + wait >= simEnd) return;
        timer.after(wait, () -> {
            request(benign, 0, minHold + extraHold.sample());
            nextArrival(gap, extraHold);
        });
    }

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

    private void onAllocated(final VmHostEventInfo info) {
        final Vm vm = info.getVm();
        final int host = (int) info.getHost().getId();
        if (releaseByTimer) timer.after(vm.getLifeTime(), vm::shutdown);
        if (checkLru) // counts placements for which some free host had been released earlier than the chosen one
            for (int h = 0; h < hosts; h++) if (!busy.get(h) && releaseSeq[h] < releaseSeq[host]) { nonLruPicks++; break; }

        vms++;
        busy.set(host);
        peak = Math.max(peak, ++occupied);
        if (releaseSeq[host] > 0) reuseGaps.add(vm.getStartTime() - lastRelease[host]);
        if (vm.getBroker() == attacker) {
            attackerAllocs++;
            attackerHosts.set(host);
        } else if (vm.getStartTime() >= attackStart) {
            benignAfter++;
            if (attackerHosts.get(host)) poisoned++;
        }
    }

    private void onReleased(final VmHostEventInfo info) {
        final int host = (int) info.getHost().getId();
        busy.clear(host);
        occupied--;
        lastRelease[host] = info.getTime();
        releaseSeq[host] = ++releases;
        if (info.getVm().getBroker() == attacker && info.getTime() < attackEnd) request(attacker, 0, hold);
    }

    /** Recomputes the metrics from the per-host VM history that CloudSim Plus keeps and compares them with the listeners' counts. */
    private String checkAgainstHostHistory(final List<Host> hostList) {
        int allocs = 0, distinct = 0, after = 0, hit = 0;
        for (final Host host : hostList) {
            boolean usedByAttacker = false;
            for (final Vm vm : host.<Vm>getVmCreatedList()) {
                if (vm.getBroker() == attacker) {
                    allocs++;
                    if (!usedByAttacker) distinct++;
                    usedByAttacker = true;
                } else if (vm.getStartTime() >= attackStart) {
                    after++;
                    if (usedByAttacker) hit++;
                }
            }
        }
        final boolean same = allocs == attackerAllocs && distinct == attackerHosts.cardinality() && after == benignAfter && hit == poisoned;
        return (same ? "history=OK" : "history=MISMATCH(%d,%d,%d,%d)".formatted(allocs, distinct, after, hit))
            + (checkLru ? " nonLruPicks=" + nonLruPicks : "");
    }
}

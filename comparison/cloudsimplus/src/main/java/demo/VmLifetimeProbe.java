package demo;

import ch.qos.logback.classic.Level;
import org.cloudsimplus.allocationpolicies.VmAllocationPolicyFirstFit;
import org.cloudsimplus.brokers.DatacenterBrokerSimple;
import org.cloudsimplus.cloudlets.CloudletSimple;
import org.cloudsimplus.core.CloudSimPlus;
import org.cloudsimplus.datacenters.DatacenterSimple;
import org.cloudsimplus.hosts.Host;
import org.cloudsimplus.hosts.HostSimple;
import org.cloudsimplus.resources.Pe;
import org.cloudsimplus.resources.PeSimple;
import org.cloudsimplus.util.Log;
import org.cloudsimplus.vms.Vm;
import org.cloudsimplus.vms.VmSimple;

import java.util.ArrayList;
import java.util.List;

/**
 * Probe: which CloudSim Plus mechanism actually releases a host after a fixed holding time?
 *
 * Scenario for every variant: 2 one-core hosts. Vm 0 is requested at t=0 and Vm 1 at t=900;
 * both should be held for 600 s, so the intended release times are t=600 and t=1500.
 * The probe prints when each VM was really placed and destroyed.
 */
public class VmLifetimeProbe {
    private static final double HOLD = 600;

    enum Variant {
        A("vm.setLifeTime(600), no cloudlet", 0),
        B("vm.setLifeTime(600) + endless cloudlet, schedulingInterval=0", 0),
        C("vm.setLifeTime(600) + endless cloudlet, schedulingInterval=60", 60),
        D("vm.setLifeTime(600) + cloudlet.setLifeTime(600)", 0),
        E("no lifetime; Timer entity calls vm.shutdown() after 600 s", 0);

        final String label;
        final double schedulingInterval;
        Variant(final String label, final double schedulingInterval) {
            this.label = label;
            this.schedulingInterval = schedulingInterval;
        }
    }

    public static void main(String[] args) {
        Log.setLevel(Level.WARN);
        System.out.printf("%-66s | %-30s | %-30s | %12s | %6s%n",
            "variant", "Vm 0 placed -> destroyed", "Vm 1 placed -> destroyed", "sim end", "events");
        for (final var variant : Variant.values()) run(variant);
    }

    private static void run(final Variant variant) {
        final var simulation = new CloudSimPlus();
        final long[] events = {0};
        simulation.addOnEventProcessingListener(evt -> events[0]++);

        final var hosts = new ArrayList<Host>();
        for (int i = 0; i < 2; i++) hosts.add(new HostSimple(1024, 1000, 10_000, List.<Pe>of(new PeSimple(1000))));
        final var datacenter = new DatacenterSimple(simulation, hosts, new VmAllocationPolicyFirstFit());
        datacenter.setSchedulingInterval(variant.schedulingInterval);

        final var broker = new DatacenterBrokerSimple(simulation);
        final var timer = new IpPoolCaseStudy.Timer(simulation, () -> { });
        final String[] trace = {"never placed", "never placed"};

        for (int i = 0; i < 2; i++) {
            final int idx = i;
            final Vm vm = new VmSimple(1000, 1).setRam(512).setBw(100).setSize(1000);
            vm.setSubmissionDelay(i * 900.0);
            if (variant != Variant.E) vm.setLifeTime(HOLD);

            vm.addOnHostAllocationListener(info -> {
                trace[idx] = "t=%.1f on host %d".formatted(info.getTime(), info.getHost().getId());
                if (variant == Variant.E) timer.after(HOLD, vm::shutdown);
            });
            vm.addOnHostDeallocationListener(info -> trace[idx] += " -> t=%.1f".formatted(info.getTime()));
            broker.submitVm(vm);

            if (variant == Variant.B || variant == Variant.C || variant == Variant.D) {
                // 10^12 MI on a 1000-MIPS core would take 10^9 s: effectively endless.
                final var cloudlet = new CloudletSimple(1_000_000_000_000L, 1);
                cloudlet.setSizes(1);
                if (variant == Variant.D) cloudlet.setLifeTime(HOLD);
                broker.bindCloudletToVm(cloudlet, vm);
                broker.submitCloudlet(cloudlet);
            }
        }

        // Safety net so that a variant which never releases anything still ends.
        simulation.terminateAt(4 * 3600);
        final double end = simulation.start();
        for (int i = 0; i < 2; i++) if (!trace[i].contains("->")) trace[i] += " -> NOT destroyed";
        System.out.printf("%-66s | %-30s | %-30s | %12.1f | %6d%n",
            variant + ": " + variant.label, trace[0], trace[1], end, events[0]);
    }
}

/*
 * ip-reuse.cc -- address reuse in an ns-3 DHCP pool (course-report case study).
 *
 * One CSMA LAN, one DhcpServer with a small pool and a short lease.
 *   - benign clients join at random times, hold their lease for a long time
 *     (renewing as they go), then leave;
 *   - an attacker joins over and over, every time as a brand-new node and
 *     CSMA device (so a brand-new MAC / DHCP chaddr), holds briefly, leaves.
 *
 * Every lease is logged as (simulated time, node, role, address) through the
 * DhcpClient "NewLease" trace source. At the end the program prints how many
 * distinct addresses the attacker collected and how many benign leases landed
 * on an address the attacker had held before.
 *
 * "Leaving" is Application::SetStopTime() on the DhcpClient. The ns-3 DHCP
 * model has no DHCPRELEASE, so the server only learns about it by timeout.
 *
 * Build/run: copy to scratch/ and  ./ns3 run "ip-reuse --help"
 */

#include "ns3/core-module.h"
#include "ns3/csma-module.h"
#include "ns3/internet-apps-module.h"
#include "ns3/internet-module.h"
#include "ns3/network-module.h"

#include <algorithm>
#include <chrono>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <set>
#include <sys/resource.h>
#include <vector>

using namespace ns3;

namespace
{

struct ClientInfo
{
    uint32_t node{0};    // ns-3 node id
    bool attacker{false};
    double join{0};      // DhcpClient start time (s)
    double leave{0};     // DhcpClient stop time (s)
    uint32_t leases{0};  // NewLease callbacks seen
    uint32_t expiries{0}; // ExpireLease callbacks seen
};

Ptr<ArpCache> g_serverArp;           // server's ARP cache on the LAN (null = workaround off)
std::ofstream g_log;                 // per-lease CSV
std::set<uint32_t> g_attackerAddrs;  // every address the attacker has held so far
uint32_t g_attackerLeases = 0;
uint32_t g_benignLeases = 0;
uint32_t g_benignOnAttackerAddr = 0; // benign leases on a previously attacker-held address

void
OnNewLease(ClientInfo* c, const Ipv4Address& addr)
{
    // Workaround, see demo_ns3.md: the server keeps an ARP entry "addr -> MAC of the
    // previous holder" alive for as long as it hears IP packets from addr, and DhcpClient
    // sends no gratuitous ARP. Without this the new holder's renewal ACKs go to the old
    // node, which then dies in NS_FATAL. Dropping the stale entry stands in for the
    // ARP announcement a real client sends when it configures an address.
    if (g_serverArp)
    {
        if (ArpCache::Entry* stale = g_serverArp->Lookup(addr))
        {
            g_serverArp->Remove(stale);
        }
    }
    c->leases++;
    bool advBefore = g_attackerAddrs.count(addr.Get()) > 0;
    if (c->attacker)
    {
        g_attackerLeases++;
        g_attackerAddrs.insert(addr.Get());
    }
    else
    {
        g_benignLeases++;
        g_benignOnAttackerAddr += advBefore;
    }
    if (g_log.is_open())
    {
        g_log << std::fixed << std::setprecision(3) << Simulator::Now().GetSeconds() << ","
              << c->node << "," << (c->attacker ? "attacker" : "benign") << "," << addr << ","
              << (advBefore ? 1 : 0) << "\n";
    }
}

void
OnExpireLease(ClientInfo* c, const Ipv4Address& /* addr */)
{
    c->expiries++;
}

double
PeakRssMb()
{
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    return ru.ru_maxrss / 1024.0; // Linux reports kilobytes
}

} // namespace

int
main(int argc, char* argv[])
{
    auto wallStart = std::chrono::steady_clock::now();

    // Defaults are one "unit" of 50 client identities; --scale multiplies clients and pool
    // while the simulated time window stays the same (so arrivals get denser).
    uint32_t pool = 16;        // addresses in the DHCP pool
    uint32_t nBenign = 30;     // benign client identities over the whole run
    uint32_t nAttacker = 20;   // attacker identities (one lease attempt each)
    uint32_t scale = 1;        // multiplies pool, nBenign and nAttacker
    double lease = 30;         // server LeaseTime (s); renew = lease/2, rebind = 7/8 lease
    double benignHold = 300;   // mean benign holding time (s), +/-25 %
    double attackerHold = 5;   // attacker holding time after joining (s)
    double attackerStart = 60; // first attacker join (s); the rest are spread evenly
    double collect = 0.5;      // DhcpClient "Collect" (s): wait for more offers before REQUEST
    double simTime = 1800;     // simulated seconds
    std::string policy = "stock"; // "random" needs 02-dhcp-server-random-selection.patch
    std::string leaseLog;         // CSV path for the per-lease log ("" = none)
    bool arpAnnounce = true;      // drop the server's stale ARP entry on every new lease
    bool oneLine = false;         // print one CSV line instead of the report

    CommandLine cmd(__FILE__);
    cmd.AddValue("pool", "addresses in the DHCP pool (before --scale)", pool);
    cmd.AddValue("nBenign", "benign client identities (before --scale)", nBenign);
    cmd.AddValue("nAttacker", "attacker identities (before --scale)", nAttacker);
    cmd.AddValue("scale", "multiply pool, nBenign and nAttacker by this", scale);
    cmd.AddValue("lease", "server lease time (s)", lease);
    cmd.AddValue("benignHold", "mean benign holding time (s)", benignHold);
    cmd.AddValue("attackerHold", "attacker holding time (s)", attackerHold);
    cmd.AddValue("attackerStart", "first attacker join (s)", attackerStart);
    cmd.AddValue("collect", "DhcpClient offer-collection time (s)", collect);
    cmd.AddValue("simTime", "simulated seconds", simTime);
    cmd.AddValue("policy", "stock | random (random needs the patched DhcpServer)", policy);
    cmd.AddValue("leaseLog", "write per-lease CSV to this file", leaseLog);
    cmd.AddValue("arpAnnounce", "0 = no stale-ARP workaround (reproduces the crash)", arpAnnounce);
    cmd.AddValue("oneLine", "print a single CSV result line instead of the report", oneLine);
    cmd.Parse(argc, argv);

    pool *= scale;
    nBenign *= scale;
    nAttacker *= scale;
    NS_ABORT_MSG_IF(pool < 2 || pool > 60000, "pool must be in [2, 60000]");
    NS_ABORT_MSG_IF(policy != "stock" && policy != "random", "unknown policy " << policy);

    // ---- schedule: who joins when ----------------------------------------
    Ptr<UniformRandomVariable> rv = CreateObject<UniformRandomVariable>();
    rv->SetStream(7);
    std::vector<ClientInfo> clients(nBenign + nAttacker);
    for (uint32_t i = 0; i < nBenign; i++)
    {
        ClientInfo& c = clients[i];
        c.join = rv->GetValue(1.0, simTime - 0.5 * benignHold);
        c.leave = c.join + benignHold * rv->GetValue(0.75, 1.25);
    }
    // Attacker identities one after another, evenly spaced up to two lease times before the end.
    double attackerGap = nAttacker ? (simTime - 2 * lease - attackerStart) / nAttacker : 0;
    for (uint32_t j = 0; j < nAttacker; j++)
    {
        ClientInfo& c = clients[nBenign + j];
        c.attacker = true;
        c.join = attackerStart + j * attackerGap;
        c.leave = c.join + attackerHold;
    }

    // ---- topology: server + one node per client identity on one CSMA LAN --
    NodeContainer nodes;
    nodes.Create(1 + clients.size());

    CsmaHelper csma;
    csma.SetChannelAttribute("DataRate", StringValue("1Gbps"));
    csma.SetChannelAttribute("Delay", StringValue("10us"));
    NetDeviceContainer devs = csma.Install(nodes);

    InternetStackHelper stack;
    stack.SetIpv6StackInstall(false);
    stack.Install(nodes);

    // ---- DHCP --------------------------------------------------------------
    const uint32_t base = Ipv4Address("10.0.0.0").Get();
    DhcpHelper dhcp;
    dhcp.SetServerAttribute("LeaseTime", TimeValue(Seconds(lease)));
    dhcp.SetServerAttribute("RenewTime", TimeValue(Seconds(lease / 2)));
    dhcp.SetServerAttribute("RebindTime", TimeValue(Seconds(lease * 7 / 8)));
    if (policy == "random")
    {
        // Attribute added by 02-dhcp-server-random-selection.patch; set by name so this
        // file still compiles against the unpatched library (where it aborts at run time).
        dhcp.SetServerAttribute("AddressSelection", StringValue("Random"));
    }
    dhcp.SetClientAttribute("Collect", TimeValue(Seconds(collect)));

    ApplicationContainer serverApp = dhcp.InstallDhcpServer(devs.Get(0),
                                                            Ipv4Address(base + 1), // server
                                                            Ipv4Address(base),
                                                            Ipv4Mask("/16"),
                                                            Ipv4Address(base + 2), // first
                                                            Ipv4Address(base + 1 + pool));
    serverApp.Start(Seconds(0));
    serverApp.Stop(Seconds(simTime));
    if (arpAnnounce)
    {
        Ptr<Ipv4L3Protocol> l3 = nodes.Get(0)->GetObject<Ipv4L3Protocol>();
        g_serverArp = l3->GetInterface(l3->GetInterfaceForDevice(devs.Get(0)))->GetArpCache();
        NS_ABORT_MSG_IF(!g_serverArp, "server has no ARP cache on the LAN interface");
    }

    for (uint32_t i = 0; i < clients.size(); i++)
    {
        ClientInfo& c = clients[i];
        c.node = nodes.Get(1 + i)->GetId();
        Ptr<Application> app = dhcp.InstallDhcpClient(devs.Get(1 + i)).Get(0);
        app->SetStartTime(Seconds(c.join));
        app->SetStopTime(Seconds(std::min(c.leave, simTime)));
        app->TraceConnectWithoutContext("NewLease", MakeBoundCallback(&OnNewLease, &c));
        app->TraceConnectWithoutContext("ExpireLease", MakeBoundCallback(&OnExpireLease, &c));
    }

    if (!leaseLog.empty())
    {
        g_log.open(leaseLog);
        NS_ABORT_MSG_IF(!g_log.is_open(), "cannot open " << leaseLog);
        g_log << "time_s,node,role,address,attacker_held_before\n";
    }

    auto wallSetup = std::chrono::steady_clock::now();
    Simulator::Stop(Seconds(simTime));
    Simulator::Run();
    uint64_t events = Simulator::GetEventCount();
    Simulator::Destroy();
    auto wallEnd = std::chrono::steady_clock::now();

    // ---- report ------------------------------------------------------------
    uint32_t benignNever = 0;
    uint32_t attackerNever = 0;
    uint32_t clientExpiries = 0;
    for (const ClientInfo& c : clients)
    {
        (c.attacker ? attackerNever : benignNever) += (c.leases == 0);
        clientExpiries += c.expiries;
    }
    double setupS = std::chrono::duration<double>(wallSetup - wallStart).count();
    double runS = std::chrono::duration<double>(wallEnd - wallSetup).count();
    double yield = g_attackerLeases ? double(g_attackerAddrs.size()) / g_attackerLeases : 0.0;

    std::cout << std::fixed << std::setprecision(3);
    if (oneLine)
    {
        // policy,rngRun,pool,clients,benignLeases,benignNever,attackerLeases,attackerNever,
        // attackerDistinct,uniqueYield,benignOnAttackerAddr,events,wallTotalS,peakRssMb
        std::cout << policy << "," << RngSeedManager::GetRun() << "," << pool << ","
                  << clients.size() << "," << g_benignLeases << "," << benignNever << ","
                  << g_attackerLeases << "," << attackerNever << "," << g_attackerAddrs.size()
                  << "," << yield << "," << g_benignOnAttackerAddr << "," << events << ","
                  << (setupS + runS) << "," << PeakRssMb() << "\n";
        return 0;
    }
    std::cout << "ip-reuse: policy=" << policy << " pool=" << pool << " lease=" << lease
              << "s benignHold=" << benignHold << "s attackerHold=" << attackerHold
              << "s attackerGap=" << attackerGap << "s simTime=" << simTime << "s scale=" << scale
              << " RngRun=" << RngSeedManager::GetRun() << "\n";
    std::cout << "  nodes on the LAN                      : " << nodes.GetN() << " (1 server + "
              << nBenign << " benign + " << nAttacker << " attacker identities)\n";
    std::cout << "  benign leases                         : " << g_benignLeases << " ("
              << benignNever << " benign clients never got an address)\n";
    std::cout << "  attacker leases                       : " << g_attackerLeases << " ("
              << attackerNever << " attacker identities never got an address)\n";
    std::cout << "  attacker distinct addresses           : " << g_attackerAddrs.size() << " of "
              << pool << " in the pool\n";
    std::cout << "  attacker unique yield (distinct/leases): " << yield << "\n";
    std::cout << "  benign leases on attacker-held address: " << g_benignOnAttackerAddr << " of "
              << g_benignLeases << "\n";
    std::cout << "  client-side lease expiries            : " << clientExpiries << "\n";
    std::cout << "  events executed                       : " << events << "\n";
    std::cout << "  wall-clock setup / run / total (s)    : " << setupS << " / " << runS << " / "
              << (setupS + runS) << "\n";
    std::cout << std::setprecision(1) << "  peak RSS (MB)                         : " << PeakRssMb()
              << "\n";
    return 0;
}

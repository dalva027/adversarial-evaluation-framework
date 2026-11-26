#!/usr/bin/env bash
# Runs both ns-3 demos INSIDE the eipsim-compare-ns3 container and writes the
# captured output to the directory given as $1 (default /out).
#
#   docker run --rm -v "<this folder>/output:/out" eipsim-compare-ns3 /opt/demo/run-demos.sh /out
#
# The image holds an unpatched ns-3. This script patches the source tree of the
# (throw-away) container it runs in, so the image itself stays stock.
#   SCALES="1 10 40"   override the scale-probe steps (default "1 10 40 100")
set -euo pipefail

OUT=${1:-/out}
SCALES=${SCALES:-"1 10 40 100"}
CASE="--scale=4" # case study: pool 64, 120 benign + 80 attacker identities
DEMO=/opt/demo
SRV=src/internet-apps/model/dhcp-server.cc
mkdir -p "$OUT"
cd /opt/ns-3

run() { ./ns3 run --no-build "$@"; }

rebuild() {
    local t0=$SECONDS
    ./ns3 build >/tmp/build.log 2>&1 || { cat /tmp/build.log; exit 1; }
    echo "(rebuilt in $((SECONDS - t0)) s, $(grep -c 'Building CXX' /tmp/build.log) files recompiled)"
}

# Ten seeds per policy, one CSV line per run, then the per-policy means.
sweep() {
    echo "policy,rngRun,pool,clients,benignLeases,benignNever,attackerLeases,attackerNever,attackerDistinct,uniqueYield,benignOnAttackerAddr,events,wallTotalS,peakRssMb"
    for p in stock random; do
        for r in $(seq 1 10); do
            run "ip-reuse $1 --policy=$p --oneLine=1 --RngRun=$r"
        done
    done | tee /tmp/sweep.csv
    awk -F, '{ n[$1]++; d[$1]+=$9; y[$1]+=$10; b[$1]+=$11; bl[$1]+=$5
               if (!($1 in lo) || $10 < lo[$1]) lo[$1]=$10
               if ($10 > hi[$1]) hi[$1]=$10 }
         END { for (p in n) printf "mean of %d seeds, %-6s: attacker distinct %.1f, unique yield %.3f (min %.3f, max %.3f), benign leases on attacker-held address %.1f of %.0f\n",
                   n[p], p, d[p]/n[p], y[p]/n[p], lo[p], hi[p], b[p]/n[p], bl[p]/n[p] }' /tmp/sweep.csv | sort -r
}

echo "== versions"
{
    echo "ns-3 $(cat VERSION), $(g++ --version | head -1), $(cmake --version | head -1), $(. /etc/os-release && echo "$PRETTY_NAME")"
    ./ns3 show profile 2>/dev/null | tail -1
} | tee "$OUT/versions.txt"

# ---------------------------------------------------------------- demo 1 ----
echo "== demo 1: stock dhcp-example"
# The example prints nothing unless logging is on. --verbose=1 is the switch the
# example itself offers (LOG_LEVEL_ALL, no timestamps). cat -v because DhcpHeader
# prints the message type as a raw byte (shows up as ^@ ^A ^B ^D).
run "dhcp-example --verbose=1" 2>&1 | cat -v >"$OUT/dhcp-example_verbose.txt"
# Same run, info level only, with simulated time and node id on every line.
P="info|prefix_time|prefix_node"
NS_LOG="DhcpServer=$P:DhcpClient=$P:UdpEchoClientApplication=$P:UdpEchoServerApplication=$P" \
    run dhcp-example >"$OUT/dhcp-example_info.txt" 2>&1
wc -l "$OUT"/dhcp-example_*.txt

# ---------------------------------------------------------------- demo 2 ----
echo "== demo 2: address reuse case study"
{
    echo "### A. unpatched ns-3 $(cat VERSION)"
    run "ip-reuse $CASE --leaseLog=$OUT/ip-reuse_leases_unpatched.csv"

    echo
    echo "### B. with 01-dhcp-server-expiry-fix.patch (stock selection policy)"
    patch -p1 <"$DEMO/01-dhcp-server-expiry-fix.patch"
    rebuild
    run "ip-reuse $CASE --leaseLog=$OUT/ip-reuse_leases_stock-policy.csv"

    echo
    echo "### C. how long the server keeps an address after the client is gone"
    echo "# one client, LeaseTime=10 s, joins at t=5 s, stops after 'hold' seconds"
    for hold in 5 100 200; do
        echo "hold=$hold s:"
        NS_LOG="DhcpServer=info|prefix_time" run "ip-reuse --pool=4 --nBenign=0 --nAttacker=1 --lease=10 --attackerStart=5 --attackerHold=$hold --simTime=600" 2>&1 |
            grep -E "OFFER Offered|leased state expired" | sed 's/ - chaddr.*IP address/ IP address/'
    done

    echo
    echo "### D. without the stale-ARP workaround (--arpAnnounce=0)"
    run "ip-reuse $CASE --arpAnnounce=0" 2>&1 | head -2 || true

    echo
    echo "### E. with 02-dhcp-server-random-selection.patch"
    patch -p1 <"$DEMO/02-dhcp-server-random-selection.patch"
    rebuild
    run "ip-reuse $CASE --policy=random --leaseLog=$OUT/ip-reuse_leases_random-policy.csv"

    echo
    echo "### F. stock vs random, 10 seeds each, busy pool ($CASE)"
    sweep "$CASE"

    echo
    echo "### G. stock vs random, 10 seeds each, lightly loaded pool ($CASE --nBenign=8)"
    sweep "$CASE --nBenign=8"
} 2>&1 | tee "$OUT/ip-reuse_output.txt"

# ------------------------------------------------------------ scale probe ---
echo "== scale probe (expiry fix applied, stock selection policy)"
{
    echo "# clients = 50 x scale, pool = 16 x scale, simulated time fixed at 1800 s"
    for s in $SCALES; do
        # %% because the ns3 wrapper runs the template through Python's % operator
        ./ns3 run --no-build ip-reuse \
            --command-template="/usr/bin/time -f \"  time(1): wall %%e s, max RSS %%M KB\" %s --scale=$s"
    done
} 2>&1 | tee "$OUT/scale-probe_output.txt"

echo "== done, output in $OUT"
ls -l "$OUT"

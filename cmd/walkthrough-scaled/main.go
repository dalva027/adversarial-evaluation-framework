// Like cmd/walkthrough, but the attacker is shrunk by the same factor as the
// benign population, so its footprint relative to the pool matches the paper's
// setup (eval/pool_adversary_test.go: 120,000 tenants vs. a 60-IP attacker).
//
// Usage (from the repo root):
//
//	go run ./cmd/walkthrough-scaled                 # 6,000 tenants -> 3-IP attacker
//	go run ./cmd/walkthrough-scaled -tenants 10000  # 5-IP attacker
//	go run ./cmd/walkthrough-scaled -compare=false  # skip the unscaled 60-IP rows
package main

import (
	"flag"
	"fmt"
	"math"
	"os"
	"runtime"
	"sort"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/MadSP-McDaniel/eipsim/agents"
	"github.com/MadSP-McDaniel/eipsim/policies"
	"github.com/MadSP-McDaniel/eipsim/simulator"
	"github.com/MadSP-McDaniel/eipsim/types"
)

// Paper settings from eval/pool_adversary_test.go.
const (
	paperTenants         = 120000
	paperMaxIPs          = 60 // IPs the attacker holds at once
	paperAllocsPerTenant = 60 // allocations before switching to the next account
	holdDuration         = 10 * types.Minute
)

var (
	tenants     = flag.Int("tenants", 6000, "benign tenants (paper: 120000); multiples of 2000 scale the attacker exactly")
	simDays     = flag.Int("days", 20, "simulated days")
	advStartDay = flag.Int("advstart", 15, "day the attacker starts")
	allocRatio  = flag.Int("ar", 90, "target peak pool utilisation in percent (ARmax)")
	compare     = flag.Bool("compare", true, "also run the unscaled 60-IP attacker for comparison")
	workers     = flag.Int("workers", runtime.NumCPU(), "simulations to run in parallel")
)

var accountCounts = []int{1, 100, 10000}

type attackerSize struct {
	label           string
	maxIPs          int
	allocsPerTenant int
}

type result struct {
	policy   string
	attacker string
	accounts int
	elapsed  time.Duration
	s        *simulator.Simulator
}

func benign() *agents.AutoscaleAgent {
	return &agents.AutoscaleAgent{NumTenants: *tenants, MaxWait: 600, NMax: 30, NMin: 2,
		BaseAgent: agents.BaseAgent{Type: "autoscale"}, TenantChurn: 365 * types.Day}
}

func main() {
	flag.Parse()

	// Shrink the attacker by the same factor as the tenant population. Both the
	// number of IPs held and the allocations per account scale, so each account
	// still lasts one 10-minute "fill" exactly as in the paper.
	scale := float64(*tenants) / paperTenants
	scaled := attackerSize{"scaled",
		max(1, int(math.Round(paperMaxIPs*scale))),
		max(1, int(math.Round(paperAllocsPerTenant*scale)))}
	if exact := paperMaxIPs * scale; math.Abs(exact-float64(scaled.maxIPs)) > 1e-9 {
		fmt.Printf("note: exact scaled attacker would hold %.2f IPs; rounded to %d. Use -tenants in multiples of 2000 for an exact match.\n\n",
			exact, scaled.maxIPs)
	}
	sizes := []attackerSize{scaled}
	if *compare {
		sizes = append(sizes, attackerSize{"unscaled", paperMaxIPs, paperAllocsPerTenant})
	}

	// Step 1: calibrate, as in the eval tests: run benign tenants alone on an
	// oversized Random pool and measure peak demand including the 30-min cooldown.
	t0 := time.Now()
	big := *tenants * 40
	rp := policies.NewRandomPool()
	cal := simulator.NewSimulator(big, rp, 1)
	cal.MaxTime = 10 * types.Day
	cal.AddAgent(benign())
	cal.ProcessAll()
	peak := big - rp.(*policies.RandomPool).MinAvailable
	poolSize := peak * 100 / *allocRatio
	paperPoolEst := float64(poolSize) / scale

	attackSecs := float64((*simDays - *advStartDay) * int(types.Day))
	fmt.Printf("STEP 1  calibration [%s]\n", time.Since(t0).Round(time.Second))
	fmt.Printf("  %d benign tenants need peak %d IPs -> pool size %d (ARmax %d%%)\n", *tenants, peak, poolSize, *allocRatio)
	fmt.Printf("  scale factor %.4f (paper: %d tenants, est. pool ~%.0f IPs)\n\n", scale, paperTenants, paperPoolEst)
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', tabwriter.AlignRight)
	fmt.Fprintln(w, "attacker\tIPs held\tallocs/account\tshare of pool held\trequests in attack window\tas % of pool\t")
	for _, a := range sizes {
		requests := float64(a.maxIPs) * attackSecs / float64(holdDuration)
		fmt.Fprintf(w, "%s\t%d\t%d\t%.4f%%\t%.0f\t%.1f%%\t\n", a.label, a.maxIPs, a.allocsPerTenant,
			100*float64(a.maxIPs)/float64(poolSize), requests, 100*requests/float64(poolSize))
	}
	paperRequests := float64(paperMaxIPs) * attackSecs / float64(holdDuration)
	fmt.Fprintf(w, "paper (est.)\t%d\t%d\t%.4f%%\t%.0f\t%.1f%%\t\n", paperMaxIPs, paperAllocsPerTenant,
		100*paperMaxIPs/paperPoolEst, paperRequests, 100*paperRequests/paperPoolEst)
	w.Flush()
	fmt.Println()

	// Step 2: every policy x attacker size x account count.
	makers := []func() types.PoolPolicy{policies.NewFIFOPool, policies.NewRandomPool, policies.NewTaggedPool,
		func() types.PoolPolicy { return policies.NewSegmentedPool(1, false) }}
	var mu sync.Mutex
	var results []result
	var wg sync.WaitGroup
	sem := make(chan struct{}, *workers)
	for _, mk := range makers {
		for _, a := range sizes {
			for _, nt := range accountCounts {
				mk, a, nt := mk, a, nt
				wg.Add(1)
				sem <- struct{}{}
				go func() {
					defer wg.Done()
					defer func() { <-sem }()
					start := time.Now()
					p := mk()
					s := simulator.NewSimulator(poolSize, p, 1)
					s.MaxTime = types.Duration(*simDays) * types.Day
					s.StatCollectionInterval = types.Hour
					s.AllocationSamplingRate = 100
					s.LatentConfProbability = 0.1
					s.AddAgent(benign())
					seg, _ := p.(*policies.SegmentedPool)
					s.AddAgent(&agents.AdversarialAgent{MaxIPs: a.maxIPs, HoldDuration: holdDuration,
						MaxPerCycle: 10, // must stay >= 2: the agent allocates rand()%MaxPerCycle per second
						StartTime:   types.Duration(*advStartDay) * types.Day, AllocationsPerTenant: a.allocsPerTenant,
						MaxTenants: nt, SegmentedPool: seg, BaseAgent: agents.BaseAgent{Type: "adversary"}})
					s.ProcessAll()
					mu.Lock()
					results = append(results, result{p.GetType(), a.label, nt, time.Since(start), s})
					mu.Unlock()
				}()
			}
		}
	}
	wg.Wait()
	sort.Slice(results, func(i, j int) bool {
		a, b := results[i], results[j]
		if a.attacker != b.attacker {
			return a.attacker > b.attacker // "scaled" first
		}
		if a.policy != b.policy {
			return a.policy < b.policy
		}
		return a.accounts < b.accounts
	})

	fmt.Printf("STEP 2  %d days simulated, attacker active from day %d (each IP held %s)\n\n", *simDays, *advStartDay, holdDuration)
	w = tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', tabwriter.AlignRight)
	fmt.Fprintln(w, "attacker\tpolicy\taccounts\tadv allocs\tunique IPs\tunique yield\tlatent-conf hits\thit rate\tpoison rate\truntime\t")
	for _, r := range results {
		a, ok := r.s.OverallStats["adversary"].(map[string]interface{})
		if !ok {
			fmt.Fprintf(w, "%s\t%s\t%d\t(no attacker allocations)\t\t\t\t\t\t\t\n", r.attacker, r.policy, r.accounts)
			continue
		}
		created := a["totalCreated"].(int)
		uniques := a["totalUniques"].(int)
		hits := a["newLatentConfs"].(uint64)
		ba, be := a["adversaryBenignAllocs"].(int), a["adversaryBenignExploitedAllocs"].(int)
		fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%d\t%.2f%%\t%d\t%.3f%%\t%.1f%%\t%s\t\n", r.attacker, r.policy, r.accounts,
			created, uniques, 100*float64(uniques)/float64(created), hits, 100*float64(hits)/float64(created),
			100*float64(be)/float64(max(ba, 1)), r.elapsed.Round(time.Second))
	}
	w.Flush()

	fmt.Println(`
Columns: unique yield = new IPs seen / allocations; hit rate = allocations that were a new IP
with someone else's leftover config; poison rate = benign allocations (after the attack starts)
that received an IP the attacker had held. Compare the "scaled" rows with the paper; the
"unscaled" rows show how much an oversized attacker distorts the same metrics.`)
}

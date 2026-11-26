// Scaled-down walkthrough of EIPSim: same shape as eval/pool_adversary_test.go,
// but with ~4% of the tenants and a 20-day horizon so it runs in minutes.
package main

import (
	"fmt"
	"os"
	"sort"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/MadSP-McDaniel/eipsim/agents"
	"github.com/MadSP-McDaniel/eipsim/policies"
	"github.com/MadSP-McDaniel/eipsim/simulator"
	"github.com/MadSP-McDaniel/eipsim/types"
)

const (
	numBenignTenants = 5000
	calibIPs         = 200000
	allocRatio       = 90 // pool is sized so peak usage is ~90% of the pool
	simDays          = 20
	advStartDay      = 15
)

func benign() *agents.AutoscaleAgent {
	return &agents.AutoscaleAgent{NumTenants: numBenignTenants, MaxWait: 600, NMax: 30, NMin: 2,
		BaseAgent: agents.BaseAgent{Type: "autoscale"}, TenantChurn: 365 * types.Day}
}

type result struct {
	policy  string
	advTen  int
	elapsed time.Duration
	s       *simulator.Simulator
}

func main() {
	// Step 1: calibrate. Run benign tenants alone on an oversized Random pool to
	// learn peak IP demand (including the 30-minute cooldown).
	t0 := time.Now()
	rp := policies.NewRandomPool()
	cal := simulator.NewSimulator(calibIPs, rp, 1)
	cal.MaxTime = 3 * types.Day
	cal.AddAgent(benign())
	cal.ProcessAll()
	peak := calibIPs - rp.(*policies.RandomPool).MinAvailable
	poolSize := peak * 100 / allocRatio
	fmt.Printf("STEP 1  calibration: %d benign tenants need peak %d IPs -> pool size %d (%d%% target utilisation) [%s]\n\n",
		numBenignTenants, peak, poolSize, allocRatio, time.Since(t0).Round(time.Second))

	// Step 2: run every policy against a single-account and a 100-account adversary.
	makers := []func() types.PoolPolicy{policies.NewFIFOPool, policies.NewRandomPool, policies.NewTaggedPool,
		func() types.PoolPolicy { return policies.NewSegmentedPool(1, false) }}
	var mu sync.Mutex
	var results []result
	var wg sync.WaitGroup
	for _, mk := range makers {
		for _, nt := range []int{1, 100} {
			mk, nt := mk, nt
			wg.Add(1)
			go func() {
				defer wg.Done()
				start := time.Now()
				p := mk()
				s := simulator.NewSimulator(poolSize, p, 1)
				s.MaxTime = simDays * types.Day
				s.StatCollectionInterval = types.Hour
				s.AllocationSamplingRate = 100
				s.LatentConfProbability = 0.1
				s.AddAgent(benign())
				seg, _ := p.(*policies.SegmentedPool)
				s.AddAgent(&agents.AdversarialAgent{MaxIPs: 60, HoldDuration: 10 * types.Minute, MaxPerCycle: 10,
					StartTime: advStartDay * types.Day, AllocationsPerTenant: 60, MaxTenants: nt,
					SegmentedPool: seg, BaseAgent: agents.BaseAgent{Type: "adversary"}})
				s.ProcessAll()
				mu.Lock()
				results = append(results, result{p.GetType(), nt, time.Since(start), s})
				mu.Unlock()
			}()
		}
	}
	wg.Wait()
	sort.Slice(results, func(i, j int) bool {
		if results[i].policy != results[j].policy {
			return results[i].policy < results[j].policy
		}
		return results[i].advTen < results[j].advTen
	})

	fmt.Printf("STEP 2  %d days simulated, adversary active from day %d (60 IPs held 10 min each)\n\n", simDays, advStartDay)
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', tabwriter.AlignRight)
	fmt.Fprintln(w, "policy\tadv accts\tadv allocs\tunique IPs\tlatent-conf hits\thit rate\tavg prev owners\tbenign got adv IP\truntime\t")
	for _, r := range results {
		a := r.s.OverallStats["adversary"].(map[string]interface{})
		created := a["totalCreated"].(int)
		hits := a["newLatentConfs"].(uint64)
		ba, be := a["adversaryBenignAllocs"].(int), a["adversaryBenignExploitedAllocs"].(int)
		fmt.Fprintf(w, "%s\t%d\t%d\t%d\t%d\t%.3f%%\t%d\t%.1f%%\t%s\t\n", r.policy, r.advTen, created, a["totalUniques"], hits,
			100*float64(hits)/float64(created), a["avgPrevTenants"], 100*float64(be)/float64(max(ba, 1)), r.elapsed.Round(time.Second))
	}
	w.Flush()

	// Step 3: a peek at the hourly time series for one run.
	for _, r := range results {
		if r.policy != "random" || r.advTen != 1 {
			continue
		}
		fmt.Printf("\nSTEP 3  hourly stats, random pool / 1 account, around adversary start:\n")
		fmt.Println("   hour  free IPs  allocs/hr  conf hits/hr  adv new uniques/hr")
		for h := types.Duration(advStartDay*24 - 3); h <= advStartDay*24+4; h++ {
			st := r.s.TimeSeriesStats[h*types.Hour]
			nu := "-"
			if a, ok := st["adversary"].(map[string]interface{}); ok && a != nil {
				nu = fmt.Sprint(a["newUniques"])
			}
			fmt.Printf("  %5d  %8v  %9v  %12v  %18s\n", h, st["availableIPs"], st["allocated"], st["latentConf"], nu)
		}
	}
}

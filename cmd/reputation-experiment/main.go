// reputation-experiment drives the ReputationAdversaryAgent against every pool
// policy, with the naive AdversarialAgent as a budget-normalised baseline, and
// writes one JSON line per simulation for later analysis.
//
// It is SAFE TO INVOKE WITHOUT RUNNING SIMULATIONS: -dryrun defaults to true,
// which prints the full job plan (every parameter combination, the job count and
// a rough time estimate) and performs NO calibration and NO simulation. Pass
// -dryrun=false to actually run.
//
//	go run ./cmd/reputation-experiment                 # plan only, runs nothing
//	go run ./cmd/reputation-experiment -grid full      # bigger plan, still dry
//	go run ./cmd/reputation-experiment -dryrun=false   # actually simulate
//
// Design / timeline (documented so the numbers are interpretable):
//
//   - [0, advStart]                 benign tenants only; latent config accumulates.
//   - reputation jobs: agent StartTime = advStart. Each account warms up for
//     WarmupDuration, then exploits; the sim ends at
//     advStart + WarmupDuration + MeasureWindow, giving ~MeasureWindow of active
//     exploitation (staggered across accounts) after the first warm-up completes.
//   - naive jobs: agent StartTime = advStart; the sim ends at advStart +
//     MeasureWindow, so both attackers get an equal-length measurement window.
//
// The reputation attack only matters against Segmented; running it against
// Random/LRU/Tagged is the control (warm-up should confer no advantage there).
// Budget is compared via latentConfsPerIPHour, which both agents report (the
// naive agent's IP-hours are estimated analytically and stored for it below).
//
// The attacker is scaled to the tenant population so its footprint relative to
// the pool matches the paper (120,000 tenants vs. a 60-IP attacker). See
// cmd/walkthrough-scaled for the rationale.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"text/tabwriter"
	"time"

	"github.com/MadSP-McDaniel/eipsim/agents"
	"github.com/MadSP-McDaniel/eipsim/policies"
	"github.com/MadSP-McDaniel/eipsim/simulator"
	"github.com/MadSP-McDaniel/eipsim/types"
)

const (
	paperTenants         = 120000
	paperMaxIPs          = 60
	paperAllocsPerTenant = 60
	holdDuration         = 10 * types.Minute
)

var (
	tenants       = flag.Int("tenants", 6000, "benign tenants (paper: 120000); multiples of 2000 scale the attacker exactly")
	allocRatio    = flag.Int("ar", 90, "target peak pool utilisation in percent (ARmax)")
	advStartDay   = flag.Int("advstart", 180, "day the attacker starts (benign-only buildup before this)")
	measureDays   = flag.Int("measure", 30, "length of the exploitation measurement window, in days")
	outDir        = flag.String("out", "results/reputation", "output directory for the .jsonl file")
	workers       = flag.Int("workers", runtime.NumCPU(), "simulations to run in parallel")
	grid          = flag.String("grid", "quick", "parameter grid: quick | full | pilot | m3 (see m3.go)")
	seeds         = flag.Int("seeds", 1, "pilot/m3 grids: runs per cell, seeds 0..n-1")
	only          = flag.String("only", "", "pilot/m3 grids: run only these attacker keys (comma-separated, e.g. C4); output gets a -only suffix")
	recVariants   = flag.String("segrec", "0.8:rel,0.5:alloc", "m3 grid: Segmented-Recent variants as alpha:rel|alloc, comma-separated")
	dryrun        = flag.Bool("dryrun", true, "print the plan and run nothing; set false to simulate")
	secsPerSimDay = flag.Float64("secs-per-simday", 0.09, "rough wall-seconds per simulated day per sim, for the time estimate")
)

// sweep holds the parameter grid.
type sweep struct {
	warmupDurs []types.Duration
	warmupIPs  []int
	repAccts   []int
	naiveAccts []int
}

func grids(name string) sweep {
	switch name {
	case "full":
		return sweep{
			warmupDurs: []types.Duration{1 * types.Day, 7 * types.Day, 30 * types.Day},
			warmupIPs:  []int{1, 3},
			repAccts:   []int{100, 10000},
			naiveAccts: []int{1, 100, 10000},
		}
	default: // quick
		return sweep{
			warmupDurs: []types.Duration{7 * types.Day},
			warmupIPs:  []int{1},
			repAccts:   []int{100},
			naiveAccts: []int{100},
		}
	}
}

// job is one simulation to run.
type job struct {
	label    string
	simDays  int // MaxTime in days, for the time estimate
	build    func() *simulator.Simulator
	annotate map[string]interface{}
}

func benign() *agents.AutoscaleAgent {
	return &agents.AutoscaleAgent{NumTenants: *tenants, MaxWait: 600, NMax: 30, NMin: 2,
		BaseAgent: agents.BaseAgent{Type: "autoscale"}, TenantChurn: 365 * types.Day}
}

func main() {
	flag.Parse()
	sw := grids(*grid)

	// Scale the attacker to the tenant population (see cmd/walkthrough-scaled).
	scale := float64(*tenants) / paperTenants
	scaledMaxIPs := max(1, int(math.Round(paperMaxIPs*scale)))
	scaledAllocs := max(1, int(math.Round(paperAllocsPerTenant*scale)))
	advStart := types.Duration(*advStartDay) * types.Day
	measure := types.Duration(*measureDays) * types.Day
	measureHours := float64(measure) / float64(types.Hour)

	makers := []struct {
		name string
		make func() types.PoolPolicy
	}{
		{"fifo", policies.NewFIFOPool},
		{"random", policies.NewRandomPool},
		{"tagged", policies.NewTaggedPool},
		{"segmented", func() types.PoolPolicy { return policies.NewSegmentedPool(1, false) }},
	}

	// poolSize is only known after calibration (done at run time, not in dryrun).
	// Captured by the job closures below via a pointer.
	var poolSize int

	var jobs []job
	if *grid == "pilot" || *grid == "m3" {
		ps, as := m3Grid(*grid, parseSegRec(*recVariants))
		jobs = m3Jobs(ps, filterAttackers(as, *only), *seeds, scaledMaxIPs, scaledAllocs, &poolSize)
		makers = nil
	}
	for _, mk := range makers {
		mk := mk

		// Naive baseline(s): equal-length measurement window, no warm-up.
		for _, nt := range sw.naiveAccts {
			nt := nt
			naiveDays := *advStartDay + *measureDays
			ann := map[string]interface{}{
				"attacker": "naive", "policy": mk.name, "numAccounts": nt,
				"scaledMaxIPs": scaledMaxIPs, "targetAllocRatio": *allocRatio,
			}
			jobs = append(jobs, job{
				label:    fmt.Sprintf("naive  %-9s acct=%d", mk.name, nt),
				simDays:  naiveDays,
				annotate: ann,
				build: func() *simulator.Simulator {
					p := mk.make()
					s := newSim(poolSize, p, types.Duration(naiveDays)*types.Day)
					s.AddAgent(benign())
					seg, _ := p.(*policies.SegmentedPool)
					s.AddAgent(&agents.AdversarialAgent{
						MaxCreated: 0, MaxIPs: scaledMaxIPs, HoldDuration: holdDuration,
						MaxPerCycle: 10, StartTime: advStart, AllocationsPerTenant: scaledAllocs,
						MaxTenants: nt, SegmentedPool: seg, BaseAgent: agents.BaseAgent{Type: "adversary"},
					})
					s.ProcessAll()
					// Estimate IP-hours: the naive adversary holds ~MaxIPs continuously
					// across the measurement window.
					s.OverallStats["estimatedIPHours"] = float64(scaledMaxIPs) * measureHours
					return s
				},
			})
		}

		// Reputation sweep.
		for _, wd := range sw.warmupDurs {
			for _, wi := range sw.warmupIPs {
				for _, nt := range sw.repAccts {
					wd, wi, nt := wd, wi, nt
					repDays := *advStartDay + int(wd/types.Day) + *measureDays
					ann := map[string]interface{}{
						"attacker": "reputation", "policy": mk.name, "numAccounts": nt,
						"warmupDays": int(wd / types.Day), "warmupIPs": wi,
						"exploitIPs": scaledMaxIPs, "scaledMaxIPs": scaledMaxIPs,
						"targetAllocRatio": *allocRatio,
					}
					jobs = append(jobs, job{
						label:    fmt.Sprintf("repute %-9s acct=%d warm=%dd x%d", mk.name, nt, int(wd/types.Day), wi),
						simDays:  repDays,
						annotate: ann,
						build: func() *simulator.Simulator {
							p := mk.make()
							s := newSim(poolSize, p, types.Duration(repDays)*types.Day)
							s.AddAgent(benign())
							seg, _ := p.(*policies.SegmentedPool)
							s.AddAgent(&agents.ReputationAdversaryAgent{
								NumAccounts: nt, WarmupIPs: wi, WarmupDuration: wd,
								ExploitIPs: scaledMaxIPs, ExploitWindow: 30 * types.Minute,
								HoldDuration: holdDuration, MaxPerCycle: 10, StartTime: advStart,
								SegmentedPool: seg, BaseAgent: agents.BaseAgent{Type: "reputation"},
							})
							s.ProcessAll()
							return s
						},
					})
				}
			}
		}
	}

	printPlan(jobs, scale, scaledMaxIPs, scaledAllocs)

	if *dryrun {
		fmt.Println("\nDRY RUN: no calibration and no simulation performed. Pass -dryrun=false to run.")
		return
	}

	// ---- Real run from here (calibration + simulations). ----
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		log.Fatal(err)
	}
	poolSize = calibrate(scale)
	log.Printf("calibration: %d tenants -> pool size %d (ARmax %d%%)", *tenants, poolSize, *allocRatio)
	name := *grid
	if *only != "" {
		name += "-only-" + strings.ReplaceAll(*only, ",", "_")
	}
	runJobs(jobs, filepath.Join(*outDir, fmt.Sprintf("reputation-%s.jsonl", name)))
}

// newSim applies the settings shared by every job.
func newSim(ips int, p types.PoolPolicy, maxTime types.Duration) *simulator.Simulator {
	s := simulator.NewSimulator(ips, p, 1)
	s.MaxTime = maxTime
	s.StatCollectionInterval = types.Hour
	s.AllocationSamplingRate = 100
	s.LatentConfProbability = 0.1
	return s
}

// calibrate mirrors the eval tests: benign tenants on an oversized Random pool,
// measure peak demand (incl. the 30-min cooldown), size the pool to ARmax.
func calibrate(scale float64) int {
	big := *tenants * 40
	rp := policies.NewRandomPool()
	s := simulator.NewSimulator(big, rp, 1)
	s.MaxTime = 10 * types.Day
	s.AddAgent(benign())
	s.ProcessAll()
	peak := big - rp.(*policies.RandomPool).MinAvailable
	return peak * 100 / *allocRatio
}

func printPlan(jobs []job, scale float64, scaledMaxIPs, scaledAllocs int) {
	fmt.Printf("Reputation-adversary experiment plan (grid=%s)\n", *grid)
	fmt.Printf("  benign tenants:      %d  (scale vs paper: %.4f)\n", *tenants, scale)
	fmt.Printf("  attacker (scaled):   %d IPs held, %d allocs/account (paper: %d, %d)\n",
		scaledMaxIPs, scaledAllocs, paperMaxIPs, paperAllocsPerTenant)
	fmt.Printf("  target utilisation:  %d%%   attack start: day %d   measure window: %d days\n",
		*allocRatio, *advStartDay, *measureDays)
	fmt.Printf("  output:              %s/reputation-%s.jsonl\n", *outDir, *grid)
	fmt.Printf("  jobs:                %d\n\n", len(jobs))

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', tabwriter.AlignRight)
	fmt.Fprintln(w, "  #\tjob\tsim days\t")
	var totalSimDays int
	for i, j := range jobs {
		totalSimDays += j.simDays
		fmt.Fprintf(w, "  %d\t%s\t%d\t\n", i+1, j.label, j.simDays)
	}
	w.Flush()

	// Rough serial estimate; real wall time divides by parallelism.
	serial := float64(totalSimDays) * *secsPerSimDay
	par := serial / float64(max(1, *workers))
	fmt.Printf("\n  total simulated days: %d\n", totalSimDays)
	fmt.Printf("  rough estimate: ~%s serial, ~%s on %d workers (at %.3gs/sim-day; calibrate your own first)\n",
		dur(serial), dur(par), *workers, *secsPerSimDay)
}

func runJobs(jobs []job, outPath string) {
	out, err := os.Create(outPath)
	if err != nil {
		log.Fatal(err)
	}
	defer out.Close()

	var mu sync.Mutex
	var done int32
	sem := make(chan struct{}, *workers)
	var wg sync.WaitGroup
	start := time.Now()
	for _, j := range jobs {
		j := j
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			s := j.build()
			for k, v := range j.annotate {
				s.OverallStats[k] = v
			}
			data, err := json.Marshal(s)
			if err != nil {
				log.Fatal(err)
			}
			mu.Lock()
			out.Write(append(data, '\n'))
			mu.Unlock()
			n := atomic.AddInt32(&done, 1)
			log.Printf("[%d/%d] %s (%s elapsed)", n, len(jobs), j.label, time.Since(start).Round(time.Second))
		}()
	}
	wg.Wait()
	log.Printf("wrote %s", outPath)
}

func dur(seconds float64) string {
	return (time.Duration(seconds) * time.Second).Round(time.Second).String()
}

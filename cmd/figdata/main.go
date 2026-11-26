// figdata regenerates the synthetic-trace datasets that eval/figs.py plots,
// mirroring eval/benign_test.go, eval/pool_adversary_test.go,
// eval/segmented_test.go and eval/fourier_fig_test.go, but with a
// configurable number of benign tenants so it fits on a workstation.
//
// Usage (from the repo root):
//
//	go run ./cmd/figdata -tenants 5000 -out results/figs
//	cd results && python ../eval/figs.py
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/MadSP-McDaniel/eipsim/agents"
	"github.com/MadSP-McDaniel/eipsim/policies"
	"github.com/MadSP-McDaniel/eipsim/simulator"
	"github.com/MadSP-McDaniel/eipsim/types"
	"github.com/MadSP-McDaniel/eipsim/util"
)

// Parameter grids copied from eval/vars.go.
var numTenantsGrid = []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 15, 19, 25, 31, 39, 50, 63, 79, 100, 120, 150, 190, 250, 310, 390, 500, 630, 790, 1000, 1200, 1500, 1900, 2500, 3100, 3900, 5000, 6300, 7900, 10000}
var allocRatios = []int{50, 60, 70, 80, 85, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97}

const latentConfProbability = 0.1

var (
	tenants  = flag.Int("tenants", 5000, "benign tenants (paper: 120000)")
	outDir   = flag.String("out", "results/figs", "output directory for .jsonl/.csv files")
	workers  = flag.Int("workers", runtime.NumCPU(), "simulations to run in parallel")
	only     = flag.String("only", "fourier,benign,adv,segmented", "comma-separated experiments to run")
	segStep  = flag.Float64("segstep", 0.05, "multiplier step for the segmented sweep (paper: 0.05)")
	skipGrid = flag.Bool("quick", false, "use a coarser grid (fewer adversary tenant counts and alloc ratios)")
)

var poolMakers = []func() types.PoolPolicy{policies.NewFIFOPool, policies.NewRandomPool, policies.NewTaggedPool,
	func() types.PoolPolicy { return policies.NewSegmentedPool(1, false) }}

func benign() *agents.AutoscaleAgent {
	return &agents.AutoscaleAgent{NumTenants: *tenants, MaxWait: 600, NMax: 30, NMin: 2,
		BaseAgent: agents.BaseAgent{Type: "autoscale"}, TenantChurn: 365 * types.Day}
}

// job is one simulation; run builds, executes and returns it.
type job struct {
	name string
	run  func() *simulator.Simulator
}

func runAll(file string, jobs []job) {
	path := filepath.Join(*outDir, file)
	out, err := os.Create(path)
	if err != nil {
		log.Fatal(err)
	}
	defer out.Close()
	var mu sync.Mutex
	var done int32
	sem := make(chan struct{}, *workers)
	var wg sync.WaitGroup
	start := time.Now()
	log.Printf("%s: %d simulations on %d workers", file, len(jobs), *workers)
	for _, j := range jobs {
		j := j
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			s := j.run()
			data, err := json.Marshal(s)
			if err != nil {
				log.Fatal(err)
			}
			mu.Lock()
			out.Write(append(data, '\n'))
			mu.Unlock()
			n := atomic.AddInt32(&done, 1)
			log.Printf("  [%d/%d] %s (%s elapsed)", n, len(jobs), j.name, time.Since(start).Round(time.Second))
		}()
	}
	wg.Wait()
	log.Printf("%s: wrote %s", file, path)
}

// calibrate mirrors the first block of TestBenign/TestAdversaryAgainstPoolPolicies:
// run benign tenants on an oversized Random pool for 10 days and measure peak use.
func calibrate() (withTimeout int, maxUsed int) {
	big := *tenants * 40
	rp := policies.NewRandomPool()
	s := simulator.NewSimulator(big, rp, 1)
	s.MaxTime = 10 * types.Day
	s.AddAgent(benign())
	s.ProcessAll()
	return big - rp.(*policies.RandomPool).MinAvailable, s.MaxUsedIPs
}

func fourier() {
	r := rand.New(rand.NewSource(0))
	out, err := os.Create(filepath.Join(*outDir, "fourier.csv"))
	if err != nil {
		log.Fatal(err)
	}
	defer out.Close()
	var fs []util.Fourier
	for i := 0; i < 10; i++ {
		fs = append(fs, util.RandomFourier(r, 24))
	}
	for i := 0.0; i < 1.0; i += 1.0 / 24 / 4 {
		for j, f := range fs {
			fmt.Fprintf(out, "%d,%f,%f\n", j, i, 50+50*f.Compute(i))
		}
	}
	log.Printf("fourier.csv: written")
}

func benignJobs(poolBase int) (jobs []job) {
	for _, mk := range poolMakers {
		for _, ar := range allocRatios {
			mk, ar := mk, ar
			jobs = append(jobs, job{fmt.Sprintf("benign %s ar=%d", mk().GetType(), ar), func() *simulator.Simulator {
				s := simulator.NewSimulator(poolBase*100/ar, mk(), 1)
				s.StatCollectionInterval = types.Hour
				s.AllocationSamplingRate = 100
				s.MaxTime = 180 * types.Day
				s.LatentConfProbability = latentConfProbability
				s.AddAgent(benign())
				s.ProcessAll()
				s.OverallStats["targetAllocRatio"] = ar
				return s
			}})
		}
	}
	return
}

func advJobs(poolBase int) (jobs []job) {
	for _, mk := range poolMakers {
		for _, nt := range numTenantsGrid {
			for _, ar := range allocRatios {
				// Same filter as pool_adversary_test.go: full RA sweep only for 1 and 10000 tenants.
				if ar != 90 && nt != 10000 && nt != 1 {
					continue
				}
				mk, nt, ar := mk, nt, ar
				jobs = append(jobs, job{fmt.Sprintf("adv %s ar=%d nt=%d", mk().GetType(), ar, nt), func() *simulator.Simulator {
					p := mk()
					s := simulator.NewSimulator(poolBase*100/ar, p, 1)
					s.StatCollectionInterval = types.Hour
					s.AllocationSamplingRate = 100
					s.MaxTime = 210 * types.Day
					s.LatentConfProbability = latentConfProbability
					s.AddAgent(benign())
					seg, _ := p.(*policies.SegmentedPool)
					s.AddAgent(&agents.AdversarialAgent{MaxCreated: 500000, MaxIPs: 60, HoldDuration: 10 * types.Minute,
						MaxPerCycle: 10, StartTime: 180 * types.Day, AllocationsPerTenant: 60, MaxTenants: nt,
						SegmentedPool: seg, BaseAgent: agents.BaseAgent{Type: "adversary"}})
					s.ProcessAll()
					s.OverallStats["targetAllocRatio"] = ar
					s.OverallStats["numAdversaryTenants"] = nt
					return s
				}})
			}
		}
	}
	return
}

func segmentedJobs(maxUsed int) (jobs []job) {
	for i := 0; float64(i)**segStep <= 5.0+1e-9; i++ {
		m := float64(i) * *segStep
		jobs = append(jobs, job{fmt.Sprintf("segmented multiplier=%.2f", m), func() *simulator.Simulator {
			pool := policies.SegmentedPool{TimerMultiplier: m}
			s := simulator.NewSimulator(maxUsed*100/95, &pool, 1)
			s.StatCollectionInterval = types.Hour
			s.AllocationSamplingRate = 100
			s.MaxTime = 210 * types.Day
			s.LatentConfProbability = latentConfProbability
			s.AddAgent(benign())
			s.AddAgent(&agents.AdversarialAgent{MaxCreated: 50000000, MaxIPs: 60, HoldDuration: 10 * types.Minute,
				MaxPerCycle: 10, StartTime: 180 * types.Day, AllocationsPerTenant: 60, MaxTenants: 10000000,
				SegmentedPool: &pool, BaseAgent: agents.BaseAgent{Type: "adversary"}})
			s.ProcessAll()
			s.OverallStats["multiplier"] = m
			return s
		}})
	}
	return
}

func main() {
	flag.Parse()
	if *skipGrid {
		numTenantsGrid = []int{1, 3, 10, 31, 100, 310, 1000, 3100, 10000}
		allocRatios = []int{50, 70, 80, 85, 90, 93, 95, 97}
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		log.Fatal(err)
	}
	has := func(name string) bool { return contains(*only, name) }

	if has("fourier") {
		fourier()
	}
	if !has("benign") && !has("adv") && !has("segmented") {
		return
	}
	withTimeout, maxUsed := calibrate()
	log.Printf("calibration: %d tenants -> peak %d IPs incl. cooldown, %d without", *tenants, withTimeout, maxUsed)
	if has("benign") {
		runAll("syn-benign.jsonl", benignJobs(withTimeout))
	}
	if has("adv") {
		runAll("syn-adv.jsonl", advJobs(withTimeout))
	}
	if has("segmented") {
		runAll("segmented_multipliers.jsonl", segmentedJobs(maxUsed))
	}
}

func contains(list, name string) bool {
	start := 0
	for i := 0; i <= len(list); i++ {
		if i == len(list) || list[i] == ',' {
			if list[start:i] == name {
				return true
			}
			start = i + 1
		}
	}
	return false
}

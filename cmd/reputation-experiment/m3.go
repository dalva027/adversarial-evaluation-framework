package main

// The M3 grids: the six attacker classes of the adversarial evaluation
// framework against the paper's policies and the Segmented-Recent mitigation,
// with the warm-up detector observing every run.
//
//	-grid pilot   Segmented and six Segmented-Recent variants (alpha 0.2/0.5/0.8,
//	              release-only or in-flight decay) against four attackers. Used to
//	              pick the variant the main grid evaluates.
//	-grid m3      every attacker class against LRU (fifo), Random, Tagged,
//	              Segmented and each Segmented-Recent variant in -segrec
//	              (default "0.8:rel,0.5:alloc", chosen from the pilot), -seeds times.
//
// Classes (Table 3 of the report):
//
//	none   benign tenants only: baseline exposure and detector false positives
//	C1     naive, one account                       (EIPSim AdversarialAgent)
//	C2     multi-account, 100 accounts              (EIPSim AdversarialAgent)
//	C3     reputation, one account, 1-day warm-up   (ReputationAdversaryAgent)
//	C5     coordinated reputation, 100 accounts; warm-up 1 h, 6 h, 1 d, 7 d
//	C6     low-and-slow, 100 accounts, 1-day warm-up, burst of 1 or 3 holds
//	C4     adaptive: epsilon-greedy bandit over six warm-up/burst arms

import (
	"fmt"
	"log"
	"strconv"
	"strings"

	"github.com/MadSP-McDaniel/eipsim/agents"
	"github.com/MadSP-McDaniel/eipsim/policies"
	"github.com/MadSP-McDaniel/eipsim/simulator"
	"github.com/MadSP-McDaniel/eipsim/types"
)

type policySpec struct {
	name string
	make func() types.PoolPolicy
}

type attackerSpec struct {
	key       string // unique label, e.g. "C5-6h"
	class     string // C1..C6 or none
	kind      string // none | naive | reputation | adaptive
	accounts  int
	warmup    types.Duration
	warmupIPs int
	// burst: exploitIPs addresses at a time for window (exploitIPs 0 = scaledMaxIPs)
	exploitIPs int
	window     types.Duration
}

func segRecent(alpha float64, onAlloc bool) policySpec {
	mode := "rel"
	if onAlloc {
		mode = "alloc"
	}
	return policySpec{fmt.Sprintf("segrec-%.1f-%s", alpha, mode),
		func() types.PoolPolicy { return policies.NewSegmentedRecentPool(alpha, onAlloc) }}
}

var segmentedSpec = policySpec{"segmented", func() types.PoolPolicy { return policies.NewSegmentedPool(1, false) }}

const burst30 = 30 * types.Minute

var (
	attNone   = attackerSpec{key: "none", class: "none", kind: "none"}
	attC1     = attackerSpec{key: "C1", class: "C1", kind: "naive", accounts: 1}
	attC2     = attackerSpec{key: "C2", class: "C2", kind: "naive", accounts: 100}
	attC3     = attackerSpec{key: "C3", class: "C3", kind: "reputation", accounts: 1, warmup: types.Day, warmupIPs: 1, window: burst30}
	attC5h1   = attackerSpec{key: "C5-1h", class: "C5", kind: "reputation", accounts: 100, warmup: types.Hour, warmupIPs: 1, window: burst30}
	attC5h6   = attackerSpec{key: "C5-6h", class: "C5", kind: "reputation", accounts: 100, warmup: 6 * types.Hour, warmupIPs: 1, window: burst30}
	attC5d1   = attackerSpec{key: "C5-1d", class: "C5", kind: "reputation", accounts: 100, warmup: types.Day, warmupIPs: 1, window: burst30}
	attC5d7   = attackerSpec{key: "C5-7d", class: "C5", kind: "reputation", accounts: 100, warmup: 7 * types.Day, warmupIPs: 1, window: burst30}
	attC6x1   = attackerSpec{key: "C6-1x1", class: "C6", kind: "reputation", accounts: 100, warmup: types.Day, warmupIPs: 1, exploitIPs: 1, window: holdDuration}
	attC6x3   = attackerSpec{key: "C6-1x3", class: "C6", kind: "reputation", accounts: 100, warmup: types.Day, warmupIPs: 1, exploitIPs: 1, window: burst30}
	attC4     = attackerSpec{key: "C4", class: "C4", kind: "adaptive", accounts: 100, warmup: types.Day}
	detectorK = []float64{2, 3, 5, 10, 20, 50, 100}
)

// adaptiveArms are the strategies the class-4 bandit chooses between.
func adaptiveArms(scaledMaxIPs int) []agents.RepArm {
	return []agents.RepArm{
		{WarmupDuration: 0, WarmupIPs: 0, ExploitIPs: scaledMaxIPs, ExploitWindow: burst30}, // plain churn
		{WarmupDuration: types.Hour, WarmupIPs: 1, ExploitIPs: scaledMaxIPs, ExploitWindow: burst30},
		{WarmupDuration: 6 * types.Hour, WarmupIPs: 1, ExploitIPs: scaledMaxIPs, ExploitWindow: burst30},
		{WarmupDuration: types.Day, WarmupIPs: 1, ExploitIPs: scaledMaxIPs, ExploitWindow: burst30},
		{WarmupDuration: 7 * types.Day, WarmupIPs: 1, ExploitIPs: scaledMaxIPs, ExploitWindow: burst30},
		{WarmupDuration: types.Day, WarmupIPs: 1, ExploitIPs: 1, ExploitWindow: holdDuration}, // low-and-slow
	}
}

// parseSegRec parses "-segrec 0.8:rel,0.5:alloc" into policy specs.
func parseSegRec(spec string) []policySpec {
	var out []policySpec
	for _, v := range strings.Split(spec, ",") {
		parts := strings.Split(strings.TrimSpace(v), ":")
		alpha, err := strconv.ParseFloat(parts[0], 64)
		if err != nil || len(parts) != 2 || (parts[1] != "rel" && parts[1] != "alloc") {
			log.Fatalf("bad -segrec variant %q (want alpha:rel or alpha:alloc)", v)
		}
		out = append(out, segRecent(alpha, parts[1] == "alloc"))
	}
	return out
}

func m3Grid(name string, variants []policySpec) ([]policySpec, []attackerSpec) {
	if name == "pilot" {
		var ps []policySpec
		ps = append(ps, segmentedSpec)
		for _, a := range []float64{0.2, 0.5, 0.8} {
			ps = append(ps, segRecent(a, false), segRecent(a, true))
		}
		return ps, []attackerSpec{attNone, attC5d1, attC5d7, attC6x1}
	}
	ps := []policySpec{
		{"fifo", policies.NewFIFOPool},
		{"random", policies.NewRandomPool},
		{"tagged", policies.NewTaggedPool},
		segmentedSpec,
	}
	ps = append(ps, variants...)
	return ps, []attackerSpec{attNone, attC1, attC2, attC3, attC5h1, attC5h6, attC5d1, attC5d7, attC6x1, attC6x3, attC4}
}

// filterAttackers keeps the attackers named in a comma-separated list of keys.
func filterAttackers(as []attackerSpec, keys string) []attackerSpec {
	if keys == "" {
		return as
	}
	want := map[string]bool{}
	for _, k := range strings.Split(keys, ",") {
		want[strings.TrimSpace(k)] = true
	}
	var out []attackerSpec
	for _, a := range as {
		if want[a.key] {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		log.Fatalf("-only %q matches no attacker", keys)
	}
	return out
}

// m3Jobs builds one job per policy x attacker x seed. poolSize is filled in by
// calibration before any job runs.
func m3Jobs(ps []policySpec, as []attackerSpec, seeds int, scaledMaxIPs, scaledAllocs int, poolSize *int) []job {
	advStart := types.Duration(*advStartDay) * types.Day
	measureHours := float64(*measureDays) * 24
	var jobs []job
	for _, pol := range ps {
		for _, att := range as {
			for seed := 0; seed < seeds; seed++ {
				pol, att, seed := pol, att, seed
				days := *advStartDay + *measureDays + int(att.warmup/types.Day)
				if att.warmup%types.Day != 0 {
					days++
				}
				exploitIPs := att.exploitIPs
				if exploitIPs == 0 {
					exploitIPs = scaledMaxIPs
				}
				ann := map[string]interface{}{
					"grid": *grid, "policy": pol.name, "attackerKey": att.key, "class": att.class,
					"attacker": att.kind, "numAccounts": att.accounts, "seed": seed,
					"warmupHours": float64(att.warmup) / float64(types.Hour), "warmupIPs": att.warmupIPs,
					"exploitIPs": exploitIPs, "exploitWindowMinutes": float64(att.window) / float64(types.Minute),
					"scaledMaxIPs": scaledMaxIPs, "targetAllocRatio": *allocRatio, "tenants": *tenants,
					"advStartDay": *advStartDay, "measureDays": *measureDays,
				}
				jobs = append(jobs, job{
					label:    fmt.Sprintf("%-18s %-7s seed=%d", pol.name, att.key, seed),
					simDays:  days,
					annotate: ann,
					build: func() *simulator.Simulator {
						p := pol.make()
						s := newSim(*poolSize, p, types.Duration(days)*types.Day)
						s.Seed = int64(seed)
						s.MeasureFrom = advStart
						s.StatCollectionInterval = types.Day // keep output small; analysis reads OverallStats
						s.AddAgent(benign())
						seg, _ := p.(*policies.SegmentedPool)
						det := &agents.WarmupDetectorAgent{Alpha: 0.5, Thresholds: detectorK, MinReleases: 3,
							BaseAgent: agents.BaseAgent{Type: "detector"}}
						switch att.kind {
						case "naive":
							a := &agents.AdversarialAgent{
								MaxCreated: 0, MaxIPs: scaledMaxIPs, HoldDuration: holdDuration,
								MaxPerCycle: 10, StartTime: advStart, AllocationsPerTenant: scaledAllocs,
								MaxTenants: att.accounts, SegmentedPool: seg, BaseAgent: agents.BaseAgent{Type: "adversary"},
							}
							s.AddAgent(a)
							det.Adversaries = append(det.Adversaries, a)
						case "reputation", "adaptive":
							a := &agents.ReputationAdversaryAgent{
								NumAccounts: att.accounts, WarmupIPs: max(1, att.warmupIPs), WarmupDuration: att.warmup,
								ExploitIPs: exploitIPs, ExploitWindow: att.window, HoldDuration: holdDuration,
								MaxPerCycle: 10, StartTime: advStart, SegmentedPool: seg,
								BaseAgent: agents.BaseAgent{Type: "reputation"},
							}
							if att.kind == "adaptive" {
								a.Arms = adaptiveArms(scaledMaxIPs)
								a.Epsilon = 0.1
							}
							s.AddAgent(a)
							det.Adversaries = append(det.Adversaries, a)
						}
						s.AddAgent(det)
						s.ProcessAll()
						if att.kind == "naive" {
							s.OverallStats["estimatedIPHours"] = float64(scaledMaxIPs) * measureHours
						}
						return s
					},
				})
			}
		}
	}
	return jobs
}

package agents

import (
	"math"
	"sort"

	"github.com/MadSP-McDaniel/eipsim/types"
)

/*
WarmupDetectorAgent flags accounts whose recent behaviour has broken sharply
from their history: the signature of reputation gaming against Segmented, where
an account builds a long average hold time with a few long holds (warm-up) and
then churns short holds (burst).

For every account it keeps, over completed holds only:

	lifetime = total hold time / number of releases   (what Segmented trusts)
	recent   = EWMA of hold times, weight Alpha on the newest hold

and flags the account at threshold k the first time lifetime / recent >= k, once
the account has at least MinReleases releases. It never allocates or releases
and never changes the policy, so detection is measured separately from
mitigation. It needs no linking of accounts, so it applies to an attacker that
never rotates identities.

Scoring uses Adversaries as ground truth (the simulation knows every tenant's
label); the labels are never used to decide a flag. Every threshold in
Thresholds is evaluated in one run.

Metrics, under OverallStats["detector"]:

	accountsScored, adversaryAccounts, benignAccounts
	perThreshold: list of {k, tp, fp, fn, tn, precision, recall, f1, fpr,
	              medianHoursToDetect}
	benignMaxRatioPct, adversaryMaxRatioPct: percentiles (p50, p90, p99,
	              p99.9, max) of each account's largest lifetime/recent ratio
*/
type WarmupDetectorAgent struct {
	// Alpha is the EWMA weight on the newest hold for the recent score.
	Alpha float64
	// Thresholds are the values of k to evaluate.
	Thresholds []float64
	// MinReleases is how many completed holds an account needs to be scored.
	MinReleases int
	// Adversaries supplies ground-truth labels for scoring only.
	Adversaries []interface{ Owns(types.TenantId) bool } `json:"-"`

	accounts map[types.TenantId]*detectorAccount

	BaseAgent
}

type detectorAccount struct {
	releases     int
	sum          float64 // total completed hold time, seconds
	recent       float64 // EWMA of hold times, seconds
	firstRelease types.Duration
	maxRatio     float64
	firstFlag    []types.Duration // per threshold; -1 if never flagged
}

func (d *WarmupDetectorAgent) Init(s types.Simulator, minID, maxID types.TenantId) {
	d.BaseAgent.Init(s, minID, maxID)
	if d.Alpha <= 0 || d.Alpha > 1 {
		d.Alpha = 0.5
	}
	if len(d.Thresholds) == 0 {
		d.Thresholds = []float64{2, 5, 10, 20, 50}
	}
	if d.MinReleases <= 0 {
		d.MinReleases = 3
	}
	d.accounts = make(map[types.TenantId]*detectorAccount)
	s.RegisterIPAllocationCallback(d.observeRelease)
}

func (d *WarmupDetectorAgent) Process(s types.Simulator) {}

// observeRelease runs on every release (EIPSim's IPAllocationCallback fires on
// release). AllocatedAt still holds the start of the hold that just ended.
func (d *WarmupDetectorAgent) observeRelease(s types.Simulator, ip types.IPAddress, tenant types.TenantId) {
	now := s.GetTime()
	held := float64(now - s.GetInfo(ip).AllocatedAt)
	acc, ok := d.accounts[tenant]
	if !ok {
		acc = &detectorAccount{firstRelease: now, firstFlag: make([]types.Duration, len(d.Thresholds))}
		for i := range acc.firstFlag {
			acc.firstFlag[i] = -1
		}
		d.accounts[tenant] = acc
	}
	acc.releases++
	acc.sum += held
	if acc.releases == 1 {
		acc.recent = held
	} else {
		acc.recent = (1-d.Alpha)*acc.recent + d.Alpha*held
	}
	if acc.releases < d.MinReleases {
		return
	}
	ratio := (acc.sum / float64(acc.releases)) / math.Max(acc.recent, 1)
	if ratio > acc.maxRatio {
		acc.maxRatio = ratio
	}
	for i, k := range d.Thresholds {
		if acc.firstFlag[i] < 0 && ratio >= k {
			acc.firstFlag[i] = now
		}
	}
}

func (d *WarmupDetectorAgent) isAdversary(id types.TenantId) bool {
	for _, a := range d.Adversaries {
		if a.Owns(id) {
			return true
		}
	}
	return false
}

// percentiles returns p50, p90, p99, p99.9 and max of xs (nil if empty).
func percentiles(xs []float64) map[string]float64 {
	if len(xs) == 0 {
		return nil
	}
	sort.Float64s(xs)
	at := func(p float64) float64 {
		i := int(math.Ceil(p*float64(len(xs)))) - 1
		return xs[max(0, min(i, len(xs)-1))]
	}
	return map[string]float64{"p50": at(0.5), "p90": at(0.9), "p99": at(0.99), "p999": at(0.999), "max": xs[len(xs)-1]}
}

func (d *WarmupDetectorAgent) Cleanup(s types.Simulator) {
	out := make(map[string]interface{})
	s.GetOverallStats()["detector"] = out

	type scored struct {
		adv bool
		acc *detectorAccount
	}
	var all []scored
	var benignRatios, advRatios []float64
	for id, acc := range d.accounts {
		if acc.releases < d.MinReleases {
			continue
		}
		adv := d.isAdversary(id)
		all = append(all, scored{adv, acc})
		if adv {
			advRatios = append(advRatios, acc.maxRatio)
		} else {
			benignRatios = append(benignRatios, acc.maxRatio)
		}
	}
	out["alpha"] = d.Alpha
	out["minReleases"] = d.MinReleases
	out["accountsScored"] = len(all)
	out["adversaryAccounts"] = len(advRatios)
	out["benignAccounts"] = len(benignRatios)

	per := make([]map[string]interface{}, 0, len(d.Thresholds))
	for i, k := range d.Thresholds {
		var tp, fp, fn, tn int
		var delays []float64
		for _, a := range all {
			flagged := a.acc.firstFlag[i] >= 0
			switch {
			case a.adv && flagged:
				tp++
				delays = append(delays, float64(a.acc.firstFlag[i]-a.acc.firstRelease)/float64(types.Hour))
			case a.adv:
				fn++
			case flagged:
				fp++
			default:
				tn++
			}
		}
		m := map[string]interface{}{"k": k, "tp": tp, "fp": fp, "fn": fn, "tn": tn}
		var prec, rec float64
		if tp+fp > 0 {
			prec = float64(tp) / float64(tp+fp)
			m["precision"] = prec
		}
		if tp+fn > 0 {
			rec = float64(tp) / float64(tp+fn)
			m["recall"] = rec
		}
		if prec+rec > 0 {
			m["f1"] = 2 * prec * rec / (prec + rec)
		}
		if fp+tn > 0 {
			m["fpr"] = float64(fp) / float64(fp+tn)
		}
		if len(delays) > 0 {
			sort.Float64s(delays)
			m["medianHoursToDetect"] = delays[len(delays)/2]
		}
		per = append(per, m)
	}
	out["perThreshold"] = per
	out["benignMaxRatioPct"] = percentiles(benignRatios)
	out["adversaryMaxRatioPct"] = percentiles(advRatios)
}

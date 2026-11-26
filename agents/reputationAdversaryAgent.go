package agents

import (
	"math/rand"
	"sort"

	"github.com/MadSP-McDaniel/eipsim/policies"
	"github.com/MadSP-McDaniel/eipsim/types"
)

/*
ReputationAdversaryAgent is an adaptive adversary that targets the Segmented
pool policy by building up a favourable "reputation" before harvesting.

Background — how Segmented scores tenants:

	Segmented matches each request to a free IP whose recent-use timer is closest
	to the requesting tenant's average hold time, where that average is the
	tenant's total billed time divided by its total number of allocations, taken
	over the tenant's ENTIRE history (policies/segmented.go, GetTenantIPTimer and
	GetIP). An IP that a long-running tenant recently released carries a timer far
	in the future, so it is matched to tenants whose average hold time is also
	large. Those recently-released, long-lived IPs are exactly the ones most
	likely to still carry latent configuration. A naive churning adversary
	(AdversarialAgent) has a tiny average hold time (10 minutes), so Segmented
	steers it toward briefly-used / long-idle IPs that rarely carry latent config.

The weakness this agent exploits:

	The tenant score is a lifetime average that never decays. A single long hold
	raises the average for a long time, so an account can masquerade as a
	long-running tenant for a burst of short allocations before its average
	decays back down.

Strategy — each account runs a repeating two-phase cycle:

 1. WARM-UP: hold WarmupIPs addresses for WarmupDuration (long, e.g. days). This
    inflates the account's average hold time. The warm-up IPs are then released.

 2. EXPLOIT: immediately churn — keep ExploitIPs addresses allocated, each held
    for HoldDuration (short, e.g. 10 minutes) — for ExploitWindow. While the
    average is still high, Segmented hands this account the long-lived,
    recently-released IPs that a churning adversary would never normally see.

Timing constraint:

	Segmented returns an account its OWN released IPs once they are older than its
	30-minute cooldown (segmentedCooldownTime). To avoid being handed back its own
	warm-up IPs (which carry no new latent config), each exploit burst should stay
	within that 30-minute window; ExploitWindow defaults to 30 minutes. To keep
	harvesting continuously despite this short window, the agent runs NumAccounts
	accounts whose cycles are staggered across one cycle length so that, at any
	moment, some accounts are exploiting while others warm up.

Cost:

	Unlike the naive adversary, the warm-up phase is not free: public IPs are
	billed by the hour on real clouds. The agent records warm-up and exploit
	IP-hours separately so an experiment can report yield PER IP-HOUR and compare
	against the naive adversary given an equal budget. A warm-up that is too long
	or too wide can make the attack less efficient than naive churning even if its
	raw hit rate is higher — that trade-off is the point of the study.

Metrics (overall, under OverallStats["reputationAdversary"]):

	exploitAllocations    total exploit-phase allocations (warm-up excluded)
	totalUniques          distinct IPs seen during exploit
	newUniques            exploit allocations that were a never-before-held IP
	newLatentConfs        newUniques that still carried another tenant's config
	latentConfYield       newLatentConfs / exploitAllocations
	uniqueYield           newUniques / exploitAllocations
	avgPrevTenants        mean distinct prior owners of exploited IPs
	warmupIPHours         IP-hours spent warming up (cost)
	exploitIPHours        IP-hours spent exploiting
	totalIPHours          warmupIPHours + exploitIPHours
	latentConfsPerIPHour  newLatentConfs / totalIPHours (efficiency)
	benignAllocs          benign releases observed after StartTime
	benignExploitedAllocs those that used an IP the adversary had ever held
	poisonRate            benignExploitedAllocs / benignAllocs

	A sampled CDF of the exploited IPs' Segmented timers is stored under
	OverallStats["reputationAdversarySegmentCDF"]; against Segmented it should show
	the adversary receiving long-timer (long-lived) IPs, confirming the mechanism.

Adaptive mode (attacker class 4):

	If Arms is non-empty, every account picks one arm (a warm-up and burst
	setting) at the start of each cycle instead of using the fixed settings. The
	choice is an epsilon-greedy multi-armed bandit shared by all accounts: each
	arm is tried once, then with a probability that starts at Epsilon and decays
	as cycles complete (see epsilonNow) a random arm is explored, and otherwise
	the arm with the best observed hits per IP-hour (summed over its completed
	cycles) is exploited. The reward uses only what a real customer
	observes: which of its own new addresses carried latent configuration, and
	its own IP-hours. An arm with WarmupDuration 0 skips the warm-up, i.e. plain
	churn. Per-arm results are under OverallStats["reputationAdversaryArms"].

Low-and-slow (attacker class 6) needs no special code: it is a small burst,
e.g. ExploitIPs 1 with ExploitWindow equal to HoldDuration, which gives one
short hold per warm-up and keeps the account's recent behaviour close to its
history.

Only exploit-phase allocations count toward yield; warm-up allocations are cost.
Poison accounting (benignExploitedAllocs) uses every IP the adversary ever held,
warm-up or exploit, since any of them could have been tampered with.

Against non-Segmented policies the warm-up confers no advantage; running the
agent against Random/LRU/Tagged is a useful control (the warm-up should not help
there). Pass SegmentedPool to additionally record the Segmented timer CDF.
*/
type ReputationAdversaryAgent struct {
	accounts []*reputationAccount

	exploitAllocs  []reputationAlloc
	statsIndex     int
	everHeld       map[types.IPAddress]struct{}
	exploitUniques map[types.IPAddress]struct{}

	warmupIPSeconds  types.Duration
	exploitIPSeconds types.Duration

	benignAllocs          int
	benignExploitedAllocs int

	// Adaptive (class 4) bandit state, one entry per arm.
	armStarts    []int
	armPulls     []int
	armHits      []int
	armIPSeconds []types.Duration
	armChoices   []repArmChoice

	// SegmentedPool, if set, lets the agent record the Segmented timer of each
	// exploited IP (for OverallStats["reputationAdversarySegmentCDF"]).
	SegmentedPool *policies.SegmentedPool `json:"-"`

	// NumAccounts is how many tenant IDs the adversary rotates through. Their
	// warm-up/exploit cycles are staggered so exploitation is continuous.
	NumAccounts int
	// WarmupIPs is how many IPs each account holds during warm-up.
	WarmupIPs int
	// WarmupDuration is how long warm-up IPs are held (should be >> HoldDuration).
	WarmupDuration types.Duration
	// ExploitIPs is how many IPs an account keeps allocated during its burst.
	ExploitIPs int
	// ExploitWindow is how long a burst lasts; keep <= Segmented's 30-min cooldown.
	ExploitWindow types.Duration
	// HoldDuration is the short hold per IP during exploitation.
	HoldDuration types.Duration
	// MaxPerCycle caps allocations/releases per account per simulated second.
	MaxPerCycle int
	// StartTime is when the agent begins (no action before it).
	StartTime types.Duration

	// Arms, if non-empty, makes the agent adaptive (class 4): each account picks
	// one arm per cycle with an epsilon-greedy bandit. See the type comment.
	Arms []RepArm
	// Epsilon is the bandit's initial exploration rate (default 0.1).
	Epsilon float64
	// EpsilonHalfLife is the number of completed cycles after which the
	// exploration rate has halved (default 200).
	EpsilonHalfLife int

	BaseAgent
}

// RepArm is one warm-up and burst setting. In fixed mode the agent-level
// fields form the single arm every account uses.
type RepArm struct {
	WarmupDuration types.Duration
	WarmupIPs      int
	ExploitIPs     int
	ExploitWindow  types.Duration
}

type repArmChoice struct {
	at  types.Duration
	arm int
}

type reputationAlloc struct {
	ip              types.IPAddress
	newIP           bool
	hasLatentConf   bool
	prevTenantCount int
	segmentTimer    types.Duration
}

type reputationHeldIP struct {
	ip          types.IPAddress
	allocatedAt types.Duration
	warmup      bool
}

const (
	repPhaseIdle = iota
	repPhaseWarmup
	repPhaseExploit
)

type reputationAccount struct {
	tenantId   types.TenantId
	phase      int
	phaseStart types.Duration
	startAt    types.Duration // first time this account begins its warm-up
	held       []reputationHeldIP

	p   RepArm // settings for the current cycle
	arm int    // index into Arms for the current cycle; -1 in fixed mode

	cycleHits      int            // new latent-config hits this cycle
	cycleIPSeconds types.Duration // IP-seconds spent this cycle
}

// segmentedCooldownWindow mirrors the unexported segmentedCooldownTime in
// policies/segmented.go: the age at which Segmented returns an account its own
// released IPs. Exploit bursts stay within this window.
const segmentedCooldownWindow = 30 * types.Minute

func (a *ReputationAdversaryAgent) Init(s types.Simulator, minID types.TenantId, maxID types.TenantId) {
	a.BaseAgent.Init(s, minID, maxID)

	// Defaults for any unset parameters.
	if a.NumAccounts <= 0 {
		a.NumAccounts = 1
	}
	if a.WarmupIPs <= 0 {
		a.WarmupIPs = 1
	}
	if a.WarmupDuration <= 0 {
		a.WarmupDuration = 7 * types.Day
	}
	if a.ExploitIPs <= 0 {
		a.ExploitIPs = 10
	}
	if a.ExploitWindow <= 0 {
		a.ExploitWindow = segmentedCooldownWindow
	}
	if a.HoldDuration <= 0 {
		a.HoldDuration = 10 * types.Minute
	}
	if a.MaxPerCycle <= 0 {
		a.MaxPerCycle = 10
	}

	if a.Epsilon <= 0 {
		a.Epsilon = 0.1
	}
	if a.EpsilonHalfLife <= 0 {
		a.EpsilonHalfLife = 200
	}

	a.everHeld = make(map[types.IPAddress]struct{})
	a.exploitUniques = make(map[types.IPAddress]struct{})
	n := len(a.Arms)
	a.armStarts, a.armPulls, a.armHits = make([]int, n), make([]int, n), make([]int, n)
	a.armIPSeconds = make([]types.Duration, n)

	// Stagger each account across one full cycle so bursts overlap in time and
	// exploitation is continuous rather than synchronised.
	cycle := a.WarmupDuration + a.ExploitWindow
	a.accounts = make([]*reputationAccount, a.NumAccounts)
	for k := 0; k < a.NumAccounts; k++ {
		offset := types.Duration(int64(cycle) * int64(k) / int64(a.NumAccounts))
		a.accounts[k] = &reputationAccount{
			tenantId: a.minID + types.TenantId(k),
			phase:    repPhaseIdle,
			startAt:  a.StartTime + offset,
			arm:      -1,
		}
	}

	s.RegisterStatCollector(a.CollectStats)
	s.RegisterIPAllocationCallback(a.IPAllocationCallback)
}

func (a *ReputationAdversaryAgent) Process(s types.Simulator) {
	if s.GetTime() < a.StartTime {
		return
	}
	for _, acc := range a.accounts {
		a.advance(s, acc)
	}
}

// advance runs one account's state machine for the current tick.
func (a *ReputationAdversaryAgent) advance(s types.Simulator, acc *reputationAccount) {
	t := s.GetTime()
	switch acc.phase {
	case repPhaseIdle:
		if t >= acc.startAt {
			a.startCycle(s, acc, t)
		}
	case repPhaseWarmup:
		a.allocateUpTo(s, acc, acc.p.WarmupIPs, true)
		if t >= acc.phaseStart+acc.p.WarmupDuration {
			a.releaseAll(s, acc)
			a.enterExploit(acc, t)
		}
	case repPhaseExploit:
		a.releaseMatured(s, acc)
		if t < acc.phaseStart+acc.p.ExploitWindow {
			a.allocateUpTo(s, acc, acc.p.ExploitIPs, false)
		} else {
			a.releaseAll(s, acc)
			a.endCycle(acc)
			a.startCycle(s, acc, t) // loop: re-warm the account and repeat
		}
	}
}

// startCycle picks the cycle's settings and begins its warm-up (or goes
// straight to exploitation for an arm without one).
func (a *ReputationAdversaryAgent) startCycle(s types.Simulator, acc *reputationAccount, t types.Duration) {
	if len(a.Arms) == 0 {
		acc.p = RepArm{a.WarmupDuration, a.WarmupIPs, a.ExploitIPs, a.ExploitWindow}
	} else {
		acc.arm = a.chooseArm(s)
		acc.p = a.Arms[acc.arm]
		a.armStarts[acc.arm]++
		a.armChoices = append(a.armChoices, repArmChoice{t, acc.arm})
	}
	acc.cycleHits, acc.cycleIPSeconds = 0, 0
	if acc.p.WarmupDuration <= 0 || acc.p.WarmupIPs <= 0 {
		a.enterExploit(acc, t)
		return
	}
	acc.phase = repPhaseWarmup
	acc.phaseStart = t
}

// endCycle feeds a finished cycle's hits and IP-hours to the bandit.
func (a *ReputationAdversaryAgent) endCycle(acc *reputationAccount) {
	if acc.arm < 0 {
		return
	}
	a.armPulls[acc.arm]++
	a.armHits[acc.arm] += acc.cycleHits
	a.armIPSeconds[acc.arm] += acc.cycleIPSeconds
}

// armValue is an arm's observed hits per IP-hour over its completed cycles.
func (a *ReputationAdversaryAgent) armValue(i int) float64 {
	if a.armIPSeconds[i] <= 0 {
		return 0
	}
	return float64(a.armHits[i]) / (float64(a.armIPSeconds[i]) / float64(types.Hour))
}

// epsilonNow is the current exploration rate. It decays with the number of
// completed cycles n as Epsilon*H/(H+n), H = EpsilonHalfLife: exploration with
// a fixed rate keeps sending accounts into the most expensive arm (a 7-day
// warm-up) long after the bandit has learned it is the worst one.
func (a *ReputationAdversaryAgent) epsilonNow() float64 {
	n := 0
	for _, p := range a.armPulls {
		n += p
	}
	h := float64(a.EpsilonHalfLife)
	return a.Epsilon * h / (h + float64(n))
}

// chooseArm is epsilon-greedy. Every arm is started once first; after that the
// greedy choice is among arms with at least one completed cycle, so a slow arm
// (a 7-day warm-up) is not chosen over and over while its first result is
// still pending.
func (a *ReputationAdversaryAgent) chooseArm(s types.Simulator) int {
	for i := range a.Arms {
		if a.armStarts[i] == 0 {
			return i
		}
	}
	if s.Rand().Float64() < a.epsilonNow() {
		return s.Rand().Intn(len(a.Arms))
	}
	best := -1
	for i := range a.Arms {
		if a.armPulls[i] > 0 && (best < 0 || a.armValue(i) > a.armValue(best)) {
			best = i
		}
	}
	if best < 0 {
		return s.Rand().Intn(len(a.Arms))
	}
	return best
}

func (a *ReputationAdversaryAgent) enterExploit(acc *reputationAccount, t types.Duration) {
	acc.phase = repPhaseExploit
	acc.phaseStart = t
}

// allocateUpTo brings the account up to `target` held IPs, at most MaxPerCycle
// this tick. When warmup is false the allocations are exploit allocations and
// their yield is recorded.
func (a *ReputationAdversaryAgent) allocateUpTo(s types.Simulator, acc *reputationAccount, target int, warmup bool) {
	t := s.GetTime()
	for budget := a.MaxPerCycle; len(acc.held) < target && budget > 0; budget-- {
		ip := s.GetIP(acc.tenantId)
		if !warmup {
			a.recordExploit(s, acc, ip)
		}
		a.everHeld[ip] = struct{}{}
		acc.held = append(acc.held, reputationHeldIP{ip: ip, allocatedAt: t, warmup: warmup})
	}
}

// recordExploit captures the yield metrics for one exploit allocation. It must
// be called before the IP is added to everHeld so newIP is computed correctly.
func (a *ReputationAdversaryAgent) recordExploit(s types.Simulator, acc *reputationAccount, ip types.IPAddress) {
	_, seen := a.everHeld[ip]
	newIP := !seen
	info := s.GetInfo(ip)
	alloc := reputationAlloc{
		ip:              ip,
		newIP:           newIP,
		hasLatentConf:   newIP && info.HasConfig(s.GetTime(), acc.tenantId),
		prevTenantCount: info.UniqueOwners(),
	}
	if a.SegmentedPool != nil {
		alloc.segmentTimer = a.SegmentedPool.GetIPTimer(s, ip)
	}
	if newIP {
		a.exploitUniques[ip] = struct{}{}
	}
	if alloc.hasLatentConf {
		acc.cycleHits++
	}
	a.exploitAllocs = append(a.exploitAllocs, alloc)
}

// releaseMatured releases exploit IPs that have been held for HoldDuration.
func (a *ReputationAdversaryAgent) releaseMatured(s types.Simulator, acc *reputationAccount) {
	t := s.GetTime()
	kept := acc.held[:0]
	for _, h := range acc.held {
		if t >= h.allocatedAt+a.HoldDuration {
			a.release(s, acc, h)
		} else {
			kept = append(kept, h)
		}
	}
	acc.held = kept
}

// releaseAll releases every IP the account currently holds.
func (a *ReputationAdversaryAgent) releaseAll(s types.Simulator, acc *reputationAccount) {
	for _, h := range acc.held {
		a.release(s, acc, h)
	}
	acc.held = acc.held[:0]
}

// release returns one IP to the pool (benign=false: the adversary never leaves
// latent configuration) and books the hold time as warm-up or exploit cost.
func (a *ReputationAdversaryAgent) release(s types.Simulator, acc *reputationAccount, h reputationHeldIP) {
	held := s.GetTime() - h.allocatedAt
	acc.cycleIPSeconds += held
	if h.warmup {
		a.warmupIPSeconds += held
	} else {
		a.exploitIPSeconds += held
	}
	s.ReleaseIP(h.ip, acc.tenantId, false)
}

// IPAllocationCallback fires on every release. For benign releases after the
// attack has started, it records whether the IP was one the adversary ever held
// (poisoning: a benign tenant now relies on an IP the adversary controlled).
func (a *ReputationAdversaryAgent) IPAllocationCallback(s types.Simulator, ip types.IPAddress, tenant types.TenantId) {
	if tenant >= a.minID && tenant < a.maxID {
		return // the adversary's own releases
	}
	if s.GetTime() < a.StartTime {
		return
	}
	a.benignAllocs++
	if _, ok := a.everHeld[ip]; ok {
		a.benignExploitedAllocs++
	}
}

// CollectStats emits windowed exploit yield each collection interval, under the
// key "reputationAdversary"; nil when no new exploit allocations occurred.
func (a *ReputationAdversaryAgent) CollectStats(s types.Simulator, stats map[string]interface{}) {
	if a.statsIndex == len(a.exploitAllocs) {
		stats["reputationAdversary"] = nil
		return
	}
	w := make(map[string]interface{})
	stats["reputationAdversary"] = w
	var newUniques, newLCs uint64
	for i := a.statsIndex; i < len(a.exploitAllocs); i++ {
		if a.exploitAllocs[i].newIP {
			newUniques++
			if a.exploitAllocs[i].hasLatentConf {
				newLCs++
			}
		}
	}
	w["created"] = len(a.exploitAllocs) - a.statsIndex
	w["totalExploit"] = len(a.exploitAllocs)
	w["newUniques"] = newUniques
	w["newLatentConfs"] = newLCs
	a.statsIndex = len(a.exploitAllocs)
}

// Cleanup writes the overall exploit yield, cost, efficiency and poison metrics.
func (a *ReputationAdversaryAgent) Cleanup(s types.Simulator) {
	rep := make(map[string]interface{})
	s.GetOverallStats()["reputationAdversary"] = rep

	total := len(a.exploitAllocs)
	var newUniques, newLCs, sumPrev uint64
	for _, al := range a.exploitAllocs {
		sumPrev += uint64(al.prevTenantCount)
		if al.newIP {
			newUniques++
			if al.hasLatentConf {
				newLCs++
			}
		}
	}

	rep["exploitAllocations"] = total
	rep["totalUniques"] = len(a.exploitUniques)
	rep["newUniques"] = newUniques
	rep["newLatentConfs"] = newLCs
	if total > 0 {
		rep["avgPrevTenants"] = sumPrev / uint64(total)
		rep["latentConfYield"] = float64(newLCs) / float64(total)
		rep["uniqueYield"] = float64(newUniques) / float64(total)
	}

	warmupHours := float64(a.warmupIPSeconds) / float64(types.Hour)
	exploitHours := float64(a.exploitIPSeconds) / float64(types.Hour)
	totalHours := warmupHours + exploitHours
	rep["warmupIPHours"] = warmupHours
	rep["exploitIPHours"] = exploitHours
	rep["totalIPHours"] = totalHours
	if totalHours > 0 {
		rep["latentConfsPerIPHour"] = float64(newLCs) / totalHours
	}

	rep["benignAllocs"] = a.benignAllocs
	rep["benignExploitedAllocs"] = a.benignExploitedAllocs
	if a.benignAllocs > 0 {
		rep["poisonRate"] = float64(a.benignExploitedAllocs) / float64(a.benignAllocs)
	}

	// Adaptive (class 4): what the bandit learned. lastQuarterShare is each
	// arm's share of the cycles started in the last quarter of the attack,
	// i.e. the strategy the attacker converged to.
	if len(a.Arms) > 0 {
		arms := make([]map[string]interface{}, len(a.Arms))
		lastQuarter := make([]int, len(a.Arms))
		var nLast int
		from := a.StartTime + (s.GetTime()-a.StartTime)*3/4
		for _, c := range a.armChoices {
			if c.at >= from {
				lastQuarter[c.arm]++
				nLast++
			}
		}
		for i, arm := range a.Arms {
			m := map[string]interface{}{
				"warmupHours": float64(arm.WarmupDuration) / float64(types.Hour), "warmupIPs": arm.WarmupIPs,
				"exploitIPs": arm.ExploitIPs, "exploitWindowMinutes": float64(arm.ExploitWindow) / float64(types.Minute),
				"starts": a.armStarts[i], "pulls": a.armPulls[i], "hits": a.armHits[i],
				"ipHours": float64(a.armIPSeconds[i]) / float64(types.Hour), "hitsPerIPHour": a.armValue(i),
			}
			if nLast > 0 {
				m["lastQuarterShare"] = float64(lastQuarter[i]) / float64(nLast)
			}
			arms[i] = m
		}
		// Cycle counts favour arms with short cycles, so also report the arm
		// each account is running at the end, and the arm the bandit rates best.
		onArm := make([]int, len(a.Arms))
		for _, acc := range a.accounts {
			if acc.arm >= 0 {
				onArm[acc.arm]++
			}
		}
		best := -1
		for i := range a.Arms {
			arms[i]["accountShareAtEnd"] = float64(onArm[i]) / float64(len(a.accounts))
			if a.armPulls[i] > 0 && (best < 0 || a.armValue(i) > a.armValue(best)) {
				best = i
			}
		}
		s.GetOverallStats()["reputationAdversaryArms"] = arms
		s.GetOverallStats()["reputationAdversaryBestArm"] = best
	}

	// Sampled CDF of the exploited IPs' Segmented timers (if a SegmentedPool was
	// provided). Against Segmented, high timers confirm the adversary is being
	// handed long-lived, recently-released IPs.
	if a.SegmentedPool != nil && total > 0 {
		r := rand.New(rand.NewSource(0))
		cdf := make([]int, 0, 1000)
		for i := 0; i < 1000; i++ {
			cdf = append(cdf, int(a.exploitAllocs[r.Intn(total)].segmentTimer))
		}
		sort.Ints(cdf)
		s.GetOverallStats()["reputationAdversarySegmentCDF"] = cdf
	}
}

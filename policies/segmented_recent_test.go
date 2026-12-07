package policies

import (
	"math"
	"math/rand"
	"testing"

	"github.com/MadSP-McDaniel/eipsim/types"
)

// fakeSim is the smallest types.Simulator the Segmented policy needs: a clock
// and per-IP allocation times. Tests drive the policy directly through it.
type fakeSim struct {
	t    types.Duration
	info map[types.IPAddress]*types.IPInfo
}

func newFakeSim() *fakeSim { return &fakeSim{info: map[types.IPAddress]*types.IPInfo{}} }

func (f *fakeSim) GetTime() types.Duration                                 { return f.t }
func (f *fakeSim) GetIP(types.TenantId) types.IPAddress                    { panic("unused") }
func (f *fakeSim) ReleaseIP(types.IPAddress, types.TenantId, bool)         {}
func (f *fakeSim) Done()                                                   {}
func (f *fakeSim) AvailableIPs() uint32                                    { return 0 }
func (f *fakeSim) GetAllocated() int                                       { return 0 }
func (f *fakeSim) GetTotalTimeHeld() types.Duration                        { return 0 }
func (f *fakeSim) GetReleased() int                                        { return 0 }
func (f *fakeSim) Rand() *rand.Rand                                        { return rand.New(rand.NewSource(0)) }
func (f *fakeSim) RegisterStatCollector(types.StatCollector)               {}
func (f *fakeSim) RegisterIPAllocationCallback(types.IPAllocationCallback) {}
func (f *fakeSim) GetTimeDelta() types.Duration                            { return 1 }
func (f *fakeSim) GetOverallStats() map[string]interface{}                 { return nil }
func (f *fakeSim) GetInfo(ip types.IPAddress) *types.IPInfo {
	if f.info[ip] == nil {
		f.info[ip] = &types.IPInfo{Address: ip}
	}
	return f.info[ip]
}

// newTestPool seeds n IPs into p and returns the fake simulator driving it.
func newTestPool(p *SegmentedPool, n int) *fakeSim {
	f := newFakeSim()
	p.Init(f)
	for i := 0; i < n; i++ {
		p.Seed(f, types.IPAddress(i))
	}
	return f
}

// hold allocates one IP to tenant, holds it for d and releases it.
func hold(p *SegmentedPool, f *fakeSim, tenant types.TenantId, d types.Duration) {
	ip := p.GetIP(f, tenant)
	f.GetInfo(ip).AllocatedAt = f.t
	f.t += d
	p.ReleaseIP(f, ip, tenant)
}

func approx(t *testing.T, what string, got, want types.Duration, tol float64) {
	t.Helper()
	if math.Abs(float64(got-want)) > tol*float64(want) {
		t.Errorf("%s = %v, want %v (±%.0f%%)", what, got, want, tol*100)
	}
}

// With RecencyAlpha 0 the score is the original lifetime average.
func TestSegmentedAlphaZeroIsLifetimeAverage(t *testing.T) {
	p := NewSegmentedPool(1, false).(*SegmentedPool)
	f := newTestPool(p, 200)
	holds := []types.Duration{3 * types.Day, 10 * types.Minute, 2 * types.Hour, 10 * types.Minute, 5 * types.Hour}
	var sum types.Duration
	for _, d := range holds {
		hold(p, f, 1, d)
		sum += d
	}
	want := types.Duration(float64(sum) / float64(len(holds)))
	if got := p.GetTenantIPTimer(f, 1); got != want {
		t.Fatalf("lifetime score = %v, want %v", got, want)
	}
}

// The worked example in the report (Table 4): 10 holds of 3 days, then
// 10-minute holds, alpha = 0.2. Segmented keeps trusting the warm-up;
// Segmented-Recent scores the account as a churner within about 60 holds.
func TestSegmentedRecentForgetsWarmup(t *testing.T) {
	life := NewSegmentedPool(1, false).(*SegmentedPool)
	rec := NewSegmentedRecentPool(0.2, false).(*SegmentedPool)
	fl, fr := newTestPool(life, 500), newTestPool(rec, 500)
	for i := 0; i < 10; i++ {
		hold(life, fl, 1, 3*types.Day)
		hold(rec, fr, 1, 3*types.Day)
	}
	approx(t, "recent after warm-up", rec.GetTenantIPTimer(fr, 1), 72*types.Hour, 0.001)
	// Logged for the demo (go test -v): the score each policy gives the attacker.
	scores := func(when string) {
		hours := func(d types.Duration) float64 { return float64(d) / float64(types.Hour) }
		t.Logf("%-28s Segmented %6.2f h | Segmented-Recent %6.2f h", when,
			hours(life.GetTenantIPTimer(fl, 1)), hours(rec.GetTenantIPTimer(fr, 1)))
	}
	scores("after 10 x 3-day holds:")
	short := func(n int) {
		for i := 0; i < n; i++ {
			hold(life, fl, 1, 10*types.Minute)
			hold(rec, fr, 1, 10*types.Minute)
		}
	}
	short(20)
	scores("after 20 x 10-min holds:")
	approx(t, "lifetime after 20 short", life.GetTenantIPTimer(fl, 1), 24*types.Hour+7*types.Minute, 0.01)
	approx(t, "recent after 20 short", rec.GetTenantIPTimer(fr, 1), 60*types.Minute, 0.02)
	short(40)
	scores("after 60 x 10-min holds:")
	approx(t, "lifetime after 60 short", life.GetTenantIPTimer(fl, 1), 10*types.Hour+26*types.Minute, 0.01)
	approx(t, "recent after 60 short", rec.GetTenantIPTimer(fr, 1), 10*types.Minute, 0.01)
}

// A tenant whose hold time never changes is scored at that hold time by both
// Segmented-Recent variants.
func TestSegmentedRecentSteadyState(t *testing.T) {
	for _, onAlloc := range []bool{false, true} {
		p := NewSegmentedRecentPool(0.3, onAlloc).(*SegmentedPool)
		f := newTestPool(p, 200)
		for i := 0; i < 100; i++ {
			hold(p, f, 7, 4*types.Hour)
		}
		approx(t, "steady score", p.GetTenantIPTimer(f, 7), 4*types.Hour, 0.001)
	}
}

// With RecencyOnAlloc, allocations still in flight already count: each GetIP
// decays the score by (1-alpha) before anything is released.
func TestSegmentedRecentOnAllocDecaysInFlight(t *testing.T) {
	p := NewSegmentedRecentPool(0.5, true).(*SegmentedPool)
	f := newTestPool(p, 200)
	hold(p, f, 1, 4*types.Day)
	f.t += segmentedCooldownTime // let the warm-up IP leave the cooldown queue
	for i := 0; i < 3; i++ {
		f.GetInfo(p.GetIP(f, 1)).AllocatedAt = f.t
	}
	approx(t, "score with 3 in flight", p.GetTenantIPTimer(f, 1), 12*types.Hour, 0.001)

	q := NewSegmentedRecentPool(0.5, false).(*SegmentedPool)
	g := newTestPool(q, 200)
	hold(q, g, 1, 4*types.Day)
	for i := 0; i < 3; i++ {
		g.GetInfo(q.GetIP(g, 1)).AllocatedAt = g.t
	}
	approx(t, "release-only score with 3 in flight", q.GetTenantIPTimer(g, 1), 4*types.Day, 0.001)
}

// GetIP matches a tenant to the free IP whose timer is closest to its score,
// so under Segmented-Recent the recent score, not the lifetime average, picks
// the address.
func TestSegmentedRecentMatchesOnRecentScore(t *testing.T) {
	for _, tc := range []struct {
		score types.Duration
		want  types.IPAddress
	}{{24 * types.Hour, 1}, {1 * types.Hour, 0}, {0, 2}} {
		p := NewSegmentedRecentPool(0.5, false).(*SegmentedPool)
		f := newTestPool(p, 3)
		f.t = 10 * types.Day
		p.ipTimers[0] = f.t + 1*types.Hour
		p.ipTimers[1] = f.t + 24*types.Hour
		p.ipTimers[2] = f.t - types.Hour // expired
		m := p.getMeta(9)
		m.score, m.scored = float64(tc.score), true
		m.billedTime, m.allocations = 30*types.Day, 1 // lifetime would pick IP 1
		if got := p.GetIP(f, 9); got != tc.want {
			t.Errorf("score %v: got IP %d, want %d", tc.score, got, tc.want)
		}
	}
}

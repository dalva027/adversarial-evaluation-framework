package agents_test

import (
	"testing"

	. "github.com/MadSP-McDaniel/eipsim/agents"
	"github.com/MadSP-McDaniel/eipsim/policies"
	"github.com/MadSP-McDaniel/eipsim/simulator"
	"github.com/MadSP-McDaniel/eipsim/types"
)

// scriptAgent replays a fixed hold schedule for one tenant: each entry is a
// hold length, held back to back.
type scriptAgent struct {
	holds []types.Duration
	next  int
	ip    types.IPAddress
	until types.Duration
	busy  bool
	id    types.TenantId
	BaseAgent
}

func (a *scriptAgent) Init(s types.Simulator, minID, maxID types.TenantId) {
	a.BaseAgent.Init(s, minID, maxID)
	a.id = minID
}

func (a *scriptAgent) Process(s types.Simulator) {
	t := s.GetTime()
	if a.busy && t >= a.until {
		s.ReleaseIP(a.ip, a.id, false)
		a.busy = false
	}
	if !a.busy && a.next < len(a.holds) {
		a.ip = s.GetIP(a.id)
		a.until = t + a.holds[a.next]
		a.next++
		a.busy = true
	}
}

func repeat(d types.Duration, n int) []types.Duration {
	out := make([]types.Duration, n)
	for i := range out {
		out[i] = d
	}
	return out
}

func runDetector(t *testing.T, gamer, steady []types.Duration) map[string]interface{} {
	t.Helper()
	s := simulator.NewSimulator(100, policies.NewRandomPool(), 60)
	s.MaxTime = 40 * types.Day
	g := &scriptAgent{holds: gamer, BaseAgent: BaseAgent{Type: "gamer"}}
	h := &scriptAgent{holds: steady, BaseAgent: BaseAgent{Type: "steady"}}
	d := &WarmupDetectorAgent{Alpha: 0.5, Thresholds: []float64{5, 20}, MinReleases: 3,
		Adversaries: []interface{ Owns(types.TenantId) bool }{g}, BaseAgent: BaseAgent{Type: "detector"}}
	s.AddAgent(g)
	s.AddAgent(h)
	s.AddAgent(d)
	s.ProcessAll()
	return s.OverallStats["detector"].(map[string]interface{})
}

// A warm-up-then-burst account is flagged; an account with a steady mix of
// hold times is not.
func TestDetectorFlagsWarmupThenBurst(t *testing.T) {
	gamer := append(repeat(7*types.Day, 1), repeat(10*types.Minute, 9)...)
	steady := repeat(6*types.Hour, 60)
	out := runDetector(t, gamer, steady)
	per := out["perThreshold"].([]map[string]interface{})
	for _, m := range per {
		if m["tp"] != 1 || m["fp"] != 0 || m["fn"] != 0 || m["tn"] != 1 {
			t.Errorf("k=%v: tp=%v fp=%v fn=%v tn=%v, want 1/0/0/1", m["k"], m["tp"], m["fp"], m["fn"], m["tn"])
		}
	}
}

// A low-and-slow account that follows every warm-up with a single short hold
// stays under a high threshold: that is the evasion the framework measures.
func TestDetectorMissesLowAndSlow(t *testing.T) {
	var lowSlow []types.Duration
	for i := 0; i < 5; i++ {
		lowSlow = append(lowSlow, 1*types.Day, 10*types.Minute)
	}
	out := runDetector(t, lowSlow, repeat(6*types.Hour, 60))
	per := out["perThreshold"].([]map[string]interface{})
	if hi := per[1]; hi["tp"] != 0 {
		t.Errorf("k=%v: low-and-slow flagged (tp=%v), expected to evade", hi["k"], hi["tp"])
	}
}

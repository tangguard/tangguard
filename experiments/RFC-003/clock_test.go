package lab

import (
	"testing"
	"time"
)

// Evaluate the RFC-012 deadline rule assuming a known bound on relative
// clock error. A negative bound denotes unknown clock quality.
func budget(now, deadline time.Time, skew, policy time.Duration) time.Duration {
	if skew < 0 || policy <= 0 || !now.Add(skew).Before(deadline) {
		return 0
	}
	return min(policy, deadline.Sub(now)-skew)
}

func TestBoundedGrant(t *testing.T) {
	start := time.Unix(0, 0)
	deadline := start.Add(120 * time.Second)
	for _, tc := range []struct {
		elapsed, offset, bound, ttl, want time.Duration
	}{
		{0, 0, 2, 30, 30},    // policy wins
		{77, -2, 2, 120, 43}, // slow server, late decision
		{77, 2, 2, 120, 39},  // fast server, conservative loss
		{120, -2, 2, 120, 0}, // exact deadline
		{1, 0, -1, 120, 0},   // unknown skew
	} {
		got := budget(start.Add((tc.elapsed+tc.offset)*time.Second), deadline, tc.bound*time.Second, tc.ttl*time.Second)
		if got != tc.want*time.Second {
			t.Fatalf("%+v: %s", tc, got)
		}
	}
	// A backward step cannot replenish the original monotonic budget.
	accepted := budget(start, deadline, 0, 120*time.Second)
	for step, want := range map[time.Duration]time.Duration{-time.Hour: 30 * time.Second, time.Hour: 0} {
		elapsed := 90 * time.Second
		wall := start.Add(elapsed + step)
		remaining := min(accepted-elapsed, budget(wall, deadline, 0, 120*time.Second))
		if remaining != want {
			t.Fatalf("clock step %s: %s", step, remaining)
		}
	}
}

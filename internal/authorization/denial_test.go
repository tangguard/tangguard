package authorization

import (
	"net/netip"
	"testing"
	"time"
)

func TestCompactDenialCheckpointAndExpiry(t *testing.T) {
	l := newDeviceLab(t)
	for _, op := range []Operation{Observe, Dispatch, Present, Deny} {
		l.run(op, target, nil)
	}
	l.restart()
	l.run(Observe, target, nil)
	first := l.run(Present, target, nil)
	l.advance(10*time.Second + time.Nanosecond)
	retry := l.run(Observe, target, nil)
	if !retry.Dirty || !retry.Targets[0].Recent || retry.Version != first.Version {
		t.Fatal("retry lost activity or invalidated presentation")
	}
	l.run(Check, alternate, nil)
	got := l.run(Checkpoint, alternate, nil)
	if got.Dirty || got.Version != first.Version || len(l.last.Changes) != 1 ||
		l.last.Changes[0].Before != first.Targets[0].Current ||
		l.last.Changes[0].After != retry.Targets[0].Current {
		t.Fatal("lost durable preimage or subsecond activity")
	}
	stale := l.eventFor(Approve, target)
	l.advance(l.env.Policy.Timing.Inactivity)
	expired := l.run(Check, alternate, nil)
	if expired.Targets[0].Recent || expired.Version == first.Version || !l.device.Denies(target.Source) {
		t.Fatal("quiet expiry removed restriction or left recent demand")
	}
	if _, err := l.device.Apply(stale, first.Version); err != ErrConflict {
		t.Fatal("accepted expired authorization", err)
	}
	l.run(Observe, target, nil)
	l.run(Present, target, nil)
	l.env.Session = "new"
	l.run(Check, alternate, nil)
	l.run(Present, target, nil)
	l.run(Approve, target, ErrRejected)
}

func TestCompactDenialHistoricalMetadata(t *testing.T) {
	l := newDeviceLab(t)
	l.header.Version = 1
	now := l.env.Clock.UTC
	for i := range MaxDenials {
		r := Record{Ref: Ref{newID(), 3}, Policy: l.env.Policy, Phase: Denied,
			Created: now.Add(-time.Hour), Last: now.Add(-time.Minute), DecisionAt: now,
			Target: Target{netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}), "key"}, Actor: "alice"}
		switch i % 4 {
		case 1:
			r.Actor = "bob"
		case 2:
			r.Policy.Binding = "retired"
			r.Policy.Timing.MaxRecoveries = 3
			r.Spent = 2
		case 3:
			r.Target.Key = "historical"
			r.Bounded = true
		}
		l.rows[r.ID] = r
	}
	l.restart()
	check := func() {
		t.Helper()
		view := l.run(Check, alternate, nil)
		if len(view.Targets) != MaxDenials || len(l.device.targets) != 0 {
			t.Fatal("lost denial or retained expanded engine")
		}
		for _, x := range view.Targets {
			r := x.Current
			if r != l.rows[r.ID] || !l.device.Denies(r.Target.Source) ||
				x.Suspended != (r.Policy != l.env.Policy) {
				t.Fatal("changed historical restriction")
			}
		}
	}
	check()
	l.run(Invalidate, alternate, nil)
	check()
	l.fail = true
	l.run(LocalClearAll, alternate, ErrUncertain)
	if !l.device.Denies(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("failed clearance opened admission")
	}
	l.restart()
	check()
}

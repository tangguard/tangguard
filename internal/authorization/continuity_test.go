package authorization

import (
	"errors"
	"testing"
	"time"
)

func TestDeliveryAndReconnect(t *testing.T) {
	l := setup(t)
	start := l.do(Observe).Current
	l.apply(l.event(Present), ErrRejected)
	l.apply(l.event(Approve), ErrRejected)
	l.do(Dispatch)
	l.apply(l.event(Approve), ErrRejected)
	l.do(Present)
	stale := l.event(Approve)
	l.env.Session = ""
	if !l.do(Check).Suspended {
		t.Fatal("not suspended")
	}
	l.advance(9 * time.Second)
	l.apply(l.event(Observe), ErrRejected)
	l.open()
	l.env.Session = "replacement"
	l.apply(stale, ErrRejected)
	l.apply(l.event(Approve), ErrRejected)
	l.apply(l.event(Dispatch), ErrRejected)
	l.advance(time.Second)
	l.do(Dispatch)
	l.do(Present)
	l.do(Acknowledge)
	l.env.Session = "third"
	l.open()
	l.advance(77 * time.Second)
	r := l.do(Check).Current
	if r.Ref != start.Ref || r.Last != start.Last || !r.Acknowledged {
		t.Fatal("restart changed demand")
	}
	l.apply(l.event(Dispatch), ErrRejected)
	l.do(Present)
	l.do(Approve)
	l.do(Debit)
}

func TestDeliveryExhaustionAndEarlyDecision(t *testing.T) {
	l := setup(t)
	l.do(Observe)
	for range MaxAttempts {
		l.do(Dispatch)
		l.do(Observe)
		l.open()
		l.advance(10 * time.Second)
	}
	l.apply(l.event(Dispatch), ErrRejected)
	l.do(Present)
	late := l.event(Acknowledge)
	l.do(Approve)
	l.apply(late, ErrConflict)
	l.do(Debit)
}

func TestRestartAndCheckpoint(t *testing.T) {
	l := setup(t)
	start := l.pending()
	l.advance(time.Minute)
	l.do(Observe)
	l.advance(10 * time.Second)
	l.do(Checkpoint)
	if l.disk.Until != start.Created.Add(3*time.Minute) {
		t.Fatal("used flush time")
	}
	l.advance(30 * time.Second)
	l.do(Observe)
	l.open() // lose dirty activity only
	l.advance(80 * time.Second)
	if l.do(Check).Current.Phase != Idle {
		t.Fatal("lost activity extended deadline")
	}

	l = setup(t)
	l.env.Policy.Timing.MaxRecoveries = 3
	l.pending()
	end := l.do(Approve).Current.Until
	l.do(Debit)
	l.do(Debit)
	old := l.event(Deny)
	for i := range 3 {
		l.advance(30 * time.Second)
		l.env.Session = ""
		l.open()
		if l.do(Check).Suspended {
			t.Fatal("disconnect suspended committed grant")
		}
		l.apply(old, ErrRejected)
		l.env.Session = []string{"two", "three", "four"}[i]
		l.apply(old, ErrRejected)
		if r := l.do(Check).Current; r.Until != end || r.Remaining() != 1 {
			t.Fatal("grant replenished")
		}
	}
	l.env.Session = ""
	l.do(Debit)
	l.open()
	l.apply(l.event(Debit), ErrConflict)
}

func TestDenialNeedsFreshDemand(t *testing.T) {
	l := setup(t)
	l.pending()
	l.do(Deny)
	for _, session := range []string{"replacement", "after-restart"} {
		l.env.Session = session
		l.do(Present)
		l.apply(l.event(Approve), ErrRejected)
		if !l.do(Observe).Recent {
			t.Fatal("missing renewed demand")
		}
		l.open()
	}
}

func TestBoundedGrant(t *testing.T) {
	l := setup(t)
	l.pending()
	e := l.event(Approve)
	e.Cap = l.env.Clock.UTC
	l.apply(e, ErrRejected)
	e.Cap = e.Cap.Add(20 * time.Second)
	l.env.Bounded = false
	l.apply(e, ErrRejected)
	l.env.Bounded = true
	if l.apply(e, nil).Current.Until != e.Cap {
		t.Fatal("cap dropped")
	}
	l.open()
	l.advance(20 * time.Second)
	l.apply(l.event(Debit), ErrConflict)
	l.pending()
	e = l.event(Approve)
	e.Cap = l.env.Clock.UTC.Add(time.Minute)
	l.apply(e, nil)
	l.do(Present)
	l.do(Deny)
	l.do(Present)
	l.apply(e, ErrConflict)
	e.Ref = l.disk.Ref
	l.apply(e, ErrRejected)
	if l.do(Approve).Current.Bounded {
		t.Fatal("individual override reused group consent")
	}
}

func TestOfflineGrantLimits(t *testing.T) {
	for _, scenario := range []string{"valid", "expired", "revoked", "changed-policy", "lost-bound"} {
		t.Run(scenario, func(t *testing.T) {
			l := setup(t)
			l.pending()
			e := l.event(Approve)
			e.Cap = l.env.Clock.UTC.Add(20 * time.Second)
			l.apply(e, nil)
			l.env.Session = ""
			l.advance(19 * time.Second)
			want := ErrConflict
			switch scenario {
			case "valid":
				l.do(Debit)
				return
			case "expired":
				l.advance(time.Second)
			case "revoked":
				l.env.Eligible = false
				want = ErrRejected
			case "changed-policy":
				l.env.Policy.Binding = "changed"
			case "lost-bound":
				l.env.Bounded = false
			}
			l.apply(l.event(Debit), want)
			if l.disk.Phase != Idle {
				t.Fatal("retained invalid grant")
			}
		})
	}
}

func TestBoundedCapabilityLostDuringDebit(t *testing.T) {
	l := setup(t)
	l.pending()
	e := l.event(Approve)
	e.Cap = l.env.Clock.UTC.Add(time.Minute)
	l.apply(e, nil)
	l.hook = func(Change) error { l.env.Bounded = false; return nil }
	l.apply(l.event(Debit), ErrRejected)
	if l.disk.Phase != Idle {
		t.Fatal("refunded debit")
	}
}

func TestClock(t *testing.T) {
	for _, change := range []func(*Clock){
		func(c *Clock) { c.Elapsed += 120 * time.Second }, // suspend
		func(c *Clock) { c.UTC = c.UTC.Add(120 * time.Second) },
		func(c *Clock) { c.UTC = c.UTC.Add(-time.Second) },
		func(c *Clock) { c.Error = -1 },
		func(c *Clock) { c.Trusted = false },
	} {
		l := setup(t)
		l.pending()
		l.do(Approve)
		change(&l.env.Clock)
		if l.do(Check).Current.Phase != Idle {
			t.Fatal("unsafe time retained grant")
		}
	}
	l := setup(t)
	l.env.Clock.Error = time.Second
	l.pending()
	l.do(Approve)
	l.open()
	l.advance(118 * time.Second)
	l.apply(l.event(Debit), ErrConflict)
}

func TestCommitFailure(t *testing.T) {
	for _, op := range []Operation{Dispatch, Approve, Deny, Debit, Disable, LocalClear} {
		for _, committed := range []bool{false, true} {
			l := setup(t)
			if op == Dispatch {
				l.do(Observe)
			} else {
				l.pending()
			}
			if op == Debit {
				l.do(Approve)
			}
			if op == Disable || op == LocalClear {
				l.do(Deny)
			}
			old := l.disk
			l.hook = func(c Change) error {
				if committed {
					l.disk = c.After
				}
				return errors.New("lost response")
			}
			e := l.event(op)
			l.apply(e, ErrUncertain)
			l.apply(e, ErrUncertain)
			if !committed && old != l.disk {
				t.Fatal("failed commit changed state")
			}
			if committed && op == Debit && l.disk.Phase != Idle {
				t.Fatal("refunded debit")
			}
		}
	}
}

func TestCommitOutlivesAuthority(t *testing.T) {
	for _, expire := range []bool{true, false} {
		l := setup(t)
		l.pending()
		l.do(Approve)
		l.hook = func(Change) error {
			if expire {
				l.advance(120 * time.Second)
			} else {
				l.env.Eligible = false
			}
			return nil
		}
		l.apply(l.event(Debit), ErrRejected)
		if l.disk.Phase != Idle {
			t.Fatal("refunded committed debit")
		}
	}
}

func TestMalformedRecord(t *testing.T) {
	l := setup(t)
	l.pending()
	r := l.do(Approve).Current
	for _, corrupt := range []func(*Record){
		func(r *Record) { r.Version = 0 },
		func(r *Record) { r.ID = "malformed" },
		func(r *Record) { r.Policy.Device = "other" },
		func(r *Record) { r.Phase = Idle },
		func(r *Record) { r.Spent = -1 },
		func(r *Record) { r.Spent = 1 },
		func(r *Record) { r.Until = r.Until.Add(time.Nanosecond) },
	} {
		bad := r
		corrupt(&bad)
		if _, err := New("device", bad, l.engine.read, l.engine.commit); err != ErrUncertain {
			t.Fatal("accepted corrupt snapshot")
		}
	}
}

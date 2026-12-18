package authorization

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/tangguard/tangguard/internal/config"
)

var target = Target{netip.MustParseAddr("2001:db8::1"), "exchange"}

// The fake writer checks the durable precondition, not unflushed activity.
// Hooks can model either outcome of a lost commit response.
type lab struct {
	t      *testing.T
	env    Environment
	engine *Engine
	disk   Record
	writes int
	hook   func(Change) error
}

func setup(t *testing.T) *lab {
	t.Helper()
	l := &lab{t: t, env: Environment{
		Clock:   Clock{UTC: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), Trusted: true},
		Policy:  Policy{"device", "home", "binding", config.Timing{Inactivity: 120 * time.Second, Grant: 120 * time.Second, MaxRecoveries: 1}},
		Session: "session-1", Eligible: true, Override: true, Bounded: true,
	}}
	l.open()
	return l
}

func (l *lab) open() {
	l.t.Helper()
	l.env.Clock.Elapsed = 0
	var err error
	l.engine, err = New("device", l.disk, func() Environment { return l.env }, func(c Change) error {
		if c.Before != l.disk {
			return errors.New("stale write")
		}
		l.writes++
		if l.hook != nil {
			if err := l.hook(c); err != nil {
				return err
			}
		}
		l.disk = c.After
		return nil
	})
	if err != nil {
		l.t.Fatal(err)
	}
}

func (l *lab) advance(d time.Duration) {
	l.env.Clock.Elapsed += d
	l.env.Clock.UTC = l.env.Clock.UTC.Add(d)
}

func (l *lab) event(op Operation) Event {
	return Event{Op: op, Target: target, Session: l.env.Session, Ref: l.disk.Ref, Actor: "alice"}
}

func (l *lab) apply(e Event, want error) Result {
	l.t.Helper()
	out, err := l.engine.Apply(e)
	if err != want || (out.Send != (e.Op == Dispatch && err == nil)) || (out.Forward != (e.Op == Debit && err == nil)) {
		l.t.Fatalf("%s: got %v, want %v; send=%v forward=%v", e.Op, err, want, out.Send, out.Forward)
	}
	return out
}

func (l *lab) do(op Operation) Result {
	l.t.Helper()
	return l.apply(l.event(op), nil)
}

func (l *lab) pending() Record {
	l.t.Helper()
	r := l.do(Observe).Current
	l.do(Dispatch)
	l.do(Present)
	return r
}

func TestContinuousDemand(t *testing.T) {
	l := setup(t)
	start := l.pending()
	l.do(Acknowledge)
	writes := l.writes
	for range 24 * 60 {
		l.advance(time.Minute)
		r := l.do(Observe).Current
		if r.Ref != start.Ref || r.Created != start.Created || !r.Acknowledged {
			t.Fatal("interaction replaced")
		}
	}
	if l.writes != writes {
		t.Fatal("per-retry commit")
	}
	l.do(Checkpoint)
	l.do(Checkpoint)
	if l.writes != writes+1 || l.disk.Last != l.env.Clock.UTC {
		t.Fatal("activity not coalesced")
	}
	l.apply(l.event(Dispatch), ErrRejected)
	l.do(Approve)
	l.advance(77 * time.Second)
	l.do(Debit)
	if l.disk.Phase != Idle {
		t.Fatal("permit remained")
	}
}

func TestDeadlines(t *testing.T) {
	for _, d := range []time.Duration{120 * time.Second, 30 * time.Second} {
		l := setup(t)
		l.env.Policy.Timing.Inactivity = d
		l.env.Policy.Timing.Grant = d
		old := l.pending()
		stale := l.event(Approve)
		l.advance(d)
		fresh := l.do(Observe).Current
		if fresh.ID == old.ID || fresh.Phase != Pending {
			t.Fatal("refreshed expired interaction")
		}
		l.apply(stale, ErrConflict)
		l.do(Dispatch)
		l.do(Present)
		l.advance(d - time.Nanosecond)
		end := l.do(Approve).Current.Until
		if end != l.env.Clock.UTC.Add(d) {
			t.Fatal("grant did not start at approval")
		}
		l.advance(d - time.Nanosecond)
		if l.do(Observe).Current.Until != end {
			t.Fatal("sliding grant")
		}
		l.advance(time.Nanosecond)
		l.apply(l.event(Debit), ErrConflict)
		if l.disk.Phase != Idle {
			t.Fatal("grant survived deadline")
		}
	}
	l := setup(t)
	l.env.Policy.Timing.Absolute = 12 * time.Hour
	l.pending()
	for range 12*60 - 1 {
		l.advance(time.Minute)
		l.do(Observe)
	}
	l.advance(time.Minute)
	l.apply(l.event(Approve), ErrConflict)
	if l.disk.Phase != Idle {
		t.Fatal("absolute cap ignored")
	}
}

func TestLateApprovalAndLostWorkerResponse(t *testing.T) {
	l := setup(t)
	start := l.pending()
	l.do(Acknowledge)
	for range 12 * 60 {
		l.advance(time.Minute)
		l.do(Observe)
	}
	if r := l.do(Approve).Current; r.ID != start.ID || r.DecisionAt != start.Created.Add(12*time.Hour) {
		t.Fatal("late decision lost original demand")
	}
	l.advance(77 * time.Second)
	attempt := l.event(Debit)
	l.do(Debit) // worker fails after admission; no completion signal
	l.open()
	l.apply(attempt, ErrConflict)
	if l.do(Observe).Current.ID == start.ID {
		t.Fatal("reused consent after downstream failure")
	}
}

func TestDeniedInvalidation(t *testing.T) {
	l := setup(t)
	l.pending()
	l.do(Deny)
	l.do(Present)
	stale := l.event(Approve)
	l.do(Invalidate)
	l.do(Present)
	l.apply(stale, ErrConflict)
	l.apply(l.event(Approve), ErrRejected)
	if l.disk.Phase != Denied {
		t.Fatal("invalidation lifted denial")
	}
}

func TestScopeAndInvalidation(t *testing.T) {
	for _, wrong := range []Target{{target.Source.Next(), target.Key}, {target.Source, "other"}} {
		l := setup(t)
		start := l.pending()
		l.advance(77 * time.Second)
		e := l.event(Observe)
		e.Target = wrong
		if l.apply(e, ErrRejected).Current.Last != start.Last {
			t.Fatal("mismatch refreshed demand")
		}
		l.do(Approve)
		e = l.event(Debit)
		e.Target = wrong
		l.apply(e, ErrRejected)
		l.do(Debit)
	}
	for _, change := range []func(*Environment){
		func(e *Environment) { e.Policy.Binding = "changed" },
		func(e *Environment) { e.Policy.Backend = "replacement" },
		func(e *Environment) { e.Policy.Timing.MaxRecoveries = 2 },
		func(e *Environment) { e.Eligible = false },
	} {
		l := setup(t)
		l.pending()
		l.do(Approve)
		old := l.env
		change(&l.env)
		if l.do(Check).Current.Phase != Idle {
			t.Fatal("stale scope retained")
		}
		l.env = old
		l.apply(l.event(Debit), ErrConflict)
	}
}

func TestReversalAndBudget(t *testing.T) {
	l := setup(t)
	l.env.Policy.Timing.MaxRecoveries = 3
	start := l.pending()
	stale := l.event(Deny)
	l.do(Approve)
	l.apply(stale, ErrConflict)
	l.do(Debit)
	l.do(Present)
	l.env.Override = false
	l.apply(l.event(Deny), ErrRejected)
	l.env.Override = true
	l.do(Deny)
	l.do(Present)
	l.apply(l.event(Debit), ErrRejected)
	l.advance(time.Minute)
	r := l.do(Approve).Current
	if r.Remaining() != 2 || r.ID != start.ID || r.Until != l.env.Clock.UTC.Add(120*time.Second) {
		t.Fatal("reversal replenished or changed scope")
	}
	l.do(Debit)
	l.do(Debit)
	l.apply(l.event(Debit), ErrConflict)
}

func TestDeniedDemand(t *testing.T) {
	l := setup(t)
	start := l.pending()
	l.do(Deny)
	l.do(Present)
	stale := l.event(Approve)
	l.advance(120 * time.Second)
	if l.do(Observe).Current.Version <= stale.Version {
		t.Fatal("stale approval action still valid")
	}
	l.apply(stale, ErrConflict)
	l.do(Present)
	l.advance(30 * 24 * time.Hour)
	if out := l.do(Check); out.Recent || out.Current.Phase != Denied {
		t.Fatal("denial expired or stale demand")
	}
	l.do(Present)
	l.apply(l.event(Approve), ErrRejected)
	wrong := l.event(Observe)
	wrong.Target.Source = wrong.Target.Source.Next()
	l.apply(wrong, ErrRejected)
	l.apply(l.event(Approve), ErrRejected)
	r := l.do(Observe)
	if !r.Recent || r.Current.ID != start.ID {
		t.Fatal("renewal lost denial")
	}
	l.apply(l.event(Dispatch), ErrRejected)
	l.do(Present)
	l.do(Approve)
	l.do(Debit)
}

func TestDenialSurvivesChangesAndClearNeverGrants(t *testing.T) {
	l := setup(t)
	l.pending()
	l.do(Deny)
	l.env.Policy.Binding = "different"
	l.env.Clock.Trusted = false
	l.env.Session = ""
	l.open()
	if l.do(Check).Current.Phase != Denied {
		t.Fatal("lost prohibition")
	}
	l.apply(l.event(Clear), ErrRejected)
	l.do(LocalClear)
	if l.disk.Phase != Idle {
		t.Fatal("local reset issued authority")
	}
	l = setup(t)
	l.pending()
	l.do(Deny)
	l.do(Present)
	l.env.Override = false
	l.apply(l.event(Clear), ErrRejected)
	l.env.Override = true
	l.do(Clear)
	l.apply(l.event(Debit), ErrConflict)
	if l.disk.Phase != Idle {
		t.Fatal("remote reset issued authority")
	}
}

func TestDisable(t *testing.T) {
	for _, phase := range []Phase{Idle, Pending, Granted, Denied} {
		l := setup(t)
		if phase != Idle {
			l.pending()
		}
		if phase == Granted {
			l.do(Approve)
		}
		if phase == Denied {
			l.do(Deny)
		}
		old := l.event(Approve)
		l.env.Session = ""
		l.do(Disable)
		l.env.Eligible = false
		l.open()
		if l.do(Check).Current.Phase != Idle {
			t.Fatal("disable retained interaction")
		}
		l.env.Session = "new"
		l.env.Eligible = true
		l.apply(old, ErrConflict)
		if r := l.do(Observe).Current; r.ID == old.ID || r.Phase != Pending {
			t.Fatal("reenable restored state")
		}
	}
}

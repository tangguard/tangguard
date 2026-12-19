package storage

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	auth "github.com/tangguard/tangguard/internal/authorization"
)

func (l *authorizationLab) send(e auth.Event, version uint64, want error) auth.DeviceResult {
	l.t.Helper()
	out, err := l.a.Apply(l.d.ID, e, version)
	if err != want || out.Forward || out.Send != (e.Op == auth.Dispatch && err == nil) {
		l.t.Fatalf("%s: got %v, want %v; send=%t forward=%t", e.Op, err, want, out.Send, out.Forward)
	}
	return out
}

func (l *authorizationLab) observeAt(ip string) auth.Event {
	l.t.Helper()
	e := auth.Event{Op: auth.Observe, Session: l.env.Session, Actor: "alice", Target: auth.Target{Source: netip.MustParseAddr(ip), Key: l.d.Exchange}}
	out := l.send(e, 0, nil)
	e.Ref = resultFor(out, e.Target).Current.Ref
	if e.ID == "" {
		l.t.Fatal("no candidate")
	}
	return e
}

func TestObserveReviewIsolation(t *testing.T) {
	l := newAuthorizationLab(t)
	denied := l.decideAt("192.0.2.2", auth.Deny).Current.Target
	target := l.event(auth.Observe).Target
	if err := l.a.Observe(l.d.ID, target); err != nil {
		t.Fatal(err)
	}
	view := l.send(auth.Event{Op: auth.Check}, 0, nil)
	first := resultFor(view, target).Current
	if first.Phase != auth.Pending || len(view.Targets) != 2 {
		t.Fatal("missing initial demand or denial")
	}
	// A caller may retain a presentation across retries and checkpoints.
	l.advance(time.Minute)
	if err := l.a.Observe(l.d.ID, target); err != nil {
		t.Fatal(err)
	}
	if err := l.a.Flush(); err != nil {
		t.Fatal(err)
	}
	if resultFor(view, target).Current != first {
		t.Fatal("retry changed an outstanding presentation")
	}
	clear(view.Targets)
	if !l.a.devices[l.d.ID].denied(denied.Source) {
		t.Fatal("caller erased cached restriction")
	}
	l.restart()
	got := l.send(auth.Event{Op: auth.Check}, 0, nil)
	pending := resultFor(got, target)
	if got.Version != view.Version || pending.Current.Ref != first.Ref ||
		pending.Current.Last != l.env.Clock.UTC || !pending.Suspended ||
		resultFor(got, denied).Current.Phase != auth.Denied {
		t.Fatal("retry changed identity or lost committed state")
	}
}

func TestReviewIndependentExpiry(t *testing.T) {
	l := newAuthorizationLab(t)
	l.pending()
	stale, first := l.event(auth.Approve), l.a.devices[l.d.ID].header
	l.advance(time.Minute)
	second := l.observeAt("2001:db8::1")
	l.send(stale, first.Version, auth.ErrConflict)
	l.advance(45 * time.Second)
	l.observeAt("2001:db8::1")
	if err := l.a.Flush(); err != nil {
		t.Fatal(err)
	}
	last := l.env.Clock.UTC
	l.advance(15 * time.Second)
	l.restart()
	view := l.send(auth.Event{Op: auth.Check}, 0, nil)
	if len(view.Targets) != 1 || !view.Targets[0].Suspended || view.Targets[0].Current.Ref != second.Ref ||
		view.Targets[0].Current.Last != last || view.Notice != first.Notice || !view.Acknowledged || view.Attempts != 1 {
		t.Fatal("restart changed surviving demand or delivery")
	}
	l.env.Session = "replacement"
	second.Session = l.env.Session
	second.Op = auth.Dispatch
	l.send(second, view.Version, auth.ErrRejected)
	second.Op = auth.Approve
	l.send(second, view.Version, auth.ErrRejected)
	second.Op = auth.Present
	l.send(second, view.Version, nil)
	second.Op = auth.Approve
	l.send(second, view.Version, nil)
	l.restart()
	if got := l.disk(); got.Phase != auth.Granted || got.Target != second.Target {
		t.Fatal("wrong winner")
	}
}

func (l *authorizationLab) competitors() (auth.Event, auth.Event) {
	l.t.Helper()
	l.pending()
	a := l.event(auth.Present)
	b := l.observeAt("2001:db8::1")
	b.Op = auth.Present
	l.send(a, l.version(), nil)
	l.send(b, l.version(), nil)
	a.Op, b.Op = auth.Approve, auth.Approve
	return a, b
}

func TestSQLCompetingSelections(t *testing.T) {
	for _, op := range []auth.Operation{auth.Approve, auth.Deny} {
		t.Run(string(op), func(t *testing.T) {
			l := newAuthorizationLab(t)
			a, b := l.competitors()
			b.Op = op
			version := l.version()
			var wg sync.WaitGroup
			var x, y error
			wg.Go(func() { _, x = l.a.Apply(l.d.ID, a, version) })
			wg.Go(func() { _, y = l.a.Apply(l.d.ID, b, version) })
			wg.Wait()
			if !(x == nil && y == auth.ErrConflict || y == nil && x == auth.ErrConflict) {
				t.Fatal(x, y)
			}
			l.restart()
			got := l.send(auth.Event{Op: auth.Check}, 0, nil)
			if y == nil && op == auth.Deny {
				if len(got.Targets) != 2 || resultFor(got, b.Target).Current.Phase != auth.Denied || resultFor(got, a.Target).Current.Phase != auth.Pending {
					t.Fatal("lost unrelated demand")
				}
			} else {
				winner := a
				if y == nil {
					winner = b
				}
				if len(got.Targets) != 1 || resultFor(got, winner.Target).Current.Phase != auth.Granted {
					t.Fatal("competing target survived approval")
				}
			}
		})
	}
}

func TestSelectionRollback(t *testing.T) {
	l := newAuthorizationLab(t)
	a, b := l.competitors()
	before := l.a.devices[l.d.ID].header
	if _, err := l.s.conn.ExecContext(t.Context(), `CREATE TEMP TRIGGER fail_competitor BEFORE DELETE ON interactions
		WHEN OLD.phase='pending' AND EXISTS(SELECT 1 FROM interactions WHERE phase='approved')
		BEGIN SELECT RAISE(ABORT,'fixture'); END`); err != nil {
		t.Fatal(err)
	}
	l.send(a, before.Version, ErrUncertain)
	l.send(b, before.Version, ErrUncertain)
	l.restart()
	view := l.send(auth.Event{Op: auth.Check}, 0, nil)
	if view.Review != before || len(view.Targets) != 2 || resultFor(view, a.Target).Current.Ref != a.Ref || resultFor(view, b.Target).Current.Ref != b.Ref {
		t.Fatal("partial selection")
	}
}

func TestReviewHeaderPrecondition(t *testing.T) {
	l := newAuthorizationLab(t)
	e := l.observeAt("192.0.2.1")
	e.Op = auth.Dispatch
	if _, err := l.s.conn.ExecContext(t.Context(), `UPDATE device_reviews SET attempts=1,retry_at='2030-01-01T00:00:10.000000000Z'`); err != nil {
		t.Fatal(err)
	}
	l.send(e, l.version(), ErrUncertain)
	l.restart()
	if l.a.devices[l.d.ID].header.Attempts != 1 {
		t.Fatal("replaced durable delivery state")
	}
}

func TestSelectionRetiresDirtyCompetitors(t *testing.T) {
	l := newAuthorizationLab(t)
	a, b := l.competitors()
	version := l.version()
	l.advance(time.Minute)
	l.observeAt(a.Target.Source.String())
	l.observeAt(b.Target.Source.String())
	if !l.a.dirty[l.d.ID] {
		t.Fatal("expected deferred activity")
	}
	winner := l.send(b, version, nil)
	if winner.Dirty || len(winner.Targets) != 1 || winner.Targets[0].Current.Phase != auth.Granted {
		t.Fatal("selection left dirty work")
	}
	if err := l.a.Flush(); err != nil {
		t.Fatal(err)
	}
	l.restart()
	got := l.send(auth.Event{Op: auth.Check}, 0, nil)
	if len(got.Targets) != 1 || got.Targets[0].Current != winner.Targets[0].Current || got.Notice != "" {
		t.Fatal("checkpoint changed committed selection")
	}
}

func TestDeviceBatchDisable(t *testing.T) {
	l := newAuthorizationLab(t)
	l.env.Policy.Timing.MaxRecoveries = 3
	l.decideAt("192.0.2.3", auth.Deny)
	l.pending()
	l.do(auth.Approve)
	grant := l.do(auth.Debit).Current
	l.restart()
	change := l.edit(Request{Action: "disable"}, true).AuthorizationChange
	if change.Count != 1 || change.Revoked != 2 {
		t.Fatal(change)
	}
	l.restart()
	last, ok, err := l.a.Latest(l.d.ID, "home")
	if err != nil || !ok || last.ID != grant.ID || last.Spent != 1 || l.a.devices[l.d.ID] != nil {
		t.Fatal("disable lost spent count or restored work", err)
	}
}

func TestReviewAdministrativeIsolation(t *testing.T) {
	l := newAuthorizationLab(t)
	l.decideAt("192.0.2.3", auth.Deny)
	l.decideAt("192.0.2.4", auth.Deny)
	a, b := l.competitors()
	header := l.a.devices[l.d.ID].header
	l.advance(time.Second)
	l.observeAt("2001:db8::1")
	l.edit(Request{Action: "denials.clear", Source: "192.0.2.3"}, true)
	l.send(a, header.Version, auth.ErrConflict)
	l.restart()
	got := l.send(auth.Event{Op: auth.Check}, 0, nil)
	if len(got.Targets) != 3 || !got.Acknowledged || got.Notice != header.Notice || resultFor(got, b.Target).Current.Last != l.env.Clock.UTC {
		t.Fatal("clear lost demand or delivery")
	}
	l.edit(Request{Action: "source.add", Sources: []string{"192.0.2.8/32"}}, true)
	l.restart()
	d := l.a.devices[l.d.ID]
	if len(d.targets) != 0 || d.countDenied() != 1 || !d.denied(netip.MustParseAddr("192.0.2.4")) || d.header.Notice != "" {
		t.Fatal("assignment change lost denial or retained demand")
	}
}

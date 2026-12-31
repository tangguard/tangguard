package storage

import (
	"net/netip"
	"testing"
	"time"

	auth "github.com/tangguard/tangguard/internal/authorization"
	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/worker"
)

const dropResponders = `DROP TABLE decision_responders; DROP TABLE decision_origins; DROP TABLE responder_delivery; `

type responderLab struct {
	t    *testing.T
	s    *Store
	f    config.File
	d    Device
	post worker.Prepared
}

func responders(t *testing.T) *responderLab {
	override := config.Permissions{Respond: true, AllowOverride: true}
	s, f, d, p := localFixtureWithRoles(t, map[string]config.Permissions{
		"one": override, "two": {Respond: true}, "late": override, "watch": {Observe: true},
	})
	f.Backend = &config.Listener{Listen: ":9443", PublicURL: "wss://server.example"}
	if err := s.InitBackend(s.Info(), f); err != nil {
		t.Fatal(err)
	}
	l := &responderLab{t, s, f, d, p}
	for _, name := range []string{"one", "two", "watch"} {
		l.enroll(name)
	}
	return l
}

func (l *responderLab) enroll(name string) {
	l.t.Helper()
	if _, err := l.s.issueBackend(l.s.Info(), l.f, "pair", name, "", testRequest(l.t)); err != nil {
		l.t.Fatal(err)
	}
}

func (l *responderLab) session(name string) *BackendSession {
	l.t.Helper()
	for _, p := range l.s.backendPins.Load().active {
		if p.reg.Alias == name {
			s := p.Reserve()
			if s == nil {
				l.t.Fatal("duplicate session")
			}
			s.Ready()
			return s
		}
	}
	l.t.Fatal("missing responder", name)
	return nil
}

func (l *responderLab) demand(ip string) auth.Review {
	l.t.Helper()
	if _, err := l.s.admit(l.t.Context(), l.f, l.d.ID, netip.MustParseAddr(ip), l.post); err != ErrDenied {
		l.t.Fatal(err)
	}
	return l.s.authorization.devices[l.d.ID].header
}

func (l *responderLab) decide(action string) {
	l.t.Helper()
	rows, _, err := l.s.Devices(l.t.Context(), l.f, Request{Action: "requests.list", Name: l.d.Name})
	if err != nil || len(rows) != 1 || len(rows[0].Requests) == 0 {
		l.t.Fatal(rows, err)
	}
	_, _, err = l.s.Devices(l.t.Context(), l.f, Request{Action: action, Name: l.d.Name, RequestID: rows[0].Requests[0].ID})
	if err != nil {
		l.t.Fatal(err)
	}
}

func (l *responderLab) restart() {
	l.t.Helper()
	l.s = reopenBackendStore(l.t, l.s)
	if err := l.s.Prepare(l.f); err != nil {
		l.t.Fatal(err)
	}
}

func TestResponderDelivery(t *testing.T) {
	l := responders(t)
	first := l.demand("192.0.2.1")
	one, two, watch := l.session("one"), l.session("two"), l.session("watch")
	do := func(s *BackendSession, op auth.Operation, want error) auth.Review {
		t.Helper()
		out, err := l.s.Delivery(l.f, s, l.d.ID, first.Notice, op)
		if err != want {
			t.Fatalf("%s: %v, want %v", op, err, want)
		}
		return out
	}
	do(watch, auth.Check, auth.ErrRejected)
	do(one, auth.Dispatch, nil)
	do(one, auth.Acknowledge, auth.ErrRejected)
	do(one, auth.Present, nil)
	do(one, auth.Acknowledge, nil)
	do(one, auth.Acknowledge, nil)
	do(one, auth.Dispatch, auth.ErrRejected)
	if got := do(two, auth.Dispatch, nil); got.Attempts != 1 || got.Acknowledged || got.Version != first.Version {
		t.Fatal(got)
	}
	do(two, auth.Present, nil)
	do(two, auth.Dispatch, auth.ErrRejected)
	if next := l.demand("192.0.2.2"); next.Notice != first.Notice || next.Version == first.Version {
		t.Fatal(next)
	}
	l.restart()
	do(two, auth.Acknowledge, auth.ErrRejected)
	one, two = l.session("one"), l.session("two")
	do(two, auth.Present, auth.ErrRejected)
	do(two, auth.Acknowledge, auth.ErrRejected)
	if got := do(one, auth.Check, nil); !got.Acknowledged || got.Attempts != 1 {
		t.Fatal(got)
	}
	now := auth.HostClock()
	l.s.authorization.clock = func() auth.Clock { return now }
	for i := 2; i <= 3; i++ {
		now.UTC = now.UTC.Add(11 * time.Second)
		now.Elapsed += 11 * time.Second
		if got := do(two, auth.Dispatch, nil); got.Attempts != i {
			t.Fatal(got)
		}
	}
	now.UTC = now.UTC.Add(11 * time.Second)
	now.Elapsed += 11 * time.Second
	do(two, auth.Dispatch, auth.ErrRejected)
	l.decide("requests.approve")
	do(two, auth.Check, auth.ErrConflict)
	// Keep the injected clock: reverting to host time here would place
	// the decision in the future and correctly retire the grant.
	if _, err := l.s.Snapshot(true); err != nil {
		t.Fatal(err)
	}
	if r := l.s.authorization.devices[l.d.ID].primary().Current; r.Phase != auth.Granted || r.Remaining() != 1 {
		t.Fatal(r)
	}
}

func TestResponderRemovalAndReplacement(t *testing.T) {
	l := responders(t)
	h := l.demand("192.0.2.1")
	one := l.session("one")
	progress := func(s *BackendSession, op auth.Operation, want error) auth.Review {
		t.Helper()
		got, err := l.s.Delivery(l.f, s, l.d.ID, h.Notice, op)
		if err != want {
			t.Fatal(err, want)
		}
		return got
	}
	progress(one, auth.Dispatch, nil)
	if _, err := l.s.issueBackend(l.s.Info(), l.f, "replace", "one", one.pin.ID(), testRequest(t)); err != nil {
		t.Fatal(err)
	}
	progress(one, auth.Present, auth.ErrRejected)
	next := l.session("one")
	if got := progress(next, auth.Check, nil); got.Attempts != 1 {
		t.Fatal(got)
	}
	progress(next, auth.Acknowledge, auth.ErrRejected)
	if err := l.s.commitBackend(l.s.Info(), backendChange{operation: "remove", id: next.pin.ID(), alias: "one"}); err != nil {
		t.Fatal(err)
	}
	l.enroll("one")
	fresh := l.session("one")
	if got := progress(fresh, auth.Check, nil); got.Attempts != 0 || got.Acknowledged || fresh.pin.ID() == one.pin.ID() {
		t.Fatal(got)
	}
	l.restart()
}

func TestResponderPartialGrant(t *testing.T) {
	l := responders(t)
	if _, _, err := l.s.Devices(t.Context(), l.f, Request{Action: "set", Name: l.d.Name, Volumes: 2}); err != nil {
		t.Fatal(err)
	}
	ip := "192.0.2.1"
	l.demand(ip)
	l.decide("requests.approve")
	spend := func() {
		t.Helper()
		held, err := l.s.admit(t.Context(), l.f, l.d.ID, netip.MustParseAddr(ip), l.post)
		if err != nil {
			t.Fatal(err)
		}
		l.s.workers.release(held)
	}
	spend()
	l.restart()
	r := l.s.authorization.devices[l.d.ID].primary().Current
	one := l.session("one")
	if ok, err := l.s.MayReverse(l.f, one, l.d.ID, r.Ref); err != nil || !ok || r.Remaining() != 1 {
		t.Fatal(ok, r, err)
	}
	for _, op := range []string{"suspend", "resume"} {
		if _, _, _, err := l.s.BackendAdmin(l.f, BackendRequest{Action: op, Alias: "one"}); err != nil {
			t.Fatal(err)
		}
	}
	if ok, err := l.s.MayReverse(l.f, l.session("one"), l.d.ID, r.Ref); err != nil || ok {
		t.Fatal("restored broken assignment", err)
	}
	spend()
	l.restart()
	if l.s.authorization.devices[l.d.ID] != nil {
		t.Fatal("grant survived exhaustion")
	}
}

func TestResponderIntegrity(t *testing.T) {
	for _, sql := range []string{
		`UPDATE responder_delivery SET notice='AAAAAAAAAAAAAAAAAAAAAA'`,
		`UPDATE responder_delivery SET retry_at='invalid'`,
		`UPDATE responder_delivery SET backend_id='AAAAAAAAAAAAAAAAAAAAAA'`,
		`INSERT INTO decision_origins SELECT device_id,interaction_id,NULL,0 FROM interactions`,
	} {
		l := responders(t)
		h := l.demand("192.0.2.1")
		if _, err := l.s.Delivery(l.f, l.session("one"), l.d.ID, h.Notice, auth.Dispatch); err != nil {
			t.Fatal(err)
		}
		if _, err := l.s.conn.ExecContext(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
		if _, err := l.s.Snapshot(true); err != ErrInvalid {
			t.Fatal(sql, err)
		}
	}
}

func TestResponderContinuity(t *testing.T) {
	l := responders(t)
	l.demand("192.0.2.1")
	l.decide("requests.deny")
	l.enroll("late")
	check := func(name string, want bool) {
		t.Helper()
		s := l.session(name)
		defer s.Release()
		r := l.s.authorization.devices[l.d.ID].engine.AppendDenials(nil)[0].Current
		got, err := l.s.MayReverse(l.f, s, l.d.ID, r.Ref)
		if err != nil || got != want {
			t.Fatal(name, got, err)
		}
	}
	check("one", true)
	check("two", false)
	check("late", false)
	l.restart()
	check("one", true)
	roles := l.f.Policies[l.d.Policy].Backends
	prior := roles["one"]
	delete(roles, "one")
	l.restart()
	roles["one"] = prior
	l.restart()
	check("one", false)
	if !l.s.authorization.devices[l.d.ID].denied(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("lost denial")
	}
}

func TestResponderDecisionOwner(t *testing.T) {
	l := responders(t)
	h := l.demand("192.0.2.1")
	two := l.session("two")
	// Drive the trusted engine directly until the wire adapter exists.
	// An actor called "local" is not evidence of local ownership.
	a := l.s.authorization
	r := a.devices[l.d.ID].primary().Current
	func() {
		l.s.mu.Lock()
		defer l.s.mu.Unlock()
		a.decision = &decisionContext{responders: l.s.eligibleResponders(l.f, l.d), credentialRevision: two.pin.reg.CredentialRevision}
		defer func() { a.decision = nil }()
		for _, op := range []auth.Operation{auth.Dispatch, auth.Present, auth.Deny} {
			_, err := a.apply(l.d.ID, auth.Event{Op: op, Session: a.resolve(l.d.ID).Session, Ref: r.Ref, Target: r.Target, Actor: "local"}, h.Version)
			if err != nil {
				t.Fatal(op, err)
			}
		}
	}()
	l.restart()
	one, two := l.session("one"), l.session("two")
	ref := l.s.authorization.devices[l.d.ID].engine.AppendDenials(nil)[0].Current.Ref
	for _, s := range []*BackendSession{one, two} {
		if ok, err := l.s.MayReverse(l.f, s, l.d.ID, ref); err != nil || !ok {
			t.Fatal("owner or override missing", err)
		}
	}
	if ok, err := l.s.MayReverse(l.f, two, l.d.ID, r.Ref); err != nil || ok {
		t.Fatal("stale version", err)
	}
	if err := l.s.commitBackend(l.s.Info(), backendChange{operation: "remove", id: two.pin.ID(), alias: "two"}); err != nil {
		t.Fatal(err)
	}
	l.enroll("two")
	l.restart()
	if ok, err := l.s.MayReverse(l.f, l.session("two"), l.d.ID, ref); err != nil || ok {
		t.Fatal("inherited decision", err)
	}
	if !l.s.authorization.devices[l.d.ID].denied(r.Target.Source) {
		t.Fatal("issuer removal lifted denial")
	}
}

func TestResponderAuditRollback(t *testing.T) {
	l := responders(t)
	h := l.demand("192.0.2.1")
	if _, err := l.s.Delivery(l.f, l.session("one"), l.d.ID, h.Notice, auth.Dispatch); err != nil {
		t.Fatal(err)
	}
	rows, _, err := l.s.Devices(t.Context(), l.f, Request{Action: "requests.list"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.s.conn.ExecContext(t.Context(), `CREATE TEMP TRIGGER fail_decision BEFORE INSERT ON administrative_events
		BEGIN SELECT RAISE(ABORT,'audit unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	_, _, err = l.s.Devices(t.Context(), l.f, Request{Action: "requests.deny", Name: l.d.Name, RequestID: rows[0].Requests[0].ID})
	if err != ErrUncertain {
		t.Fatal(err)
	}
	l.restart()
	if got, err := l.s.Delivery(l.f, l.session("one"), l.d.ID, h.Notice, auth.Check); err != nil || got.Attempts != 1 || got.Version != h.Version {
		t.Fatal(got, err)
	}
}

func TestResponderUpgrade(t *testing.T) {
	l := responders(t)
	l.demand("192.0.2.1")
	l.decide("requests.deny")
	header := l.demand("192.0.2.2")
	before := l.s.Info()
	if _, err := l.s.conn.ExecContext(t.Context(), dropResponders+"PRAGMA user_version=10"); err != nil {
		t.Fatal(err)
	}
	l.restart()
	if info, err := l.s.Snapshot(true); err != nil || info != before {
		t.Fatal(info, err)
	}
	d := l.s.authorization.devices[l.d.ID]
	if d.header != header {
		t.Fatal("pending notice changed")
	}
	r := d.engine.AppendDenials(nil)[0].Current
	if ok, err := l.s.MayReverse(l.f, l.session("one"), l.d.ID, r.Ref); err != nil || ok {
		t.Fatal("invented continuity", err)
	}
}

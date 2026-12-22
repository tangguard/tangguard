package storage

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	auth "github.com/tangguard/tangguard/internal/authorization"
	"github.com/tangguard/tangguard/internal/config"
)

// Use real registrations, the pinned SQLite writer and disposable keys.
// The trusted resolver stands in for future authenticated backend sessions.
type authorizationLab struct {
	t   *testing.T
	f   config.File
	s   *Store
	a   *Authorization
	d   Device
	env auth.Environment
}

func newAuthorizationLab(t *testing.T) *authorizationLab {
	t.Helper()
	s, f := setupDevices(t)
	ds, _, err := s.Devices(t.Context(), f, Request{Action: "create", Volumes: 1, Name: "fixture", Policy: "unattended", Sources: []string{"192.0.2.1/32"}})
	if err != nil {
		t.Fatal(err)
	}
	l := authorizationFixture(t, s, f, ds[0])
	l.start()
	t.Cleanup(func() { l.s.Close() })
	return l
}

func authorizationFixture(t *testing.T, s *Store, f config.File, d Device) *authorizationLab {
	return &authorizationLab{t: t, f: f, s: s, d: d, env: auth.Environment{
		Clock:   auth.Clock{UTC: time.Date(2030, 1, 1, 0, 0, 0, 123, time.UTC), Trusted: true},
		Policy:  auth.Policy{Backend: "home", Binding: "original", Timing: config.Timing{Inactivity: 120 * time.Second, Grant: 120 * time.Second, MaxRecoveries: 1}},
		Session: "first", Eligible: true, Override: true,
	}}
}

func (l *authorizationLab) start() {
	l.t.Helper()
	var err error
	l.a, err = l.s.StartAuthorization(func() auth.Clock { return l.env.Clock }, func(id string) auth.Environment {
		env := l.env
		env.Policy.Device = id
		return env
	})
	if err != nil {
		l.t.Fatal(err)
	}
}

func (l *authorizationLab) restart() {
	l.t.Helper()
	dir, pin := l.s.dir, l.s.Info().InstanceID
	if err := l.s.Close(); err != nil {
		l.t.Fatal(err)
	}
	var err error
	l.s, err = Open(dir, pin)
	if err != nil {
		l.t.Fatal(err)
	}
	l.env.Session = ""
	l.env.Clock.Elapsed = 0
	l.start()
}

func (l *authorizationLab) advance(d time.Duration) {
	l.env.Clock.UTC = l.env.Clock.UTC.Add(d)
	l.env.Clock.Elapsed += d
}

func (l *authorizationLab) event(op auth.Operation) auth.Event {
	e := auth.Event{Op: op, Session: l.env.Session, Actor: "alice", Target: auth.Target{Source: netip.MustParseAddr("192.0.2.1"), Key: l.d.Exchange}}
	e.Ref = l.a.devices[l.d.ID].primary().Current.Ref
	return e
}

func (l *authorizationLab) version() uint64 {
	if d := l.a.devices[l.d.ID]; d != nil {
		return d.header.Version
	}
	return 0
}

func resultFor(out auth.DeviceResult, t auth.Target) auth.Result {
	for _, r := range out.Targets {
		if r.Current.Target == t {
			return r
		}
	}
	return auth.Result{}
}

func (l *authorizationLab) do(op auth.Operation) auth.Result {
	l.t.Helper()
	e := l.event(op)
	var out auth.DeviceResult
	var err error
	if op == auth.Debit {
		l.s.mu.Lock()
		out, err = l.a.apply(l.d.ID, e, l.version())
		l.s.mu.Unlock()
	} else {
		out, err = l.a.Apply(l.d.ID, e, l.version())
	}
	if err != nil || out.Send != (op == auth.Dispatch) || out.Forward != (op == auth.Debit) {
		l.t.Fatalf("%s: %v send=%v forward=%v", op, err, out.Send, out.Forward)
	}
	return resultFor(out, e.Target)
}

func (l *authorizationLab) pending() auth.Record {
	l.t.Helper()
	r := l.do(auth.Observe).Current
	l.do(auth.Dispatch)
	l.do(auth.Present)
	l.do(auth.Acknowledge)
	return r
}

func (l *authorizationLab) disk() auth.Record {
	l.t.Helper()
	r, err := scanInteraction(l.s.conn.QueryRowContext(l.t.Context(), "SELECT "+targetColumns+",0,NULL,0 FROM interactions WHERE device_id=?", l.d.ID))
	if err != nil {
		l.t.Fatal(err)
	}
	return r
}

func TestMaximumPermitBudget(t *testing.T) {
	l := newAuthorizationLab(t)
	l.env.Policy.Timing.MaxRecoveries = 255
	start := l.pending()
	l.do(auth.Approve)
	for range 254 {
		l.do(auth.Debit)
	}
	if r := l.disk(); r.Spent != 254 || r.Remaining() != 1 {
		t.Fatal(r)
	}
	l.do(auth.Debit)
	l.restart()
	s, ok, err := l.a.Latest(l.d.ID, "home")
	if err != nil || !ok || s.ID != start.ID || s.Outcome != "consumed" || s.Spent != 255 {
		t.Fatal(s, err)
	}
}

func TestSQLAuthorizationRestart(t *testing.T) {
	l := newAuthorizationLab(t)
	l.env.Policy.Timing.MaxRecoveries = 3
	info := l.s.Info()
	start := l.pending()
	stale := l.event(auth.Approve)
	l.advance(77 * time.Second)
	l.do(auth.Observe)
	if l.disk().Last != start.Last {
		t.Fatal("synchronous retry write")
	}
	if err := l.a.Flush(); err != nil {
		t.Fatal(err)
	}
	if l.disk().Last != l.env.Clock.UTC {
		t.Fatal("checkpoint lost demand")
	}
	l.advance(time.Minute)
	l.do(auth.Observe)
	l.restart()
	r := l.do(auth.Check)
	header := l.a.devices[l.d.ID].header
	if !r.Suspended || r.Current.Ref != start.Ref || r.Current.Last != l.env.Clock.UTC || !header.Acknowledged || header.Attempts != 1 {
		t.Fatal("restart lost activity, identity or delivery progress")
	}
	l.env.Session = "second"
	l.do(auth.Present)
	if _, err := l.a.Apply(l.d.ID, stale, l.version()); err != auth.ErrRejected {
		t.Fatal(err)
	}
	if _, err := l.a.Apply(l.d.ID, l.event(auth.Dispatch), l.version()); err != auth.ErrRejected {
		t.Fatal(err)
	}
	end := l.do(auth.Approve).Current.Until
	l.do(auth.Debit)
	l.advance(time.Minute)
	l.restart()
	l.env.Session = "third"
	if got := l.do(auth.Check).Current; got.Remaining() != 2 || got.Until != end {
		t.Fatal("grant replenished")
	}
	l.do(auth.Debit)
	l.do(auth.Debit)
	l.restart()
	if got, err := l.s.Snapshot(true); err != nil || got != info {
		t.Fatal(got, err)
	}
	s, ok, err := l.a.Latest(l.d.ID, "home")
	if err != nil || !ok || s.ID != start.ID || s.Outcome != "consumed" || s.Spent != 3 || s.Actor != "alice" {
		t.Fatal(s, err)
	}
}

func TestSQLDenialAndSummary(t *testing.T) {
	l := newAuthorizationLab(t)
	rev := l.s.Info().Revision
	first := l.pending()
	l.advance(time.Second)
	l.do(auth.Observe)
	l.do(auth.Deny)
	if err := l.a.Flush(); err != nil || l.disk().Phase != auth.Denied {
		t.Fatal("late checkpoint", err)
	}
	l.advance(30 * 24 * time.Hour)
	l.restart()
	l.env.Session = "new"
	if r := l.do(auth.Present); r.Current.Phase != auth.Denied || r.Recent {
		t.Fatal("denial lost")
	}
	if _, err := l.a.Apply(l.d.ID, l.event(auth.Approve), l.version()); err != auth.ErrRejected {
		t.Fatal(err)
	}
	l.do(auth.Clear)
	if got, err := l.s.Snapshot(true); err != nil || got.Revision != rev+2 {
		t.Fatal(got, err)
	}
	if s, ok, err := l.a.Latest(l.d.ID, "home"); err != nil || !ok || s.Outcome != "cleared" || s.ID != first.ID {
		t.Fatal(s, err)
	}
	next := l.pending()
	l.advance(120 * time.Second)
	if l.do(auth.Check).Current.Phase != auth.Idle {
		t.Fatal("pending not expired")
	}
	if s, ok, err := l.a.Latest(l.d.ID, "home"); err != nil || !ok || s.ID != next.ID || s.Outcome != "expired" {
		t.Fatal(s, err)
	}
	if _, ok, err := l.a.Latest(l.d.ID, "other"); err != nil || ok {
		t.Fatal("wrong backend", err)
	}
	l.env.Clock.Trusted = false
	if _, ok, err := l.a.Latest(l.d.ID, "home"); err != nil || ok {
		t.Fatal("untrusted time", err)
	}
	l.env.Clock.Trusted = true
	l.advance(24*time.Hour - time.Nanosecond)
	if _, ok, err := l.a.Latest(l.d.ID, "home"); err != nil || !ok {
		t.Fatal("early cleanup", err)
	}
	l.advance(time.Nanosecond)
	if _, ok, err := l.a.Latest(l.d.ID, "home"); err != nil || ok {
		t.Fatal("stale summary", err)
	}
	l.restart()
	var n int
	if err := l.s.conn.QueryRowContext(t.Context(), "SELECT count(*) FROM interaction_summaries").Scan(&n); err != nil || n != 0 {
		t.Fatal(n, err)
	}
}

func TestSQLDecisionRace(t *testing.T) {
	l := newAuthorizationLab(t)
	l.pending()
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	version := l.version()
	for _, e := range []auth.Event{l.event(auth.Approve), l.event(auth.Deny)} {
		wg.Go(func() { _, err := l.a.Apply(l.d.ID, e, version); errs <- err })
	}
	wg.Wait()
	x, y := <-errs, <-errs
	if !(x == nil && y == auth.ErrConflict || y == nil && x == auth.ErrConflict) || l.disk().Version != 2 {
		t.Fatal(x, y)
	}
}

func TestSQLFailedTerminalWrite(t *testing.T) {
	l := newAuthorizationLab(t)
	l.pending()
	l.do(auth.Approve)
	before := l.disk()
	if _, err := l.s.conn.ExecContext(t.Context(), `CREATE TEMP TRIGGER fail_summary BEFORE INSERT ON interaction_summaries
		BEGIN SELECT RAISE(ABORT,'fixture'); END`); err != nil {
		t.Fatal(err)
	}
	l.s.mu.Lock()
	out, err := l.a.apply(l.d.ID, l.event(auth.Debit), l.version())
	l.s.mu.Unlock()
	if err != ErrUncertain || out.Forward || l.s.conn != nil {
		t.Fatal("ambiguous debit authorized", err)
	}
	l.restart()
	if got := l.disk(); got != before {
		t.Fatal("partial transaction")
	}
}

func TestSQLRestoreInvalidatesPositiveAuthority(t *testing.T) {
	for _, mutate := range []func(*authorizationLab){
		func(l *authorizationLab) { l.env.Clock.Trusted = false },
		func(l *authorizationLab) { l.env.Policy.Binding = "changed" },
		func(l *authorizationLab) { l.advance(120 * time.Second) },
	} {
		l := newAuthorizationLab(t)
		l.pending()
		l.do(auth.Approve)
		mutate(l)
		l.restart()
		if l.do(auth.Check).Current.Phase != auth.Idle {
			t.Fatal("unsafe resumption")
		}
	}
}

func TestCheckpointRejectsStalePreimages(t *testing.T) {
	// Each edit leaves both displayed versions unchanged. A retry must
	// never refresh a different binding, restriction or delivery state.
	for _, tc := range []struct {
		name   string
		denied bool
		edit   string
	}{
		{"delivery", false, `UPDATE device_reviews SET acknowledged=0`},
		{"binding", false, `UPDATE interactions SET binding='replacement'`},
		{"deadline", false, `UPDATE interactions SET until_at='2030-01-01T00:01:59.000000123Z'`},
		{"activity", false, `UPDATE interactions SET last_at='2030-01-01T00:00:00.000000124Z'`},
		{"missing", false, `DELETE FROM interactions`},
		{"scope", true, `UPDATE interactions SET scope='*'`},
		{"actor", true, `UPDATE interactions SET actor='another'`},
		{"budget", true, `UPDATE interactions SET spent=1`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newAuthorizationLab(t)
			l.env.Policy.Timing.MaxRecoveries = 3
			l.pending()
			if tc.denied {
				l.do(auth.Deny)
			}
			l.advance(time.Second)
			l.do(auth.Observe)
			if !l.a.dirty[l.d.ID] {
				t.Fatal("expected deferred activity")
			}
			if _, err := l.s.conn.ExecContext(t.Context(), tc.edit); err != nil {
				t.Fatal(err)
			}
			if err := l.a.Flush(); err != ErrUncertain || l.s.conn != nil {
				t.Fatal("accepted stale checkpoint or kept failed owner", err)
			}
		})
	}
}

func TestCheckpointMixedExpiry(t *testing.T) {
	l := newAuthorizationLab(t)
	first := l.pending()
	l.advance(time.Minute)
	second := l.observeAt("192.0.2.2")
	l.advance(time.Second)
	l.observeAt("192.0.2.2")
	last := l.env.Clock.UTC
	l.advance(59 * time.Second)
	if err := l.a.Flush(); err != nil {
		t.Fatal(err)
	}
	l.restart()
	got := l.disk()
	if got.Ref != second.Ref || got.Last != last || got.Until != last.Add(120*time.Second) {
		t.Fatal("incorrect surviving checkpoint")
	}
	summary, ok, err := l.a.Latest(l.d.ID, "home")
	if err != nil || !ok || summary.ID != first.ID || summary.EndedAt != first.Until {
		t.Fatal("lost expiry in shared checkpoint", err)
	}
}

func TestSQLBatchRollback(t *testing.T) {
	l := newAuthorizationLab(t)
	ds, _, err := l.s.Devices(t.Context(), l.f, Request{Action: "create", Volumes: 1, Name: "second", Policy: "unattended", Sources: []string{"192.0.2.1/32"}})
	if err != nil {
		t.Fatal(err)
	}
	devices := []Device{l.d, ds[0]}
	start := l.env.Clock.UTC
	for _, l.d = range devices {
		l.pending()
	}
	l.advance(time.Minute)
	for _, l.d = range devices {
		l.do(auth.Observe)
	}
	// Regardless of map iteration order, abort the second row in the batch.
	if _, err := l.s.conn.ExecContext(t.Context(), `CREATE TEMP TRIGGER fail_second BEFORE UPDATE ON interactions
		WHEN EXISTS(SELECT 1 FROM interactions WHERE last_at<>created_at)
		BEGIN SELECT RAISE(ABORT,'fixture'); END`); err != nil {
		t.Fatal(err)
	}
	if err := l.a.Flush(); err != ErrUncertain || l.s.conn != nil {
		t.Fatal("expected blocked owner", err)
	}
	l.restart()
	for _, l.d = range devices {
		if got := l.disk(); got.Last != start || !l.a.devices[l.d.ID].header.Acknowledged {
			t.Fatal("partial checkpoint")
		}
	}
}

func TestSQLDelayedExpiry(t *testing.T) {
	l := newAuthorizationLab(t)
	l.pending()
	l.advance(time.Minute)
	end := l.do(auth.Observe).Current.Until
	l.advance(3 * time.Minute)
	if err := l.a.Flush(); err != nil {
		t.Fatal(err)
	}
	if s, ok, err := l.a.Latest(l.d.ID, "home"); err != nil || !ok || s.EndedAt != end {
		t.Fatal("expiry used last durable deadline or flush time", s, err)
	}
}

func TestSQLQuietExpiry(t *testing.T) {
	l := newAuthorizationLab(t)
	r := l.pending()
	l.advance(120 * time.Second)
	if err := l.a.tick(); err != nil {
		t.Fatal(err)
	}
	if s, ok, err := l.a.Latest(l.d.ID, "home"); err != nil || !ok || s.Outcome != "expired" || s.ID != r.ID {
		t.Fatal("quiet pending slot did not expire", s, err)
	}
}

func TestSQLFailedCommit(t *testing.T) {
	l := newAuthorizationLab(t)
	l.pending()
	before, revision := l.disk(), l.s.Info().Revision
	// Violate a deferred constraint only at COMMIT, after the audit append.
	if _, err := l.s.conn.ExecContext(t.Context(), `
		CREATE TEMP TABLE parent(id INTEGER PRIMARY KEY);
		CREATE TEMP TABLE child(id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED);
		CREATE TEMP TRIGGER fail_commit AFTER INSERT ON administrative_events
		BEGIN INSERT INTO child VALUES(1); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := l.a.Apply(l.d.ID, l.event(auth.Deny), l.version()); err != ErrUncertain || l.s.conn != nil {
		t.Fatal("published failed decision", err)
	}
	l.restart()
	if l.disk() != before || l.s.Info().Revision != revision {
		t.Fatal("decision or audit escaped failed transaction")
	}
}

func TestSQLReversalBudget(t *testing.T) {
	l := newAuthorizationLab(t)
	l.env.Policy.Timing.MaxRecoveries = 3
	l.pending()
	l.do(auth.Approve)
	l.do(auth.Debit)
	l.do(auth.Present)
	l.do(auth.Deny)
	l.restart()
	l.env.Session = "second"
	l.do(auth.Observe)
	l.do(auth.Present)
	l.do(auth.Approve)
	if r := l.disk(); r.Remaining() != 2 || r.Spent != 1 {
		t.Fatal("reapproval refunded spent permit")
	}
}

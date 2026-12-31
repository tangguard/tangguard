package storage

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	auth "github.com/tangguard/tangguard/internal/authorization"
	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/worker"
)

// Until backend enrollment exists, supply the resolved assignment at pin.
// The registration, inventory, decision, writer and worker pool are real.
type protectedLab struct {
	*authorizationLab
	assignment config.Assignment
	source     netip.Addr
	post       worker.Prepared
}

func protectedGrant(t *testing.T, permits int) *protectedLab {
	t.Helper()
	l := protectedFixture(newAuthorizationLab(t), permits)
	l.pending()
	l.do(auth.Approve)
	return l
}

func protectedFixture(base *authorizationLab, permits int) *protectedLab {
	l := &protectedLab{authorizationLab: base, source: netip.MustParseAddr("192.0.2.1")}
	l.env.Policy.Timing.MaxRecoveries = permits
	l.assignment = config.Assignment{Mode: "required", BackendID: l.env.Policy.Backend, Timing: l.env.Policy.Timing,
		Sources: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	var err error
	l.env.Policy, err = l.s.protectedPolicy(l.d, l.assignment)
	if err != nil {
		l.t.Fatal(err)
	}
	l.post = l.prepare(l.d.Exchange, []byte("{}"))
	return l
}

func (l *protectedLab) prepare(key string, body []byte) worker.Prepared {
	l.t.Helper()
	p, err := (worker.Request{Method: "POST", Path: "/rec/" + key, ContentType: worker.JWK, Body: body}).Prepare()
	if err != nil {
		l.t.Fatal(err)
	}
	return p
}

func (l *protectedLab) admit(ctx context.Context) (*lease, error) {
	l.s.mu.Lock()
	defer l.s.mu.Unlock()
	return l.s.pin(ctx, l.d, l.source, l.assignment, l.post)
}

func (l *protectedLab) refuse(ctx context.Context, want error) {
	l.t.Helper()
	got, err := l.admit(ctx)
	if got != nil {
		l.s.workers.release(got)
		l.t.Fatal("unexpected admission")
	}
	if err != want {
		l.t.Fatalf("got %v, want %v", err, want)
	}
}

func TestProtectedPreconditions(t *testing.T) {
	l := protectedGrant(t, 1)
	before := l.disk()
	ctx := t.Context()
	for i := range 7 {
		held, err := l.s.workers.reserve(ctx, fmt.Sprint(i), approved)
		if err != nil {
			t.Fatal(err)
		}
		defer l.s.workers.release(held)
	}
	l.refuse(ctx, ErrCapacity)
	if l.disk() != before {
		t.Fatal("capacity spent grant")
	}
}

func TestProtectedTargetAndBudget(t *testing.T) {
	l := protectedGrant(t, 3)
	before := l.disk()
	ctx := t.Context()
	for _, modify := range []func(*protectedLab){
		func(x *protectedLab) { x.post = x.prepare(x.d.Signing, []byte("{}")) },
		func(x *protectedLab) { x.source = x.source.Next() },
		func(x *protectedLab) { x.assignment.BackendID = "another" },
		func(x *protectedLab) { x.assignment.Timing.MaxRecoveries = 1 },
		func(x *protectedLab) { x.assignment.Sources = []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")} },
	} {
		x := *l
		modify(&x)
		x.refuse(ctx, ErrDenied)
	}
	bad := *l.authorizationLab
	bad.d.Exchange = bad.d.Signing
	x := *l
	x.authorizationLab = &bad
	x.refuse(ctx, ErrKeys)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	l.refuse(canceled, context.Canceled)
	l.env.Session = ""
	if l.disk() != before || len(l.s.workers.active) != 0 {
		t.Fatal("premature debit or leaked reservation")
	}
	for i := 1; i <= 3; i++ {
		held, err := l.admit(ctx)
		if err != nil {
			t.Fatal(err)
		}
		held.cancel()
		_, err = l.post.Run(held.ctx, held.fd)
		l.s.workers.release(held)
		if !errors.Is(err, context.Canceled) {
			t.Fatal("expected cancelled worker", err)
		}
		l.restart()
		if i < 3 {
			got := l.disk()
			if got.Spent != i || got.Remaining() != 3-i || got.Until != before.Until {
				t.Fatal("refunded or extended grant")
			}
		}
	}
	l.refuse(ctx, ErrDenied)
	last, ok, err := l.a.Latest(l.d.ID, "home")
	if err != nil || !ok || last.Outcome != "consumed" || last.Spent != 3 {
		t.Fatal(last, err)
	}
}

func TestProtectedCommitBoundary(t *testing.T) {
	for _, tc := range []struct {
		name   string
		after  bool
		change string
	}{
		{"cancel-before", false, "cancel"}, {"expire-before", false, "expire"}, {"disconnect-before", false, "session"},
		{"cancel-after", true, "cancel"}, {"expire-after", true, "expire"}, {"disconnect-after", true, "session"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := protectedGrant(t, 1)
			if err := l.s.prepareHistory(l.f.History); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			clock := l.a.clock
			resolve := l.a.resolve
			samples := 0
			// Session is sampled before the clock. Drop it at the
			// resolver boundary, not after copying the environment.
			l.a.resolve = func(id string) auth.Environment {
				if tc.change == "session" && (!tc.after || samples > 0) {
					l.env.Session = ""
				}
				return resolve(id)
			}
			l.a.clock = func() auth.Clock {
				samples++
				if (samples == 2) == tc.after {
					switch tc.change {
					case "cancel":
						cancel()
					case "expire":
						l.advance(120 * time.Second)
					}
				}
				return clock()
			}
			if tc.change == "session" {
				held, err := l.admit(ctx)
				if err != nil {
					t.Fatal(err)
				}
				l.s.workers.release(held)
				if l.env.Session != "" {
					t.Fatal("disconnect not exercised")
				}
			} else if tc.after {
				l.refuse(ctx, ErrSpent)
			} else {
				l.refuse(ctx, ErrDenied)
			}
			if len(l.s.workers.active) != 0 {
				t.Fatal("leaked lease")
			}
			l.restart()
			spent := tc.after || tc.change == "session"
			if spent {
				expectHistory(t, l.s, "requests.consumed")
			}
			last, ok, err := l.a.Latest(l.d.ID, "home")
			if err != nil || (ok && last.Outcome == "consumed") != spent {
				t.Fatal(last, ok, err)
			}
			if !spent && tc.change != "expire" && l.disk().Remaining() != 1 {
				t.Fatal("spent before debit")
			}
		})
	}
}

func TestProtectedFailedCommitDrains(t *testing.T) {
	l := protectedGrant(t, 1)
	before := l.disk()
	if _, err := l.s.conn.ExecContext(t.Context(), `
		CREATE TEMP TABLE parent(id INTEGER PRIMARY KEY);
		CREATE TEMP TABLE child(id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED);
		CREATE TEMP TRIGGER fail_debit AFTER INSERT ON interaction_summaries
		BEGIN INSERT INTO child VALUES(1); END`); err != nil {
		t.Fatal(err)
	}
	other, err := l.s.workers.reserve(t.Context(), "other", unattended)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		held, err := l.admit(t.Context())
		if held != nil {
			l.s.workers.release(held)
		}
		done <- err
	}()
	select {
	case <-other.ctx.Done():
		l.s.workers.release(other)
	case <-time.After(3 * time.Second):
		l.s.workers.release(other)
		t.Fatal("did not drain workers")
	}
	select {
	case err := <-done:
		if err != ErrUncertain || l.s.conn != nil || len(l.s.workers.active) != 0 {
			t.Fatal("failed to retire owner", err)
		}
	case <-time.After(3 * time.Second):
		// Unblock cleanup even if a regression drains its own reservation.
		l.s.workers.mu.Lock()
		var leaked []*lease
		for held := range l.s.workers.active {
			leaked = append(leaked, held)
		}
		l.s.workers.mu.Unlock()
		for _, held := range leaked {
			l.s.workers.release(held)
		}
		t.Fatal("admission waited on its own lease")
	}
	l.restart()
	if l.disk() != before {
		t.Fatal("failed commit escaped rollback")
	}
	// Reopening reconciled the failed transaction. The original permit
	// is still available exactly once, without an issuer reconnect.
	held, err := l.admit(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	l.s.workers.release(held)
	l.refuse(t.Context(), ErrDenied)
}

func (l *protectedLab) race() *lease {
	l.t.Helper()
	type result struct {
		held *lease
		err  error
	}
	start := make(chan struct{})
	results := make(chan result, 100)
	for range 100 {
		go func() {
			<-start
			held, err := l.admit(l.t.Context())
			results <- result{held, err}
		}()
	}
	close(start)
	var winner *lease
	for range 100 {
		r := <-results
		if r.held != nil && r.err == nil && winner == nil {
			winner = r.held
		} else if r.held != nil || r.err != ErrDenied {
			if r.held != nil {
				l.s.workers.release(r.held)
			}
			l.t.Error("unexpected contender outcome", r.err)
		}
	}
	if winner == nil {
		l.t.Fatal("no admission")
	}
	return winner
}

func TestProtectedSingleUse(t *testing.T) {
	l := protectedGrant(t, 1)
	held := l.race()
	defer l.s.workers.release(held)
	last, ok, err := l.a.Latest(l.d.ID, "home")
	if err != nil || !ok || last.Spent != 1 || last.Outcome != "consumed" {
		t.Fatal("not committed before execution", err)
	}
}

func TestProtectedRestrictionRace(t *testing.T) {
	for _, action := range []string{"disable", "deny"} {
		t.Run(action, func(t *testing.T) {
			l := protectedGrant(t, 2)
			l.do(auth.Present)
			e, version := l.event(auth.Deny), l.version()
			start := make(chan struct{})
			done := make(chan error, 1)
			go func() {
				<-start
				if action == "disable" {
					_, _, err := l.s.Devices(t.Context(), l.f, Request{Action: "disable", Name: l.d.Name})
					done <- err
					return
				}
				_, err := l.a.Apply(l.d.ID, e, version)
				done <- err
			}()
			close(start)
			held, err := l.admit(t.Context())
			spent := 0
			if held != nil {
				spent = 1
				l.s.workers.release(held)
			} else if err != ErrDenied {
				t.Fatal(err)
			}
			restriction := <-done
			if action == "deny" && spent == 1 {
				if restriction != auth.ErrConflict {
					t.Fatal("accepted stale denial", restriction)
				}
				l.do(auth.Present)
				l.do(auth.Deny)
			} else if restriction != nil {
				t.Fatal(restriction)
			}
			l.restart()
			l.env.Session = "fresh"
			l.refuse(t.Context(), ErrDenied)
			if action == "deny" {
				if got := l.disk(); got.Phase != auth.Denied || got.Spent != spent {
					t.Fatal("denial lost consumption history")
				}
			} else if last, ok, err := l.a.Latest(l.d.ID, "home"); err != nil || !ok || last.Outcome != "cancelled" || last.Spent != spent {
				t.Fatal(last, err)
			}
		})
	}
}

func TestProtectedWorkerFixture(t *testing.T) {
	if os.Getenv("TG_WORKER_FIXTURE") != "1" {
		t.Skip("requires disposable confined worker container")
	}
	l := protectedGrant(t, 1)
	dir := filepath.Join(l.s.dir, "devices", l.d.ID, "generations", l.d.Generation)
	body, err := runJOSE(t.Context(), dir, "jwk", "pub", "-i", "ECMR.jwk")
	if err != nil {
		t.Fatal(err)
	}
	l.post = l.prepare(l.d.Exchange, body)
	l.env.Session = ""
	if err := l.s.prepareHistory(l.f.History); err != nil {
		t.Fatal(err)
	}
	held := l.race()
	resp, err := l.post.Run(held.ctx, held.fd)
	if failure := l.s.finishExchange(held, resp.Status, err); failure != nil {
		t.Fatal(failure)
	}
	if err != nil || resp.Status != 200 || resp.ContentType != worker.JWK {
		t.Fatal("confined worker", resp.Status, err)
	}
	l.restart()
	expectHistory(t, l.s, "requests.consumed", "recovery.succeeded")
	l.env.Session = "new"
	l.refuse(t.Context(), ErrDenied)
}

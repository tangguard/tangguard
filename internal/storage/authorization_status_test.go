package storage

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	auth "github.com/tangguard/tangguard/internal/authorization"
)

func TestLocalDenialAfterRestart(t *testing.T) {
	l := newAuthorizationLab(t)
	l.pending()
	l.do(auth.Deny)
	dir, pin := l.s.dir, l.s.Info().InstanceID
	if err := l.s.Close(); err != nil {
		t.Fatal(err)
	}
	var err error
	l.s, err = Open(dir, pin)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.s.Prepare(l.f); err != nil {
		t.Fatal(err)
	}
	l.a = l.s.authorization
	if l.a == nil {
		t.Fatal("did not load denial")
	}
	inspect := Request{Action: "inspect"}
	r := l.edit(inspect, false).Authorization
	if r == nil || r.State != "denied" || r.Actor != "alice" || r.Until != "" || r.Recent == nil || *r.Recent {
		t.Fatal(r)
	}
	reason := "Verified boot"
	clear := Request{Action: "denials.clear", Source: "192.0.2.1", Reason: &reason}
	change := l.edit(clear, true).AuthorizationChange
	if change == nil || !change.Cleared || change.Revoked != 0 {
		t.Fatal(change)
	}
	l.edit(clear, false)
	if got := l.edit(inspect, false).Authorization; got.State != "idle" || got.Remaining != 0 {
		t.Fatal(got)
	}
	var n int
	if err := l.s.conn.QueryRowContext(t.Context(), `SELECT count(*) FROM administrative_events WHERE operation='approval.local-clear' AND comment=?`, reason).Scan(&n); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	l.restart()
	if got := l.do(auth.Check).Current; got.Phase != auth.Idle {
		t.Fatal("clear restored authority")
	}
}

func TestLocalStatus(t *testing.T) {
	l := newAuthorizationLab(t)
	l.env.Policy.Timing.MaxRecoveries = 3
	r := l.pending()
	inspect := Request{Action: "inspect"}
	if got := l.edit(inspect, false).Authorization; got.State != "pending" || got.Until == "" || got.Source != "192.0.2.1" {
		t.Fatal(got)
	}
	l.do(auth.Approve)
	l.do(auth.Debit)
	l.edit(Request{Action: "denials.clear", All: true}, false)
	l.env.Session = ""
	got := l.edit(inspect, false).Authorization
	if !got.Suspended || got.State != "approved" || got.Actor != "alice" || got.Spent != 1 || got.Remaining != 2 {
		t.Fatal(got)
	}
	raw, err := json.Marshal(got)
	if err != nil || strings.Contains(string(raw), r.ID) || strings.Contains(string(raw), r.Policy.Binding) || strings.Contains(string(raw), r.Target.Key) {
		t.Fatal("leaked internal state", err)
	}
	ds, _, err := l.s.Devices(t.Context(), l.f, Request{Action: "list"})
	if err != nil || len(ds) != 1 || ds[0].Authorization.State != "approved" || ds[0].Authorization.Actor != "" {
		t.Fatal("list status", err)
	}
	c := l.edit(Request{Action: "disable"}, true).AuthorizationChange
	if c == nil || c.Previous != "approved" || c.Revoked != 2 || c.Cleared {
		t.Fatal(c)
	}
	if next := l.edit(inspect, false).Authorization; next.State != "idle" || next.Latest == nil || next.Latest.Outcome != "cancelled" || next.Latest.Spent != 1 {
		t.Fatal(next)
	}
	l.advance(24 * time.Hour)
	if l.edit(inspect, false).Authorization.Latest != nil {
		t.Fatal("stale summary")
	}
}

func TestClearRacesOverride(t *testing.T) {
	l := newAuthorizationLab(t)
	l.pending()
	l.do(auth.Deny)
	l.do(auth.Present)
	e := l.event(auth.Approve)
	results := make(chan error, 1)
	version := l.version()
	go func() { _, err := l.a.Apply(l.d.ID, e, version); results <- err }()
	_, changed, err := l.s.Devices(t.Context(), l.f, Request{Action: "denials.clear", Source: "192.0.2.1", Name: l.d.Name})
	decisionErr := <-results
	if err != nil {
		t.Fatal(err)
	}
	got := l.do(auth.Check).Current
	if changed {
		if decisionErr != auth.ErrConflict || got.Phase != auth.Idle {
			t.Fatal("clear lost serialization", decisionErr)
		}
	} else if decisionErr != nil || got.Phase != auth.Granted || got.Remaining() != 1 {
		t.Fatal("clear changed grant", decisionErr)
	}
}

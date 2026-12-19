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
	if !got.Suspended || got.State != "approved" || got.Actor != "alice" || got.Spent != 1 || got.Remaining != 2 ||
		got.BackendReadiness != "unavailable" || got.Grant == nil || got.Grant.Issued != 3 || got.Grant.Spent != 1 || got.Grant.Remaining != 2 || got.Grant.Exchange != r.Target.Key || got.Notification != nil {
		t.Fatal(got)
	}
	raw, err := json.Marshal(got)
	if err != nil || strings.Contains(string(raw), r.ID) || strings.Contains(string(raw), r.Policy.Binding) || strings.Contains(string(raw), `"version"`) {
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

func TestInspectMixedReview(t *testing.T) {
	l := newAuthorizationLab(t)
	l.decideAt("192.0.2.3", auth.Deny)
	first := l.observeAt("2001:db8::1")
	first.Op = auth.Dispatch
	l.send(first, l.version(), nil)
	inspect := Request{Action: "inspect"}
	n := l.edit(inspect, false).Authorization.Notification
	if n == nil || n.Attempts != 1 || n.RetryAt == "" || n.Acknowledged {
		t.Fatal(n)
	}
	first.Op = auth.Present
	l.send(first, l.version(), nil)
	first.Op = auth.Acknowledge
	l.send(first, l.version(), nil)
	l.advance(time.Minute)
	second := l.observeAt("192.0.2.1")
	l.edit(Request{Action: "rename", NewName: "renamed"}, true)
	a := l.edit(inspect, false).Authorization
	if a.PendingCount != 2 || a.DeniedSources != 1 || a.Source != "" || a.BackendReadiness != "ready" ||
		len(a.Candidates) != 2 || a.Candidates[0].Source != "192.0.2.1" || a.Candidates[1].Source != "2001:db8::1" ||
		a.Candidates[0].KeyStatus != "current" || a.Candidates[0].Until == a.Candidates[1].Until ||
		!a.Notification.Acknowledged || a.Notification.RetryAt != "" || len(a.Denials) != 1 || !a.Denials[0].Recent {
		t.Fatal("mixed inspection", a)
	}
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{first.ID, second.ID, l.a.devices[l.d.ID].header.Notice, l.env.Policy.Binding, `"session"`, `"version"`, `"expected_version"`} {
		if strings.Contains(string(raw), private) {
			t.Fatal("exposed private authorization state")
		}
	}
	ds, _, err := l.s.Devices(t.Context(), l.f, Request{Action: "list"})
	if err != nil || len(ds) != 1 || ds[0].Authorization.PendingCount != 2 || ds[0].Authorization.DeniedSources != 1 || ds[0].Authorization.AuthorizationDetails != nil {
		t.Fatal("fleet view", err)
	}
	l.restart()
	a = l.edit(inspect, false).Authorization
	if !a.Suspended || !a.Notification.Acknowledged || a.Denials[0].Recent || a.Candidates[0].Source != "192.0.2.1" {
		t.Fatal("restart changed view", a)
	}
	l.env.Session = "replacement"
	second.Session = l.env.Session
	second.Op = auth.Present
	l.send(second, l.version(), nil)
	second.Op = auth.Approve
	l.send(second, l.version(), nil)
	a = l.edit(inspect, false).Authorization
	if a.Grant == nil || a.Grant.Source != "192.0.2.1" || len(a.Denials) != 1 || a.Candidates == nil || len(a.Candidates) != 0 || a.Notification != nil || a.Latest == nil || a.Latest.Outcome != "cancelled" {
		t.Fatal("selection", a)
	}
}

func TestDenialDemandReconcilesOnList(t *testing.T) {
	l := newAuthorizationLab(t)
	l.pending()
	l.do(auth.Deny)
	list := Request{Action: "denials.list"}
	if !l.edit(list, false).Denials[0].Recent {
		t.Fatal("missing activity")
	}
	l.advance(120 * time.Second)
	if l.edit(list, false).Denials[0].Recent {
		t.Fatal("stale demand")
	}
	l.do(auth.Observe)
	if !l.edit(list, false).Denials[0].Recent {
		t.Fatal("matching demand did not return")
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

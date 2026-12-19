package storage

import (
	"net/netip"
	"testing"
	"time"

	auth "github.com/tangguard/tangguard/internal/authorization"
	"github.com/tangguard/tangguard/internal/worker"
)

func (l *authorizationLab) edit(r Request, changed bool) Device {
	l.t.Helper()
	r.Name = l.d.Name
	revision := l.s.Info().Revision
	ds, got, err := l.s.Devices(l.t.Context(), l.f, r)
	if changed {
		revision++
	}
	if err != nil || got != changed || l.s.Info().Revision != revision {
		l.t.Fatal(r.Action, got, err)
	}
	l.d = ds[0]
	return l.d
}

func TestDisableRetiresInteraction(t *testing.T) {
	for _, phase := range []auth.Phase{auth.Pending, auth.Granted, auth.Denied} {
		t.Run(string(phase), func(t *testing.T) {
			l := newAuthorizationLab(t)
			l.env.Policy.Timing.MaxRecoveries = 3
			start := l.pending()
			wantSpent := 0
			switch phase {
			case auth.Granted:
				l.do(auth.Approve)
				l.do(auth.Debit)
				wantSpent = 1
			case auth.Denied:
				l.do(auth.Deny)
			}
			l.advance(time.Minute)
			l.do(auth.Observe)
			stale := l.event(auth.Approve)
			l.env.Session = ""
			reason := "Investigating"
			l.edit(Request{Action: "disable", Reason: &reason}, true)
			if _, err := l.a.Apply(l.d.ID, l.event(auth.Observe), 0); err != auth.ErrRejected {
				t.Fatal("disabled demand", err)
			}
			l.edit(Request{Action: "disable"}, false)
			revised := "Updated"
			l.edit(Request{Action: "disable", Reason: &revised}, true)
			l.restart()
			summary, ok, err := l.a.Latest(l.d.ID, "home")
			if err != nil || !ok || summary.Outcome != "cancelled" || summary.ID != start.ID || summary.Spent != wantSpent {
				t.Fatal(summary, err)
			}
			l.edit(Request{Action: "enable"}, true)
			l.env.Session = "new"
			if _, err := l.a.Apply(l.d.ID, stale, 0); err != auth.ErrConflict {
				t.Fatal(err)
			}
			if r := l.do(auth.Observe).Current; r.ID == start.ID || r.Phase != auth.Pending {
				t.Fatal("restored old interaction")
			}
			var code, comment string
			if err := l.s.conn.QueryRowContext(t.Context(), `SELECT reason,comment FROM administrative_events WHERE operation='disable'`).Scan(&code, &comment); err != nil || comment != reason {
				t.Fatal(err, comment)
			}
			if phase == auth.Granted && code != "admin.approved.cancelled.spent1.revoked2" || phase == auth.Denied && code != "admin.denied.cleared.spent0.revoked0" {
				t.Fatal(code)
			}
		})
	}
}

func TestAssignmentInvalidation(t *testing.T) {
	for _, phase := range []auth.Phase{auth.Pending, auth.Granted, auth.Denied} {
		l := newAuthorizationLab(t)
		l.pending()
		if phase == auth.Granted {
			l.do(auth.Approve)
		}
		if phase == auth.Denied {
			l.do(auth.Deny)
		}
		before := l.disk()
		l.edit(Request{Action: "rename", NewName: "renamed"}, true)
		l.edit(Request{Action: "source.set", Sources: l.d.Sources}, false)
		l.edit(Request{Action: "policy.set", Policy: l.d.Policy}, false)
		l.edit(Request{Action: "enable"}, false)
		if l.disk() != before {
			t.Fatal("identity-preserving edit changed interaction")
		}
		l.edit(Request{Action: "source.add", Sources: []string{"192.0.2.2/32"}}, true)
		if phase != auth.Denied {
			if l.do(auth.Check).Current.Phase != auth.Idle {
				t.Fatal("retained positive authority")
			}
			continue
		}
		l.f.Policies["other"] = l.f.Policies["unattended"]
		l.edit(Request{Action: "policy.set", Policy: "other"}, true)
		if after := l.disk(); after.Phase != auth.Denied || after.ID != before.ID || after.Version != before.Version+2 {
			t.Fatal("lost denial or stale action")
		}
		for _, req := range []worker.Request{
			{Method: "GET", Path: "/adv"},
			{Method: "POST", Path: "/rec/" + l.d.Exchange, ContentType: worker.JWK, Body: []byte("{}")},
		} {
			p, err := req.Prepare()
			if err != nil {
				t.Fatal(err)
			}
			lease, err := l.s.admit(t.Context(), l.f, l.d.ID, netip.MustParseAddr("192.0.2.1"), p, nil)
			if lease != nil {
				l.s.workers.release(lease)
			}
			if p.Advertisement() && err != nil || !p.Advertisement() && err != ErrDenied {
				t.Fatal(req.Method, err)
			}
			other, err := l.s.admit(t.Context(), l.f, l.d.ID, netip.MustParseAddr("192.0.2.2"), p, nil)
			if err != nil {
				t.Fatal("unrelated address blocked", err)
			}
			l.s.workers.release(other)
		}
	}
}

func TestFailedDisableKeepsDenial(t *testing.T) {
	l := newAuthorizationLab(t)
	l.pending()
	l.do(auth.Deny)
	before, info := l.disk(), l.s.Info()
	if _, err := l.s.conn.ExecContext(t.Context(), `CREATE TEMP TRIGGER fail_disable BEFORE INSERT ON administrative_events
		WHEN NEW.operation='disable' BEGIN SELECT RAISE(ABORT,'fixture'); END`); err != nil {
		t.Fatal(err)
	}
	if _, changed, err := l.s.Devices(t.Context(), l.f, Request{Action: "disable", Name: l.d.Name}); err != ErrUncertain || changed {
		t.Fatal(changed, err)
	}
	l.restart()
	if l.s.Info() != info || l.disk() != before || !l.edit(Request{Action: "inspect"}, false).Enabled {
		t.Fatal("partial disable")
	}
	if _, ok, err := l.a.Latest(l.d.ID, "home"); err != nil || ok {
		t.Fatal("published cancellation", err)
	}
}

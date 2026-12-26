package storage

import (
	"fmt"
	"net/netip"
	"testing"

	auth "github.com/tangguard/tangguard/internal/authorization"
)

func TestDenialLimitPreservesGrant(t *testing.T) {
	l := newAuthorizationLab(t)
	for i := 1; i <= maxDenials; i++ {
		l.decideAt(fmt.Sprintf("192.0.2.%d", i), auth.Deny)
	}
	grant := l.decideAt("2001:db8::1", auth.Approve).Current
	e := l.event(auth.Deny)
	e.Target = grant.Target
	if _, err := l.a.Apply(l.d.ID, e, l.version()); err != ErrDenialLimit {
		t.Fatal(err)
	}
	l.restart()
	if got := l.edit(Request{Action: "inspect"}, false).Authorization; got.DeniedSources != maxDenials || got.State != "approved" || got.Remaining != grant.Remaining() {
		t.Fatal(got)
	}
	if c := l.edit(Request{Action: "disable"}, true).AuthorizationChange; c.Count != maxDenials || c.Revoked != grant.Remaining() {
		t.Fatal(c)
	}
}

func (l *authorizationLab) decideAt(ip string, op auth.Operation) auth.Result {
	l.t.Helper()
	e := auth.Event{Session: l.env.Session, Actor: "alice", Target: auth.Target{Source: netip.MustParseAddr(ip), Key: l.d.Exchange}}
	var result auth.Result
	for _, step := range []auth.Operation{auth.Observe, auth.Dispatch, auth.Present, op} {
		e.Op = step
		out, err := l.a.Apply(l.d.ID, e, l.version())
		result = resultFor(out, e.Target)
		if err != nil {
			l.t.Fatal(step, err)
		}
		e.Ref = result.Current.Ref
	}
	return result
}

func TestDenialsSelectors(t *testing.T) {
	l := newAuthorizationLab(t)
	list := Request{Action: "denials.list"}
	l.decideAt("192.0.2.1", auth.Deny)
	l.decideAt("2001:db8::1", auth.Deny)
	l.decideAt("192.0.2.2", auth.Deny)
	l.restart()
	l.env.Session = "replacement"
	ds := l.edit(list, false).Denials
	if len(ds) != 3 || ds[0].Source != "192.0.2.1" || ds[2].Source != "2001:db8::1" || ds[2].Scope != "source" || ds[2].Actor != "alice" {
		t.Fatal(ds)
	}
	l.edit(Request{Action: "denials.clear", Source: "192.0.2.9"}, false)
	l.edit(Request{Action: "denials.clear", Source: "2001:0DB8:0:0::1"}, true)
	if ds := l.edit(list, false).Denials; len(ds) != 2 || ds[1].Source != "192.0.2.2" {
		t.Fatal(ds)
	}
	grant := l.decideAt("2001:db8::1", auth.Approve).Current
	clear := Request{Action: "denials.clear", All: true}
	if c := l.edit(clear, true).AuthorizationChange; c.Count != 2 || c.Revoked != 0 {
		t.Fatal(c)
	}
	l.edit(clear, false)
	l.restart()
	if got := l.disk(); got != grant {
		t.Fatal("bulk clear affected unrelated grant")
	}
	if ds := l.edit(list, false).Denials; len(ds) != 0 {
		t.Fatal(ds)
	}
}

func TestBulkClearRollback(t *testing.T) {
	l := newAuthorizationLab(t)
	l.decideAt("192.0.2.1", auth.Deny)
	l.decideAt("192.0.2.2", auth.Deny)
	before := l.s.Info()
	if _, err := l.s.conn.ExecContext(t.Context(), `CREATE TEMP TRIGGER fail_second BEFORE DELETE ON interactions
		WHEN (SELECT count(*) FROM interactions)=1 BEGIN SELECT RAISE(ABORT,'fixture'); END`); err != nil {
		t.Fatal(err)
	}
	if _, changed, err := l.s.Devices(t.Context(), l.f, Request{Action: "denials.clear", Name: l.d.Name, All: true}); err != ErrUncertain || changed {
		t.Fatal(changed, err)
	}
	l.restart()
	if ds := l.edit(Request{Action: "denials.list"}, false).Denials; len(ds) != 2 || l.s.Info() != before {
		t.Fatal("partial bulk clear", ds)
	}
	l.edit(Request{Action: "disable"}, true)
	l.edit(Request{Action: "enable"}, true)
	if ds := l.edit(Request{Action: "denials.list"}, false).Denials; len(ds) != 0 {
		t.Fatal("disable retained denials")
	}
}

func TestSchemaFiveDenialReconciliation(t *testing.T) {
	l := newAuthorizationLab(t)
	l.decideAt("192.0.2.1", auth.Deny)
	// Reconstruct the schema 5 layout with the original device-wide record.
	for _, stmt := range []string{dropHistory, "ALTER TABLE interactions RENAME TO fixture", interactionsV5,
		"INSERT INTO interactions SELECT " + targetColumns + ",0,NULL,0 FROM fixture", "DROP TABLE fixture", "DROP TABLE device_reviews",
		"ALTER TABLE devices DROP COLUMN volumes", "DROP TABLE interaction_summaries", summariesV7, "PRAGMA user_version=5"} {
		if _, err := l.s.conn.ExecContext(t.Context(), stmt); err != nil {
			t.Fatal(err)
		}
	}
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
	if ds := l.edit(Request{Action: "denials.list"}, false).Denials; len(ds) != 1 || ds[0].Scope != "device" || ds[0].Source != "" {
		t.Fatal(ds)
	}
	if a := l.edit(Request{Action: "inspect"}, false).Authorization; !a.DeviceWide || a.Source != "" || a.DeniedSources != 0 || len(a.Denials) != 1 || a.Denials[0].Scope != "device" {
		t.Fatal("inspection narrowed legacy denial", a)
	}
	if _, changed, err := l.s.Devices(t.Context(), l.f, Request{Action: "denials.clear", Name: l.d.Name, Source: "192.0.2.1"}); err != ErrLegacyDenial || changed {
		t.Fatal(err)
	}
	l.edit(Request{Action: "source.add", Sources: []string{"192.0.2.2/32"}}, true)
	if !l.s.authorization.devices[l.d.ID].denied(netip.MustParseAddr("192.0.2.2")) {
		t.Fatal("narrowed legacy restriction")
	}
	l.edit(Request{Action: "denials.clear", All: true}, true)
}

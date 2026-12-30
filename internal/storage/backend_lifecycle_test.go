package storage

import (
	"net/netip"
	"testing"

	"github.com/tangguard/tangguard/internal/config"
)

func TestBackendLifecycleAdministration(t *testing.T) {
	roles := map[string]config.Permissions{"home": {Respond: true}}
	s, f, d, post := localFixtureWithRoles(t, roles)
	f.Backend = &config.Listener{Listen: ":9443", PublicURL: "wss://server.example"}
	if err := s.InitBackend(s.Info(), f); err != nil {
		t.Fatal(err)
	}
	first := testRequest(t)
	if _, err := s.issueBackend(s.Info(), f, "pair", "home", "", first); err != nil {
		t.Fatal(err)
	}
	call := func(r BackendRequest, want error) *BackendLifecycle {
		t.Helper()
		before := s.Info()
		info, out, changed, err := s.BackendAdmin(f, r)
		if err != want {
			t.Fatalf("%s: %v, want %v", r.Action, err, want)
		}
		if err != nil {
			if before != s.Info() || changed || out != nil {
				t.Fatal("failed mutation changed state")
			}
			return nil
		}
		if changed {
			before.Revision++
		}
		if info != before || s.Info() != info || !out.Lifecycle.ValidFor(r, changed) || out.Lifecycle.Configured != 1 {
			t.Fatal("invalid receipt", r.Action)
		}
		return out.Lifecycle
	}
	action := func(op string) BackendRequest {
		return BackendRequest{Action: op, Alias: "home", Pin: s.Info().InstanceID}
	}
	review := func(op string) BackendRequest {
		t.Helper()
		r := action(op)
		l := call(r, nil)
		r.Confirm = &BackendConfirmation{ID: l.ID, Digest: l.Digest}
		return r
	}
	remove := review("remove")
	id := remove.Confirm.ID
	call(action("resume"), ErrBackendConflict)
	swapped := remove
	swapped.Action = "revoke"
	call(swapped, ErrStale)
	roles["home"] = config.Permissions{Observe: true, Respond: true}
	call(remove, ErrStale)
	remove = review("remove")
	call(action("suspend"), nil)
	call(action("suspend"), ErrBackendConflict)
	call(remove, ErrStale)
	revoke := review("revoke")
	if l := call(revoke, nil); !l.Suspended || l.State != "revoked" {
		t.Fatal(l)
	}
	call(revoke, ErrStale)
	call(action("revoke"), ErrBackendConflict)
	s = reopenBackendStore(t, s)
	if err := s.Prepare(f); err != nil {
		t.Fatal(err)
	}
	fresh := testRequest(t)
	repair := PairRequest{Operation: "reactivate", Alias: "home", Request: fresh.text}
	if _, _, _, err := s.Pair(f, repair); err != ErrBackendConflict {
		t.Fatal("bypassed suspension", err)
	}
	if l := call(action("resume"), nil); l.State != "revoked" || l.Suspended {
		t.Fatal(l)
	}
	if _, err := s.issueBackend(s.Info(), f, "replace", "home", id, fresh); err != ErrBackendConflict {
		t.Fatal("implicit reactivation", err)
	}
	if _, err := s.issueBackend(s.Info(), f, "reactivate", "home", id, first); err != ErrBackendConflict {
		t.Fatal("retired key", err)
	}
	_, preview, _, err := s.Pair(f, repair)
	if err != nil || !preview.ValidFor(repair) || preview.Access.Effective != 0 || preview.BackendID != id {
		t.Fatal("reactivation preview", err)
	}
	repair.Confirm = preview.Digest
	if _, _, text, err := s.Pair(f, repair); err != nil || text == "" {
		t.Fatal(err)
	}
	if _, err := s.issueBackend(s.Info(), f, "reactivate", "home", id, testRequest(t)); err != ErrBackendConflict {
		t.Fatal("reactivated active registration", err)
	}
	v, err := s.Backends(f)
	if err != nil || v.ByAlias["home"].ID != id || v.Access.Effective(id, d.ID) != roles["home"] {
		t.Fatal("lost authority", err)
	}
	// A grant issued locally survives removal of a configured responder.
	ip := netip.MustParseAddr("192.0.2.1")
	if _, err := s.admit(t.Context(), f, d.ID, ip, post); err != ErrDenied {
		t.Fatal(err)
	}
	rows, _, err := s.Devices(t.Context(), f, Request{Action: "requests.list", Name: d.Name})
	if err != nil || len(rows) != 1 || len(rows[0].Requests) != 1 {
		t.Fatal(err)
	}
	if _, _, err := s.Devices(t.Context(), f, Request{Action: "requests.approve", Name: d.Name, RequestID: rows[0].Requests[0].ID}); err != nil {
		t.Fatal(err)
	}
	remove = review("remove")
	results := make(chan error, 2)
	for range 2 {
		go func() { _, _, _, err := s.BackendAdmin(f, remove); results <- err }()
	}
	a, b := <-results, <-results
	if a != nil {
		a, b = b, a
	}
	if a != nil || b != ErrStale {
		t.Fatal(a, b)
	}
	lease, err := s.admit(t.Context(), f, d.ID, ip, post)
	if err != nil {
		t.Fatal("lost local grant", err)
	}
	s.workers.release(lease)
	call(action("remove"), ErrBackendNotFound)
	if _, err := s.issueBackend(s.Info(), f, "pair", "home", "", fresh); err != ErrBackendConflict {
		t.Fatal("reused removed key", err)
	}
	if _, err := s.issueBackend(s.Info(), f, "pair", "home", "", testRequest(t)); err != nil {
		t.Fatal(err)
	}
	call(remove, ErrStale)
	v, err = s.Backends(f)
	next := v.ByAlias["home"].ID
	if err != nil || next == id || v.Access.Effective(next, d.ID) != roles["home"] || v.Access.Effective(id, d.ID) != (config.Permissions{}) {
		t.Fatal("alias reuse", err)
	}
	f.Backend = nil
	call(action("suspend"), nil)
	if _, err := s.conn.ExecContext(t.Context(), `CREATE TEMP TRIGGER fail_lifecycle BEFORE INSERT ON administrative_events BEGIN SELECT RAISE(ABORT,'audit unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	before := s.Info()
	if _, _, changed, err := s.BackendAdmin(f, review("remove")); err != ErrUncertain || changed {
		t.Fatal(err)
	}
	s = reopenBackendStore(t, s)
	if v, err := s.Backends(f); err != nil || v.Info != before || v.ByAlias["home"].ID != next || !v.ByAlias["home"].Suspended {
		t.Fatal("lost registration on failed audit", err)
	}
	call(review("revoke"), nil)
	call(review("remove"), nil)
}

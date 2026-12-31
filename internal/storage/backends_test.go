package storage

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tangguard/tangguard/internal/config"
)

const dropBackends = dropResponders + `DROP INDEX backend_audit; DROP TABLE backend_changes; `

func TestSchemaNineBackendUpgrade(t *testing.T) {
	s, f, d, _ := localFixture(t)
	if err := s.RecordHistory(historyFact(d)); err != nil {
		t.Fatal(err)
	}
	page, err := s.History("", nil, 10)
	if err != nil {
		t.Fatal(err)
	}
	dir, before := s.dir, s.Info()
	if _, err := s.conn.ExecContext(t.Context(), dropBackends+"PRAGMA user_version=9"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for _, fail := range []bool{true, false} {
		next, err := Open(dir, before.InstanceID)
		if err != nil {
			t.Fatal(err)
		}
		if next.Info().Schema != 9 {
			t.Fatal("changed source before promotion")
		}
		if fail {
			if next.Prepare(config.File{}) == nil {
				t.Fatal("published despite invalid candidate")
			}
			if err := next.Close(); err != nil {
				t.Fatal(err)
			}
			continue
		}
		defer next.Close()
		if err := next.Prepare(f); err != nil {
			t.Fatal(err)
		}
		if info, err := next.Snapshot(true); err != nil || info != before {
			t.Fatal(info, err)
		}
		b, err := next.Backends(f)
		if err != nil || b.PKI.Started || len(b.ByAlias) != 0 {
			t.Fatal("unexpected enrollment", err)
		}
		if got, err := next.History("", nil, 10); err != nil || !reflect.DeepEqual(got, page) {
			t.Fatal("changed history", got, err)
		}
		ds, _, err := next.Devices(t.Context(), f, Request{Action: "inspect", Name: d.Name})
		if err != nil || ds[0].ID != d.ID || ds[0].Signing != d.Signing || ds[0].Exchange != d.Exchange {
			t.Fatal("changed Tang identity", err)
		}
	}
}

// Synthetic public references only. No signing or trust material in this layer.
func testCredential(n int) BackendCredential {
	now := time.Now().Unix()
	return BackendCredential{Generation: 1, Pin: fmt.Sprintf("%064x", n), KeyDigest: fmt.Sprintf("%064x", n+100),
		ValidFrom: now - 60, ValidUntil: now + 3600}
}

func backendInit(s *Store) (backendChange, backendChange) {
	id := s.Info().InstanceID
	return backendChange{operation: "begin", id: id},
		backendChange{operation: "publish", id: id, anchorPin: strings.Repeat("a", 64), serverPin: strings.Repeat("b", 64)}
}

func reopenBackendStore(t *testing.T, s *Store) *Store {
	t.Helper()
	dir, pin := s.dir, s.Info().InstanceID
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := Open(dir, pin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { next.Close() })
	return next
}

func TestBackendLifecycle(t *testing.T) {
	s, f, d, _ := localFixture(t)
	f.Backend = &config.Listener{Listen: ":9443", PublicURL: "wss://server.example"}
	permissions := config.Permissions{Respond: true, AllowOverride: true, Observe: true}
	f.Policies[d.Policy] = config.Policy{Approval: config.Approval{Mode: "required"},
		Backends: map[string]config.Permissions{"home": permissions}}
	id := newBackendID()
	view := func() BackendSnapshot {
		t.Helper()
		v, err := s.Backends(f)
		if err != nil || v.Info != s.Info() || v.Access.Configured(d.Policy, "home") != permissions {
			t.Fatal("bad snapshot", err)
		}
		return v
	}
	change := func(c backendChange, want error) {
		t.Helper()
		before := s.Info()
		if err := s.commitBackend(before, c); err != want {
			t.Fatalf("%s: got %v, want %v", c.operation, err, want)
		}
		if want == nil {
			before.Revision++
		}
		// This fixture has synthetic pins and no filesystem credentials.
		if got, err := verify(s.conn, before.InstanceID); err != nil || got != before {
			t.Fatal("audit or revision mismatch", got, err)
		}
	}
	pair := backendChange{operation: "pair", id: id, alias: "home", credential: testCredential(1)}
	begin, publish := backendInit(s)
	change(pair, ErrBackendConflict)
	change(publish, ErrBackendConflict)
	change(begin, nil)
	s = reopenBackendStore(t, s)
	if p := view().PKI; !p.Started || p.Generation != 0 {
		t.Fatal("lost interrupted initialization")
	}
	change(begin, ErrBackendConflict)
	change(pair, ErrBackendConflict)
	change(publish, nil)
	change(publish, ErrBackendConflict)
	stale := s.Info()
	change(pair, nil)
	if v := view(); v.ByAlias["home"].Credential != pair.credential || v.Access.Effective(id, d.ID) != permissions {
		t.Fatal("enrollment did not activate existing assignment")
	}
	admin := func(op string) backendChange { return backendChange{operation: op, id: id, alias: "home"} }
	if err := s.commitBackend(stale, admin("remove")); err != ErrStale {
		t.Fatal("stale confirmation", err)
	}
	replace := admin("replace")
	replace.credential = testCredential(2)
	change(replace, nil)
	s = reopenBackendStore(t, s)
	if v := view(); v.ByAlias["home"].ID != id || v.ByAlias["home"].Credential != replace.credential ||
		v.ByAlias["home"].CredentialRevision != v.Info.Revision {
		t.Fatal("replacement changed identity or retained old pin")
	}
	change(admin("suspend"), nil)
	change(admin("revoke"), nil)
	s = reopenBackendStore(t, s)
	repair := admin("reactivate")
	repair.credential = testCredential(3)
	change(repair, ErrBackendConflict)
	change(admin("resume"), nil)
	if v := view(); v.ByAlias["home"].State() != config.Revoked || v.Access.Effective(id, d.ID) != (config.Permissions{}) {
		t.Fatal("resume undid revocation")
	}
	repair.operation = "replace"
	change(repair, ErrBackendConflict)
	repair.operation = "reactivate"
	change(repair, nil)
	change(admin("suspend"), nil)
	s = reopenBackendStore(t, s)
	if v := view(); v.ByAlias["home"].State() != config.Suspended || v.Access.Effective(id, d.ID) != (config.Permissions{}) {
		t.Fatal("lost suspension")
	}
	change(admin("resume"), nil)
	change(admin("remove"), nil)
	s = reopenBackendStore(t, s)
	if v := view(); len(v.ByAlias) != 0 || v.Access.Effective(id, d.ID) != (config.Permissions{}) {
		t.Fatal("removed registration survived")
	}
	fresh := pair
	fresh.credential = testCredential(4)
	change(fresh, ErrBackendConflict)
	fresh.id = newBackendID()
	for _, old := range []BackendCredential{pair.credential, replace.credential, repair.credential} {
		bad := fresh
		bad.credential.Pin = old.Pin
		change(bad, ErrBackendConflict)
		bad = fresh
		bad.credential.KeyDigest = old.KeyDigest
		change(bad, ErrBackendConflict)
	}
	change(fresh, nil)
	change(admin("remove"), ErrBackendConflict)
	if v := view(); v.Access.Effective(fresh.id, d.ID) != permissions || v.Access.Effective(id, d.ID) != (config.Permissions{}) {
		t.Fatal("incorrect alias reuse")
	}
}

func TestBackendAtomicity(t *testing.T) {
	s, f := setupDevices(t)
	begin, publish := backendInit(s)
	pair := backendChange{operation: "pair", id: newBackendID(), alias: "home", credential: testCredential(1)}
	for _, c := range []backendChange{begin, publish, pair} {
		if err := s.commitBackend(s.Info(), c); err != nil {
			t.Fatal(err)
		}
	}
	before := s.Info()
	if _, err := s.conn.ExecContext(t.Context(), `CREATE TEMP TRIGGER fail_backend BEFORE INSERT ON administrative_events
		BEGIN SELECT RAISE(ABORT,'audit unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	replace := backendChange{operation: "replace", id: pair.id, alias: pair.alias, credential: testCredential(2)}
	if err := s.commitBackend(before, replace); err != ErrUncertain || s.conn != nil {
		t.Fatal("failed audit did not retire writer", err)
	}
	s = reopenBackendStore(t, s)
	if v, err := s.Backends(f); err != nil || v.Info != before || v.ByAlias["home"].Credential != pair.credential {
		t.Fatal("unaudited change escaped", err)
	}
	if _, err := s.conn.ExecContext(t.Context(), `UPDATE backend_changes SET alias='other' WHERE operation='pair'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Snapshot(true); err != ErrInvalid {
		t.Fatal("inconsistent audit accepted", err)
	}
}

func TestBackendCredentialPreconditions(t *testing.T) {
	s, f := setupDevices(t)
	begin, publish := backendInit(s)
	for _, c := range []backendChange{begin, publish} {
		if err := s.commitBackend(s.Info(), c); err != nil {
			t.Fatal(err)
		}
	}
	pair := backendChange{operation: "pair", id: newBackendID(), alias: "home", credential: testCredential(1)}
	before := s.Info()
	for name, modify := range map[string]func(*backendChange){
		"alias":            func(c *backendChange) { c.alias = "*" },
		"short ID":         func(c *backendChange) { c.id = "abc" },
		"wrong generation": func(c *backendChange) { c.credential.Generation++ },
		"CA pin":           func(c *backendChange) { c.credential.Pin = publish.anchorPin },
		"server pin":       func(c *backendChange) { c.credential.Pin = publish.serverPin },
		"bad key digest":   func(c *backendChange) { c.credential.KeyDigest = "bad" },
		"future":           func(c *backendChange) { c.credential.ValidFrom += 600 },
		"expired":          func(c *backendChange) { c.credential.ValidUntil = time.Now().Unix() },
	} {
		c := pair
		modify(&c)
		if err := s.commitBackend(before, c); err != ErrBackendConflict {
			t.Fatal(name, err)
		}
	}
	// Two confirmations at the same revision cannot both win, even with
	// different credentials. A retry at a fresh revision still needs repair.
	other := backendChange{operation: "pair", id: newBackendID(), alias: "home", credential: testCredential(2)}
	results := make(chan error, 2)
	for _, c := range []backendChange{pair, other} {
		go func() { results <- s.commitBackend(before, c) }()
	}
	a, b := <-results, <-results
	if !(a == nil && b == ErrStale || b == nil && a == ErrStale) {
		t.Fatal(a, b)
	}
	v, err := s.Backends(f)
	if err != nil || len(v.ByAlias) != 1 || v.Info.Revision != before.Revision+1 {
		t.Fatal("duplicate enrollment", err)
	}
	if v.ByAlias["home"].ID == other.id {
		other = pair
	}
	if err := s.commitBackend(v.Info, other); err != ErrBackendConflict {
		t.Fatal("overwrote live alias", err)
	}
}

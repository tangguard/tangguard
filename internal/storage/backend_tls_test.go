package storage

import (
	"context"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/pki"
)

func TestBackendTLSValidityAndWriterLoss(t *testing.T) {
	s, f := setupDevices(t)
	f.Backend = &config.Listener{Listen: ":9443", PublicURL: "wss://server.example"}
	if err := s.Prepare(f); err != nil {
		t.Fatal(err)
	}
	if err := s.InitBackend(s.Info(), f); err != nil {
		t.Fatal(err)
	}
	req := testRequest(t)
	text, err := s.issueBackend(s.Info(), f, "pair", "home", "", req)
	if err != nil {
		t.Fatal(err)
	}
	v, err := s.Backends(f)
	if err != nil {
		t.Fatal(err)
	}
	b := v.ByAlias["home"]
	want := pki.Metadata{Installation: v.Info.InstanceID, Backend: b.ID, Alias: b.Alias, Origin: f.Backend.PublicURL, Generation: 1}
	reply, err := pki.ReadResponse(strings.NewReader(text), false, want, req.Request, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	client, err := x509.ParseCertificate(reply.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := s.BackendTLS()
	if err != nil {
		t.Fatal(err)
	}
	got, err := identity.lookupAt(client, client.NotBefore)
	if err != nil || got.reg != b {
		t.Fatal("current pin", err)
	}
	old := got.Reserve()
	if old == nil || got.Reserve() != nil {
		t.Fatal("duplicate ownership")
	}
	old.Release()
	next := got.Reserve()
	if next == nil {
		t.Fatal("reservation not released")
	}
	old.Ready()
	old.Release()
	if s.connection(b) != "connecting" {
		t.Fatal("stale callback changed successor")
	}
	next.Ready()
	if s.connection(b) != "ready" {
		t.Fatal("lost ready state")
	}
	for _, bad := range []time.Time{client.NotBefore.Add(-time.Nanosecond), identity.server.NotAfter, client.NotAfter} {
		if _, err := identity.lookupAt(client, bad); err == nil {
			t.Fatal("accepted invalid time", bad)
		}
	}
	state := backendState{pki: v.PKI, byAlias: map[string]BackendRegistration{"a": b, "b": b}}
	if activePins(state, nil) != nil {
		t.Fatal("accepted ambiguous pin")
	}
	if _, err := s.conn.ExecContext(t.Context(), `CREATE TEMP TRIGGER fail_pin BEFORE INSERT ON administrative_events BEGIN SELECT RAISE(ABORT,'audit unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.BackendAdmin(f, BackendRequest{Action: "suspend", Alias: "home"}); err != ErrUncertain {
		t.Fatal(err)
	}
	if _, err := identity.Lookup(client); err == nil {
		t.Fatal("retained authority after uncertain commit")
	}
	if context.Cause(got.Lifetime()) != ErrUncertain || s.connection(b) != "disconnected" {
		t.Fatal("writer loss did not retire the live connection")
	}
}

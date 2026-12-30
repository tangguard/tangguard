//go:debug tlsauth=pq

package backend

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/pki"
	"github.com/tangguard/tangguard/internal/storage"
)

type fixture struct {
	s *storage.Store
	f config.File
	l *Listener
}

func setup(t *testing.T) fixture {
	t.Helper()
	root := t.TempDir()
	info, _, err := storage.Init(root, "")
	if err != nil {
		t.Fatal(err)
	}
	s, err := storage.Open(filepath.Join(root, "data"), info.InstanceID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	f, err := config.ReadFile(filepath.Join(root, "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	f.Backend = &config.Listener{Listen: "127.0.0.1:9443", PublicURL: "wss://server.example"}
	if err := s.Prepare(f); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen("127.0.0.1:0", s); err != storage.ErrKeys {
		t.Fatal("uninitialized listener", err)
	}
	if err := s.InitBackend(s.Info(), f); err != nil {
		t.Fatal(err)
	}
	l, err := Listen("127.0.0.1:0", s)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.listener.Close() })
	return fixture{s, f, l}
}

func (x fixture) enroll(t *testing.T, op string) (*tls.Config, string) {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	body := "tgcsr1_" + base64.RawURLEncoding.EncodeToString(der)
	r := storage.PairRequest{Operation: op, Alias: "home", Request: body + "." + pki.Digest([]byte(body))}
	info, p, _, err := x.s.Pair(x.f, r)
	if err != nil {
		t.Fatal(err)
	}
	r.Confirm = p.Digest
	_, _, text, err := x.s.Pair(x.f, r)
	if err != nil {
		t.Fatal(err)
	}
	v, err := x.s.Backends(x.f)
	if err != nil {
		t.Fatal(err)
	}
	id := v.ByAlias[r.Alias].ID
	req, err := pki.ParseCSR(der)
	if err != nil {
		t.Fatal(err)
	}
	want := pki.Metadata{Installation: info.InstanceID, Backend: id, Alias: r.Alias, Origin: p.Origin, Generation: p.Generation}
	resp, err := pki.ReadResponse(strings.NewReader(text), false, want, req, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(resp.Anchor)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return &tls.Config{ServerName: "server.example", RootCAs: roots, MinVersion: tls.VersionTLS13,
		Certificates:       []tls.Certificate{{Certificate: [][]byte{resp.Leaf}, PrivateKey: key}},
		ClientSessionCache: tls.NewLRUClientSessionCache(1)}, id
}

func (x fixture) change(t *testing.T, op string) {
	t.Helper()
	r := storage.BackendRequest{Action: op, Alias: "home"}
	if r.Destructive() {
		info, out, _, err := x.s.BackendAdmin(x.f, r)
		if err != nil {
			t.Fatal(err)
		}
		r.Pin = info.InstanceID
		r.Confirm = &storage.BackendConfirmation{ID: out.Lifecycle.ID, Digest: out.Lifecycle.Digest}
	}
	if _, _, changed, err := x.s.BackendAdmin(x.f, r); err != nil || !changed {
		t.Fatal(op, err)
	}
}

// Inspect the server result: a TLS 1.3 client can return from Handshake
// before the server has received or rejected its authentication flight.
func (x fixture) exchange(t *testing.T, c *tls.Config, want string) {
	t.Helper()
	raw, err := net.DialTimeout("tcp", x.l.listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	srv, err := x.l.listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	deadline := time.Now().Add(handshakeTimeout)
	if err := raw.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	client := tls.Client(raw, c)
	done := make(chan error, 1)
	go func() {
		err := client.HandshakeContext(t.Context())
		if err != nil {
			raw.Close()
		}
		done <- err
	}()
	conn, b, err := x.l.handshake(t.Context(), srv, deadline)
	if err != nil {
		srv.Close()
	}
	clientErr := <-done
	if want == "" {
		if err == nil || conn != nil || b.ID != "" {
			t.Fatal("unexpected authenticated peer")
		}
		return
	}
	if err != nil || clientErr != nil || b.ID != want {
		t.Fatal("authentication", err, clientErr)
	}
	for _, state := range []tls.ConnectionState{client.ConnectionState(), conn.ConnectionState()} {
		if state.Version != tls.VersionTLS13 || state.CurveID != tls.X25519MLKEM768 || state.DidResume || len(state.VerifiedChains) != 1 {
			t.Fatal("unexpected TLS profile")
		}
	}
}

func TestManagedAuthentication(t *testing.T) {
	x := setup(t)
	client, id := x.enroll(t, "pair")
	x.exchange(t, client, id)
	x.exchange(t, client, id)
	for _, tc := range []struct {
		name   string
		change func(*tls.Config)
	}{
		{"missing client", func(c *tls.Config) { c.Certificates = nil }},
		{"wrong SAN", func(c *tls.Config) { c.ServerName = "other.example" }},
		{"untrusted server", func(c *tls.Config) { c.RootCAs = x509.NewCertPool() }},
		{"classical only", func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} }},
		{"TLS 1.2", func(c *tls.Config) { c.MinVersion = tls.VersionTLS12; c.MaxVersion = tls.VersionTLS12 }},
		{"extra chain", func(c *tls.Config) {
			cert := c.Certificates[0]
			cert.Certificate = [][]byte{cert.Certificate[0], cert.Certificate[0]}
			c.Certificates = []tls.Certificate{cert}
		}},
		{"wrong proof", func(c *tls.Config) {
			cert := c.Certificates[0]
			key, err := mldsa.GenerateKey(mldsa.MLDSA65())
			if err != nil {
				t.Fatal(err)
			}
			cert.PrivateKey = key
			c.Certificates = []tls.Certificate{cert}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) { c := client.Clone(); tc.change(c); x.exchange(t, c, "") })
	}
	other := setup(t)
	foreign, _ := other.enroll(t, "pair")
	foreign.RootCAs = client.RootCAs
	foreign.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &foreign.Certificates[0], nil }
	x.exchange(t, foreign, "")
	x.change(t, "suspend")
	x.exchange(t, client, "")
	x.change(t, "resume")
	x.exchange(t, client, id)
	replaced, next := x.enroll(t, "replace")
	if id != next {
		t.Fatal("replacement changed identity")
	}
	x.exchange(t, client, "")
	x.exchange(t, replaced, id)
	x.change(t, "revoke")
	x.exchange(t, replaced, "")
	restored, _ := x.enroll(t, "reactivate")
	x.exchange(t, restored, id)
	x.change(t, "remove")
	x.exchange(t, restored, "")
	fresh, newID := x.enroll(t, "pair")
	if newID == id {
		t.Fatal("reused identity")
	}
	x.exchange(t, fresh, newID)
	x.exchange(t, client, "")
}

func TestListenerShutdown(t *testing.T) {
	x := setup(t)
	client, _ := x.enroll(t, "pair")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- x.l.Serve(ctx) }()
	addr := x.l.listener.Addr().String()
	slow, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer slow.Close()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: handshakeTimeout}, "tcp", addr, client)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := conn.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatal("TLS-only close", n, err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("shutdown blocked by partial handshake")
	}
}

func TestHandshakeBudget(t *testing.T) {
	x := setup(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- x.l.Serve(ctx) }()
	dial := func() net.Conn {
		t.Helper()
		c, err := net.DialTimeout("tcp", x.l.listener.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	first := dial()
	for i := 1; i < handshakeLimit; i++ {
		dial()
	}
	excess := dial()
	if err := excess.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := excess.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatal("overload not rejected", n, err)
	}
	if err := first.SetReadDeadline(time.Now().Add(handshakeTimeout + time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := first.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatal("partial handshake not expired", n, err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

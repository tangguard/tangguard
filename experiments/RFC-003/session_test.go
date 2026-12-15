package lab

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func roots(cas ...*x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	for _, ca := range cas {
		p.AddCert(ca)
	}
	return p
}

type digest = [32]byte

func id(c tls.Certificate) digest { return sha256.Sum256(c.Certificate[0]) }

// One registration with overlapping leaf pins. Pending/granted are markers,
// not the production authorization engine.
type gate struct {
	mu           sync.Mutex
	allowed      map[digest]bool
	active       *websocket.Conn
	peer         digest
	state        string
	until        time.Time
	serverExpiry time.Time
	now          time.Time
}

func (g *gate) invalidate() *websocket.Conn {
	old := g.active
	g.active = nil
	g.state = ""
	return old
}

func (g *gate) change(now time.Time, pins ...tls.Certificate) {
	g.mu.Lock()
	g.now = now
	g.allowed = map[digest]bool{}
	for _, pin := range pins {
		g.allowed[id(pin)] = true
	}
	var old *websocket.Conn
	if !g.allowed[g.peer] || !now.Before(g.until) {
		old = g.invalidate()
	}
	g.mu.Unlock()
	if old != nil {
		old.CloseNow()
	}
}

func (g *gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/backend" {
		http.NotFound(w, r)
		return
	}
	chain := r.TLS.VerifiedChains[0]
	peer := sha256.Sum256(chain[0].Raw)
	g.mu.Lock()
	ok := g.allowed[peer] && g.active == nil
	g.mu.Unlock()
	if !ok {
		http.Error(w, "unavailable", http.StatusForbidden)
		return
	}
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer c.CloseNow()
	c.SetReadLimit(1024)
	g.mu.Lock()
	if !g.allowed[peer] || g.active != nil {
		g.mu.Unlock()
		return
	}
	g.active = c
	g.peer = peer
	g.until = g.serverExpiry
	for _, cert := range chain {
		if cert.NotAfter.Before(g.until) {
			g.until = cert.NotAfter
		}
	}
	until := g.until
	g.mu.Unlock()
	expiry := time.AfterFunc(time.Until(until), func() {
		g.mu.Lock()
		if g.active != c {
			g.mu.Unlock()
			return
		}
		g.invalidate()
		g.mu.Unlock()
		c.CloseNow()
	})
	defer expiry.Stop()
	defer func() {
		g.mu.Lock()
		if g.active == c {
			g.invalidate()
		}
		g.mu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	for {
		_, msg, err := c.Read(ctx)
		if err != nil {
			return
		}
		g.mu.Lock()
		if g.active != c || !g.allowed[peer] || !g.now.Before(g.until) {
			g.mu.Unlock()
			return
		}
		switch string(msg) {
		case "pending":
			g.state = "pending"
		case "approve":
			if g.state == "pending" {
				g.state = "granted"
			}
		}
		g.mu.Unlock()
		if c.Write(ctx, websocket.MessageText, []byte("home")) != nil {
			return
		}
	}
}

// A small pre-TLS connection budget independent of the recovery listener.
type limited struct {
	net.Listener
	slots chan struct{}
}
type counted struct {
	net.Conn
	release func()
}

func (c *counted) Close() error {
	defer c.release()
	return c.Conn.Close()
}
func (l limited) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.slots <- struct{}{}:
			return &counted{c, sync.OnceFunc(func() { <-l.slots })}, nil
		default:
			c.Close()
		}
	}
}

// Standard chain verification permits an unrestricted leaf with no EKU.
// Check the explicit role separately, after normal verification.
func requireRole(role x509.ExtKeyUsage) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		if !slices.Contains(cs.VerifiedChains[0][0].ExtKeyUsage, role) {
			return errors.New("missing explicit certificate purpose")
		}
		return nil
	}
}

func serve(t *testing.T, m material, cas ...*x509.Certificate) (*gate, string) {
	g := &gate{serverExpiry: m.certs["server"].Leaf.NotAfter}
	g.change(time.Now(), m.certs["home"])
	s := httptest.NewUnstartedServer(g)
	s.Listener = limited{s.Listener, make(chan struct{}, 4)}
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.Config.ReadHeaderTimeout = 2 * time.Second
	s.Config.MaxHeaderBytes = 8192
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{m.certs["server"]},
		VerifyConnection: requireRole(x509.ExtKeyUsageClientAuth),
		ClientAuth:       tls.RequireAndVerifyClientCert, ClientCAs: roots(cas...), SessionTicketsDisabled: true}
	s.StartTLS()
	t.Cleanup(s.Close)
	return g, "wss" + strings.TrimPrefix(s.URL, "https") + "/backend"
}

func connect(t *testing.T, url string, config *tls.Config, accept bool) *websocket.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	h := http.Header{"X-Forwarded-Client-Cert": {"home"}, "X-Backend-Id": {"home"}}
	c, res, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPHeader: h,
		HTTPClient: &http.Client{Transport: &http.Transport{TLSClientConfig: config}}})
	if res != nil && res.Body != nil {
		defer res.Body.Close()
	}
	if err != nil {
		if accept {
			t.Fatal(err)
		}
		return nil
	}
	t.Cleanup(func() { c.CloseNow() })
	if !accept {
		t.Fatal("unexpected authenticated session")
	}
	send(t, c, `{"backend_id":"other"}`)
	return c
}

func send(t *testing.T, c *websocket.Conn, msg string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := c.Write(ctx, websocket.MessageText, []byte(msg)); err != nil {
		t.Fatal(err)
	}
	_, b, err := c.Read(ctx)
	if err != nil || string(b) != "home" {
		t.Fatalf("incorrect authenticated identity: %v", err)
	}
}

func client(m material, n string) *tls.Config {
	cfg := &tls.Config{RootCAs: roots(m.root), ServerName: "lab.test", MinVersion: tls.VersionTLS13}
	cfg.VerifyConnection = requireRole(x509.ExtKeyUsageServerAuth)
	if n != "" {
		// Send even an untrusted leaf, regardless of the advertised CA list.
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { cert := m.certs[n]; return &cert, nil }
	}
	return cfg
}

func closed(t *testing.T, g *gate, c *websocket.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	_, _, err := c.Read(ctx)
	if err == nil || ctx.Err() != nil {
		t.Fatal("connection not terminated")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.active != nil || g.state != "" {
		t.Fatal("stale authorization")
	}
}

func recovery(t *testing.T, g *gate, allow bool) {
	mux := http.NewServeMux()
	mux.HandleFunc("/unattended", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	mux.HandleFunc("/protected", func(w http.ResponseWriter, r *http.Request) {
		if g != nil {
			g.mu.Lock()
			defer g.mu.Unlock()
			if g.active != nil && g.state == "granted" && g.now.Before(g.until) {
				g.state = ""
				w.WriteHeader(204)
				return
			}
		}
		w.WriteHeader(403)
	})
	s := httptest.NewServer(mux)
	defer s.Close()
	s.Client().Timeout = 2 * time.Second
	if allow {
		res := must(s.Client().Get(s.URL + "/protected"))
		res.Body.Close()
		if res.StatusCode != 204 {
			t.Fatal("expected one permit")
		}
	}
	for path, want := range map[string]int{"/unattended": 204, "/protected": 403, "/backend": 404} {
		res := must(s.Client().Get(s.URL + path))
		res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("%s: %d", path, res.StatusCode)
		}
	}
}

func TestUnattendedOnly(t *testing.T) { recovery(t, nil, false) }

func TestPrivatePKI(t *testing.T) {
	a, b := enroll(t, false), enroll(t, true)
	home := a.certs["home"]
	t.Run("capacity", func(t *testing.T) {
		g, url := serve(t, a, a.root)
		addr := strings.TrimSuffix(strings.TrimPrefix(url, "wss://"), "/backend")
		for range 4 {
			c := must(net.DialTimeout("tcp", addr, time.Second))
			defer c.Close()
		}
		start := time.Now()
		connect(t, url, client(a, "home"), false)
		recovery(t, g, false)
		if time.Since(start) >= 2*time.Second {
			t.Fatal("waited for handshake timeout")
		}
	})
	t.Run("deadline", func(t *testing.T) {
		g, url := serve(t, a, a.root)
		g.mu.Lock()
		g.serverExpiry = time.Now().Add(time.Second)
		g.mu.Unlock()
		c := connect(t, url, client(a, "home"), true)
		send(t, c, "pending")
		closed(t, g, c)
	})
	t.Run("identity", func(t *testing.T) {
		g, url := serve(t, a, a.root)
		// Pin the negative controls so registration cannot mask a TLS error.
		g.change(time.Now(), home, a.certs["wrong"], a.certs["expired"], a.certs["future"], a.certs["no-purpose"], b.certs["home"])
		for _, n := range []string{"", "wrong", "other", "expired", "future", "no-purpose"} {
			t.Run("reject-"+n, func(t *testing.T) { connect(t, url, client(a, n), false) })
		}
		for _, name := range []string{"wrong.test", "192.0.2.1"} {
			cfg := client(a, "home")
			cfg.ServerName = name
			connect(t, url, cfg, false)
		}
		for _, shift := range []time.Duration{-72 * time.Hour, 366 * 24 * time.Hour} {
			cfg := client(a, "home")
			cfg.Time = func() time.Time { return time.Now().Add(shift) }
			connect(t, url, cfg, false)
		}
		cfg := client(b, "home")
		cfg.RootCAs = roots(a.root)
		connect(t, url, cfg, false)
		g.change(time.Now(), home)
		cfg = client(a, "home")
		cfg.RootCAs = roots(b.root)
		connect(t, url, cfg, false)
		connect(t, strings.Replace(url, "/backend", "/rec", 1), client(a, "home"), false)
		cfg = client(a, "home")
		cfg.ServerName = "127.0.0.1"
		cfg.ClientSessionCache = tls.NewLRUClientSessionCache(2)
		c := connect(t, url, cfg, true)
		connect(t, url, cfg, false)
		send(t, c, "pending")
		send(t, c, "approve")
		recovery(t, g, true)
		send(t, c, "pending")
		recovery(t, g, false)
		g.change(time.Now())
		closed(t, g, c)
		recovery(t, g, false)
		connect(t, url, cfg, false)
	})
	t.Run("renewal-and-trust-overlap", func(t *testing.T) {
		g, url := serve(t, a, a.root, b.root)
		next := a.certs["renew"]
		if id(home) == id(next) || !home.PrivateKey.(*ecdsa.PrivateKey).Equal(next.PrivateKey) {
			t.Fatal("expected same key, new leaf")
		}
		connect(t, url, client(a, "renew"), false)
		g.change(time.Now(), home, next)
		c := connect(t, url, client(a, "home"), true)
		send(t, c, "pending")
		send(t, c, "approve")
		g.change(time.Now(), next)
		closed(t, g, c)
		connect(t, url, client(a, "home"), false)
		c = connect(t, url, client(a, "renew"), true)
		g.change(time.Now(), b.certs["home"])
		closed(t, g, c)
		cfg := client(b, "home")
		cfg.RootCAs = roots(a.root, b.root)
		connect(t, url, cfg, true)
		_, newURL := serve(t, b, b.root)
		connect(t, newURL, client(b, "home"), true)
	})
	t.Run("expiry", func(t *testing.T) {
		g, url := serve(t, a, a.root)
		c := connect(t, url, client(a, "home"), true)
		send(t, c, "pending")
		send(t, c, "approve")
		g.mu.Lock()
		granted := g.state == "granted"
		g.mu.Unlock()
		if !granted {
			t.Fatal("missing grant before expiry")
		}
		g.change(home.Leaf.NotAfter, home)
		closed(t, g, c)
		recovery(t, g, false)
	})
	t.Run("python", func(t *testing.T) {
		_, u := serve(t, a, a.root)
		_, v := serve(t, b, b.root)
		cmd := exec.CommandContext(t.Context(), "python3", "client.py", u, a.dir, v, b.dir)
		cmd.Env = append(os.Environ(), "SSL_CERT_FILE="+a.dir+"/root.pem", "SSL_CERT_DIR="+t.TempDir())
		out, err := cmd.CombinedOutput()
		t.Log(string(out))
		if err != nil {
			t.Fatal(err)
		}
	})
}

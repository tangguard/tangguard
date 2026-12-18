package recovery

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tangguard/tangguard/internal/config"
)

func start(t *testing.T, address string, proxies []string) net.Listener {
	t.Helper()
	l, err := Listen(address)
	if address == "[::1]:0" && (errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.EAFNOSUPPORT)) {
		t.Skip("isolated test namespace has no IPv6 loopback")
	}
	if err != nil {
		t.Fatal(err)
	}
	srv := newServer(config.Recovery{TrustedProxies: proxies}, handler{})
	done := make(chan error, 1)
	go func() { done <- srv.Serve(l) }()
	t.Cleanup(func() {
		srv.Close()
		if err := <-done; err != http.ErrServerClosed {
			t.Error(err)
		}
	})
	return l
}

func wire(t *testing.T, l net.Listener, raw string, want int) {
	t.Helper()
	c, err := net.DialTimeout("tcp", l.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(c, raw); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != want || !resp.Close || resp.Header.Get("Location") != "" {
		t.Errorf("got %s, close=%v; want %d and close", resp.Status, resp.Close, want)
	}
}

func TestWire(t *testing.T) {
	l := start(t, "127.0.0.1:0", nil)
	get := "GET " + base + "/adv HTTP/1.1\r\nHost: test\r\n"
	wire(t, l, get+"X-Forwarded-For: forged\r\n\r\n", 503)
	wire(t, l, "OPTIONS * HTTP/1.1\r\nHost: test\r\n\r\n", 404)
	wire(t, l, "HEAD "+base+"/adv HTTP/1.1\r\nHost: test\r\n\r\n", 404)
	wire(t, l, get+"Content-Length: 1\r\n\r\nx", 400)
	wire(t, l, strings.Replace(get, "/adv ", "//adv ", 1)+"\r\n", 404)
	wire(t, l, strings.Replace(get, "/adv ", "/%61dv ", 1)+"\r\n", 404)
	post := "POST " + base + "/rec/k HTTP/1.1\r\nHost: test\r\nContent-Type: application/jwk+json\r\n"
	wire(t, l, post+"Content-Length: 2\r\n\r\n{}", 503)
	wire(t, l, post+"Content-Encoding: gzip\r\nContent-Length: 2\r\n\r\n{}", 400)
	wire(t, l, post+"Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n", 400)
	head := get + "X-Pad: "
	exact := head + strings.Repeat("a", headerLimit-len(head)-4)
	wire(t, l, exact+"\r\n\r\n", 503)
	wire(t, l, exact+"a\r\n\r\n", 431)
}

func TestWireProxy(t *testing.T) {
	for _, address := range []string{"127.0.0.1:0", "[::1]:0"} {
		t.Run(address, func(t *testing.T) {
			l := start(t, address, []string{"127.0.0.1/32", "::1/128"})
			get := "GET " + base + "/adv HTTP/1.1\r\nHost: test\r\n"
			wire(t, l, get+"\r\n", 403)
			wire(t, l, get+"X-Forwarded-For: 2001:db8::3\r\n\r\n", 503)
			wire(t, l, get+"X-Forwarded-For: 192.0.2.1\r\nx-forwarded-for: 192.0.2.1\r\n\r\n", 403)
		})
	}
}

func TestPartialHeaderTimeout(t *testing.T) {
	l, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := newServer(config.Recovery{}, handler{})
	if s.ReadHeaderTimeout != 5*time.Second || s.ReadTimeout != 10*time.Second || s.WriteTimeout != 15*time.Second {
		t.Fatal("review listener deadlines")
	}
	s.ReadHeaderTimeout = 100 * time.Millisecond
	go s.Serve(l)
	defer s.Close()
	c, err := net.DialTimeout("tcp", l.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(c, "GET "+base+"/adv HTTP/1.1\r\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("partial request did not time out cleanly: %v", err)
	}
}

func TestConnectionAdmission(t *testing.T) {
	l, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	l.(*listener).slots = make(chan struct{}, 1)
	dial := func() net.Conn {
		c, err := net.DialTimeout("tcp", l.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	dial()
	first, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	rejected := dial()
	done := make(chan net.Conn, 1)
	go func() { c, _ := l.Accept(); done <- c }()
	rejected.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := rejected.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("expected refusal, got %v", err)
	}
	first.Close()
	dial()
	select {
	case c := <-done:
		if c == nil {
			t.Fatal("capacity not released")
		}
		c.Close()
	case <-time.After(time.Second):
		t.Fatal("accept stalled")
	}
}

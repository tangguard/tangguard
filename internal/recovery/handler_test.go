package recovery

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/storage"
	"github.com/tangguard/tangguard/internal/worker"
)

func TestAdvertisement(t *testing.T) {
	const signed = "{ \"payload\": \"abc\", \"signatures\": [] }\n"
	for _, path := range []string{"/adv", "/adv/k_9-"} {
		for _, proxy := range []bool{false, true} {
			cfg := config.Recovery{}
			want := netip.MustParseAddr("192.0.2.1")
			if proxy {
				cfg.TrustedProxies = []string{"192.0.2.0/24"}
				want = netip.MustParseAddr("2001:db8::b")
			}
			calls := 0
			s := newServer(cfg, handler{forward: func(ctx context.Context, x exchange) (worker.Response, error) {
				calls++
				if x.id != id || x.source != want || x.request.Method != "GET" || x.request.Path != path || len(x.request.Body) != 0 {
					t.Fatal("incorrect exchange")
				}
				return worker.Response{Status: 200, ContentType: "application/jose+json", Body: []byte(signed)}, nil
			}})
			r := httptest.NewRequest("GET", base+path, nil)
			r.RemoteAddr = "192.0.2.1:8080"
			r.Header.Set("X-Forwarded-For", "2001:db8::b")
			w := httptest.NewRecorder()
			s.Handler.ServeHTTP(w, r)
			if calls != 1 || w.Code != 200 || w.Body.String() != signed || w.Header().Get("Content-Type") != "application/jose+json" ||
				w.Header().Get("Content-Length") != strconv.Itoa(len(signed)) || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("advertisement changed")
			}
		}
	}
}

func TestAdvertisementFailures(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want int
	}{
		{storage.ErrDenied, 403}, {storage.ErrDisabled, 403}, {storage.ErrNotFound, 403},
		{storage.ErrCapacity, 503}, {storage.ErrKeys, 503}, {worker.ErrSandbox, 503},
		{context.DeadlineExceeded, 503}, {errors.New("private diagnostic"), 503}, {nil, 404},
	} {
		calls := 0
		h := handler{forward: func(context.Context, exchange) (worker.Response, error) {
			calls++
			return worker.Response{Status: 404}, tc.err
		}}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", base+"/adv/other", nil))
		if calls != 1 || w.Code != tc.want || w.Body.Len() != 0 || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%v: unexpected response or retry", tc.err)
		}
	}
}

func TestNoForward(t *testing.T) {
	h := handler{proxies: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}, forward: func(context.Context, exchange) (worker.Response, error) {
		t.Fatal("unexpected worker admission")
		return worker.Response{}, nil
	}}
	for _, tc := range []struct {
		method, path, peer string
		want               int
	}{
		{"GET", "/adv", "192.0.2.2:1", 403},
		{"GET", "/adv?", "192.0.2.1:1", 404},
		{"POST", "/rec/key", "192.0.2.1:1", 503},
	} {
		r := httptest.NewRequest(tc.method, base+tc.path, nil)
		if tc.method == "POST" {
			r = httptest.NewRequest(tc.method, base+tc.path, strings.NewReader("{}"))
			r.Header.Set("Content-Type", worker.JWK)
		}
		r.RemoteAddr = tc.peer
		r.Header.Set("X-Forwarded-For", "198.51.100.1")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%s: %d", tc.path, w.Code)
		}
	}
}

func TestDisconnectCancelsAdvertisement(t *testing.T) {
	started, stopped := make(chan struct{}), make(chan struct{})
	h := handler{forward: func(ctx context.Context, _ exchange) (worker.Response, error) {
		close(started)
		<-ctx.Done()
		close(stopped)
		return worker.Response{}, ctx.Err()
	}}
	l, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := newServer(config.Recovery{}, h)
	go srv.Serve(l)
	defer srv.Close()
	c, err := net.DialTimeout("tcp", l.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := io.WriteString(c, "GET "+base+"/adv HTTP/1.1\r\nHost: test\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("not forwarded")
	}
	c.Close()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("client loss did not cancel exchange")
	}
}

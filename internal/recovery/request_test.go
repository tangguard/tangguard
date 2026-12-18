package recovery

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/tangguard/tangguard/internal/worker"
)

const (
	id   = "AAECAwQFBgcICQoLDA0ODw"
	base = "/d/" + id
)

func TestRawRoutes(t *testing.T) {
	for _, path := range []string{"/adv", "/adv/a_B-9", "/adv/" + strings.Repeat("x", 128), "/rec/k"} {
		method, body := "GET", ""
		if strings.HasPrefix(path, "/rec/") {
			method, body = "POST", "{ \"x\":1 }\n"
		}
		r := httptest.NewRequest(method, base+path, strings.NewReader(body))
		if body != "" {
			r.Header.Set("Content-Type", worker.JWK)
		}
		x, code := (handler{}).parse(r)
		if code != 0 || x.id != id || x.request.Path != path || x.request.Method != method ||
			string(x.request.Body) != body || x.request.ContentType != r.Header.Get("Content-Type") {
			t.Errorf("failed to preserve %s %s", method, path)
		}
	}
	for _, target := range []string{
		"/version", base + "/version", "/adv", "/v1/status", base + "/adv?", base + "/adv?x=y",
		base + "//adv", base + "/adv/", base + "/adv/../adv", base + "/%61dv", base + "/adv%2Fk",
		base + "/adv/x.y", base + "/adv/" + strings.Repeat("A", 129), base + "/rec/k",
		"/d/" + id + "=/adv", "/d/" + id[:21] + "x/adv", "http://example.test" + base + "/adv",
	} {
		r := httptest.NewRequest("GET", target, nil)
		if _, code := (handler{}).parse(r); code != 404 {
			t.Errorf("%q returned %d", target, code)
		}
	}
}

func TestSource(t *testing.T) {
	proxy := handler{proxies: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/64")}}
	for _, peer := range []string{"192.0.2.9:1234", "[2001:db8::2]:1234"} {
		for _, values := range [][]string{
			nil, {""}, {"198.51.100.4"}, {"2001:0db8:1::1"}, {"198.51.100.4", "198.51.100.4"},
			{"198.51.100.4, 192.0.2.1"}, {"::ffff:198.51.100.4"}, {"fe80::1%eth0"},
			{"[::1]:80"}, {"127.0.0.1:12"}, {"unknown"}, {"198.051.100.4"},
		} {
			r := httptest.NewRequest("GET", base+"/adv", nil)
			r.RemoteAddr = peer
			r.Header.Set("Forwarded", "for=192.0.2.5")
			r.Header.Set("X-Real-IP", "192.0.2.5")
			for _, v := range values {
				r.Header.Add("X-Forwarded-For", v)
			}
			x, code := (handler{}).parse(r)
			if code != 0 || x.source != netip.MustParseAddrPort(peer).Addr() {
				t.Fatal("direct trusted a header")
			}
			x, code = proxy.parse(r)
			if len(values) == 1 && (values[0] == "198.51.100.4" || values[0] == "2001:0db8:1::1") {
				if code != 0 || x.source != netip.MustParseAddr(values[0]) {
					t.Fatal("wrong proxy source")
				}
			} else if code != 403 {
				t.Errorf("accepted %q", values)
			}
		}
	}
	for _, peer := range []string{"203.0.113.1:9", "[2001:db8:1::1]:9", "[::ffff:192.0.2.9]:9", "[2001:db8::1%eth0]:9", "bad"} {
		r := httptest.NewRequest("GET", base+"/adv", nil)
		r.RemoteAddr = peer
		r.Header.Set("X-Forwarded-For", "192.0.2.9")
		if _, code := proxy.parse(r); code != 403 {
			t.Errorf("trusted %s", peer)
		}
	}
}

func TestEnvelope(t *testing.T) {
	for _, tc := range []struct {
		body  string
		types []string
		want  int
	}{
		{"{}", nil, 415}, {"{}", []string{"application/json"}, 415}, {"{}", []string{worker.JWK, worker.JWK}, 415},
		{"", []string{worker.JWK}, 400}, {"[]", []string{worker.JWK}, 400}, {"{}{}", []string{worker.JWK}, 400},
		{"{\"x\":\"\xff\"}", []string{worker.JWK}, 400},
		{"{}" + strings.Repeat(" ", 16382), []string{worker.JWK}, 503},
		{"{}" + strings.Repeat(" ", 16383), []string{worker.JWK}, 413},
	} {
		r := httptest.NewRequest("POST", base+"/rec/k", strings.NewReader(tc.body))
		for _, v := range tc.types {
			r.Header.Add("Content-Type", v)
		}
		w := httptest.NewRecorder()
		handler{}.ServeHTTP(w, r)
		if w.Code != tc.want || w.Body.Len() != 0 || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("length %d: got %d want %d", len(tc.body), w.Code, tc.want)
		}
	}
}

func FuzzRawRoute(f *testing.F) {
	for _, suffix := range []string{"/adv", "/adv/k", "/%61dv", "/adv?", "//adv"} {
		f.Add(suffix)
	}
	f.Fuzz(func(t *testing.T, suffix string) {
		r := httptest.NewRequest(http.MethodGet, base+"/adv", nil)
		r.RequestURI = base + suffix
		if x, code := (handler{}).parse(r); code == 0 {
			if x.request.Path != suffix || strings.ContainsAny(suffix, "%?#.") || strings.Contains(suffix, "//") {
				t.Fatal("accepted ambiguous request")
			}
		}
	})
}

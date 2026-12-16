package config

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func ptr[T any](v T) *T { return &v }

func example() File {
	f := Defaults()
	f.Version = 1
	f.Recovery.Listener = Listener{":9090", "http://tang.example.com:9090"}
	f.Policies = map[string]Policy{
		"automation": {Approval: Approval{Mode: "none"}},
		"protected":  {Approval: Approval{Mode: "required", Backend: ptr("home")}},
	}
	return f
}

func TestFile(t *testing.T) {
	f := example()
	f.Recovery = Recovery{Listener{"127.0.0.1:9090", "https://[2001:db8::1]"}, []string{"127.0.0.1/32"}}
	f.Backend = &Listener{"[::1]:9443", "wss://approval.example.com:9443"}
	if err := f.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*File){
		"wrong version":           func(f *File) { f.Version++ },
		"empty policies":          func(f *File) { clear(f.Policies) },
		"unknown log level":       func(f *File) { f.Logging.Level = "verbose" },
		"socket traversal":        func(f *File) { f.Admin.Socket = "/run/tangguard/../other.sock" },
		"no proxies":              func(f *File) { f.Recovery.PublicURL = "https://example.com" },
		"empty proxies":           func(f *File) { f.Recovery.TrustedProxies = []string{} },
		"all proxies":             func(f *File) { f.Recovery.TrustedProxies = []string{"8000::/1", "::/1"} },
		"nonliteral bind":         func(f *File) { f.Recovery.Listen = "localhost:9090" },
		"wildcard collision":      func(f *File) { f.Backend = &Listener{"[::1]:9090", "wss://example.org"} },
		"bad port":                func(f *File) { f.Recovery.Listen = ":65536" },
		"leading zero":            func(f *File) { f.Recovery.Listen = ":080" },
		"backend plaintext":       func(f *File) { f.Backend = &Listener{":9443", "ws://example.org"} },
		"invalid alias":           func(f *File) { f.Policies["PRIVATE"] = f.Policies["automation"] },
		"empty mode":              func(f *File) { f.Policies["empty"] = Policy{} },
		"unattended with backend": func(f *File) { f.Policies["bad"] = Policy{Approval: Approval{Mode: "none", Backend: ptr("home")}} },
		"disabled rotation still validated": func(f *File) {
			f.Policies["bad"] = Policy{Approval: Approval{Mode: "none"}, Rotation: Rotation{Enabled: ptr(false), Interval: ptr("30d")}}
		},
		"rotation unit": func(f *File) {
			f.Policies["bad"] = Policy{Approval: Approval{Mode: "none"}, Rotation: Rotation{Warning: ptr("24h")}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := example()
			mutate(&f)
			var problem *ValidationError
			if err := f.Validate(); !errors.As(err, &problem) || strings.Contains(err.Error(), "PRIVATE") {
				t.Fatalf("unexpected result: %v", err)
			}
		})
	}
}

func TestOrigins(t *testing.T) {
	for _, host := range []string{"example.org", "a:1", "192.0.2.1:65535", "[2001:db8::1]:443"} {
		if !validOrigin("https://"+host, "https") {
			t.Error(host)
		}
	}
	for _, host := range []string{"", "host/", "name@host", "host?", "host#", "host%20", "host:", "host:0", "host:0443", "host:65536", "host:443/x", "a..b", "127.1", "[192.0.2.1]", "::1", "[fe80::1%eth0]", "[::ffff:192.0.2.1]", "a\nb"} {
		if validOrigin("https://"+host, "https") {
			t.Errorf("accepted %q", host)
		}
	}
}

func TestSources(t *testing.T) {
	for _, tc := range []struct {
		entries []string
		want    Families
	}{
		{[]string{"0.0.0.0/0", "::/0"}, IPv4 | IPv6},
		{[]string{"128.0.0.0/1", "0.0.0.0/2", "64.0.0.0/2", "2001:db8::/32"}, IPv4},
		{[]string{"::/1", "8000::/2", "c000::/2"}, IPv6},
		{[]string{"0.0.0.0/2", "128.0.0.0/1", "::/128", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"}, 0},
	} {
		_, all, err := sources("sources", tc.entries)
		if err != nil || all != tc.want {
			t.Errorf("%v: %v %v", tc.entries, all, err)
		}
	}
	for _, bad := range [][]string{nil, {"192.0.2.1/24"}, {"fe80::1%eth0/128"}, {"::ffff:192.0.2.1/128"}, {"::/0", "2001:db8::/32"}, {"0.0.0.0/0", "0.0.0.0/0"}, {"192.0.2.1/32", "192.0.2.0/24"}} {
		if _, _, err := sources("sources", bad); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}

func TestProtectedTiming(t *testing.T) {
	a := example().Policies["protected"].Approval
	got, err := a.resolve("approval")
	if err != nil || got != (Timing{Inactivity: 120 * time.Second, Grant: 120 * time.Second, Denial: 12 * time.Hour, MaxRecoveries: 1}) {
		t.Fatal(got, err)
	}
	for _, bad := range []string{"", "0s", "01s", "-1h", "+1m", "1.5s", "10", "1m1s", "1x", "106752d", "9223372037s", "18446744073709551616s"} {
		if _, err := duration("test", &bad, day, false); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, bad := range []Approval{
		{Mode: "required"},
		{Mode: "required", Backend: a.Backend, Grant: ptr("121s")},
		{Mode: "required", Backend: a.Backend, MaxRecoveries: ptr(0)},
		{Mode: "required", Backend: a.Backend, MaxRecoveries: ptr(11)},
		{Mode: "required", Backend: a.Backend, Absolute: ptr("119s")},
	} {
		if _, err := bad.resolve("approval"); err == nil {
			t.Error("accepted invalid approval")
		}
	}
	a.Inactivity, a.Grant, a.Absolute, a.MaxRecoveries = ptr("30s"), ptr("30s"), ptr("1m"), ptr(10)
	got, err = a.resolve("approval")
	if err != nil || got.Grant != 30*time.Second || got.Inactivity != 30*time.Second || got.MaxRecoveries != 10 {
		t.Fatal(got, err)
	}
}

func FuzzDuration(f *testing.F) {
	for _, s := range []string{"1m", "106751d", "9223372036s", "9223372037s", "0", "00h", "1h2m"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		d, err := duration("field", &s, 0, false)
		if err == nil && (d <= 0 || d%time.Second != 0) {
			t.Fatal(d)
		}
	})
}

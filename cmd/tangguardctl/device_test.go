//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tangguard/tangguard/internal/admin"
	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/storage"
	"github.com/tangguard/tangguard/internal/worker"
)

func parseDevice(args []string) (r storage.Request, o options, ok bool) {
	cmd := newDeviceCommand(func(req storage.Request, opts options, _, _ io.Writer) int {
		r, o, ok = req, opts, true
		return 0
	}, nil)
	strictFlags(cmd)
	execute(cmd, args, io.Discard, io.Discard)
	return
}

func TestDeviceVolumes(t *testing.T) {
	for _, args := range []string{"create nas --disabled", "create nas --policy manual --allow-source 192.0.2.1/32",
		"create nas --disabled --volumes 256", "set nas --volumes 0 --name other", "set nas --volumes -1",
		"set nas --volumes 01", "set nas --volumes 1 --volumes 2", "inspect nas --volumes 1"} {
		if _, _, ok := parseDevice(strings.Fields(args)); ok {
			t.Error("accepted", args)
		}
	}
	for _, args := range []string{"create nas --disabled --volumes 255", "set nas --name server --volumes 255"} {
		if r, _, ok := parseDevice(strings.Fields(args)); !ok || r.Volumes != 255 {
			t.Error("rejected", args)
		}
	}
}

func TestWideList(t *testing.T) {
	res := admin.Response{Devices: []storage.Device{
		{Name: "short", ID: "first", Policy: "manual", MissingPolicy: true, Sources: []string{"192.0.2.1/32", "2001:db8::1/128"}},
		{Name: "longer-device-name", ID: "second"},
	}}
	var out bytes.Buffer
	if err := writeDevices(&out, "list", res, options{wide: true}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(out.String(), "\n")
	if !strings.Contains(lines[1], "missing_policy") || !strings.Contains(lines[2], "unassigned") ||
		!strings.Contains(lines[1], "192.0.2.1/32, 2001:db8::1/128") ||
		strings.Index(lines[0], "DEVICE ID") != strings.Index(lines[1], "first") ||
		strings.Index(lines[0], "DEVICE ID") != strings.Index(lines[2], "second") {
		t.Fatal(out.String())
	}
}

func TestRejectedSourceHints(t *testing.T) {
	for _, tc := range []struct {
		sources string
		want    string
	}{
		{"192.168.0.2", "192.168.0.2/32"},
		{"192.168.0.2/24", "192.168.0.2/32 for just this host, or 192.168.0.0/24"},
		{"2001:db8::1", "2001:db8::1/128"},
		{"2001:db8::1/64", "2001:db8::/64"},
		{"::ffff:192.0.2.1/128", "native IPv4"},
		{"::/0", "all IPv6"},
		{"0.0.0.0/1 128.0.0.0/1", "all IPv4"},
		{"192.0.2.0/24 192.0.2.1/32", "overlap"},
		{"bad\x1b[31m", "Use an IPv4 or IPv6 CIDR"},
		{"192.168.0.0/24", ""},
	} {
		hint := sourceHint(storage.Request{Action: "create", Volumes: 1, Sources: strings.Fields(tc.sources)})
		if !strings.Contains(hint, tc.want) || strings.Contains(hint, "\x1b") || (tc.want == "" && hint != "") {
			t.Errorf("%s: %q", tc.sources, hint)
		}
	}
}

func TestRequestCommands(t *testing.T) {
	for _, args := range []string{
		"requests list", "requests list --json", "requests list nas --socket /run/test.sock",
		"requests approve nas 2aBCDEFGHJ", "requests deny nas KLMNPQR789 --reason rejected",
	} {
		if _, _, ok := parseDevice(strings.Fields(args)); !ok {
			t.Error("rejected", args)
		}
	}
	for _, args := range []string{
		"requests", "requests list --reason ignored", "requests approve nas", "requests approve nas ABC",
		"requests deny nas 2aBCDEFGHJ --all", "requests deny nas --source 192.0.2.1",
		"requests approve nas 2aBCDEFGHJ --policy unattended", "requests.list nas",
	} {
		if _, _, ok := parseDevice(strings.Fields(args)); ok {
			t.Error("accepted", args)
		}
	}
}

func TestAuditReasonOptions(t *testing.T) {
	for _, args := range [][]string{
		{"denials", "clear", "nas", "--source", "192.0.2.1"},
		{"denials", "clear", "nas", "--all"},
		{"create", "nas", "--volumes", "1", "--disabled"}, {"create", "nas", "--volumes", "1", "--policy", "unattended", "--allow-source", "192.0.2.1/32"},
		{"set", "nas", "--enabled", "true"}, {"set", "nas", "--enabled", "false"}, {"set", "nas", "--name", "new"}, {"set", "nas", "--policy", "unattended"},
		{"source", "add", "nas", "192.0.2.1/32"}, {"source", "remove", "nas", "192.0.2.1/32"}, {"set", "nas", "--allow-source", "192.0.2.1/32"},
	} {
		r, _, ok := parseDevice(append(args, "--reason", "Local comment"))
		if !ok || r.Reason == nil || *r.Reason != "Local comment" {
			t.Fatal(args)
		}
	}
	for _, args := range [][]string{{"list"}, {"inspect", "nas"}, {"keys", "list", "nas"}, {"binding", "nas"}} {
		if _, _, ok := parseDevice(append(args, "--reason", "ignored")); ok {
			t.Fatal(args)
		}
	}
}

func TestAuthorizationOutput(t *testing.T) {
	d := storage.Device{Name: "nas", Enabled: true, Healthy: true, Authorization: &storage.AuthorizationStatus{
		State: "denied", DeniedSources: 1, AuthorizationDetails: &storage.AuthorizationDetails{CandidateLimit: 8, DenialLimit: 64,
			Denials: []storage.Denial{{Scope: "source", Actor: "operator", Source: "192.0.2.1", Backend: "home"}}},
	}}
	res := admin.Response{Devices: []storage.Device{d}}
	var out bytes.Buffer
	if err := writeDevices(&out, "inspect", res, options{}); err != nil || !strings.Contains(out.String(), "Denials (no expiry)") || !strings.Contains(out.String(), `"operator"`+"\tfalse") {
		t.Fatal(out.String(), err)
	}
	out.Reset()
	if err := writeDevices(&out, "list", res, options{}); err != nil || !strings.Contains(strings.Join(strings.Fields(out.String()), " "), "denied 0 1") || strings.Contains(out.String(), "operator") {
		t.Fatal(out.String(), err)
	}
	out.Reset()
	res.Devices[0].Authorization = nil
	res.Devices[0].AuthorizationChange = &storage.AuthorizationChange{Previous: "denied", Cleared: true}
	res.Changed = true
	if err := writeDevices(&out, "denials.clear", res, options{json: true}); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Changed bool                        `json:"changed"`
		Change  storage.AuthorizationChange `json:"authorization_change"`
		Binding *binding                    `json:"binding"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || !got.Changed || !got.Change.Cleared || got.Binding != nil {
		t.Fatal(out.String(), err)
	}
}

func TestReviewTextAndJSON(t *testing.T) {
	a := &storage.AuthorizationStatus{State: "pending", PendingCount: 2, Backend: "home", AuthorizationDetails: &storage.AuthorizationDetails{
		CandidateLimit: 8, DenialLimit: 64, BackendReadiness: "ready", Denials: []storage.Denial{},
		Notification: &storage.DeliveryStatus{Attempts: 1, Maximum: 3, Acknowledged: true},
		Candidates:   []storage.TargetStatus{{Source: "192.0.2.1", KeyStatus: "current", Exchange: "key-a"}, {Source: "192.0.2.1", KeyStatus: "unknown", Exchange: "key-b"}}}}
	res := admin.Response{Devices: []storage.Device{{Name: "nas", Authorization: a}}}
	var out bytes.Buffer
	if err := writeDevices(&out, "inspect", res, options{}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Pending candidates: 2 / 8", "Delivery attempts: 1 / 3", "Notification: acknowledged", "(current): key-a", "(unknown): key-b"} {
		if !strings.Contains(out.String(), want) {
			t.Fatal(out.String())
		}
	}
	out.Reset()
	if err := writeDevices(&out, "inspect", res, options{json: true}); err != nil || !strings.Contains(out.String(), `"denials":[]`) || !strings.Contains(out.String(), `"grant":null`) {
		t.Fatal(out.String(), err)
	}
	a.State, a.Suspended, a.PendingCount = "approved", true, 0
	a.Notification, a.Candidates = nil, []storage.TargetStatus{}
	a.Grant = &storage.GrantStatus{Actor: "alice", Issued: 3, Spent: 1, Remaining: 2}
	a.Spent = 1
	out.Reset()
	if err := writeDevices(&out, "inspect", res, options{}); err != nil || !strings.Contains(out.String(), "approved (suspended)") || !strings.Contains(out.String(), "Permits remaining: 2") || !strings.Contains(out.String(), "does not confirm disk unlock") {
		t.Fatal(out.String(), err)
	}
}

func TestDenialSelectors(t *testing.T) {
	for _, args := range [][]string{
		{"clear-denial", "nas"}, {"denials", "add", "nas", "--source", "192.0.2.1"},
		{"denials", "list", "nas", "--reason", "no"}, {"denials", "list", "nas", "--all"},
		{"denials", "clear", "nas"}, {"denials", "clear", "nas", "--all", "--source", "192.0.2.1"},
		{"denials", "clear", "nas", "--all", "--all"}, {"denials", "clear", "nas", "--source", "192.0.2.1", "--source", "192.0.2.2"},
		{"denials", "clear", "nas", "--source", "192.0.2.1/32"}, {"denials", "clear", "nas", "--source", "fe80::1%eth0"},
		{"denials", "clear", "nas", "--source", "::ffff:192.0.2.1"}, {"disable", "nas", "--all"},
	} {
		if _, _, ok := parseDevice(args); ok {
			t.Fatal("accepted", args)
		}
	}
	r, o, ok := parseDevice([]string{"denials", "list", "nas", "--json"})
	if !ok || !o.json || r.Action != "denials.list" {
		t.Fatal(r)
	}
	var out bytes.Buffer
	if err := writeDenials(&out, storage.Device{Name: "nas"}, true); err != nil || !strings.Contains(out.String(), `"denials":[]`) {
		t.Fatal(out.String(), err)
	}
}

func TestBindingFormats(t *testing.T) {
	d := storage.Device{Enabled: true, Healthy: true, URL: "http://example.test/d/foo", Signing: "thumb"}
	b, text := makeBinding(d, options{})
	if b.Command != nil || b.Argv != nil || b.Device != nil || !strings.Contains(text, "/dev/DEVICE") {
		t.Fatal(text)
	}
	for _, args := range [][]string{
		{"binding", "foo", "--luks-device", "/dev/../bad"},
		{"binding", "foo", "--luks-device", "/dev/bad;cmd"},
		{"binding", "foo", "--luks-slot", "32"},
		{"set", "foo", "--name", "new", "--luks-slot", "1"},
		{"set", "foo"}, {"set", "foo", "--enabled", "yes"}, {"set", "foo", "--reason", "only"},
		{"create", "foo", "--volumes", "1", "--disabled", "--policy", "test"},
	} {
		if _, _, ok := parseDevice(args); ok {
			t.Fatal(args)
		}
	}
	r, o, ok := parseDevice([]string{"binding", "foo", "--luks-device", "/dev/test", "--luks-slot", "0"})
	if !ok {
		t.Fatal("valid client options rejected")
	}
	wire, _ := json.Marshal(r)
	if bytes.Contains(wire, []byte("/dev/")) || bytes.Contains(wire, []byte("slot")) {
		t.Fatal("client arguments leaked")
	}
	b, text = makeBinding(d, o)
	if !slices.Equal(b.Argv, []string{"clevis", "luks", "bind", "-d", "/dev/test", "-s", "0", "tang", `{"url":"http://example.test/d/foo","thp":"thumb"}`}) ||
		text != `clevis luks bind -d /dev/test -s 0 tang '{"url":"http://example.test/d/foo","thp":"thumb"}'` {
		t.Fatal(text)
	}
}

// Run explicitly inside the isolated RFC-001 fixture. Exercise only
// encrypt/decrypt with synthetic bytes, never the displayed luks command.
func TestClevisFixture(t *testing.T) {
	if os.Getenv("TG_CLEVIS_FIXTURE") != "1" {
		t.Skip("requires disposable RFC-001 container")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	root := t.TempDir()
	info, _, err := storage.Init(root, "")
	if err != nil {
		t.Fatal(err)
	}
	f, err := config.ReadFile(filepath.Join(root, "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := storage.Open(filepath.Join(root, "data"), info.InstanceID)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	server := httptest.NewUnstartedServer(nil)
	f.Recovery.PublicURL = "http://" + server.Listener.Addr().String()
	ds, _, err := s.Devices(ctx, f, storage.Request{Action: "create", Volumes: 1, Name: "fixture", Policy: "unattended", Sources: []string{"127.0.0.1/32"}})
	if err != nil {
		t.Fatal(err)
	}
	d := ds[0]
	dir := filepath.Join(root, "data", "devices", d.ID, "generations", d.Generation)
	defer os.Chmod(dir, 0700)
	other, _, err := s.Devices(ctx, f, storage.Request{Action: "create", Volumes: 1, Name: "other", Policy: "unattended", Sources: []string{"127.0.0.1/32"}})
	if err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(filepath.Join(root, "data", "devices", other[0].ID, "generations", "1"), 0700)
	source := netip.MustParseAddr("127.0.0.1")
	resp, err := s.Exchange(ctx, f, other[0].ID, source, worker.Request{Method: "GET", Path: "/adv/" + d.Signing})
	if err != nil || resp.Status != 404 {
		t.Fatal("cross-device advertisement", resp.Status, err)
	}
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, ok := strings.CutPrefix(r.RequestURI, "/d/"+d.ID)
		if !ok || !(path == "/adv/"+d.Signing || strings.HasPrefix(path, "/rec/")) {
			w.WriteHeader(404)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		resp, err := s.Exchange(r.Context(), f, d.ID, source, worker.Request{Method: r.Method, Path: path, ContentType: r.Header.Get("Content-Type"), Body: body})
		if err != nil {
			t.Error(err)
			w.WriteHeader(502)
			return
		}
		w.Header().Set("Content-Type", resp.ContentType)
		w.WriteHeader(resp.Status)
		_, _ = w.Write(resp.Body)
	})
	server.Start()
	defer server.Close()
	b, _ := makeBinding(d, options{disk: "/dev/fixture"})
	plain := []byte("disposable TG-003D fixture")
	enc := exec.CommandContext(ctx, "clevis", "encrypt", b.Pin, b.Argv[len(b.Argv)-1])
	enc.Stdin = bytes.NewReader(plain)
	ciphertext, err := enc.Output()
	if err != nil {
		t.Fatal(err)
	}
	dec := exec.CommandContext(ctx, "clevis", "decrypt")
	dec.Stdin = bytes.NewReader(ciphertext)
	got, err := dec.Output()
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatal("round-trip failed", err)
	}
}

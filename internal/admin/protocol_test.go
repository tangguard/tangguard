package admin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/pki"
	"github.com/tangguard/tangguard/internal/recovery"
	"github.com/tangguard/tangguard/internal/storage"
)

type readyWriter chan struct{}

func TestFleetResponseBudget(t *testing.T) {
	// Conservative envelope: combine long IPv6 prefixes, HTML-escaped
	// disable reasons and active review counts even though disabled devices
	// cannot have active reviews.
	reason := strings.Repeat("&", 256)
	stamp := "2030-01-01T00:00:00.123456789Z"
	d := storage.Device{Name: strings.Repeat("x", 63), ID: strings.Repeat("a", 22), Policy: strings.Repeat("p", 63),
		URL: strings.Repeat("u", 300), Generation: "1", Created: stamp, Signing: strings.Repeat("s", 43), Exchange: strings.Repeat("e", 43),
		DisabledAt: &stamp, Reason: &reason, Maintenance: config.Rotation{}.Status(stamp, time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)),
		Authorization: &storage.AuthorizationStatus{State: "pending", PendingCount: 8, DeniedSources: 64}}
	for range 32 {
		d.Sources = append(d.Sources, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128")
	}
	res := Response{Version: protocolVersion, Storage: storage.Info{InstanceID: strings.Repeat("i", 36), CreatedAt: stamp, Schema: storage.Schema}, SQLite: "3.46.1"}
	for range 1024 {
		res.Devices = append(res.Devices, d)
	}
	raw, err := json.Marshal(res)
	if err != nil || len(raw)+1 > deviceResponseLimit {
		t.Fatal(len(raw)+1, err)
	}
	t.Logf("fleet response: %d bytes including newline", len(raw)+1)
}

func (w readyWriter) Write(b []byte) (int, error) {
	if strings.Contains(string(b), "local administration and recovery ready") {
		w <- struct{}{}
	}
	return len(b), nil
}

func socketPath(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "admin.sock")
}

func TestDaemonLifecycle(t *testing.T) {
	t.Run("standalone", func(t *testing.T) { daemonLifecycle(t, false) })
	t.Run("backend awaiting initialization", func(t *testing.T) { daemonLifecycle(t, true) })
}

func daemonLifecycle(t *testing.T, backend bool) {
	root := t.TempDir()
	info, _, err := storage.Init(root, "")
	if err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(root, "data")
	cfg := filepath.Join(root, "config.yaml")
	store, err := storage.Open(data, info.InstanceID)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	sock := socketPath(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ready := make(readyWriter, 1)
	done := make(chan error, 1)
	active, err := config.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if backend {
		active.Backend = &config.Listener{Listen: "127.0.0.1:9443", PublicURL: "wss://server.example"}
	}
	public, err := recovery.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		done <- serve(ctx, public, sock, active, cfg, store, slog.New(slog.NewJSONHandler(ready, nil)), func(context.Context, string) error { return nil })
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Fatal("administration did not start")
	}
	if _, err := storage.Inspect(data, ""); err != storage.ErrLocked {
		t.Fatal(err)
	}
	if _, err := listen(sock); err == nil {
		t.Fatal("replaced a live listener")
	}
	results := make(chan error, 8)
	for _, endpoint := range []string{Status, Inspect, Check, ConfigCheck, Status, Inspect, Check, ConfigCheck} {
		go func() {
			reply, err := Query(sock, endpoint)
			if err == nil && (reply.Storage != info || !reply.RecoveryReady) {
				err = errors.New("incorrect state")
			}
			results <- err
		}()
	}
	for range cap(results) {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		dirs, _ := filepath.Glob(filepath.Join(data, "devices", "*", "generations", "1"))
		for _, p := range dirs {
			os.Chmod(p, 0700)
		}
	})
	for range cap(results) {
		go func() {
			_, err := DeviceQuery(sock, storage.Request{Action: "create", Volumes: 1, Name: "test", Disabled: true, IfAbsent: true})
			results <- err
		}()
	}
	for range cap(results) {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if store.Info().Revision != 1 {
		t.Fatal("concurrent creation was not idempotent")
	}
	reply, err := DeviceQuery(sock, storage.Request{Action: "inspect", Name: "test"})
	if err != nil {
		t.Fatal(err)
	}
	view := reply.Devices[0].Authorization
	if view == nil || view.State != "idle" || view.AuthorizationDetails == nil || view.Candidates == nil || view.Denials == nil || view.Grant != nil || view.Notification != nil {
		t.Fatal("idle inspection lost explicit empty collections on the socket")
	}
	if _, err := DeviceQuery(sock, storage.Request{Action: "rename", Name: "test", NewName: "changed", Pin: "wrong"}); err != storage.ErrPin {
		t.Fatal(err)
	}
	filter := storage.HistoryRequest{Name: "test", Limit: 20}
	empty, err := HistoryQuery(sock, filter)
	if err != nil || len(empty.History.Events) != 0 {
		t.Fatal(empty, err)
	}
	id := reply.Devices[0].ID
	if err := store.RecordHistory(storage.HistoryEvent{DeviceID: id, DeviceName: "former", Kind: "requests.denied",
		OccurredAt: time.Now().UTC(), Source: "192.0.2.1", Origin: "local"}); err != nil {
		t.Fatal(err)
	}
	page, err := HistoryQuery(sock, filter)
	if err != nil || len(page.History.Events) != 1 || page.History.StreamID != empty.History.StreamID {
		t.Fatal(page, err)
	}
	event := page.History.Events[0]
	if event.CurrentName == nil || *event.CurrentName != "test" || event.DeviceName != "former" || event.Status != "disabled" {
		t.Fatal(event)
	}
	filter.Name = "former"
	if _, err := HistoryQuery(sock, filter); err != storage.ErrNotFound {
		t.Fatal(err)
	}
	status, err := Query(sock, Status)
	if err != nil || status.HistoryStatus == nil || status.HistoryStatus.HistoryUsage == nil ||
		status.HistoryStatus.RetainedEvents != 1 || status.Storage.Revision != 1 {
		t.Fatal(status, err)
	}
	if _, err := DeviceQuery(sock, storage.Request{Action: "policy.set", Name: "test", Policy: "manual"}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	candidate := strings.Replace(string(raw), "  manual:", "  replacement:", 1)
	if err := os.WriteFile(cfg, []byte(candidate), 0600); err != nil {
		t.Fatal(err)
	}
	check, err := Query(sock, ConfigCheck)
	if err != storage.ErrConfig || len(check.MissingPolicies) != 1 ||
		check.MissingPolicies[0] != (storage.MissingPolicy{Device: "test", Policy: "manual"}) {
		t.Fatal(check, err)
	}
	current, err := DeviceQuery(sock, storage.Request{Action: "inspect", Name: "test"})
	if err != nil || current.Devices[0].MissingPolicy || current.Devices[0].Policy != "manual" {
		t.Fatal("candidate changed active configuration", current, err)
	}
	if err := os.WriteFile(cfg, []byte("private-canary: rejected"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Query(sock, ConfigCheck); err != storage.ErrConfig {
		t.Fatal(err)
	}
	if _, err := Query(sock, Status); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(data, "state.db"), filepath.Join(data, "moved")); err != nil {
		t.Fatal(err)
	}
	if _, err := Query(sock, Check); err != ErrHealth {
		t.Fatal(err)
	}
	partial, err := net.DialTimeout("tcp", public.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer partial.Close()
	if _, err := partial.Write([]byte("GET /")); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(7 * time.Second):
		t.Fatal("shutdown stalled")
	}
	if _, err := os.Lstat(sock); !os.IsNotExist(err) {
		t.Fatal("socket left behind")
	}
	partial.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := partial.Read(make([]byte, 1)); err == nil || os.IsTimeout(err) {
		t.Fatal("public connection left behind")
	}
}

func TestSocketOwnership(t *testing.T) {
	path := socketPath(t)
	if err := os.WriteFile(path, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := listen(path); err == nil {
		t.Fatal("replaced regular file")
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "keep" {
		t.Fatal("file modified")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing", path); err != nil {
		t.Fatal(err)
	}
	if _, err := listen(path); err == nil {
		t.Fatal("replaced symlink")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := listen(path); err == nil {
		t.Fatal("public runtime directory")
	}
	if err := os.Chmod(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	l, err := listen(path)
	if err != nil {
		t.Fatal(err)
	}
	l.SetUnlinkOnClose(false)
	l.Close()
	l, err = listen(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
}

func TestBackendSocket(t *testing.T) {
	root := t.TempDir()
	info, _, err := storage.Init(root, "")
	if err != nil {
		t.Fatal(err)
	}
	s, err := storage.Open(filepath.Join(root, "data"), info.InstanceID)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	f, err := config.ReadFile(filepath.Join(root, "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	f.Backend = &config.Listener{Listen: ":9443", PublicURL: "wss://server.example"}
	sock := socketPath(t)
	l, err := listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	server := http.Server{Handler: handler{store: s, active: f}}
	go server.Serve(l)
	defer server.Close()
	r := storage.BackendRequest{Action: "init", Pin: "550e8400-e29b-41d4-a716-446655440000"}
	if _, err := BackendQuery(sock, r); err != storage.ErrPin || s.Info() != info {
		t.Fatal("pin", err)
	}
	r.Pin = info.InstanceID
	for _, changed := range []bool{true, false} {
		got, err := BackendQuery(sock, r)
		if err != nil || got.Changed != changed || got.Storage.Revision != 2 || got.Backend.Origin != f.Backend.PublicURL {
			t.Fatal("init", err)
		}
	}
	if _, err := BackendQuery(sock, storage.BackendRequest{Action: "show", Alias: "home"}); err != storage.ErrBackendNotFound {
		t.Fatal(err)
	}
	if got, err := BackendQuery(sock, storage.BackendRequest{Action: "list"}); err != nil || len(got.Backend.Registrations) != 0 {
		t.Fatal(err)
	}
	if got, err := BackendQuery(sock, storage.BackendRequest{Action: "access", Alias: "home"}); err != nil || got.Backend.Access.Effective != 0 {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../testdata/protocol/v1/public.json")
	var vectors map[string]string
	if err != nil || json.Unmarshal(raw, &vectors) != nil {
		t.Fatal(err)
	}
	body := "tgcsr1_" + vectors["csr"]
	pair := storage.PairRequest{Operation: "pair", Alias: "home", Request: body + "." + pki.Digest([]byte(body))}
	preview, err := PairQuery(sock, pair)
	if err != nil || preview.Storage.Revision != 2 || preview.Preview.Access.Configured != 0 {
		t.Fatal("preview", err)
	}
	pair.Confirm = preview.Preview.Digest
	issued, err := PairQuery(sock, pair)
	if err != nil || !strings.HasPrefix(issued.Pairing, "tgpair1_") || issued.Storage.Revision != 3 {
		t.Fatal("pair", err)
	}
	if _, err := PairQuery(sock, pair); err != storage.ErrStale {
		t.Fatal("replayed enrollment", err)
	}
	if err := os.Remove(filepath.Join(root, "data", "pki", "1", "ca.pk8")); err != nil {
		t.Fatal(err)
	}
	if _, err := BackendQuery(sock, r); err != storage.ErrKeys || s.Info().Revision != 3 {
		t.Fatal("damaged PKI", err)
	}
	if got, err := BackendQuery(sock, storage.BackendRequest{Action: "list"}); err != nil || got.Backend.PKI != "invalid" {
		t.Fatal(err)
	}
	for _, op := range []string{"suspend", "revoke", "resume", "remove"} {
		req := storage.BackendRequest{Action: op, Alias: "home"}
		if req.Destructive() {
			preview, err := BackendQuery(sock, req)
			if err != nil || preview.Changed {
				t.Fatal(op, err)
			}
			l := preview.Backend.Lifecycle
			req.Pin = preview.Storage.InstanceID
			req.Confirm = &storage.BackendConfirmation{ID: l.ID, Digest: l.Digest}
		}
		res, err := BackendQuery(sock, req)
		if err != nil || !res.Changed {
			t.Fatal("damaged PKI blocked", op, err)
		}
	}
}

func TestExactRequests(t *testing.T) {
	for _, raw := range []string{`{"action":"init","alias":"home"}`, `{"action":"init","action":"init"}`, `{"action":"show"}`, `{"action":"pair"}`, `{"action":"access","alias":"Home"}`} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("POST", backends, strings.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		handler{}.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest || w.Body.Len() != 0 {
			t.Fatal(raw, w.Code)
		}
	}
	for _, raw := range []string{`{"limit":0}`, `{"limit":1001}`, `{"limit":1,"limit":2}`,
		`{"name":"test","device_id":"AAAAAAAAAAAAAAAAAAAAAA","limit":1}`, `{"action":"disable","limit":1}`} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("POST", history, strings.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		handler{}.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest || w.Body.Len() != 0 {
			t.Fatal(raw, w.Code)
		}
	}
	for _, tc := range []struct{ method, path, body string }{
		{"GET", "/v2/status", ""}, {"GET", "/v1/status?a=b", ""}, {"GET", "/v1/%73tatus", ""},
		{"POST", Status, ""}, {"GET", Check, "secret-canary"},
	} {
		w := httptest.NewRecorder()
		handler{}.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body)))
		if w.Code < 400 || w.Body.Len() != 0 {
			t.Fatal(tc, w.Code)
		}
	}
}

func TestRejectInvalidReply(t *testing.T) {
	path := socketPath(t)
	l, err := listen(path)
	if err != nil {
		t.Fatal(err)
	}
	server := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"protocol_version":2,"protocol_version":1,"private":"canary"}`)
	})}
	defer server.Close()
	go server.Serve(l)
	if _, err := Query(path, Status); err != ErrProtocol {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	if _, err := Query(path, Status); err != ErrUnavailable {
		t.Fatal(err)
	}
}

func TestOtherTransportDenied(t *testing.T) {
	if _, err := Query("http://localhost", Status); err != ErrUnavailable {
		t.Fatal(err)
	}
}

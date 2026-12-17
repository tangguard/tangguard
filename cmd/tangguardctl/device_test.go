//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/storage"
	"github.com/tangguard/tangguard/internal/worker"
)

func TestAuditReasonOptions(t *testing.T) {
	for _, args := range [][]string{
		{"create", "nas", "--disabled"}, {"create", "nas", "--policy", "unattended", "--allow-source", "192.0.2.1/32"},
		{"enable", "nas"}, {"disable", "nas"}, {"rename", "nas", "new"}, {"policy", "set", "nas", "--policy", "unattended"},
		{"source", "add", "nas", "192.0.2.1/32"}, {"source", "remove", "nas", "192.0.2.1/32"}, {"source", "set", "nas", "--allow-source", "192.0.2.1/32"},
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
		{"rename", "foo", "new", "--luks-slot", "1"},
		{"create", "foo", "--disabled", "--policy", "test"},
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
	ds, _, err := s.Devices(ctx, f, storage.Request{Action: "create", Name: "fixture", Policy: "unattended", Sources: []string{"127.0.0.1/32"}})
	if err != nil {
		t.Fatal(err)
	}
	d := ds[0]
	dir := filepath.Join(root, "data", "devices", d.ID, "generations", d.Generation)
	defer os.Chmod(dir, 0700)
	other, _, err := s.Devices(ctx, f, storage.Request{Action: "create", Name: "other", Policy: "unattended", Sources: []string{"127.0.0.1/32"}})
	if err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(filepath.Join(root, "data", "devices", other[0].ID, "generations", "1"), 0700)
	fd, err := s.OpenGeneration(other[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := worker.Run(ctx, fd, worker.Request{Method: "GET", Path: "/adv/" + d.Signing})
	fd.Close()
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
		generation, err := s.OpenGeneration(d.ID)
		if err != nil {
			t.Error(err)
			w.WriteHeader(503)
			return
		}
		defer generation.Close()
		resp, err := worker.Run(ctx, generation, worker.Request{Method: r.Method, Path: path, ContentType: r.Header.Get("Content-Type"), Body: body})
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

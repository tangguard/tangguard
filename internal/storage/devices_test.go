package storage

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tangguard/tangguard/internal/config"
)

func setupDevices(t *testing.T) (*Store, config.File) {
	dir, info := installation(t)
	f, err := config.ReadFile(filepath.Join(filepath.Dir(dir), "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, info.InstanceID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.Close()
		dirs, _ := filepath.Glob(filepath.Join(dir, "devices", "*", "generations", "*"))
		for _, p := range dirs {
			os.Chmod(p, 0700)
		}
	})
	return s, f
}

func TestRealUpgrade(t *testing.T) {
	s, f := setupDevices(t)
	if _, err := s.conn.ExecContext(t.Context(), dropAuthorization+"DROP TABLE purge_intents; DROP TABLE devices; ALTER TABLE administrative_events DROP COLUMN comment; PRAGMA user_version=1"); err != nil {
		t.Fatal(err)
	}
	dir, info := s.dir, s.Info()
	s.Close()
	info.Schema = 1
	for _, fail := range []bool{true, false} {
		if got, err := Inspect(dir, info.InstanceID); err != nil || got != info {
			t.Fatal(got, err)
		}
		store, err := Open(dir, info.InstanceID)
		if err != nil {
			t.Fatal(err)
		}
		if fail {
			if store.Prepare(config.File{}) == nil {
				t.Fatal("published despite failed validation")
			}
		} else {
			if err := store.Prepare(f); err != nil {
				t.Fatal(err)
			}
			if _, err := Inspect(dir, ""); err != ErrLocked {
				t.Fatal("lost lock", err)
			}
			info.Schema = Schema
			if got, err := store.Snapshot(true); err != nil || got != info {
				t.Fatal(got, err)
			}
		}
		store.Close()
	}
}

func TestDeviceLifecycle(t *testing.T) {
	s, f := setupDevices(t)
	ctx := t.Context()
	req := Request{Action: "create", Volumes: 1, Name: "nas", Policy: "unattended", Sources: []string{"192.0.2.1/32", "2001:db8::1/128"}}
	for _, source := range []string{"0.0.0.0/0", "192.0.2.1/24"} {
		bad := req
		bad.Sources = []string{source}
		if _, _, err := s.Devices(ctx, f, bad); err != ErrConfig {
			t.Fatal(err)
		}
	}
	if !s.inventory(nil) {
		t.Fatal("generated keys before validation")
	}
	ds, changed, err := s.Devices(ctx, f, req)
	if err != nil || !changed {
		t.Fatal(err)
	}
	d := ds[0]
	gen := filepath.Join(s.dir, "devices", d.ID, "generations", "1")
	for alg, want := range map[string]string{"ES512": d.Signing, "ECMR": d.Exchange} {
		got, err := exec.Command(jose, "jwk", "thp", "-i", filepath.Join(gen, alg+".jwk"), "-a", "S256").Output()
		if err != nil || strings.TrimSpace(string(got)) != want {
			t.Fatal("thumbprint mismatch", err)
		}
	}
	if _, _, err := s.Devices(ctx, f, req); err != ErrConflict {
		t.Fatal(err)
	}
	req.IfAbsent = true
	req.Sources = []string{"2001:0db8::1/128", "192.0.2.1/32"}
	if ds, changed, err := s.Devices(ctx, f, req); err != nil || changed || ds[0].ID != d.ID {
		t.Fatal(err)
	}
	if _, _, err := s.Devices(ctx, f, Request{Action: "create", Volumes: 1, Name: "nas", Disabled: true, IfAbsent: true}); err != ErrConflict {
		t.Fatal(err)
	}
	other, _, err := s.Devices(ctx, f, Request{Action: "create", Volumes: 1, Name: "other", Disabled: true})
	if err != nil || other[0].Signing == d.Signing || other[0].Exchange == d.Exchange {
		t.Fatal(err)
	}
	candidate := f
	candidate.Policies = map[string]config.Policy{"other": f.Policies["unattended"]}
	if missing, err := s.CheckConfig(candidate); err != nil || len(missing) != 1 || missing[0] != (MissingPolicy{"nas", "unattended"}) {
		t.Fatal("missing policy diagnostics", missing, err)
	}
	if _, _, err := s.Devices(ctx, f, Request{Action: "binding", Name: "other"}); err != ErrDisabled {
		t.Fatal(err)
	}
	if _, _, err := s.Devices(ctx, f, Request{Action: "rename", Name: "nas", NewName: "new"}); err != nil {
		t.Fatal(err)
	}
	id := s.Info().InstanceID
	s.Close()
	reopened, err := Open(s.dir, id)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if err := reopened.Prepare(f); err != nil {
		t.Fatal(err)
	}
	bind := Request{Action: "binding", Name: "new"}
	got, _, err := reopened.Devices(ctx, f, bind)
	if err != nil || got[0].URL != d.URL || got[0].Signing != d.Signing || reopened.Info().Revision != 3 {
		t.Fatal(err)
	}
	path := filepath.Join(gen, "ECMR.jwk")
	wrong, err := os.ReadFile(filepath.Join(s.dir, "devices", other[0].ID, "generations", "1", "ECMR.jwk"))
	if err != nil || os.Chmod(path, 0600) != nil || os.WriteFile(path, wrong, 0600) != nil || os.Chmod(path, 0400) != nil {
		t.Fatal("swapped key fixture")
	}
	if _, _, err := reopened.Devices(ctx, f, bind); err != ErrKeys {
		t.Fatal("accepted another device's key", err)
	}
	if os.Chmod(path, 0600) != nil || os.WriteFile(path, []byte("{}"), 0600) != nil || os.Chmod(path, 0400) != nil {
		t.Fatal("fixture")
	}
	if _, _, err := reopened.Devices(ctx, f, bind); err != ErrKeys {
		t.Fatal(err)
	}
	if os.Chmod(gen, 0700) != nil || os.Remove(path) != nil || os.Chmod(gen, 0500) != nil {
		t.Fatal("fixture")
	}
	req.Name = "new"
	if _, _, err := reopened.Devices(ctx, f, req); err != ErrKeys {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("regenerated")
	}
	if _, err := reopened.Snapshot(true); err != ErrKeys {
		t.Fatal(err)
	}
	if got, _, err := reopened.Devices(ctx, f, Request{Action: "list"}); err != nil || got[0].Healthy || !got[1].Healthy {
		t.Fatal(err)
	}
}

func TestUncommittedKeys(t *testing.T) {
	s, f := setupDevices(t)
	if _, err := s.conn.ExecContext(t.Context(), "PRAGMA query_only=ON"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Devices(t.Context(), f, Request{Action: "create", Volumes: 1, Name: "fixture", Disabled: true}); err != ErrWrite {
		t.Fatal(err)
	}
	if s.inventory(nil) {
		t.Fatal("missing quarantined generation")
	}
	info := s.Info()
	s.Close()
	again, err := Open(s.dir, info.InstanceID)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	ds, _, err := again.Devices(t.Context(), f, Request{Action: "list"})
	if err != nil || len(ds) != 0 || again.Info() != info {
		t.Fatal("adopted uncommitted state", err)
	}
	if _, err := again.Snapshot(true); err != ErrKeys {
		t.Fatal(err)
	}
}

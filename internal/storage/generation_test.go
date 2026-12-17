package storage

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOpenGeneration(t *testing.T) {
	s, f := setupDevices(t)
	ctx := t.Context()
	ds, _, err := s.Devices(ctx, f, Request{Action: "create", Name: "nas", Policy: "unattended", Sources: []string{"192.0.2.1/32"}})
	if err != nil {
		t.Fatal(err)
	}
	d := ds[0]
	if _, err := s.OpenGeneration(d.Name); err != ErrNotFound {
		t.Fatal("accepted alias", err)
	}
	dir := filepath.Join(s.dir, "devices", d.ID, "generations", "1")
	fd, err := s.OpenGeneration(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer fd.Close()
	got, err := fd.Stat()
	if err != nil {
		t.Fatal(err)
	}
	expected, err := os.Stat(dir)
	if err != nil || !os.SameFile(got, expected) {
		t.Fatal("wrong directory")
	}
	if os.Chmod(dir, 0700) != nil || os.Remove(filepath.Join(dir, "ECMR.jwk")) != nil || os.Chmod(dir, 0500) != nil {
		t.Fatal("damage fixture")
	}
	if _, err := s.OpenGeneration(d.ID); err != ErrKeys {
		t.Fatal("incomplete generation", err)
	}
	if _, _, err := s.Devices(ctx, f, Request{Action: "disable", Name: d.Name}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.OpenGeneration(d.ID); err != ErrDisabled {
		t.Fatal("disabled", err)
	}
}

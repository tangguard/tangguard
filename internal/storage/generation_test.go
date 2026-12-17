package storage

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/tangguard/tangguard/internal/worker"
)

func TestOpenGeneration(t *testing.T) {
	s, f := setupDevices(t)
	ctx := t.Context()
	ds, _, err := s.Devices(ctx, f, Request{Action: "create", Name: "nas", Policy: "unattended", Sources: []string{"192.0.2.1/32"}})
	if err != nil {
		t.Fatal(err)
	}
	d := ds[0]
	get := worker.Request{Method: "GET", Path: "/adv"}
	source := netip.MustParseAddr("192.0.2.1")
	if _, err := s.Exchange(ctx, f, d.Name, source, get, nil); err != ErrNotFound {
		t.Fatal("accepted alias", err)
	}
	dir := filepath.Join(s.dir, "devices", d.ID, "generations", "1")
	if _, err := s.Exchange(ctx, f, d.ID, source.Next(), get, nil); err != ErrDenied {
		t.Fatal(err)
	}
	fd, err := s.openGeneration(d)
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
	if _, err := s.Exchange(ctx, f, d.ID, source, get, nil); err != ErrKeys {
		t.Fatal("incomplete generation", err)
	}
	if _, _, err := s.Devices(ctx, f, Request{Action: "disable", Name: d.Name}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Exchange(ctx, f, d.ID, source, get, nil); err != ErrDisabled {
		t.Fatal("disabled", err)
	}
}

package storage

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/tangguard/tangguard/internal/config"
)

func purgeFixture(t *testing.T) (*Store, config.File, Device, string) {
	t.Helper()
	s, f := setupDevices(t)
	ds, _, err := s.Devices(t.Context(), f, Request{Action: "create", Volumes: 1, Name: "fixture", Disabled: true})
	if err != nil {
		t.Fatal(err)
	}
	d := ds[0]
	return s, f, d, filepath.Join(s.dir, "devices", d.ID, "generations", "1")
}

func confirmation(t *testing.T, s *Store, f config.File, d Device) Request {
	t.Helper()
	info := s.Info()
	ds, changed, err := s.Devices(t.Context(), f, Request{Action: "purge.preview", Name: d.Name})
	if err != nil || changed || s.Info() != info {
		t.Fatal("preview", err)
	}
	p := ds[0].Purge
	return Request{Action: "purge.commit", Name: d.Name, Pin: info.InstanceID, Confirmation: &Confirmation{ID: d.ID, Revision: p.Revision, Digest: p.Digest, KeyLoss: true}}
}

func TestPurgeLifecycle(t *testing.T) {
	s, f, d, _ := purgeFixture(t)
	ctx := t.Context()
	commit := confirmation(t, s, f, d)
	commit.Confirmation.KeyLoss = false
	if _, _, err := s.Devices(ctx, f, commit); err != ErrRequest {
		t.Fatal(err)
	}
	commit.Confirmation.KeyLoss = true
	other, _, err := s.Devices(ctx, f, Request{Action: "create", Volumes: 1, Name: "other", Policy: "unattended", Sources: []string{"192.0.2.1/32"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Devices(ctx, f, Request{Action: "purge.preview", Name: "other"}); err != ErrEnabled {
		t.Fatal(err)
	}
	if _, _, err := s.Devices(ctx, f, commit); err != ErrStale {
		t.Fatal(err)
	}
	commit = confirmation(t, s, f, d)
	commit.Confirmation.ID = other[0].ID
	if _, _, err := s.Devices(ctx, f, commit); err != ErrStale {
		t.Fatal(err)
	}
	commit.Confirmation.ID = d.ID
	comment := "Hardware recycled"
	commit.Reason = &comment
	if _, changed, err := s.Devices(ctx, f, commit); err != nil || !changed {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(s.dir, "devices", d.ID)); !os.IsNotExist(err) {
		t.Fatal("tree remains")
	}
	if !s.healthy(other[0]) {
		t.Fatal("unrelated device damaged")
	}
	var got string
	if err := s.conn.QueryRowContext(ctx, "SELECT comment FROM administrative_events WHERE operation='purge.start' AND resource_id=?", d.ID).Scan(&got); err != nil || got != comment {
		t.Fatal(err)
	}
	replacement, _, err := s.Devices(ctx, f, Request{Action: "create", Volumes: 1, Name: d.Name, Disabled: true})
	if err != nil || replacement[0].ID == d.ID || replacement[0].Signing == d.Signing || replacement[0].Exchange == d.Exchange {
		t.Fatal(err)
	}
	if _, _, err := s.Devices(ctx, f, commit); err != ErrStale {
		t.Fatal("old confirmation", err)
	}
	if _, err := s.Snapshot(true); err != nil {
		t.Fatal(err)
	}
}

func TestPurgeMissingAndUnsafe(t *testing.T) {
	for _, kind := range []string{"missing", "absent", "unexpected", "symlink", "hardlink", "corrupt", "permissions", "root"} {
		t.Run(kind, func(t *testing.T) {
			s, f, d, gen := purgeFixture(t)
			old := confirmation(t, s, f, d)
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			path := filepath.Join(gen, "ES512.jwk")
			must(os.Chmod(gen, 0700))
			switch kind {
			case "missing", "absent":
				must(os.Remove(path))
			case "unexpected":
				must(os.WriteFile(filepath.Join(gen, "unrelated"), nil, 0600))
			case "symlink":
				must(os.Remove(path))
				must(os.Symlink("ECMR.jwk", path))
			case "hardlink":
				must(os.Link(path, filepath.Join(s.dir, "extra")))
			case "corrupt":
				must(os.Chmod(path, 0600))
				must(os.WriteFile(path, []byte("{}"), 0600))
				must(os.Chmod(path, 0400))
			case "permissions":
				must(os.Chmod(path, 0644))
			}
			if kind == "absent" {
				must(os.Remove(filepath.Join(gen, "ECMR.jwk")))
				must(os.Remove(gen))
				must(os.Remove(filepath.Dir(gen)))
				must(os.Remove(filepath.Dir(filepath.Dir(gen))))
			} else {
				must(os.Chmod(gen, 0500))
			}
			if kind == "root" {
				root := filepath.Join(s.dir, "devices")
				must(os.Rename(root, root+".old"))
				must(os.Mkdir(root, 0700))
				defer func() { must(os.Remove(root)); must(os.Rename(root+".old", root)) }()
			}
			old.Confirmation.Missing = true
			if _, _, err := s.Devices(t.Context(), f, old); err == nil || s.Info().Revision != 1 {
				t.Fatal("accepted changed tree")
			}
			if kind == "missing" || kind == "absent" {
				r := confirmation(t, s, f, d)
				if _, _, err := s.Devices(t.Context(), f, r); err != ErrMissingAck {
					t.Fatal(err)
				}
				r.Confirmation.Missing = true
				_, _, err := s.Devices(t.Context(), f, r)
				must(err)
			} else if _, _, err := s.Devices(t.Context(), f, Request{Action: "purge.preview", Name: d.Name}); err == nil {
				t.Fatal("unsafe preview")
			}
		})
	}
}

func TestPurgeInterruption(t *testing.T) {
	if root := os.Getenv("TG_PURGE_TEST_ROOT"); root != "" {
		info, created, err := Init(root, "")
		if err != nil || !created {
			t.Fatal(err)
		}
		s, err := Open(filepath.Join(root, "data"), info.InstanceID)
		if err != nil {
			t.Fatal(err)
		}
		f, err := config.ReadFile(filepath.Join(root, "config.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		ds, _, err := s.Devices(t.Context(), f, Request{Action: "create", Volumes: 1, Name: "fixture", Disabled: true})
		if err != nil {
			t.Fatal(err)
		}
		d := ds[0]
		if err := s.beginPurge(&d, 3, nil); err != nil {
			t.Fatal(err)
		}
		switch os.Getenv("TG_PURGE_STEP") {
		case "partial":
			gen := filepath.Join(s.dir, "devices", d.ID, "generations", "1")
			if os.Chmod(gen, 0700) != nil || os.Remove(filepath.Join(gen, "ES512.jwk")) != nil || syncPath(gen) != nil {
				t.Fatal("partial unlink")
			}
		case "removed":
			if _, err := s.purgeTree(d, true); err != nil {
				t.Fatal(err)
			}
		}
		os.Exit(42)
	}
	for _, step := range []string{"intent", "partial", "removed"} {
		t.Run(step, func(t *testing.T) {
			root := t.TempDir()
			cmd := exec.Command(os.Args[0], "-test.run=^TestPurgeInterruption$")
			cmd.Env = append(os.Environ(), "TG_PURGE_TEST_ROOT="+root, "TG_PURGE_STEP="+step)
			if err := cmd.Run(); err == nil || cmd.ProcessState.ExitCode() != 42 {
				t.Fatal(err)
			}
			dir := filepath.Join(root, "data")
			s, err := open(dir, "", false)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			f, err := config.ReadFile(filepath.Join(root, "config.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Prepare(f); err != nil {
				t.Fatal(err)
			}
			if info, err := s.Snapshot(true); err != nil || info.Revision != 3 || !s.inventory(nil) {
				t.Fatal(info, err)
			}
		})
	}
}

func TestBlockedPurge(t *testing.T) {
	s, f, d, gen := purgeFixture(t)
	if err := s.beginPurge(&d, 3, nil); err != nil {
		t.Fatal(err)
	}
	if os.Chmod(gen, 0755) != nil {
		t.Fatal("unsafe fixture")
	}
	if err := s.Prepare(f); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if ds, _, err := s.Devices(ctx, f, Request{Action: "inspect", Name: d.Name}); err != nil || !ds[0].Pending || ds[0].PurgeError != ErrUnsafe.Error() {
		t.Fatal("missing purge diagnostic", err)
	}
	for _, r := range []Request{{Action: "create", Volumes: 1, Name: d.Name, Disabled: true, IfAbsent: true}, {Action: "enable", Name: d.Name}, {Action: "rename", Name: d.Name, NewName: "reuse"}} {
		if _, _, err := s.Devices(ctx, f, r); err != ErrPending {
			t.Fatal(err)
		}
	}
	if _, _, err := s.Devices(ctx, f, Request{Action: "create", Volumes: 1, Name: "other", Disabled: true}); err != nil {
		t.Fatal(err)
	}
	if os.Chmod(gen, 0500) != nil {
		t.Fatal("repair fixture")
	}
	if _, err := s.conn.ExecContext(ctx, "PRAGMA query_only=ON"); err != nil {
		t.Fatal(err)
	}
	if err := s.finishPurge(d); err != ErrWrite {
		t.Fatal(err)
	}
	if _, err := s.conn.ExecContext(ctx, "PRAGMA query_only=OFF"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Devices(ctx, f, Request{Action: "enable", Name: d.Name}); err != ErrPending {
		t.Fatal(err)
	}
	if err := s.Prepare(f); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Snapshot(true); err != nil {
		t.Fatal(err)
	}
}

func TestPurgeRejectsInconsistentHistory(t *testing.T) {
	s, f, d, _ := purgeFixture(t)
	if _, _, err := s.Devices(t.Context(), f, confirmation(t, s, f, d)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.conn.ExecContext(t.Context(), "UPDATE administrative_events SET operation='rename' WHERE operation='purge.done'"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Snapshot(true); err != ErrInvalid {
		t.Fatal("accepted missing completion", err)
	}
}

func TestUpgradeSchemaThree(t *testing.T) {
	s, f, d, _ := purgeFixture(t)
	if _, err := s.conn.ExecContext(t.Context(), dropAuthorization+"DROP TABLE purge_intents; ALTER TABLE devices DROP COLUMN volumes; PRAGMA user_version=3"); err != nil {
		t.Fatal(err)
	}
	pin := s.Info().InstanceID
	s.Close()
	next, err := Open(s.dir, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if err := next.Prepare(f); err != nil {
		t.Fatal(err)
	}
	if info, err := next.Snapshot(true); err != nil || info.Schema != Schema || info.Revision != 1 || !next.healthy(d) {
		t.Fatal(info, err)
	}
}

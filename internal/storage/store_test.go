package storage

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/tangguard/tangguard/internal/sqlite"
)

func installation(t *testing.T) (string, Info) {
	t.Helper()
	root := t.TempDir()
	info, changed, err := Init(root, "")
	if err != nil || !changed || info.Revision != 0 {
		t.Fatal(info, changed, err)
	}
	return filepath.Join(root, "data"), info
}

func TestOfflineInspectionCannotWriteOrRecover(t *testing.T) {
	dir, info := installation(t)
	s, err := open(dir, info.InstanceID, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.conn.ExecContext(t.Context(), "DELETE FROM administrative_events"); err == nil {
		t.Fatal("offline write")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	journal := filepath.Join(dir, "state.db-journal")
	if err := os.WriteFile(journal, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Inspect(dir, ""); err != ErrUncertain {
		t.Fatal(err)
	}
	if _, _, err := Init(filepath.Dir(dir), ""); err != ErrUncertain {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(journal); err != nil || string(b) != "fixture" {
		t.Fatal("offline journal modified")
	}
}

func TestInitAndOwnership(t *testing.T) {
	dir, info := installation(t)
	root := filepath.Dir(dir)
	cfg := filepath.Join(root, "config.yaml")
	if err := os.WriteFile(cfg, []byte(starter+"# managed\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, changed, err := Init(root, info.InstanceID); err != nil || changed || got != info {
		t.Fatal(got, changed, err)
	}
	if b, err := os.ReadFile(cfg); err != nil || string(b) != starter+"# managed\n" {
		t.Fatal("configuration changed")
	}
	_, other := installation(t)
	for _, pin := range []string{"", "invalid", other.InstanceID} {
		if _, err := Open(dir, pin); err != ErrPin {
			t.Fatal(err)
		}
	}
	s, err := Open(dir, info.InstanceID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Init(root, ""); err != ErrLocked {
		t.Fatal(err)
	}
	if _, err := Inspect(dir, ""); err != ErrLocked {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := Inspect(dir, ""); err != nil || got != info {
		t.Fatal(got, err)
	}
}

func TestRefuseDamagedState(t *testing.T) {
	for _, tc := range []struct {
		name, stmt string
		want       error
	}{
		{"missing", "", ErrMissing}, {"permission", "", ErrUnsafe}, {"symlink", "", ErrUnsafe},
		{"corrupt", "", ErrInvalid}, {"sidecar", "", ErrUnsafe},
		{"foreign", "PRAGMA application_id=1", ErrInvalid},
		{"future", "PRAGMA user_version=10", ErrSchema},
		{"missing table", "DROP TABLE administrative_events", ErrInvalid},
		{"schema drift", "ALTER TABLE instance ADD COLUMN other TEXT", ErrInvalid},
		{"audit gap", "UPDATE instance SET revision=2", ErrInvalid},
		{"identity", "UPDATE instance SET id='bogus'", ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, _ := installation(t)
			path := filepath.Join(dir, "state.db")
			var err error
			switch tc.name {
			case "missing":
				err = os.Remove(path)
			case "permission":
				err = os.Chmod(path, 0644)
			case "symlink":
				if err := os.Rename(path, path+".old"); err != nil {
					t.Fatal(err)
				}
				err = os.Symlink(path+".old", path)
			case "sidecar":
				err = os.Symlink(path, path+"-journal")
			case "corrupt":
				err = os.WriteFile(path, []byte("broken storage fixture"), 0600)
			default:
				c, e := sqlite.Open(path)
				if e != nil {
					t.Fatal(e)
				}
				_, err = c.ExecContext(context.Background(), tc.stmt)
				c.Close()
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, changed, err := Init(filepath.Dir(dir), ""); changed || err != tc.want {
				t.Fatal(changed, err)
			}
			if _, err := Inspect(dir, ""); err != tc.want {
				t.Fatal(err)
			}
		})
	}
}

func TestRejectUnexpectedNewInstall(t *testing.T) {
	for _, name := range []string{"devices", "data", "config.yaml", ".init-old"} {
		root := t.TempDir()
		if err := os.Mkdir(filepath.Join(root, name), 0700); err != nil {
			t.Fatal(err)
		}
		if _, changed, err := Init(root, ""); err == nil || changed {
			t.Fatal(name)
		}
		if _, err := os.Stat(filepath.Join(root, "data", "state.db")); !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
}

func TestConcurrentRevisionAndRollback(t *testing.T) {
	dir, info := installation(t)
	s, err := Open(dir, info.InstanceID)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	event := Event{"verify", "instance", info.InstanceID, "test", nil}
	reject := errors.New("rejected")
	if err := s.Update(0, event, func(tx *sql.Tx) error {
		if _, err := tx.Exec("DELETE FROM administrative_events"); err != nil {
			return err
		}
		return reject
	}); err != ErrWrite {
		t.Fatal(err)
	}
	results := make(chan error, 32)
	for range cap(results) {
		go func() { results <- s.Update(0, event, func(*sql.Tx) error { return nil }) }()
	}
	committed := 0
	for range cap(results) {
		switch err := <-results; err {
		case nil:
			committed++
		case ErrStale:
		default:
			t.Fatal(err)
		}
	}
	if committed != 1 || s.Info().Revision != 1 {
		t.Fatal(committed, s.Info())
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := Inspect(dir, info.InstanceID); err != nil || got.Revision != 1 {
		t.Fatal(got, err)
	}
}

func candidate(ready func(*sql.Conn, Info) error) Migration {
	return Migration{From: Schema, To: Schema + 1, Apply: func(tx *sql.Tx) error {
		_, err := tx.Exec("PRAGMA user_version=10")
		return err
	}, Ready: ready}
}

func TestProvisionalCrash(t *testing.T) {
	if dir := os.Getenv("TG_TEST_CRASH_DIR"); dir != "" {
		s, err := Open(dir, os.Getenv("TG_TEST_CRASH_ID"))
		if err != nil {
			t.Fatal(err)
		}
		err = s.Migrate(candidate(func(*sql.Conn, Info) error { os.Exit(42); return nil }))
		t.Fatal(err)
	}
	dir, info := installation(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestProvisionalCrash$")
	cmd.Env = append(os.Environ(), "TG_TEST_CRASH_DIR="+dir, "TG_TEST_CRASH_ID="+info.InstanceID)
	if err := cmd.Run(); err == nil || cmd.ProcessState.ExitCode() != 42 {
		t.Fatal(err)
	}
	if got, err := Inspect(dir, info.InstanceID); err != nil || got != info {
		t.Fatal(got, err)
	}
	// A stale, fully migrated candidate cannot undo new administrative work.
	s, err := Open(dir, info.InstanceID)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Update(0, Event{"verify", "instance", info.InstanceID, "test", nil}, func(*sql.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.Migrate(candidate(func(_ *sql.Conn, source Info) error {
		if source.Revision != 1 {
			t.Fatal(source)
		}
		return nil
	})); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := Inspect(dir, info.InstanceID); err != ErrSchema {
		t.Fatalf("old reader accepted new schema: %v", err)
	}
}

func TestFailedReadiness(t *testing.T) {
	dir, info := installation(t)
	s, err := Open(dir, info.InstanceID)
	if err != nil {
		t.Fatal(err)
	}
	err = s.Migrate(candidate(func(*sql.Conn, Info) error { return errors.New("worker unavailable") }))
	if err == nil {
		t.Fatal("published on failed readiness")
	}
	s.Close()
	if got, err := Inspect(dir, info.InstanceID); err != nil || got != info {
		t.Fatal(got, err)
	}
}

func TestConcurrentInit(t *testing.T) {
	root := t.TempDir()
	type result struct {
		info    Info
		changed bool
		err     error
	}
	res := make(chan result, 8)
	for range cap(res) {
		go func() {
			i, c, e := Init(root, "")
			res <- result{i, c, e}
		}()
	}
	var id string
	winners := 0
	for range cap(res) {
		r := <-res
		if r.err == ErrLocked {
			continue
		}
		if r.err != nil || (id != "" && r.info.InstanceID != id) {
			t.Fatal(r)
		}
		if r.changed {
			winners++
		}
		id = r.info.InstanceID
	}
	if winners != 1 {
		t.Fatal(winners)
	}
}

func TestAuditWriteFailure(t *testing.T) {
	dir, info := installation(t)
	s, err := Open(dir, info.InstanceID)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	event := Event{"verify", "instance", info.InstanceID, "test", nil}
	// Force a duplicate audit key after a change, inside the same transaction.
	err = s.Update(0, event, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO administrative_events SELECT 1,occurred_at,operation,resource_type,resource_id,reason,comment FROM administrative_events`)
		return err
	})
	if err != ErrUncertain {
		t.Fatal(err)
	}
	if err := s.Update(0, event, func(*sql.Tx) error { return nil }); err != ErrUncertain {
		t.Fatal(err)
	}
	s.Close()
	if got, err := Inspect(dir, info.InstanceID); err != nil || got != info {
		t.Fatal(got, err)
	}
}

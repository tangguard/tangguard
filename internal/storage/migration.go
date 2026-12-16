package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"io"
	"os"
	"path/filepath"

	"github.com/tangguard/tangguard/internal/sqlite"
)

// Migration is for reviewed, metadata-only upgrades. There is no predecessor
// to schema 1. A future upgrade must supply the target verifier and local
// readiness checks before enabling its source schema at startup.
type Migration struct {
	From, To int
	Apply    func(*sql.Tx) error
	Ready    func(*sql.Conn, Info) error
}

// Migrate consumes the open connection. The caller must close the store and
// reopen against the selected schema before serving. No writes or forwards
// may be admitted during provisional startup.
func (s *Store) Migrate(m Migration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		return ErrUncertain
	}
	if m.From != s.info.Schema || m.To <= m.From || m.Apply == nil || m.Ready == nil {
		return ErrSchema
	}
	src := filepath.Join(s.dir, "state.db")
	err := s.conn.Close()
	s.conn = nil
	if err != nil {
		return ErrUncertain
	}
	// With the actor lock held, the only connection closed and no journal,
	// the original is a quiescent, complete recovery point.
	if _, err := os.Lstat(src + "-journal"); !os.IsNotExist(err) {
		return ErrUncertain
	}
	dst := filepath.Join(s.dir, "provisional.db")
	// Only the candidate and its own journal may be abandoned. Never
	// promote an interrupted candidate, even if it looks valid.
	for _, suffix := range []string{"-journal", ""} {
		if err := private(dst+suffix, 0600); err == ErrMissing {
			continue
		} else if err != nil {
			return err
		}
		if os.Remove(dst+suffix) != nil {
			return ErrWrite
		}
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Lstat(dst + suffix); !os.IsNotExist(err) {
			return ErrUnsafe
		}
	}
	if err := copyVerified(src, dst); err != nil {
		return err
	}
	if syncPath(s.dir) != nil {
		return ErrWrite
	}
	conn, err := sqlite.Open(dst)
	if err != nil {
		return ErrInvalid
	}
	err = m.prepare(conn, s.info)
	if conn.Close() != nil || err != nil {
		return ErrWrite
	}
	if _, err := os.Lstat(dst + "-journal"); !os.IsNotExist(err) {
		return ErrUncertain
	}
	if syncPath(dst) != nil || os.Rename(dst, src) != nil {
		return ErrWrite
	}
	if syncPath(s.dir) != nil {
		return ErrUncertain
	}
	return nil
}

func copyVerified(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return ErrWrite
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return ErrWrite
	}
	sum := sha256.New()
	_, err = io.Copy(io.MultiWriter(out, sum), in)
	if err == nil {
		err = out.Sync()
	}
	if out.Close() != nil || err != nil {
		return ErrWrite
	}
	check, err := os.Open(dst)
	if err != nil {
		return ErrWrite
	}
	defer check.Close()
	readback := sha256.New()
	if _, err := io.Copy(readback, check); err != nil || !bytes.Equal(readback.Sum(nil), sum.Sum(nil)) {
		return ErrWrite
	}
	return nil
}

func (m Migration) prepare(conn *sql.Conn, source Info) error {
	got, err := verify(conn, source.InstanceID)
	if err != nil || got != source {
		return ErrInvalid
	}
	ctx := context.Background()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = m.Apply(tx); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	var app, schema int
	var id, health string
	var rev int64
	if conn.QueryRowContext(ctx, "PRAGMA application_id").Scan(&app) != nil || app != applicationID ||
		conn.QueryRowContext(ctx, "PRAGMA user_version").Scan(&schema) != nil || schema != m.To ||
		conn.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&health) != nil || health != "ok" ||
		conn.QueryRowContext(ctx, "PRAGMA foreign_key_check").Scan() != sql.ErrNoRows ||
		conn.QueryRowContext(ctx, "SELECT id,revision FROM instance WHERE singleton=1").Scan(&id, &rev) != nil ||
		id != source.InstanceID || rev != source.Revision {
		return ErrInvalid
	}
	if _, err = conn.ExecContext(ctx, "PRAGMA query_only=ON"); err != nil {
		return err
	}
	return m.Ready(conn, source)
}

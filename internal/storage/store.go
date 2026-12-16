package storage

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"syscall"
	"time"

	"github.com/tangguard/tangguard/internal/sqlite"
)

const (
	DefaultDir = "/var/lib/tangguard"
	PinEnv     = "TANGGUARD_EXPECTED_INSTANCE_ID"
)

// Only these stable codes cross the administrative boundary.
var (
	ErrUnsafe    = errors.New("unsafe_storage")
	ErrLocked    = errors.New("storage_busy")
	ErrMissing   = errors.New("storage_missing")
	ErrInvalid   = errors.New("invalid_database")
	ErrSchema    = errors.New("unsupported_schema")
	ErrPin       = errors.New("invalid_instance_pin")
	ErrConfig    = errors.New("invalid_configuration")
	ErrWrite     = errors.New("storage_write_failed")
	ErrStale     = errors.New("stale_revision")
	ErrUncertain = errors.New("reconciliation_required")
)

type Store struct {
	mu   sync.Mutex
	dir  string
	lock *os.File
	conn *sql.Conn
	info Info
}

func (s *Store) Info() Info {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.info
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	if s.conn != nil {
		err = s.conn.Close()
		s.conn = nil
	}
	if s.lock != nil {
		if s.lock.Close() != nil {
			err = ErrUncertain
		}
		s.lock = nil
	}
	if err != nil {
		return ErrUncertain
	}
	return nil
}

func private(path string, mode os.FileMode) error {
	fi, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return ErrMissing
	}
	if err != nil || fi.Mode() != mode {
		return ErrUnsafe
	}
	stat := fi.Sys().(*syscall.Stat_t)
	if stat.Uid != uint32(os.Geteuid()) || (!fi.IsDir() && stat.Nlink != 1) {
		return ErrUnsafe
	}
	return nil
}

func absolute(path string) (string, error) {
	p, err := filepath.Abs(path)
	if path == "" || err != nil || p == "/" {
		return "", ErrUnsafe
	}
	resolved, err := filepath.EvalSymlinks(p)
	if os.IsNotExist(err) {
		return "", ErrMissing
	}
	if err != nil || resolved != p {
		return "", ErrUnsafe
	}
	return p, nil
}

func acquire(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrUnsafe
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, ErrLocked
	}
	return f, nil
}

// Open is the daemon path. Offline inspection alone may discover the identity.
func Open(data, pin string) (*Store, error) {
	if !uuid.MatchString(pin) {
		return nil, ErrPin
	}
	return open(data, pin)
}

func open(data, pin string) (*Store, error) {
	dir, err := absolute(data)
	if err != nil {
		return nil, err
	}
	for _, name := range []string{"", "devices", "pki"} {
		if err := private(filepath.Join(dir, name), os.ModeDir|0700); err != nil {
			return nil, err
		}
	}
	lockPath := filepath.Join(dir, "state.lock")
	if err := private(lockPath, 0600); err != nil {
		return nil, err
	}
	lock, err := acquire(lockPath)
	if err != nil {
		return nil, err
	}
	s := &Store{dir: dir, lock: lock}
	if err = s.validate(pin); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) validate(pin string) error {
	path := filepath.Join(s.dir, "state.db")
	if err := private(path, 0600); err != nil {
		return err
	}
	// SQLite owns hot journal recovery. Reject unsafe sidecars before opening.
	if err := private(path+"-journal", 0600); err != nil && err != ErrMissing {
		return err
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Lstat(path + suffix); !os.IsNotExist(err) {
			return ErrUnsafe
		}
	}
	// SQLite can fall back to a read-only handle when a write open fails.
	// Probe before opening SQLite, never close an extra fd over live POSIX locks.
	probe, err := os.OpenFile(path, os.O_RDWR|syscall.O_NOFOLLOW, 0)
	if err != nil || probe.Close() != nil {
		return ErrWrite
	}
	conn, err := sqlite.Open(path)
	if err != nil {
		return ErrInvalid
	}
	s.conn = conn
	s.info, err = verify(conn, pin)
	return err
}

func Inspect(data, pin string) (Info, error) {
	s, err := open(data, pin)
	if err != nil {
		return Info{}, err
	}
	return s.info, s.Close()
}

// Event fields are internal identifiers and reason codes, never free text.
type Event struct {
	Operation, ResourceType, ResourceID, Reason string
}

var eventCode = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)

// Update serializes trusted storage operations. Callers must do no external
// work in change. After a failed write, reopen and reconcile before reuse.
func (s *Store) Update(expected int64, event Event, change func(*sql.Tx) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		return ErrUncertain
	}
	if expected != s.info.Revision {
		return ErrStale
	}
	for _, field := range []string{event.Operation, event.ResourceType, event.ResourceID, event.Reason} {
		if !eventCode.MatchString(field) {
			return ErrInvalid
		}
	}
	tx, err := s.conn.BeginTx(context.Background(), nil)
	if err != nil {
		return ErrWrite
	}
	defer tx.Rollback()
	if err = change(tx); err != nil {
		if tx.Rollback() != nil {
			return s.poison()
		}
		return ErrWrite
	}
	result, err := tx.Exec("UPDATE instance SET revision=revision+1 WHERE singleton=1 AND revision=?", expected)
	if err == nil {
		var n int64
		n, err = result.RowsAffected()
		if n != 1 {
			err = ErrUncertain
		}
	}
	if err == nil {
		_, err = tx.Exec("INSERT INTO administrative_events VALUES(?,?,?,?,?,?)",
			expected+1, time.Now().UTC().Format(time.RFC3339Nano), event.Operation, event.ResourceType, event.ResourceID, event.Reason)
	}
	if err != nil {
		tx.Rollback()
		return s.poison()
	}
	if tx.Commit() != nil {
		return s.poison()
	}
	s.info.Revision++
	return nil
}

func (s *Store) poison() error {
	s.conn.Close()
	s.conn = nil
	return ErrUncertain
}

package storage

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/tangguard/tangguard/internal/sqlite"
)

const (
	DefaultDir = "/var/lib/tangguard"
	PinEnv     = "TANGGUARD_INSTANCE_ID"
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
	authorization   *Authorization
	workers         admission
	mu              sync.Mutex
	dir             string
	lock            *os.File
	file            os.FileInfo
	devicesDir      os.FileInfo
	pkiDir          os.FileInfo
	backendOrigin   string
	backendPins     atomic.Pointer[backendPins]
	conn            *sql.Conn
	info            Info
	historyLimit    int64
	logger          *slog.Logger
	historyDegraded bool
}

func (s *Store) Info() Info {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.info
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.backendPins.Store(nil)
	s.workers.drain("")
	var err error
	if s.authorization != nil && s.conn != nil {
		err = s.authorization.flush()
	}
	if s.conn != nil {
		if s.conn.Close() != nil {
			err = ErrUncertain
		}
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
	return open(data, pin, false)
}

func open(data, pin string, offline bool) (*Store, error) {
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
	s.pkiDir, err = os.Lstat(filepath.Join(dir, "pki"))
	if err != nil {
		s.Close()
		return nil, ErrUnsafe
	}
	s.devicesDir, err = os.Lstat(filepath.Join(dir, "devices"))
	if err != nil {
		s.Close()
		return nil, ErrUnsafe
	}
	if err = s.validate(pin, offline); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) validate(pin string, offline bool) error {
	path := filepath.Join(s.dir, "state.db")
	if err := private(path, 0600); err != nil {
		return err
	}
	// SQLite owns hot journal recovery. Reject unsafe sidecars before opening.
	if err := private(path+"-journal", 0600); err != nil && err != ErrMissing {
		return err
	} else if err == nil && offline {
		return ErrUncertain
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Lstat(path + suffix); !os.IsNotExist(err) {
			return ErrUnsafe
		}
	}
	openDB := sqlite.Inspect
	if !offline {
		// Probe before opening SQLite; closing an extra fd releases POSIX locks.
		probe, err := os.OpenFile(path, os.O_RDWR|syscall.O_NOFOLLOW, 0)
		if err != nil || probe.Close() != nil {
			return ErrWrite
		}
		openDB = sqlite.Open
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return ErrUnsafe
	}
	s.file = fi
	conn, err := openDB(path)
	if err != nil {
		return ErrInvalid
	}
	s.conn = conn
	s.info, err = verify(conn, pin)
	return err
}

func Inspect(data, pin string) (Info, error) {
	s, err := open(data, pin, true)
	if err != nil {
		return Info{}, err
	}
	info, err := s.Snapshot(true)
	if closeErr := s.Close(); err == nil {
		err = closeErr
	}
	return info, err
}

// Snapshot serializes diagnostics with mutations. Check also verifies the
// live handle and refuses to certify a database replaced under our feet.
func (s *Store) Snapshot(check bool) (Info, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		return Info{}, ErrUncertain
	}
	if check {
		if err := s.checkPath(); err != nil {
			return Info{}, err
		}
		info, err := verify(s.conn, s.info.InstanceID)
		if err != nil || info != s.info {
			return Info{}, ErrInvalid
		}
		if info.Schema >= 10 {
			if err := s.checkPKI(s.backendOrigin); err != nil {
				return Info{}, err
			}
		}
		if info.Schema >= 2 {
			ds, err := registrations(s.conn, info.Schema)
			if err != nil {
				return Info{}, err
			}
			if !s.inventory(ds) {
				return Info{}, ErrKeys
			}
		}
	}
	return s.info, nil
}

func (s *Store) checkPath() error {
	root := filepath.Join(s.dir, "devices")
	dir, err := os.Lstat(root)
	if err != nil || !os.SameFile(s.devicesDir, dir) || private(root, os.ModeDir|0700) != nil {
		return ErrUnsafe
	}
	path := filepath.Join(s.dir, "state.db")
	if err := private(path, 0600); err != nil {
		return err
	}
	fi, err := os.Lstat(path)
	if err != nil || !os.SameFile(s.file, fi) {
		return ErrUncertain
	}
	return nil
}

// Reason is an internal code. Only Comment carries local administrator text.
type Event struct {
	Operation, ResourceType, ResourceID, Reason string
	Comment                                     *string
}

func deviceEvent(operation, id string, comment *string) Event {
	return Event{Operation: operation, ResourceType: "device", ResourceID: id, Reason: "admin", Comment: comment}
}

var eventCode = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)

// Update serializes trusted storage operations. Callers must do no external
// work in change. After a failed write, reopen and reconcile before reuse.
func (s *Store) Update(expected int64, event Event, change func(*sql.Tx) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.update(expected, event, change)
}

func (s *Store) update(expected int64, event Event, change func(*sql.Tx) error) error {
	if s.conn == nil {
		return ErrUncertain
	}
	if expected != s.info.Revision {
		return ErrStale
	}
	if event.Comment != nil && !validReason(*event.Comment) {
		return ErrInvalid
	}
	if event.ResourceType == "device" || event.ResourceType == "backend" {
		if !encoded(event.ResourceID, 16) {
			return ErrInvalid
		}
	} else if !eventCode.MatchString(event.ResourceID) {
		return ErrInvalid
	}
	for _, field := range []string{event.Operation, event.ResourceType, event.Reason} {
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
		_, err = tx.Exec("INSERT INTO administrative_events VALUES(?,?,?,?,?,?,?)",
			expected+1, time.Now().UTC().Format(time.RFC3339Nano), event.Operation, event.ResourceType, event.ResourceID, event.Reason, event.Comment)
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
	s.backendPins.Store(nil)
	s.workers.drain("")
	s.conn.Close()
	s.conn = nil
	return ErrUncertain
}

package storage

import (
	"os"
	"path/filepath"

	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/sqlite"
)

const starter = `# Review the public URL before provisioning devices.
version: 1
recovery:
  listen: ":9090"
  public_url: "http://tang.example.com:9090"
policies:
  unattended:
    approval:
      mode: none
`

func syncPath(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return ErrWrite
	}
	err = f.Sync()
	if f.Close() != nil || err != nil {
		return ErrWrite
	}
	return nil
}

func newFile(path, contents string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return ErrWrite
	}
	_, err = f.WriteString(contents)
	if err == nil {
		err = f.Sync()
	}
	if f.Close() != nil || err != nil {
		return ErrWrite
	}
	return nil
}

// Init accepts an existing administrator-owned installation directory.
// Lock its inode before creating anything; the data lock protects existing
// installations against an online daemon or another offline administrator.
func Init(root, pin string) (Info, bool, error) {
	dir, err := absolute(root)
	if err != nil {
		return Info{}, false, err
	}
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() || fi.Mode().Perm()&0022 != 0 {
		return Info{}, false, ErrUnsafe
	}
	lock, err := acquire(dir)
	if err != nil {
		return Info{}, false, err
	}
	defer lock.Close()
	data := filepath.Join(dir, "data")
	cfg := filepath.Join(dir, "config.yaml")
	_, err = os.Lstat(data)
	fresh := os.IsNotExist(err)
	if err != nil && !fresh {
		return Info{}, false, ErrUnsafe
	}
	if fresh {
		// A configured pin means the operator expects an existing installation.
		if pin != "" {
			return Info{}, false, ErrPin
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return Info{}, false, ErrUnsafe
		}
		for _, entry := range entries {
			if entry.Name() != "config.yaml" {
				return Info{}, false, ErrUnsafe
			}
		}
		if len(entries) == 0 {
			if newFile(cfg, starter) != nil || syncPath(dir) != nil {
				return Info{}, false, ErrWrite
			}
		}
	}
	fi, err = os.Lstat(cfg)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0022 != 0 {
		return Info{}, false, ErrConfig
	}
	if _, err := config.ReadFile(cfg); err != nil {
		return Info{}, false, ErrConfig
	}
	if !fresh {
		info, err := Inspect(data, pin)
		return info, false, err
	}
	stage, err := os.MkdirTemp(dir, ".init-")
	if err != nil {
		return Info{}, false, ErrWrite
	}
	defer os.RemoveAll(stage)
	for _, name := range []string{"devices", "pki"} {
		child := filepath.Join(stage, name)
		if os.Mkdir(child, 0700) != nil || syncPath(child) != nil {
			return Info{}, false, ErrWrite
		}
	}
	dbPath := filepath.Join(stage, "state.db")
	if newFile(filepath.Join(stage, "state.lock"), "") != nil || newFile(dbPath, "") != nil {
		return Info{}, false, ErrWrite
	}
	conn, err := sqlite.Open(dbPath)
	if err != nil {
		return Info{}, false, ErrWrite
	}
	id, err := create(conn)
	if conn.Close() != nil || err != nil {
		return Info{}, false, ErrWrite
	}
	if _, err := Inspect(stage, id); err != nil {
		return Info{}, false, err
	}
	if syncPath(dbPath) != nil || syncPath(stage) != nil || os.Rename(stage, data) != nil {
		return Info{}, false, ErrWrite
	}
	if syncPath(dir) != nil {
		return Info{}, true, ErrUncertain
	}
	info, err := Inspect(data, id)
	return info, true, err
}

package storage

import (
	"os"
	"path/filepath"

	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/sqlite"
)

const starter = `# TangGuard: review before registering devices.
version: 1
recovery:
  # Listen inside the container. Generated deployments publish only on localhost.
  listen: ":9090"
  # For remote clients change this URL AND the published port binding.
  public_url: "http://127.0.0.1:9090"
policies:
  # Automatic recovery from permitted source networks.
  unattended:
    approval:
      mode: none
  # Require a local administrator to approve recovery.
  manual:
    approval:
      mode: required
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
	var opts InitOptions
	return opts.Run(root, pin)
}

// InitOptions keeps optional commissioning work under the installation lock.
// Complete runs only for a newly initialized installation.
type InitOptions struct {
	Validate func(dir string) bool
	Complete func(dir, id string) error
	// Hint is a local diagnostic, never part of the stable error code.
	Hint string
}

func (opts *InitOptions) Run(root, pin string) (Info, bool, error) {
	opts.Hint = ""
	dir, err := absolute(root)
	if err != nil {
		if err == ErrUnsafe {
			opts.Hint = "Use an accessible, dedicated directory, not / or a path containing symbolic links."
		}
		return Info{}, false, err
	}
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() {
		opts.Hint = "The installation path must be an accessible directory. Check the directory mount."
		return Info{}, false, ErrUnsafe
	}
	if fi.Mode().Perm()&0022 != 0 {
		opts.Hint = "The installation directory is group- or world-writable. For a new, dedicated directory use chmod 700 on the host."
		return Info{}, false, ErrUnsafe
	}
	lock, err := acquire(dir)
	if err != nil {
		if err == ErrUnsafe {
			opts.Hint = "Cannot open the installation directory. Check ownership, UID mapping and the SELinux :Z mount label."
		}
		return Info{}, false, err
	}
	defer lock.Close()
	data := filepath.Join(dir, "data")
	cfg := filepath.Join(dir, "config.yaml")
	_, err = os.Lstat(data)
	fresh := os.IsNotExist(err)
	if err != nil && !fresh {
		opts.Hint = "Cannot inspect data/. Check directory access, UID mapping and the SELinux :Z mount label."
		return Info{}, false, ErrUnsafe
	}
	if fresh {
		// A configured pin means the operator expects an existing installation.
		if pin != "" {
			return Info{}, false, ErrPin
		}
		if opts.Validate != nil && !opts.Validate(dir) {
			opts.Hint = "The path cannot be represented safely in a Quadlet. Use a simple absolute --host-directory or --no-deployment."
			return Info{}, false, ErrUnsafe
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			opts.Hint = "Cannot read the installation directory. Check the mount and permissions."
			return Info{}, false, ErrUnsafe
		}
		for _, entry := range entries {
			if entry.Name() != "config.yaml" {
				opts.Hint = "Unexpected files without data/. Check your mounts. For a new installation use an empty directory or one containing only config.yaml."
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
	if err == nil && opts.Complete != nil {
		err = opts.Complete(dir, id)
	}
	return info, true, err
}

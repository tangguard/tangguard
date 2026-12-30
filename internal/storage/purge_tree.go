package storage

import (
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// Each operation below uses one component relative to an open directory.
// Never recurse through directory contents or delete names from a listing.
type keyDir struct {
	*os.Root
	file *os.File
	info os.FileInfo
}

func (p *keyDir) close() { p.file.Close(); p.Root.Close() }

func checkedDir(root *os.Root, expected os.FileInfo) (*keyDir, error) {
	f, err := root.Open(".")
	if err != nil {
		root.Close()
		return nil, ErrUnsafe
	}
	fi, err := f.Stat()
	if err != nil || !os.SameFile(fi, expected) || fi.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		f.Close()
		root.Close()
		return nil, ErrUnsafe
	}
	return &keyDir{root, f, fi}, nil
}

func (p *keyDir) child(name string, mode os.FileMode, allowWritable bool) (*keyDir, error) {
	fi, err := p.Lstat(name)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil || (fi.Mode() != os.ModeDir|mode && !(allowWritable && fi.Mode() == os.ModeDir|0700)) ||
		fi.Sys().(*syscall.Stat_t).Dev != p.info.Sys().(*syscall.Stat_t).Dev {
		return nil, ErrUnsafe
	}
	root, err := p.OpenRoot(name)
	if err != nil {
		return nil, ErrUnsafe
	}
	return checkedDir(root, fi)
}

func (p *keyDir) only(names ...string) bool {
	entries, err := p.file.ReadDir(len(names) + 1)
	if err != nil && err != io.EOF {
		return false
	}
	for _, entry := range entries {
		found := false
		for _, want := range names {
			if entry.Name() == want {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func (p *keyDir) key(alg, want string) (os.FileInfo, error) {
	fi, raw, err := p.readPrivate(alg+".jwk", keyLimit)
	if fi == nil || err != nil {
		return nil, err
	}
	got, err := thumb(raw, alg)
	if err != nil || got != want {
		return nil, ErrKeys
	}
	return fi, nil
}

func (p *keyDir) readPrivate(name string, limit int64) (os.FileInfo, []byte, error) {
	fi, err := p.Lstat(name)
	if os.IsNotExist(err) {
		return nil, nil, nil
	}
	if err != nil || fi.Mode() != 0400 {
		return nil, nil, ErrKeys
	}
	st := fi.Sys().(*syscall.Stat_t)
	if st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Dev != p.info.Sys().(*syscall.Stat_t).Dev {
		return nil, nil, ErrKeys
	}
	f, err := p.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, ErrKeys
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !os.SameFile(fi, current) {
		return nil, nil, ErrKeys
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, nil, ErrKeys
	}
	return fi, raw, nil
}

func (p *keyDir) remove(name string, expected os.FileInfo) error {
	fi, err := p.Lstat(name)
	if err != nil || !os.SameFile(fi, expected) || (!fi.IsDir() && fi.Sys().(*syscall.Stat_t).Nlink != 1) {
		return ErrUnsafe
	}
	if p.Remove(name) != nil || p.file.Sync() != nil {
		return ErrWrite
	}
	if _, err := p.Lstat(name); !os.IsNotExist(err) {
		return ErrUncertain
	}
	return nil
}

func (s *Store) purgeTree(d Device, remove bool) (int, error) {
	if d.Enabled || !encoded(d.ID, 16) || d.Generation != "1" || remove && d.intent == nil {
		return 0, ErrUnsafe
	}
	path := filepath.Join(s.dir, "devices")
	if private(path, os.ModeDir|0700) != nil {
		return 0, ErrUnsafe
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return 0, ErrUnsafe
	}
	top, err := checkedDir(root, s.devicesDir)
	if err != nil {
		return 0, err
	}
	defer top.close()
	dirs := []*keyDir{top}
	names := []string{d.ID, "generations", d.Generation}
	for i, name := range names {
		parent := dirs[i]
		if i > 0 && !parent.only(name) {
			return 0, ErrKeys
		}
		mode := os.FileMode(0700)
		if i == 2 {
			mode = 0500
		}
		child, err := parent.child(name, mode, i == 2 && d.Pending)
		if err != nil {
			return 0, err
		}
		if child == nil {
			break
		}
		defer child.close()
		dirs = append(dirs, child)
	}
	mask := 0
	if len(dirs) == 4 {
		gen := dirs[3]
		if !gen.only("ES512.jwk", "ECMR.jwk") {
			return 0, ErrKeys
		}
		var files [2]os.FileInfo
		keys := []struct{ alg, want string }{{"ES512", d.Signing}, {"ECMR", d.Exchange}}
		for i, key := range keys {
			files[i], err = gen.key(key.alg, key.want)
			if err != nil {
				return 0, err
			}
			if files[i] != nil {
				mask |= 1 << i
			}
		}
		if d.Pending && mask&^d.intent.present != 0 {
			return 0, ErrKeys
		}
		if remove {
			// Only a committed purge can make this immutable generation writable.
			if gen.file.Chmod(0700) != nil {
				return 0, ErrWrite
			}
			for i, fi := range files {
				if fi != nil {
					if err := gen.remove(keys[i].alg+".jwk", fi); err != nil {
						return 0, err
					}
				}
			}
		}
	}
	if remove {
		// An earlier attempt may have unlinked the last child before syncing.
		if dirs[len(dirs)-1].file.Sync() != nil {
			return 0, ErrWrite
		}
		for i := len(dirs) - 1; i > 0; i-- {
			if err := dirs[i-1].remove(names[i-1], dirs[i].info); err != nil {
				return 0, err
			}
		}
		fi, err := os.Lstat(path)
		if err != nil || !os.SameFile(fi, top.info) {
			return 0, ErrUnsafe
		}
		if _, err := top.Lstat(d.ID); !os.IsNotExist(err) {
			return 0, ErrUncertain
		}
	}
	return mask, nil
}

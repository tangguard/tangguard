//go:build linux

// Package admin implements the local, same-UID administration protocol.
package admin

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

var errSocket = errors.New("unsafe or unavailable administrative socket")

func privateDir(path string) bool {
	dir := filepath.Dir(path)
	real, err := filepath.EvalSymlinks(dir)
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || err != nil || real != dir {
		return false
	}
	fi, err := os.Lstat(dir)
	return err == nil && fi.Mode() == os.ModeDir|0700 && fi.Sys().(*syscall.Stat_t).Uid == uint32(os.Geteuid())
}

func ownSocket(fi os.FileInfo) bool {
	return fi.Mode() == os.ModeSocket|0600 && fi.Sys().(*syscall.Stat_t).Uid == uint32(os.Geteuid()) && fi.Sys().(*syscall.Stat_t).Nlink == 1
}

func sameUser(conn *net.UnixConn) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	var ok bool
	err = raw.Control(func(fd uintptr) {
		cred, e := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		ok = e == nil && cred.Uid == uint32(os.Geteuid())
	})
	return err == nil && ok
}

type listener struct {
	*net.UnixListener
	slots chan struct{}
}

// Serialize stale socket detection with bind, including installations that
// accidentally select the same path but have different database locks.
func listen(path string) (*listener, error) {
	if !privateDir(path) {
		return nil, errSocket
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return nil, errSocket
	}
	defer dir.Close()
	if syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return nil, errSocket
	}
	if fi, err := os.Lstat(path); err == nil {
		if !ownSocket(fi) {
			return nil, errSocket
		}
		c, err := net.DialTimeout("unix", path, time.Second)
		if err == nil {
			c.Close()
			return nil, errSocket
		}
		if !errors.Is(err, syscall.ECONNREFUSED) || os.Remove(path) != nil {
			return nil, errSocket
		}
	} else if !os.IsNotExist(err) {
		return nil, errSocket
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, errSocket
	}
	if os.Chmod(path, 0600) != nil {
		l.Close()
		return nil, errSocket
	}
	return &listener{l, make(chan struct{}, 16)}, nil
}

type boundedConn struct {
	net.Conn
	release func()
}

func (c *boundedConn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}

func (l *listener) Accept() (net.Conn, error) {
	for {
		conn, err := l.AcceptUnix()
		if err != nil {
			return nil, err
		}
		if sameUser(conn) {
			select {
			case l.slots <- struct{}{}:
				return &boundedConn{conn, sync.OnceFunc(func() { <-l.slots })}, nil
			default:
			}
		}
		conn.Close()
	}
}

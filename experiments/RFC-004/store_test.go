package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
)

func TestCrash(t *testing.T) {
	if kind := os.Getenv("RFC004_CHILD"); kind == "json" || kind == "sqlite" {
		s, err := open(".", kind, 0)
		must(err)
		v, err := s.load()
		must(err)
		change(&v, deadline)
		v.Devices[0].Inventory = "generation-2"
		must(os.WriteFile(".stage", []byte("synthetic"), 0600))
		if os.Getenv("POINT") == "staged" {
			must(syscall.Kill(os.Getpid(), syscall.SIGKILL))
		}
		must(os.Rename(".stage", "generation-2"))
		kill := func() { must(syscall.Kill(os.Getpid(), syscall.SIGKILL)) }
		must(s.save(v, 0, func() {
			if os.Getenv("POINT") == "before" {
				kill()
			}
		}))
		kill()
		return
	}
	for _, kind := range []string{"json", "sqlite"} {
		for _, point := range []string{"staged", "before", "after"} {
			t.Run(kind+"/"+point, func(t *testing.T) {
				dir := t.TempDir()
				must(os.WriteFile(filepath.Join(dir, "generation-1"), []byte("synthetic"), 0600))
				s, err := open(dir, kind, 10)
				must(err)
				s.close()
				cmd := exec.Command(os.Args[0], "-test.run=^TestCrash$")
				cmd.Dir = dir
				cmd.Env = append(os.Environ(), "RFC004_CHILD="+kind, "POINT="+point)
				var exit *exec.ExitError
				if err := cmd.Run(); !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
					t.Fatalf("expected SIGKILL: %v", err)
				}
				s, err = open(dir, kind, 0)
				must(err)
				defer s.close()
				v, err := s.load()
				must(err)
				if point != "after" {
					verify(v, 1, 0, "create")
					if v.Devices[0].Inventory != "generation-1" {
						t.Fatal("uncommitted rotation visible")
					}
				} else {
					verify(v, 2, deadline, "deny")
					if v.Devices[0].Inventory != "generation-2" {
						t.Fatal("rotation lost")
					}
				}
				_, err = os.Stat(filepath.Join(dir, v.Devices[0].Inventory))
				must(err)
			})
		}
	}
}

// The sole writer serializes metadata, key publication and backup. A snapshot
// alone cannot tell whether it predates a revocation on another server.
func TestRestore(t *testing.T) {
	for _, kind := range []string{"json", "sqlite"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			if _, err := open(dir, kind, 0); err == nil {
				t.Fatal("missing volume accepted")
			}
			s, err := open(dir, kind, 10)
			must(err)
			if _, err := open(dir, kind, 1); err == nil {
				t.Fatal("reinitialized")
			}
			var lock sync.Mutex
			var wg sync.WaitGroup
			backup := t.TempDir()
			for i := range 32 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					lock.Lock()
					defer lock.Unlock()
					v, err := s.load()
					must(err)
					until := int64(deadline)
					if i%2 == 0 {
						until = 0
					}
					change(&v, until)
					must(s.save(v, 0, func() {}))
					if v.Revision == 17 {
						// No open transaction or journal during offline copy.
						s.close()
						must(os.CopyFS(backup, os.DirFS(dir)))
						s, err = open(dir, kind, 0)
						must(err)
					}
				}()
			}
			wg.Wait()
			v, err := s.load()
			must(err)
			s.close()
			if v.Revision != 33 {
				t.Fatal("lost update")
			}
			old, err := open(backup, kind, 0)
			must(err)
			b, err := old.load()
			must(err)
			old.close()
			if b.Revision != 17 || b.Revision >= v.Revision || (b.LastAction == "deny") != (b.Devices[0].Until == deadline) {
				t.Fatal("inconsistent backup")
			}
			must(os.WriteFile(filepath.Join(dir, kind), []byte("corrupt"), 0600))
			if _, err := open(dir, kind, 0); err == nil {
				t.Fatal("corrupt state accepted")
			}
		})
	}
}

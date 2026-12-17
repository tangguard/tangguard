//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tangguard/tangguard/internal/storage"
)

func TestFirstRun(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	path := filepath.Join(root, "config.yaml")
	t.Setenv("TANGGUARD_CONFIG", path)
	t.Setenv("TANGGUARD_DATA_DIR", data)
	t.Setenv(storage.PinEnv, "")
	if err := os.Unsetenv(storage.PinEnv); err != nil {
		t.Fatal(err)
	}
	check := func(welcome bool) {
		t.Helper()
		var out, diag bytes.Buffer
		if code := run(nil, &out, &diag); code != 1 || out.Len() != 0 || diag.Len() == 0 || json.Valid(diag.Bytes()) == welcome {
			t.Fatalf("exit %d, diagnostic %q", code, diag.String())
		}
	}
	check(true)
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
		t.Fatal("startup wrote state")
	}
	if err := os.Mkdir(data, 0700); err != nil {
		t.Fatal(err)
	}
	check(true)
	if os.Geteuid() != 0 {
		if err := os.Chmod(data, 0000); err != nil {
			t.Fatal(err)
		}
		check(false)
		if err := os.Chmod(data, 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv(storage.PinEnv, "")
	check(false)
	if err := os.Unsetenv(storage.PinEnv); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, "state.lock"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	check(false)
	if err := os.WriteFile(path, []byte("invalid: config"), 0600); err != nil {
		t.Fatal(err)
	}
	check(false)
}

func TestBootstrapOverrides(t *testing.T) {
	root := t.TempDir()
	info, _, err := storage.Init(root, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(storage.PinEnv, info.InstanceID)
	t.Setenv("TANGGUARD_CONFIG", filepath.Join(root, "config.yaml"))
	t.Setenv("TANGGUARD_DATA_DIR", filepath.Join(root, "missing"))
	for _, key := range []string{"TANGGUARD_CONFIG", "TANGGUARD_DATA_DIR"} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, "")
			if code := run(nil, &bytes.Buffer{}, &bytes.Buffer{}); code != 2 {
				t.Fatal(code)
			}
		})
	}
	var diag bytes.Buffer
	if code := run(nil, &bytes.Buffer{}, &diag); code != 1 || !strings.Contains(diag.String(), storage.ErrMissing.Error()) {
		t.Fatal(code, diag.String())
	}
}

func TestPackagedGuidance(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guide")
	fallback := guidance(path)
	if !strings.Contains(fallback, "tangguardctl init") {
		t.Fatal(fallback)
	}
	for _, text := range []string{"", strings.Repeat("x", 16385), "\xff", "literal $HOME %s\n"} {
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		want := fallback
		if strings.HasPrefix(text, "literal") {
			want = strings.TrimSpace(text)
		}
		if got := guidance(path); got != want {
			t.Fatal("unexpected packaging guidance")
		}
	}
	link := path + "-link"
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if guidance(link) != fallback || emptyData(link) {
		t.Fatal("followed symlink")
	}
}

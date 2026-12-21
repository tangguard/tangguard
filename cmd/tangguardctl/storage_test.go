//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/tangguard/tangguard/internal/admin"
	"github.com/tangguard/tangguard/internal/storage"
)

func TestInitSocketMustBeAbsentForOfflineDefault(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.sock")
	if _, err := checkInitSocket(path, ""); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing", path); err != nil {
		t.Fatal(err)
	}
	if _, err := checkInitSocket(path, ""); err != admin.ErrUnavailable {
		t.Fatalf("unsafe socket must not permit initialization: %v", err)
	}
}

func TestStorageCLI(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	t.Setenv(storage.PinEnv, "")
	var id string
	for i, args := range [][]string{
		{"init", "--json"},
		{"init", root, "--json"},
		{"storage", "inspect", "--json", "--offline", root},
		{"storage", "check", "--offline", root, "--json"},
	} {
		var out, diag bytes.Buffer
		if code := run(args, &out, &diag); code != 0 || diag.Len() != 0 {
			t.Fatal(code, out.String(), diag.String())
		}
		var result struct {
			ID      string `json:"instance_id"`
			Changed bool   `json:"changed"`
			Schema  int    `json:"database_schema"`
			Version int    `json:"schema_version"`
			Pinned  bool   `json:"identity_pinned"`
		}
		if err := json.Unmarshal(out.Bytes(), &result); err != nil || result.Schema != storage.Schema || result.Version != 1 || result.ID == "" || result.Changed != (i == 0) || result.Pinned != (i != 0) {
			t.Fatal(err, out.String())
		}
		if i == 0 {
			id = result.ID
			t.Setenv(storage.PinEnv, id)
		} else if result.ID != id {
			t.Fatal("identity changed")
		}
	}
	var out, diag bytes.Buffer
	if code := run([]string{"storage", "check", "--offline", filepath.Join(root, "secret-canary"), "--json"}, &out, &diag); code != 1 || diag.Len() != 0 || out.String() != "{\"schema_version\":1,\"error\":\"storage_missing\"}\n" {
		t.Fatal(code, out.String(), diag.String())
	}
}

func TestNoImplicitOfflineAccess(t *testing.T) {
	root := t.TempDir()
	if _, _, err := storage.Init(root, ""); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(root, "missing.sock")
	for _, args := range [][]string{
		{"storage", "inspect", root}, {"storage", "check", "--offline", "--socket", sock},
		{"status", "--offline"}, {"init", "--socket", sock},
	} {
		var out, diag bytes.Buffer
		if code := run(args, &out, &diag); code != 2 {
			t.Fatal(args, code)
		}
	}
	var out, diag bytes.Buffer
	if code := run([]string{"storage", "check", "--socket", sock, "--json"}, &out, &diag); code != 1 || out.String() != "{\"schema_version\":1,\"error\":\"admin_unavailable\"}\n" {
		t.Fatal(code, out.String())
	}
}

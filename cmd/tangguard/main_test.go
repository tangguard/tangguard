//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/tangguard/tangguard/internal/storage"
)

func TestStartupFailsVisibly(t *testing.T) {
	t.Setenv(storage.PinEnv, "configured")
	t.Setenv("TANGGUARD_CONFIG", filepath.Join(t.TempDir(), "absent"))
	var out, diag bytes.Buffer
	if code := run(nil, &out, &diag); code != 1 || out.Len() != 0 {
		t.Fatalf("exit %d, stdout %q", code, out.String())
	}
	var log struct{ Level, Msg string }
	if err := json.Unmarshal(diag.Bytes(), &log); err != nil || log.Level != "ERROR" || log.Msg == "" {
		t.Fatalf("expected JSON error, got %q", diag.String())
	}
}

func TestValidFileCannotStartService(t *testing.T) {
	t.Setenv(storage.PinEnv, "")
	raw, err := os.ReadFile("../../examples/config/unattended.yaml")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "test.yaml")
	if err := os.WriteFile(path, append(raw, []byte("\nlogging: {format: text, level: warn}\n")...), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TANGGUARD_CONFIG", path)
	var out, diag bytes.Buffer
	if code := run(nil, &out, &diag); code != 1 || out.Len() != 0 || json.Valid(diag.Bytes()) || !bytes.Contains(diag.Bytes(), []byte("registrations not checked")) {
		t.Fatal(code, diag.String())
	}
}

func TestPinnedStartup(t *testing.T) {
	root := t.TempDir()
	_, _, err := storage.Init(root, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TANGGUARD_CONFIG", filepath.Join(root, "config.yaml"))
	t.Setenv("TANGGUARD_DATA_DIR", filepath.Join(root, "data"))
	for _, tc := range []struct{ pin, msg string }{
		{"", "invalid_instance_pin"}, {"secret-canary", "invalid_instance_pin"},
		{"11111111-1111-4111-8111-111111111111", "invalid_instance_pin"},
	} {
		t.Setenv(storage.PinEnv, tc.pin)
		var out, diag bytes.Buffer
		if code := run(nil, &out, &diag); code != 1 || out.Len() != 0 || !bytes.Contains(diag.Bytes(), []byte(tc.msg)) || bytes.Contains(diag.Bytes(), []byte("secret-canary")) {
			t.Fatal(code, diag.String())
		}
	}
}

func TestArguments(t *testing.T) {
	for _, arg := range []string{"-h", "--help", "--version"} {
		var out, diag bytes.Buffer
		if code := run([]string{arg}, &out, &diag); code != 0 || out.Len() == 0 || diag.Len() != 0 {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", arg, code, out.String(), diag.String())
		}
	}
	for _, arg := range []string{"--config", "--data-dir", "--version"} {
		var out, diag bytes.Buffer
		if code := run([]string{arg, "canary"}, &out, &diag); code != 2 || out.Len() != 0 || bytes.Contains(diag.Bytes(), []byte("canary")) {
			t.Fatalf("unexpected argument handling: %d %q %q", code, out.String(), diag.String())
		}
	}
}

func TestOccupiedRecoveryListener(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	root := t.TempDir()
	info, _, err := storage.Init(root, "")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "config.yaml")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.Replace(raw, []byte(`listen: ":9090"`), []byte(`listen: "`+l.Addr().String()+`"`), 1)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(storage.PinEnv, info.InstanceID)
	data := filepath.Join(root, "data")
	var diag bytes.Buffer
	if code := startup(path, data, &diag); code != 1 || !bytes.Contains(diag.Bytes(), []byte("cannot bind recovery.listen")) {
		t.Fatalf("unexpected startup: %d %s", code, diag.String())
	}
	if _, err := storage.Inspect(data, info.InstanceID); err != nil {
		t.Fatalf("storage still held: %v", err)
	}
}

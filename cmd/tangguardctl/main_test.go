//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestVersionJSON(t *testing.T) {
	var out, diag bytes.Buffer
	if code := run([]string{"version", "--json"}, &out, &diag); code != 0 || diag.Len() != 0 {
		t.Fatalf("exit %d, stderr %q", code, diag.String())
	}
	var fields map[string]any
	if err := json.Unmarshal(out.Bytes(), &fields); err != nil {
		t.Fatal(err)
	}
	_, revision := fields["revision"]
	sqliteVersion, _ := fields["sqlite_version"].(string)
	if len(fields) != 7 || !revision || sqliteVersion == "" || fields["schema_version"] != float64(1) ||
		fields["version"] == nil || fields["go_version"] != runtime.Version() ||
		fields["os"] != "linux" || fields["arch"] != runtime.GOARCH {
		t.Fatalf("unexpected version schema: %v", fields)
	}
}

func TestHumanOutput(t *testing.T) {
	for _, arg := range []string{"-h", "--help", "--version", "version"} {
		var out, diag bytes.Buffer
		if code := run([]string{arg}, &out, &diag); code != 0 || out.Len() == 0 || diag.Len() != 0 || json.Valid(out.Bytes()) {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", arg, code, out.String(), diag.String())
		}
	}
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{nil, {"unknown"}, {"--json"}, {"storage", "init", t.TempDir()}, {"version", "--json=false"}, {"version", "--json", "canary"}} {
		var out, diag bytes.Buffer
		if code := run(args, &out, &diag); code != 2 || out.Len() != 0 || diag.Len() == 0 || bytes.Contains(diag.Bytes(), []byte("canary")) {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, out.String(), diag.String())
		}
	}
}

func TestOutputFailure(t *testing.T) {
	reader, writer := io.Pipe()
	reader.Close()
	if code := run([]string{"version", "--json"}, writer, io.Discard); code != 1 {
		t.Fatalf("exit %d", code)
	}
}

func TestValidate(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "private-path")
	if err := os.WriteFile(bad, []byte("private-field: private-content\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path string
		code int
	}{
		{"../../examples/config/unattended.yaml", 0},
		{"../../examples/config/fleet.yaml", 0},
		{bad, 1}, {bad + "-missing", 1},
	} {
		var out, diag bytes.Buffer
		args := []string{"config", "validate", "--file", tc.path}
		if code := run(append(args, "--json"), &out, &diag); code != tc.code || diag.Len() != 0 || bytes.Contains(out.Bytes(), []byte("private")) {
			t.Fatal(code, out.String(), diag.String())
		}
		var data map[string]any
		if err := json.Unmarshal(out.Bytes(), &data); err != nil || data["schema_version"] != float64(1) || data["file_valid"] != (tc.code == 0) || data["registrations_checked"] != false || (data["error"] != nil) != (tc.code != 0) {
			t.Fatal(out.String())
		}
		out.Reset()
		if code := run(args, &out, &diag); code != tc.code || bytes.Contains(diag.Bytes(), []byte("private")) || (tc.code == 0) != bytes.Contains(out.Bytes(), []byte("registrations not checked")) {
			t.Fatal(code, out.String(), diag.String())
		}
	}
	for _, flags := range [][]string{{"--file"}, {"--file", "--json"}, {"--json", "--json"}, {"--file", "a", "--file", "b"}} {
		if code := run(append([]string{"config", "validate"}, flags...), io.Discard, io.Discard); code != 2 {
			t.Fatal(flags)
		}
	}
}

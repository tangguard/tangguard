//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"io"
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
	if len(fields) != 6 || !revision || fields["schema_version"] != float64(1) ||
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
	for _, args := range [][]string{nil, {"unknown"}, {"--json"}, {"version", "--json=false"}, {"version", "--json", "canary"}} {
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

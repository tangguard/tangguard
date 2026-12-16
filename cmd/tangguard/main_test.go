//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestStartupFailsVisibly(t *testing.T) {
	var out, diag bytes.Buffer
	if code := run(nil, &out, &diag); code != 1 || out.Len() != 0 {
		t.Fatalf("exit %d, stdout %q", code, out.String())
	}
	var log struct{ Level, Msg string }
	if err := json.Unmarshal(diag.Bytes(), &log); err != nil || log.Level != "ERROR" || log.Msg == "" {
		t.Fatalf("expected JSON error, got %q", diag.String())
	}
}

func TestArguments(t *testing.T) {
	for _, arg := range []string{"-h", "--help", "--version"} {
		var out, diag bytes.Buffer
		if code := run([]string{arg}, &out, &diag); code != 0 || out.Len() == 0 || diag.Len() != 0 {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", arg, code, out.String(), diag.String())
		}
	}
	var out, diag bytes.Buffer
	if code := run([]string{"--version", "canary"}, &out, &diag); code != 2 || out.Len() != 0 || bytes.Contains(diag.Bytes(), []byte("canary")) {
		t.Fatalf("unexpected argument handling: %d %q %q", code, out.String(), diag.String())
	}
}

//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/tangguard/tangguard/internal/admin"
	"github.com/tangguard/tangguard/internal/storage"
)

func TestLifecycleCommands(t *testing.T) {
	for _, args := range []string{"suspend Bad", "resume", "suspend home --dry-run", "remove home --yes", "revoke home --json", "remove home --confirm-backend-id bad", "remove home --dry-run --confirm-backend-id AAAAAAAAAAAAAAAAAAAAAA", "pair home --reactivate --request canary"} {
		var out, diag bytes.Buffer
		if code := run(strings.Fields("backend "+args), &out, &diag); code != 2 || out.Len() != 0 || strings.Contains(diag.String(), "canary") {
			t.Fatal(args, code)
		}
	}
	for _, op := range []string{"resume", "suspend", "revoke", "remove"} {
		var out, diag bytes.Buffer
		if code := run([]string{"backend", op, "--help"}, &out, &diag); code != 0 || !strings.Contains(out.String(), "--json") || !strings.Contains(out.String(), "--socket") {
			t.Fatal(op, code)
		}
	}
	var out, diag bytes.Buffer
	if code := run([]string{"__completeNoDesc", "backend", "remove", "home", "--"}, &out, &diag); code != 0 || !strings.Contains(out.String(), "--confirm-backend-id") {
		t.Fatal(code)
	}
}

func TestLifecycleConfirmation(t *testing.T) {
	const id = "AAAAAAAAAAAAAAAAAAAAAA"
	const pin = "550e8400-e29b-41d4-a716-446655440000"
	for _, op := range []string{"revoke", "remove"} {
		r := storage.BackendRequest{Action: op, Alias: "home"}
		l := &storage.BackendLifecycle{Action: op, Alias: "home", ID: id, State: "active", Configured: 3, Digest: strings.Repeat("b", 64)}
		calls := 0
		query := func(_ string, in storage.BackendRequest) (admin.Response, error) {
			if in.Confirm != nil {
				calls++
				if in.Pin != pin || in.Confirm.ID != id || in.Confirm.Digest != l.Digest {
					t.Fatal("unbound confirmation")
				}
				return admin.Response{}, storage.ErrStale
			}
			return admin.Response{Storage: storage.Info{InstanceID: pin}, Backend: &storage.BackendReport{Lifecycle: l}}, nil
		}
		noPrompt := func(string, io.Writer, string) bool { t.Fatal("unexpected prompt"); return false }
		o := lifecycleOptions{dry: true, json: true}
		res, err := o.run(r, io.Discard, query, noPrompt)
		var out bytes.Buffer
		if err != nil || o.write(&out, res) != nil || !json.Valid(out.Bytes()) || strings.Contains(out.String(), "digest") || !strings.Contains(out.String(), `"dry_run":true`) || !strings.Contains(out.String(), id) {
			t.Fatal("dry run", err)
		}
		o = lifecycleOptions{id: "AQEBAQEBAQEBAQEBAQEBAQ"}
		if _, err := o.run(r, io.Discard, query, noPrompt); err != storage.ErrStale || calls != 0 {
			t.Fatal("wrong ID", err)
		}
		o.id = ""
		for _, accept := range []bool{false, true} {
			_, err := o.run(r, io.Discard, query, func(prompt string, _ io.Writer, phrase string) bool {
				if !strings.Contains(prompt, id) || !strings.Contains(prompt, "Configured devices: 3") ||
					op == "remove" && (phrase != "remove home" || !strings.Contains(prompt, "YAML")) ||
					op == "revoke" && (phrase != "" || !strings.Contains(prompt, "[y/N]")) {
					t.Fatal(prompt)
				}
				return accept
			})
			if !accept && (err == nil || calls != 0) || accept && (err != storage.ErrStale || calls != 1) {
				t.Fatal("unexpected retry or mutation", err)
			}
		}
		o.id = id
		if _, err := o.run(r, io.Discard, query, noPrompt); err != storage.ErrStale || calls != 2 {
			t.Fatal("automation", err)
		}
	}
}

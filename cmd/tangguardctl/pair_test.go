//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tangguard/tangguard/internal/admin"
	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/pki"
	"github.com/tangguard/tangguard/internal/storage"
)

func vectorRequest(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/protocol/v1/public.json")
	var vectors map[string]string
	if err != nil || json.Unmarshal(raw, &vectors) != nil {
		t.Fatal(err)
	}
	body := "tgcsr1_" + vectors[name]
	return body + "." + pki.Digest([]byte(body))
}

func TestPairCommandArguments(t *testing.T) {
	for _, args := range []string{"home", "Bad --request canary", "home --request canary --request-file foo", "home --request canary --dry-run --yes", "home --request canary --request canary", "home --request canary --yes --yes"} {
		var out, diag bytes.Buffer
		if code := run(strings.Fields("backend pair "+args), &out, &diag); code != 2 || out.Len() != 0 || strings.Contains(diag.String(), "canary") {
			t.Fatal(code)
		}
	}
	var out, diag bytes.Buffer
	if code := run([]string{"backend", "pair", "--help"}, &out, &diag); code != 0 || !strings.Contains(out.String(), "--request-file") {
		t.Fatal(code)
	}
}

type shortReview struct{}

func (shortReview) Write(b []byte) (int, error) { return len(b) - 1, nil }

func TestPairWorkflow(t *testing.T) {
	t.Run("replacement", func(t *testing.T) { pairWorkflow(t, false) })
	t.Run("reactivation", func(t *testing.T) { pairWorkflow(t, true) })
}

func pairWorkflow(t *testing.T, reactivate bool) {
	root := t.TempDir()
	info, _, err := storage.Init(root, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(storage.PinEnv, info.InstanceID)
	s, err := storage.Open(filepath.Join(root, "data"), info.InstanceID)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	f, err := config.ReadFile(filepath.Join(root, "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	f.Backend = &config.Listener{Listen: ":9443", PublicURL: "wss://server.example"}
	f.Policies["spare"] = config.Policy{Approval: config.Approval{Mode: "required"}, Backends: map[string]config.Permissions{"home": {Observe: true, Respond: true, AllowOverride: true}}}
	if err := s.InitBackend(info, f); err != nil {
		t.Fatal(err)
	}
	query := func(_ string, r storage.PairRequest) (admin.Response, error) {
		info, p, text, err := s.Pair(f, r)
		return admin.Response{Storage: info, Preview: p, Pairing: text}, err
	}
	noPrompt := func(string, io.Writer) bool { t.Fatal("unexpected prompt"); return false }
	var out, diag bytes.Buffer
	o := pairOptions{request: vectorRequest(t, "csr"), dry: true}
	if err := o.run("home", &out, &diag, query, noPrompt); err != nil || out.Len() != 0 {
		t.Fatal(err)
	}
	for _, want := range []string{"Policy spare", "No assigned devices", "retained and future", "local and other", "future devices", "After enrollment: 0"} {
		if !strings.Contains(diag.String(), want) {
			t.Fatal(want)
		}
	}
	o.dry = false
	if err := o.run("home", &out, shortReview{}, query, noPrompt); err == nil {
		t.Fatal("accepted incomplete preview")
	}
	confirm := func(prompt string, _ io.Writer) bool {
		if !strings.Contains(prompt, "[y/N]") || s.Info().Revision != 2 {
			t.Fatal("unexpected confirmation")
		}
		return false
	}
	if err := o.run("home", &out, &diag, query, confirm); err == nil || out.Len() != 0 || s.Info().Revision != 2 {
		t.Fatal("decline")
	}
	if err := o.run("home", &out, &diag, query, func(string, io.Writer) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "tgpair1_") || bytes.Count(out.Bytes(), []byte("\n")) != 1 || s.Info().Revision != 3 {
		t.Fatal("response framing")
	}
	out.Reset()
	v, err := s.Backends(f)
	if err != nil {
		t.Fatal(err)
	}
	id := v.ByAlias["home"].ID
	want := "previous credential"
	if reactivate {
		want = "Reactivate revoked backend"
		revoke := storage.BackendRequest{Action: "revoke", Alias: "home", Pin: info.InstanceID}
		_, review, _, err := s.BackendAdmin(f, revoke)
		if err != nil {
			t.Fatal(err)
		}
		revoke.Confirm = &storage.BackendConfirmation{ID: id, Digest: review.Lifecycle.Digest}
		if _, _, _, err := s.BackendAdmin(f, revoke); err != nil {
			t.Fatal(err)
		}
		restore := pairOptions{request: vectorRequest(t, "renewal_csr"), replace: true, reactivate: true, dry: true}
		var reviewText bytes.Buffer
		if err := restore.run("home", &out, &reviewText, query, noPrompt); err != nil || !strings.Contains(reviewText.String(), "Reactivate revoked backend") ||
			!strings.Contains(reviewText.String(), id) || !strings.Contains(reviewText.String(), "remain invalid") || out.Len() != 0 {
			t.Fatal("reactivation review", err)
		}
	}
	before := s.Info()
	path := filepath.Join(root, "request")
	o = pairOptions{file: path, replace: true, reactivate: reactivate, yes: true}
	text := vectorRequest(t, "renewal_csr")
	for _, suffix := range []string{"\n\n", " ", "\x00", "\nextra", strings.Repeat("x", 11003), "\r\n"} {
		if err := os.WriteFile(path, []byte(text+suffix), 0600); err != nil {
			t.Fatal(err)
		}
		err := o.run("home", &out, &diag, query, noPrompt)
		if (err == nil) != (suffix == "\r\n") {
			t.Fatal("file validation", err)
		}
	}
	if !strings.Contains(diag.String(), want) || !strings.Contains(diag.String(), "Backend ID: "+id) || strings.Contains(diag.String(), "tgcsr1_") || strings.Contains(diag.String(), "tgpair1_") || s.Info().Revision != before.Revision+1 || bytes.Count(out.Bytes(), []byte("\n")) != 1 {
		t.Fatal("replacement output")
	}
}

func TestHostPairFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "request with spaces")
	text := vectorRequest(t, "csr")
	for _, engine := range []string{"podman", "docker"} {
		if err := os.WriteFile(filepath.Join(dir, engine), []byte("#!/bin/sh\nprintf '%s\\n' \"$@\"\n"), 0700); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "-c", strings.ReplaceAll(hostWrapper, "@ENGINE@", engine), "wrapper", "backend", "pair", "--request-file", "missing", "--help")
		cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
		if got, err := cmd.Output(); err != nil || string(got) != "exec\ntangguard\ntangguardctl\nbackend\npair\n--help\n" {
			t.Fatal(engine, err)
		}
		for _, suffix := range []string{"", "\n", "\r\n", "\n\n", "\x00", "\r", strings.Repeat("X", 11003)} {
			if err := os.WriteFile(path, []byte(text+suffix), 0600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("sh", "-c", strings.ReplaceAll(hostWrapper, "@ENGINE@", engine), "wrapper", "backend", "pair", "home", "--request-file", path, "--dry-run")
			cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
			got, err := cmd.Output()
			if suffix == "" || suffix == "\n" || suffix == "\r\n" {
				if err != nil || string(got) != "exec\ntangguard\ntangguardctl\nbackend\npair\nhome\n--request\n"+text+"\n--dry-run\n" {
					t.Fatal(engine, err, len(got))
				}
			} else if err == nil || len(got) != 0 {
				t.Fatal("forwarded invalid host file")
			}
		}
	}
}

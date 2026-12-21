//go:build linux

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/storage"
)

func TestFreshDeployment(t *testing.T) {
	t.Setenv(storage.PinEnv, "")
	root := t.TempDir()
	var out, diag bytes.Buffer
	if run([]string{"init", root, "--host-directory", "/srv/test.install"}, &out, &diag) != 0 {
		t.Fatal(diag.String())
	}
	read := func(name string) string {
		t.Helper()
		path := filepath.Join(root, name)
		fi, err := os.Lstat(path)
		want := os.FileMode(0600)
		if name == "shell/tangguardctl-podman" || name == "shell/tangguardctl-docker" {
			want = 0700
		}
		if err != nil || fi.Mode() != want {
			t.Fatalf("unsafe or missing %s: %v", name, err)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	info, err := storage.Inspect(filepath.Join(root, "data"), "")
	if err != nil || read("instance.env") != storage.PinEnv+"="+info.InstanceID+"\nTANGGUARD_PUBLIC_URL=http://127.0.0.1:9090\n" {
		t.Fatal("wrong deployment identity", err)
	}
	cfg, err := config.ReadFile(filepath.Join(root, "config.yaml"))
	if err != nil || len(cfg.Policies) != 2 {
		t.Fatal("invalid starter", err)
	}
	for _, mode := range []string{"rootless", "system"} {
		unit := read("quadlet/" + mode + "/tangguard.container")
		if !strings.Contains(unit, "EnvironmentFile=/srv/test.install/instance.env") ||
			!strings.Contains(unit, "Volume=/srv/test.install/config.yaml:/etc/tangguard/config.yaml:ro,Z") ||
			!strings.Contains(unit, "Volume=/srv/test.install/data:/var/lib/tangguard:rw,Z") ||
			!strings.Contains(unit, "PublishPort=127.0.0.1:9090:9090") ||
			strings.Contains(unit, "UserNS=keep-id") != (mode == "rootless") ||
			strings.Contains(unit, "@") || strings.Contains(unit, root) {
			t.Fatal(unit)
		}
	}
	if !strings.Contains(read("compose.yaml"), "env_file: ./instance.env") ||
		!strings.Contains(read("README.md"), startInstructions) || !strings.Contains(out.String(), startInstructions) {
		t.Fatal("missing startup instructions or identity")
	}
	if fi, err := os.Stat(filepath.Join(root, "shell")); err != nil || fi.Mode().Perm() != 0700 {
		t.Fatal("missing or unsafe shell directory", err)
	}
	for shell, ext := range map[string]string{"bash": "bash", "zsh": "zsh", "fish": "fish", "powershell": "ps1"} {
		var script bytes.Buffer
		if run([]string{"completion", shell}, &script, &diag) != 0 || script.Len() == 0 ||
			read("shell/tangguardctl."+ext) != script.String() {
			t.Fatalf("generated %s script differs from CLI output: %s", shell, diag.String())
		}
	}
	for _, engine := range []string{"podman", "docker"} {
		if !strings.Contains(read("shell/tangguardctl-"+engine), engine+` exec tangguard tangguardctl "$@"`) {
			t.Fatal("missing non-interactive wrapper for", engine)
		}
	}
	if err := os.Remove(filepath.Join(root, "shell/tangguardctl.bash")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "compose.yaml"), []byte("managed"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "instance.env")); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if run([]string{"init", root}, &out, &diag) != 0 || read("compose.yaml") != "managed" ||
		strings.Contains(out.String(), startInstructions) {
		t.Fatal(out.String(), diag.String())
	}
	if _, err := os.Lstat(filepath.Join(root, "instance.env")); !os.IsNotExist(err) {
		t.Fatal("init must not recreate a missing pin")
	}
	if _, err := os.Lstat(filepath.Join(root, "shell/tangguardctl.bash")); !os.IsNotExist(err) {
		t.Fatal("init must not recreate removed shell files")
	}
}

func TestInitPublicURL(t *testing.T) {
	t.Setenv(storage.PinEnv, "")
	root := t.TempDir()
	for _, origin := range []string{"http://user@example.com", "http://example.org\nOTHER=1", "https://example.org"} {
		var out, diag bytes.Buffer
		if run([]string{"init", root, "--public-url", origin, "--json"}, &out, &diag) != 1 ||
			out.String() != "{\"schema_version\":1,\"error\":\"invalid_configuration\"}\n" || diag.Len() != 0 {
			t.Fatal(out.String(), diag.String())
		}
		if files, err := os.ReadDir(root); err != nil || len(files) != 0 {
			t.Fatal("invalid origin wrote files", files, err)
		}
	}
	var out, diag bytes.Buffer
	if run([]string{"init", root, "--public-url", "http://example.org:9090"}, &out, &diag) != 0 {
		t.Fatal(diag.String())
	}
	env, err := os.ReadFile(filepath.Join(root, "instance.env"))
	if err != nil || !bytes.Contains(env, []byte("TANGGUARD_PUBLIC_URL=http://example.org:9090\n")) {
		t.Fatal("wrong deployment origin", err)
	}
	f, err := config.ReadFile(filepath.Join(root, "config.yaml"))
	if err != nil || f.Recovery.PublicURL != "" {
		t.Fatal("origin leaked into policy", err)
	}
}

func TestMinimalAndUnsafeDeployment(t *testing.T) {
	t.Setenv(storage.PinEnv, "")
	root := t.TempDir()
	var out, diag bytes.Buffer
	for _, path := range []string{"/", "/srv/a:b", "/srv/%h", "/srv/a\nExecStart=/bin/true", "/a/../b", "/a b"} {
		if run([]string{"init", root, "--host-directory", path}, &out, &diag) != 2 {
			t.Errorf("accepted %q", path)
		}
	}
	for _, args := range [][]string{{"init", root, "--no-deployment"}, {"init", root}} {
		if run(args, &out, &diag) != 0 {
			t.Fatal(diag.String())
		}
		entries, err := os.ReadDir(root)
		if err != nil || len(entries) != 2 || entries[0].Name() != "config.yaml" || entries[1].Name() != "data" {
			t.Fatal(entries, err)
		}
	}
}

func TestInitDiagnostics(t *testing.T) {
	t.Setenv(storage.PinEnv, "")
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "private-canary"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		mode os.FileMode
		hint string
	}{{0775, "chmod 700"}, {0700, "Unexpected files"}} {
		if err := os.Chmod(root, tc.mode); err != nil {
			t.Fatal(err)
		}
		var out, diag bytes.Buffer
		if run([]string{"init", root}, &out, &diag) != 1 || out.Len() != 0 ||
			!strings.Contains(diag.String(), tc.hint) || strings.Contains(diag.String(), "private-canary") {
			t.Fatal(diag.String())
		}
		diag.Reset()
		if run([]string{"init", root, "--json"}, &out, &diag) != 1 || diag.Len() != 0 ||
			out.String() != "{\"schema_version\":1,\"error\":\"unsafe_storage\"}\n" {
			t.Fatal(out.String(), diag.String())
		}
	}
}

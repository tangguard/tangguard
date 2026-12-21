package config

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const minimal = `version: 1
recovery: {listen: ":9090", public_url: "http://example.org"}
policies: {automation: {approval: {mode: none}}}
`

func TestLoad(t *testing.T) {
	for _, input := range []string{minimal, "---\n" + minimal + "...\n", strings.Replace(minimal, "automation", `"on"`, 1), minimal + strings.Repeat("#", maxBytes-len(minimal))} {
		f, err := Load(strings.NewReader(input))
		if err != nil || f.Admin.Socket != "/run/tangguard/admin.sock" || f.Logging.Format != "json" || f.Logging.Level != "info" {
			t.Fatal(err)
		}
	}
}

func TestDeploymentOrigin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	for _, tc := range []struct {
		recovery, origin string
		valid            bool
	}{
		{`{}`, "", true},
		{`{}`, "http://[2001:db8::1]:9090", true},
		{`{}`, "http://private/", false},
		{`{}`, "https://private", false},
		{`{trusted_proxies: ["127.0.0.1/32"]}`, "https://example.org", true},
		{`{public_url: "http://old.example"}`, "http://new.example", true},
		{`{public_url: "http://old.example"}`, "", true},
	} {
		t.Setenv(PublicURLEnv, tc.origin)
		raw := strings.Replace(minimal, `{listen: ":9090", public_url: "http://example.org"}`, tc.recovery, 1)
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		f, err := ReadDeployment(path)
		if tc.valid {
			if err != nil || f.Recovery.PublicURL != tc.origin || f.Recovery.Listen != ":9090" {
				t.Fatal(tc, f.Recovery, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), PublicURLEnv) || strings.Contains(err.Error(), "private") {
			t.Fatal(tc, err)
		}
	}
}

func TestStrictYAML(t *testing.T) {
	for name, input := range map[string]string{
		"empty": "", "null": "null", "bad utf8": minimal + "#\xff", "nul": minimal + "\x00",
		"oversize":              minimal + strings.Repeat("#", maxBytes-len(minimal)+1),
		"extra document":        minimal + "---\n" + minimal,
		"empty second document": minimal + "---\n",
		"unknown":               minimal + "private-field: private-content\n",
		"unknown nested":        strings.Replace(minimal, "mode: none", "mode: none, private: true", 1),
		"removed denial timer":  strings.Replace(minimal, "mode: none", "mode: required, backend: home, denial_cooldown: 12h", 1),
		"device":                minimal + "devices: {}\n", "backend registration": minimal + "backends: {}\n",
		"directive":       "%YAML 1.1\n---\n" + minimal,
		"tag":             strings.Replace(minimal, "none", "!!str none", 1),
		"nonspecific tag": strings.Replace(minimal, "none", "! none", 1),
		"anchor":          strings.Replace(minimal, "none", "&x none", 1),
		"merge":           strings.Replace(minimal, "mode: none", "<<: {mode: none}", 1),
		"alias":           minimal + "admin: &x {}\nlogging: *x\n",
		"key alias":       strings.Replace(minimal, "mode: none", `mode: none, "m\u006fde": none`, 1),
		"complex key":     strings.Replace(minimal, "automation", "[a,b]", 1),
		"ambiguous name":  strings.Replace(minimal, "automation", "on", 1),
		"numeric key":     strings.Replace(minimal, "automation", "123", 1),
		"implicit bool":   strings.Replace(minimal, "automation", "true", 1),
		"null field":      minimal + "backend: null\n",
		"deep":            minimal + "extra: " + strings.Repeat("[", 2000) + strings.Repeat("]", 2000),
		"empty proxies":   strings.Replace(minimal, "listen:", "trusted_proxies: [], listen:", 1),
		"empty listener":  strings.Replace(minimal, ":9090", "", 1),
		"empty origin":    strings.Replace(minimal, "http://example.org", "", 1),
		"malformed":       minimal + "private: [",
	} {
		t.Run(name, func(t *testing.T) {
			f, err := Load(strings.NewReader(input))
			if err == nil || f.Version != 0 || strings.Contains(err.Error(), "private") {
				t.Fatalf("unexpected result: %v", err)
			}
		})
	}
	for _, version := range []string{`"1"`, `01`, `+1`, `1.0`, `true`, `null`, `0x1`} {
		if _, err := Load(strings.NewReader(strings.Replace(minimal, "version: 1", "version: "+version, 1))); err == nil {
			t.Error(version)
		}
	}
}

func TestYAMLPolicyTypes(t *testing.T) {
	const protected = "mode: required, backend: home, max_recoveries: 2, grant_lifetime: 1m"
	raw := strings.Replace(minimal, "mode: none", protected, 1)
	f, err := Load(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	got, err := f.Policies["automation"].Approval.resolve("approval")
	if err != nil || got.MaxRecoveries != 2 || got.Grant.Seconds() != 60 || got.Inactivity.Seconds() != 120 {
		t.Fatal(got, err)
	}
	for _, bad := range []string{`"2"`, `02`, `+2`, `2.0`, `null`, `false`, `18446744073709551618`} {
		if _, err := Load(strings.NewReader(strings.Replace(raw, "recoveries: 2", "recoveries: "+bad, 1))); err == nil {
			t.Error(bad)
		}
	}
	for _, bad := range []string{`"true"`, `TRUE`, `yes`, `0`, `null`} {
		rotation := "key_rotation: {enabled: " + bad + "}, approval:"
		if _, err := Load(strings.NewReader(strings.Replace(raw, "approval:", rotation, 1))); err == nil {
			t.Error(bad)
		}
	}
}

func FuzzLoad(f *testing.F) {
	for _, seed := range []string{minimal, "", minimal + "---\n", "a: &a [*a]", "version: !!str 1"} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := Load(bytes.NewReader(data))
		if err == nil && got.Validate() != nil {
			t.Fatal("invalid configuration escaped preflight")
		}
		if err != nil && (got.Version != 0 || len(err.Error()) > 256) {
			t.Fatal("partial result or unbounded error")
		}
	})
}

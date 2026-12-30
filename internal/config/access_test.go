package config

import (
	"strings"
	"testing"
)

func TestBackendYAML(t *testing.T) {
	input := func(value string) string {
		return strings.Replace(minimal, "approval: {mode: none}", "approval: {mode: required}, backends: "+value, 1)
	}
	for _, bad := range []string{
		`null`, `[]`, `{home: null}`, `{home: {}}`, `{home: {observe: false}}`,
		`{"*": {observe: true}}`, `{Home: {observe: true}}`, `{private: {admin: true}}`,
		`{home: {observe: true}, "home": {respond: true}}`,
		`{home: {respond: true, "respond": false}}`,
		`{home: {observe: true, allow_override: true}}`,
		`{home: {observe: true, respond: "false"}}`, `{home: {respond: yes}}`,
		`{home: {observe: TRUE}}`, `{home: {respond: true, allow_override: 1}}`,
		`{home: {observe: true, respond: null}}`,
	} {
		if f, err := Load(strings.NewReader(input(bad))); err == nil || f.Version != 0 || strings.Contains(err.Error(), "private") {
			t.Errorf("%s: %v", bad, err)
		}
	}
	if f, err := Load(strings.NewReader(input("{}"))); err != nil || f.HasBackendConfig() {
		t.Fatal(f, err)
	}
	f, err := ReadFile("../../examples/config/fleet.yaml")
	if err != nil || !f.HasBackendConfig() ||
		f.Policies["automation"].Backends["homeassistant"] != (Permissions{Observe: true}) ||
		f.Policies["protected"].Backends["slack"] != (Permissions{Respond: true}) ||
		f.Policies["protected"].Backends["homeassistant"] != (Permissions{Observe: true, Respond: true, AllowOverride: true}) {
		t.Fatal(f, err)
	}
}

func TestBackendPermissionMatrix(t *testing.T) {
	for _, mode := range []string{"none", "required"} {
		for flags := range 8 {
			f, s := fleet()
			p := Permissions{Observe: flags&1 != 0, Respond: flags&2 != 0, AllowOverride: flags&4 != 0}
			f.Policies["protected"] = Policy{Approval: Approval{Mode: mode}, Backends: map[string]Permissions{"home": p}}
			a, err := f.ResolveAccess(s)
			valid := flags == 1 || mode == "required" && (flags == 2 || flags == 3 || flags == 6 || flags == 7)
			if (err == nil) != valid {
				t.Fatalf("%s %+v: %v", mode, p, err)
			}
			if valid && (a.Configured("protected", "home") != p || a.Effective("original", "b") != p) {
				t.Fatal("lost permissions", mode, p)
			}
			if !valid && a.Effective("original", "b") != (Permissions{}) {
				t.Fatal("partial access after rejection")
			}
		}
	}
}

func TestBackendAccessLifecycle(t *testing.T) {
	f, s := fleet()
	none := Permissions{}
	observe := Permissions{Observe: true}
	respond := Permissions{Respond: true}
	all := Permissions{Observe: true, Respond: true, AllowOverride: true}
	f.Policies["automation"] = Policy{Approval: Approval{Mode: "none"}, Backends: map[string]Permissions{"home": observe}}
	f.Policies["protected"].Backends["home"] = all
	f.Policies["protected"].Backends["chat"] = respond
	f.Policies["future"] = Policy{Approval: Approval{Mode: "required"}, Backends: map[string]Permissions{"home": respond}}
	resolve := func() Access {
		t.Helper()
		a, err := f.ResolveAccess(s)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	s.Backends = nil
	if a := resolve(); a.Configured("future", "home") != respond || a.Configured("protected", "home") != all ||
		a.Effective("home", "b") != none || a.Effective("original", "b") != none {
		t.Fatal("unpaired access")
	}
	s.Backends = []Backend{{"original", "home", Active}, {"second", "chat", Active}, {"third", "unused", Active}}
	first := resolve()
	if first.Effective("original", "a") != observe || first.Effective("original", "b") != all ||
		first.Effective("second", "b") != respond || first.Effective("second", "a") != none ||
		first.Effective("third", "b") != none || first.Effective("home", "b") != none ||
		first.Effective("original", "unknown") != none {
		t.Fatal("incorrect device or registration scope")
	}
	for _, state := range []BackendState{Suspended, Revoked} {
		s.Backends[0].State = state
		if a := resolve(); a.Configured("protected", "home") != all || a.Effective("original", "b") != none || a.Effective("second", "b") != respond {
			t.Fatal(state)
		}
	}
	s.Backends[0] = Backend{"replacement", "home", Active}
	if a := resolve(); a.Effective("original", "b") != none || a.Effective("replacement", "b") != all {
		t.Fatal("alias reuse preserved old authority")
	}
	s.Devices[1].Enabled = false
	s.Devices[1].Sources = nil
	if a := resolve(); a.Effective("replacement", "b") != observe || a.Effective("second", "b") != none {
		t.Fatal("disabled device should only be observable")
	}
	s.Devices[1].Enabled = true
	s.Devices[1].Sources = s.Devices[0].Sources
	s.Devices[1].Policy = "automation"
	if a := resolve(); a.Effective("replacement", "b") != observe || a.Effective("second", "b") != none {
		t.Fatal("stale policy")
	}
	s.Devices[1].Policy = "protected"
	delete(f.Policies["protected"].Backends, "home")
	if a := resolve(); a.Effective("replacement", "b") != none || first.Effective("original", "b") != all {
		t.Fatal("policy change leaked between snapshots")
	}
	delete(f.Policies, "protected")
	if a := resolve(); a.Effective("second", "b") != none || a.Effective("replacement", "a") != observe {
		t.Fatal("missing policy isolation")
	}
	f.Backend = nil
	if a := resolve(); a.Configured("automation", "home") != observe || a.Effective("replacement", "a") != none {
		t.Fatal("access without a listener")
	}
}

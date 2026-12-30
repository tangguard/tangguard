package config

import (
	"testing"
	"time"
)

func fleet() (File, *Snapshot) {
	f := example()
	f.Backend = &Listener{":9443", "wss://example.org"}
	p := f.Policies["protected"]
	p.Approval.Absolute = ptr("10m")
	f.Policies["protected"] = p
	return f, &Snapshot{
		Devices: []Device{
			{ID: "a", Alias: "one", Enabled: true, Policy: "automation", Sources: []string{"192.0.2.0/24"}},
			{ID: "b", Alias: "two", Enabled: true, Policy: "protected", Sources: []string{"192.0.2.0/24"}},
		},
		Backends: []Backend{{ID: "original", Alias: "home", State: Active}},
	}
}

func TestLocalApprovalAssignment(t *testing.T) {
	f, s := fleet()
	f.Backend = nil
	s.Backends = nil
	got, err := f.ValidateSnapshot(s)
	if err != nil || got["b"].Mode != "required" || got["b"].Timing.Grant != 120*time.Second || got["b"].Timing.MaxRecoveries != 1 {
		t.Fatal(got, err)
	}
}

func TestEffectivePreflight(t *testing.T) {
	f, s := fleet()
	if _, err := f.ValidateSnapshot(nil); err == nil {
		t.Fatal("missing snapshot accepted")
	}
	s.Devices[1].Overrides = Overrides{Inactivity: ptr("1m"), Absolute: ptr("2m")}
	result, err := f.ValidateSnapshot(s)
	if err != nil || len(result) != 2 || result["b"].Timing != (Timing{time.Minute, 2 * time.Minute, maxGrant, 1}) {
		t.Fatal(result, err)
	}
	s.Devices[1].Overrides = Overrides{}
	again, err := f.ValidateSnapshot(s)
	if err != nil || again["b"].Timing.Absolute != 10*time.Minute || again["b"].Timing.Inactivity != 2*time.Minute {
		t.Fatal(again, err)
	}
	s.Devices[1].Enabled = false
	s.Backends = nil
	f.Backend = nil
	result, err = f.ValidateSnapshot(s)
	if err != nil || len(result) != 1 || result["a"].Mode != "none" {
		t.Fatal(result, err)
	}
}

func TestInvalidSnapshotNeverPartiallyApplies(t *testing.T) {
	for name, mutate := range map[string]func(*File, *Snapshot){
		"duplicate ID":      func(_ *File, s *Snapshot) { s.Devices[1].ID = "a" },
		"duplicate alias":   func(_ *File, s *Snapshot) { s.Devices[1].Alias = "one" },
		"missing policy":    func(_ *File, s *Snapshot) { s.Devices[1].Policy = "missing" },
		"empty sources":     func(_ *File, s *Snapshot) { s.Devices[1].Sources = nil },
		"duplicate backend": func(_ *File, s *Snapshot) { s.Backends = append(s.Backends, s.Backends[0]) },
		"reused alias": func(_ *File, s *Snapshot) {
			s.Backends = append(s.Backends, Backend{ID: "other", Alias: "home", State: Active})
		},
		"unknown state":             func(_ *File, s *Snapshot) { s.Backends[0].State = "" },
		"invalid alias":             func(_ *File, s *Snapshot) { s.Backends[0].Alias = "*" },
		"extend cap":                func(_ *File, s *Snapshot) { s.Devices[1].Overrides.Absolute = ptr("11m") },
		"override below inactivity": func(_ *File, s *Snapshot) { s.Devices[1].Overrides.Absolute = ptr("1m") },
		"unattended override":       func(_ *File, s *Snapshot) { s.Devices[0].Overrides.Inactivity = ptr("1m") },
		"implicit unrestricted downgrade": func(f *File, s *Snapshot) {
			s.Devices[1].Sources = []string{"::/0"}
			f.Policies["protected"] = f.Policies["automation"]
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, s := fleet()
			mutate(&f, s)
			if result, err := f.ValidateSnapshot(s); err == nil || result != nil {
				t.Fatal(result, err)
			}
		})
	}
}

func TestResolveExistingMissingPolicyStillValidates(t *testing.T) {
	f, s := fleet()
	d := &s.Devices[0]
	d.Policy = "missing"
	if got, err := f.ResolveExisting(s); err != nil || len(got) != 1 || got["b"].Mode != "required" {
		t.Fatal(got, err)
	}
	for _, bad := range [][]string{nil, {"bad"}, {"192.0.2.0/24", "192.0.2.1/32"}} {
		d.Sources = bad
		if got, err := f.ResolveExisting(s); err == nil || got != nil {
			t.Fatal("ignored invalid sources", bad)
		}
	}
	d.Enabled = false
	d.Sources = nil
	if _, err := f.ResolveExisting(s); err != nil {
		t.Fatal(err)
	}
	d.Policy = "INVALID"
	if _, err := f.ResolveExisting(s); err == nil {
		t.Fatal("masked invalid policy reference")
	}
}

func TestUnrestrictedConsent(t *testing.T) {
	f, s := fleet()
	d := &s.Devices[0]
	d.Sources = []string{"0.0.0.0/1", "128.0.0.0/1", "::/0"}
	c := UnrestrictedConsent{"a", "automation", []string{"::/0", "128.0.0.0/1", "0.0.0.0/1"}, IPv4 | IPv6}
	d.Consent = &c
	if _, err := f.ValidateSnapshot(s); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []*UnrestrictedConsent{
		nil, {"b", c.Policy, c.Sources, c.Families}, {c.DeviceID, "other", c.Sources, c.Families},
		{c.DeviceID, c.Policy, c.Sources, IPv4}, {c.DeviceID, c.Policy, []string{"0.0.0.0/0", "::/0"}, c.Families},
	} {
		d.Consent = bad
		if _, err := f.ValidateSnapshot(s); err == nil {
			t.Fatal("accepted missing or stale consent")
		}
	}
}

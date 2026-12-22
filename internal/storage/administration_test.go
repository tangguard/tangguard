package storage

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestAtomicDeviceSet(t *testing.T) {
	s, f := setupDevices(t)
	ds, _, err := s.Devices(t.Context(), f, Request{Action: "create", Volumes: 1, Name: "old", Disabled: true})
	if err != nil {
		t.Fatal(err)
	}
	id := ds[0].ID
	rev := s.Info().Revision
	enabled := true
	r := Request{Action: "set", Name: "old", NewName: "new", Policy: "unattended", Enabled: &enabled, Sources: []string{"::/0"}}
	if _, _, err = s.Devices(t.Context(), f, r); err != ErrConfig || s.Info().Revision != rev {
		t.Fatal("invalid combined change", err)
	}
	r.Sources = []string{"2001:db8::1/128"}
	ds, changed, err := s.Devices(t.Context(), f, r)
	if err != nil || !changed || ds[0].ID != id || !ds[0].Enabled || ds[0].Name != "new" || s.Info().Revision != rev+1 {
		t.Fatal(ds, err)
	}
	r.Name = "new"
	if _, changed, err := s.Devices(t.Context(), f, r); err != nil || changed || s.Info().Revision != rev+1 {
		t.Fatal("repeated assignment", err)
	}
}

func TestCommissionAndDisable(t *testing.T) {
	s, f := setupDevices(t)
	apply := func(r Request, changed bool, want error) Device {
		t.Helper()
		r.Name = "nas"
		rev := s.Info().Revision
		ds, got, err := s.Devices(t.Context(), f, r)
		if changed {
			rev++
		}
		if err != want || got != changed || s.Info().Revision != rev {
			t.Fatal(r.Action, err, got, s.Info().Revision)
		}
		if err != nil {
			return Device{}
		}
		return ds[0]
	}
	initial := "Awaiting installation"
	d := apply(Request{Action: "create", Volumes: 1, Disabled: true, Reason: &initial}, true, nil)
	if d.DisabledAt == nil || *d.DisabledAt != d.Created {
		t.Fatal("missing initial timestamp")
	}
	apply(Request{Action: "enable"}, false, ErrConfig)
	apply(Request{Action: "source.add", Sources: []string{"192.0.2.1/32"}}, true, nil)
	apply(Request{Action: "source.add", Sources: []string{"192.0.2.1/32"}}, false, nil)
	apply(Request{Action: "enable"}, false, ErrConfig)
	apply(Request{Action: "policy.set", Policy: "unattended"}, true, nil)
	enabled := apply(Request{Action: "enable"}, true, nil)
	if enabled.DisabledAt != nil || enabled.Reason != nil || !enabled.Enabled {
		t.Fatal("failed enable")
	}
	apply(Request{Action: "source.remove", Sources: enabled.Sources}, false, ErrConfig)
	apply(Request{Action: "source.set", Sources: []string{"::/0"}}, false, ErrConfig)
	apply(Request{Action: "policy.set", Policy: "absent"}, false, ErrConfig)
	src := []string{"192.0.2.2/32", "2001:db8::1/128"}
	apply(Request{Action: "source.set", Sources: src}, true, nil)
	reason := "Reported missing"
	disabled := apply(Request{Action: "disable", Reason: &reason}, true, nil)
	apply(Request{Action: "binding"}, false, ErrDisabled)
	apply(Request{Action: "disable"}, false, nil)
	update := "Replaced — awaiting disposal"
	revised := apply(Request{Action: "disable", Reason: &update}, true, nil)
	if *revised.DisabledAt != *disabled.DisabledAt || *revised.Reason != update || revised.Enabled || revised.Policy != "unattended" || !slices.Equal(revised.Sources, src) {
		t.Fatal("lost disable state")
	}
	var count int
	if err := s.conn.QueryRowContext(t.Context(), `SELECT count(*) FROM administrative_events WHERE operation='disable.reason' AND resource_id=? AND reason='admin'`, d.ID).Scan(&count); err != nil || count != 1 {
		t.Fatal("audit", err, count)
	}
	pin := s.Info().InstanceID
	s.Close()
	var err error
	s, err = Open(s.dir, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got := apply(Request{Action: "inspect"}, false, nil)
	if *got.Reason != update || *got.DisabledAt != *disabled.DisabledAt {
		t.Fatal("lost reason on restart")
	}
	again := apply(Request{Action: "enable"}, true, nil)
	if again.Reason != nil || again.DisabledAt != nil || again.ID != d.ID || again.Signing != d.Signing || again.Exchange != d.Exchange {
		t.Fatal("identity changed")
	}
	path := filepath.Join(s.dir, "devices", d.ID, "generations", "1", "ES512.jwk")
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	apply(Request{Action: "disable"}, true, nil)
	apply(Request{Action: "enable"}, false, ErrKeys)
}

func TestReasonLimits(t *testing.T) {
	for _, reason := range []string{"", "  ", "a\nb", "a\rb", "a\tb", "a\u2028b", "\u2029", "\u202e", "a\x1b", "a\xff", strings.Repeat("ü", 257)} {
		if (Request{Action: "disable", Name: "test", Reason: &reason}).Valid() {
			t.Errorf("accepted %q", reason)
		}
	}
	if !validReason(strings.Repeat("ü", 256)) {
		t.Fatal("limit measured in bytes")
	}
}

func TestDeviceAuditComments(t *testing.T) {
	s, f := setupDevices(t)
	ctx := t.Context()
	call := func(r Request, text string, changed bool) Device {
		t.Helper()
		if text != "" {
			r.Reason = &text
		}
		ds, got, err := s.Devices(ctx, f, r)
		if err != nil || got != changed {
			t.Fatal(r.Action, got, err)
		}
		return ds[0]
	}
	create := Request{Action: "create", Volumes: 1, Name: "nas", Policy: "unattended", Sources: []string{"192.0.2.1/32"}}
	d := call(create, "Initial setup", true)
	create.IfAbsent = true
	call(create, "Ignored retry", false)
	call(Request{Action: "disable", Name: "nas"}, "Missing", true)
	call(Request{Action: "disable", Name: "nas"}, "Confirmed stolen", true)
	got := call(Request{Action: "rename", Name: "nas", NewName: "server"}, "Owner's request", true)
	if *got.Reason != "Confirmed stolen" {
		t.Fatal("rename replaced disable reason")
	}
	call(Request{Action: "source.set", Name: "server", Sources: []string{"192.0.2.2/32"}}, "Move to VLAN 2", true)
	got = call(Request{Action: "enable", Name: "server"}, "Recovered and inspected", true)
	if got.Reason != nil || got.DisabledAt != nil {
		t.Fatal("enable comment persisted on device")
	}
	call(Request{Action: "disable", Name: "server"}, "", true)
	rows, err := s.conn.QueryContext(ctx, "SELECT operation,comment FROM administrative_events WHERE resource_id=? AND reason='admin' ORDER BY revision", d.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for _, want := range [][2]string{{"create", "Initial setup"}, {"disable", "Missing"}, {"disable.reason", "Confirmed stolen"}, {"rename", "Owner's request"}, {"source.set", "Move to VLAN 2"}, {"enable", "Recovered and inspected"}, {"disable", ""}} {
		var op string
		var comment *string
		if !rows.Next() || rows.Scan(&op, &comment) != nil || op != want[0] || (comment == nil) != (want[1] == "") || comment != nil && *comment != want[1] {
			t.Fatal("incorrect audit history for", want[0])
		}
	}
	if rows.Next() || rows.Err() != nil {
		t.Fatal("unexpected history", rows.Err())
	}
}

func TestUpgradeWithRegistrations(t *testing.T) {
	s, f := setupDevices(t)
	for _, r := range []Request{{Action: "create", Volumes: 1, Name: "a", Disabled: true}, {Action: "create", Volumes: 1, Name: "b", Policy: "unattended", Sources: []string{"192.0.2.1/32"}}} {
		if _, _, err := s.Devices(t.Context(), f, r); err != nil {
			t.Fatal(err)
		}
	}
	before, _, err := s.Devices(t.Context(), f, Request{Action: "list"})
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{dropAuthorization, "DROP TABLE purge_intents", "ALTER TABLE administrative_events DROP COLUMN comment", "ALTER TABLE devices RENAME TO fixture", devicesV2,
		"INSERT INTO devices SELECT id,name,enabled,policy,sources,created_at,generation,signing,exchange FROM fixture", "DROP TABLE fixture", "PRAGMA user_version=2"} {
		if _, err := s.conn.ExecContext(t.Context(), stmt); err != nil {
			t.Fatal(err)
		}
	}
	pin := s.Info().InstanceID
	s.Close()
	if info, err := Inspect(s.dir, pin); err != nil || info.Schema != 2 {
		t.Fatal(info, err)
	}
	next, err := Open(s.dir, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if err := next.Prepare(f); err != nil {
		t.Fatal(err)
	}
	var legacy int
	if err := next.conn.QueryRowContext(t.Context(), "SELECT count(*) FROM administrative_events WHERE comment IS NULL").Scan(&legacy); err != nil || legacy != 3 {
		t.Fatal(legacy, err)
	}
	after, _, err := next.Devices(t.Context(), f, Request{Action: "list"})
	if err != nil || next.Info().Revision != 2 || *after[0].DisabledAt != before[0].Created || after[0].Reason != nil || after[1].DisabledAt != nil || !after[1].Enabled {
		t.Fatal("migration", err)
	}
	for i, d := range after {
		if !d.Healthy || d.ID != before[i].ID || d.Signing != before[i].Signing || d.Exchange != before[i].Exchange {
			t.Fatal("key change")
		}
	}
}

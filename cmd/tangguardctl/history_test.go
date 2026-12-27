//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/tangguard/tangguard/internal/admin"
	"github.com/tangguard/tangguard/internal/storage"
)

func TestHistoryArguments(t *testing.T) {
	const id = "--AAAAAAAAAAAAAAAAAAAA"
	for _, args := range []string{"nas spare", "nas --device-id " + id, "--device-id bad",
		"--limit 0", "--limit 1001", "--limit 0x10", "--limit 1 --limit 2", "--offline"} {
		var out, diag bytes.Buffer
		if code := run(strings.Fields("history "+args), &out, &diag); code != 2 || out.Len() != 0 {
			t.Errorf("%s: %d %q", args, code, out.String())
		}
	}
	var out, diag bytes.Buffer
	code := run([]string{"history", "--device-id", id, "--limit", "1000", "--socket", t.TempDir() + "/missing", "--json"}, &out, &diag)
	if code != 1 || diag.Len() != 0 || out.String() != "{\"schema_version\":1,\"error\":\"admin_unavailable\"}\n" {
		t.Fatal(code, out.String(), diag.String())
	}
}

func TestHistoryOutput(t *testing.T) {
	current := "workstation"
	e := storage.HistoryEvent{ID: 2, Kind: "requests.approved", DeviceName: "desktop",
		DeviceID: "AAAAAAAAAAAAAAAAAAAAAA", Origin: "local", Permits: 2, Source: "2001:db8::1",
		OccurredAt: time.Date(2030, 5, 1, 13, 30, 0, 0, time.UTC)}
	old := e
	old.ID, old.DeviceName, old.DeviceID = 1, "laptop", "BBBBBBBBBBBBBBBBBBBBBA"
	res := admin.Response{History: &storage.LocalHistory{Events: []storage.LocalHistoryEvent{
		{HistoryEvent: e, CurrentName: &current, Status: "disabled"},
		{HistoryEvent: old, Status: "deleted"},
	}}}
	render := func(o options) string {
		t.Helper()
		var out bytes.Buffer
		if err := writeHistory(&out, res, o); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	text := render(options{})
	if !strings.Contains(text, "desktop → workstation (disabled)") || !strings.Contains(text, "laptop (deleted)") ||
		!strings.Contains(text, "2030-05-01 13:30:00") || strings.Contains(text, e.DeviceID) {
		t.Fatal(text)
	}
	wide := render(options{wide: true})
	if !strings.Contains(wide, e.DeviceID) || !strings.Contains(wide, "local") || !strings.Contains(wide, "PERMITS") {
		t.Fatal(wide)
	}
	raw := render(options{json: true})
	if !json.Valid([]byte(raw)) || !strings.Contains(raw, `"current_name":null`) ||
		!strings.Contains(raw, `"device_name":"desktop"`) || !strings.Contains(raw, `"current_name":"workstation"`) ||
		!strings.Contains(raw, `"occurred_at":"2030-05-01T13:30:00Z"`) {
		t.Fatal(raw)
	}
}

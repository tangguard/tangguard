//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/tangguard/tangguard/internal/admin"
	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/storage"
)

func TestBackendConnectionOutput(t *testing.T) {
	b := &storage.BackendReport{PKI: "ready", ListenerConfigured: true, SessionsAvailable: true,
		Registrations: []storage.BackendSummary{{Alias: "home", State: config.Active, Connection: "connecting"}}}
	for _, action := range []string{"list", "show"} {
		for _, machine := range []bool{false, true} {
			var out bytes.Buffer
			if err := writeBackend(&out, admin.Response{Backend: b}, action, machine); err != nil {
				t.Fatal(err)
			}
			if machine {
				if !strings.Contains(out.String(), `"connection":"connecting"`) || !strings.Contains(out.String(), `"state":"active"`) {
					t.Fatal(out.String())
				}
			} else if !strings.Contains(out.String(), "CONNECTION") || !strings.Contains(out.String(), "connecting") {
				t.Fatal(out.String())
			}
		}
	}
}

func TestBackendAccessOutput(t *testing.T) {
	a := &storage.BackendAccess{Alias: "home", Configured: 1, Policies: []storage.BackendPolicy{
		{Name: "protected", Configured: config.Permissions{Respond: true, AllowOverride: true}, Devices: []storage.BackendDevice{{Name: "nas", ID: "AAAAAAAAAAAAAAAAAAAAAA", Enabled: true}}},
		{Name: "spare", Configured: config.Permissions{Observe: true}, Devices: []storage.BackendDevice{}},
	}}
	res := admin.Response{Storage: storage.Info{Revision: 7}, Backend: &storage.BackendReport{PKI: "uninitialized", Registrations: []storage.BackendSummary{}, Access: a}}
	var out bytes.Buffer
	if err := writeBackend(&out, res, "access", false); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"home: not enrolled", "Effective devices: 0", "Policy spare", "No assigned devices", "nas (AAAAAAAAAAAAAAAAAAAAAA, enabled=true)", "respond=true override=true", "Effective: observe=false respond=false override=false"} {
		if !strings.Contains(out.String(), s) {
			t.Fatal(s, out.String())
		}
	}
	out.Reset()
	if err := writeBackend(&out, res, "access", true); err != nil {
		t.Fatal(err)
	}
	if !json.Valid(out.Bytes()) {
		t.Fatal(out.String())
	}
	for _, s := range []string{`"schema_version":1`, `"revision":7`, `"registrations":[]`, `"enrolled":false`, `"effective_devices":0`, `"allow_override":true`, `"devices":[]`} {
		if !strings.Contains(out.String(), s) {
			t.Fatal(s, out.String())
		}
	}
}

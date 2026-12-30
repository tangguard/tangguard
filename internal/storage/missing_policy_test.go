package storage

import (
	"bytes"
	"log/slog"
	"net/netip"
	"strings"
	"testing"

	"github.com/tangguard/tangguard/internal/worker"
)

func TestMissingPolicyRestart(t *testing.T) {
	for _, approve := range []bool{false, true} {
		outcome := "requests.cancelled"
		if approve {
			outcome = "requests.revoked"
		}
		t.Run(outcome, func(t *testing.T) {
			s, f, d, post := localFixture(t)
			ctx := t.Context()
			adv, err := (worker.Request{Method: "GET", Path: "/adv"}).Prepare()
			if err != nil {
				t.Fatal(err)
			}
			query := func(r Request) []Device {
				t.Helper()
				ds, _, err := s.Devices(ctx, f, r)
				if err != nil {
					t.Fatal(r.Action, err)
				}
				return ds
			}
			restart := func() {
				t.Helper()
				dir, pin := s.dir, s.Info().InstanceID
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
				next, err := Open(dir, pin)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { next.Close() })
				s = next
				var log bytes.Buffer
				s.SetLogger(slog.New(slog.NewTextHandler(&log, nil)))
				if err := s.Prepare(f); err != nil {
					t.Fatal(err)
				}
				_, present := f.Policies[d.Policy]
				if strings.Contains(log.String(), "device=nas policy=manual status=missing_policy") == present {
					t.Fatal("unexpected startup diagnostics", log.String())
				}
			}
			denied := netip.MustParseAddr("192.0.2.1")
			ip := denied.Next()
			list := Request{Action: "requests.list", Name: d.Name}
			if _, err := s.admit(ctx, f, d.ID, denied, post); err != ErrDenied {
				t.Fatal(err)
			}
			query(Request{Action: "requests.deny", Name: d.Name, RequestID: query(list)[0].Requests[0].ID})
			if _, err := s.admit(ctx, f, d.ID, ip, post); err != ErrDenied {
				t.Fatal(err)
			}
			var id string
			for _, r := range query(list)[0].Requests {
				if r.Source == ip.String() {
					id = r.ID
				}
			}
			decision := Request{Action: "requests.approve", Name: d.Name, RequestID: id}
			if approve {
				query(decision)
			}
			policy := f.Policies[d.Policy]
			delete(f.Policies, d.Policy)
			restart()
			if approve {
				expectHistory(t, s, "requests.created", "requests.denied", "requests.created", "requests.approved", outcome)
			} else {
				expectHistory(t, s, "requests.created", "requests.denied", "requests.created", outcome)
			}
			got := query(Request{Action: "inspect", Name: d.Name})[0]
			if !got.Enabled || !got.Healthy || !got.MissingPolicy || got.Maintenance != nil ||
				got.Authorization.DeniedSources != 1 || got.Authorization.Remaining != 0 || len(query(list)) != 0 {
				t.Fatal(got)
			}
			for _, p := range []worker.Prepared{adv, post} {
				if _, err := s.admit(ctx, f, d.ID, ip, p); err != ErrDenied {
					t.Fatal("missing policy admitted work", err)
				}
			}
			if _, _, err := s.Devices(ctx, f, decision); err != ErrRequestStale {
				t.Fatal("accepted old selector", err)
			}
			if _, _, err := s.Devices(ctx, f, Request{Action: "binding", Name: d.Name}); err != ErrConfig {
				t.Fatal("binding available", err)
			}
			create := Request{Action: "create", Volumes: 1, Name: "other", Policy: d.Policy, Sources: d.Sources}
			if _, _, err := s.Devices(ctx, f, create); err != ErrConfig {
				t.Fatal("created with missing policy", err)
			}
			create.Policy = "unattended"
			other := query(create)[0]
			query(Request{Action: "rename", Name: other.Name, NewName: "working"})
			lease, err := s.admit(ctx, f, other.ID, ip, adv)
			if err != nil {
				t.Fatal("unrelated device blocked", err)
			}
			s.workers.release(lease)
			if approve {
				f.Policies[d.Policy] = policy
				restart()
			} else {
				f.Policies["replacement"] = policy
				query(Request{Action: "set", Name: d.Name, Policy: "replacement"})
			}
			got = query(Request{Action: "inspect", Name: d.Name})[0]
			if got.MissingPolicy || got.ID != d.ID || got.Signing != d.Signing || got.Exchange != d.Exchange ||
				got.Authorization.DeniedSources != 1 || len(query(list)) != 0 {
				t.Fatal("incorrect restoration", got)
			}
			if _, err := s.admit(ctx, f, d.ID, ip, post); err != ErrDenied {
				t.Fatal("prior grant resumed", err)
			}
			if fresh := query(list)[0].Requests[0]; fresh.ID == id || fresh.Source != ip.String() {
				t.Fatal("expected fresh demand", fresh)
			}
		})
	}
}

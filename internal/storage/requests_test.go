package storage

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	auth "github.com/tangguard/tangguard/internal/authorization"
	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/worker"
)

func localFixture(t *testing.T) (*Store, config.File, Device, worker.Prepared) {
	t.Helper()
	return localFixtureWithRoles(t, nil)
}

func localFixtureWithRoles(t *testing.T, roles map[string]config.Permissions) (*Store, config.File, Device, worker.Prepared) {
	t.Helper()
	s, f := setupDevices(t)
	f.Policies["manual"] = config.Policy{Approval: config.Approval{Mode: "required"}, Backends: roles}
	if err := s.Prepare(f); err != nil {
		t.Fatal(err)
	}
	ds, _, err := s.Devices(t.Context(), f, Request{Action: "create", Volumes: 1, Name: "nas", Policy: "manual", Sources: []string{"192.0.2.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	d := ds[0]
	dir := filepath.Join(s.dir, "devices", d.ID, "generations", d.Generation)
	body, err := runJOSE(t.Context(), dir, "jwk", "pub", "-i", "ECMR.jwk")
	if err != nil {
		t.Fatal(err)
	}
	post, err := (worker.Request{Method: "POST", Path: "/rec/" + d.Exchange, ContentType: worker.JWK, Body: body}).Prepare()
	if err != nil {
		t.Fatal(err)
	}
	return s, f, d, post
}

func TestUnenrolledRespondersKeepLocalApproval(t *testing.T) {
	s, f, d, p := localFixtureWithRoles(t, map[string]config.Permissions{
		"home": {Observe: true, Respond: true, AllowOverride: true}, "chat": {Respond: true},
	})
	ctx := t.Context()
	ip := netip.MustParseAddr("192.0.2.1")
	if _, err := s.admit(ctx, f, d.ID, ip, p); err != ErrDenied {
		t.Fatal("protected POST bypassed approval", err)
	}
	rows, _, err := s.Devices(ctx, f, Request{Action: "requests.list", Name: d.Name})
	if err != nil || len(rows) != 1 || len(rows[0].Requests) != 1 {
		t.Fatal(rows, err)
	}
	_, _, err = s.Devices(ctx, f, Request{Action: "requests.approve", Name: d.Name, RequestID: rows[0].Requests[0].ID})
	if err != nil {
		t.Fatal(err)
	}
	l, err := s.admit(ctx, f, d.ID, ip, p)
	if err != nil {
		t.Fatal("local grant unavailable", err)
	}
	s.workers.release(l)
	if _, err := s.admit(ctx, f, d.ID, ip, p); err != ErrDenied {
		t.Fatal("additional responder multiplied the budget", err)
	}
}

func TestUnenrolledObserverKeepsUnattendedRecovery(t *testing.T) {
	s, f := setupDevices(t)
	f.Policies["monitored"] = config.Policy{
		Approval: config.Approval{Mode: "none"},
		Backends: map[string]config.Permissions{"home": {Observe: true}},
	}
	if err := s.Prepare(f); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	ds, _, err := s.Devices(ctx, f, Request{Action: "create", Volumes: 1, Name: "nas", Policy: "monitored", Sources: []string{"192.0.2.1/32"}})
	if err != nil {
		t.Fatal(err)
	}
	d := ds[0]
	post, err := (worker.Request{Method: "POST", Path: "/rec/" + d.Exchange, ContentType: worker.JWK, Body: []byte("{}")}).Prepare()
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("192.0.2.1")
	if _, err := s.admit(ctx, f, d.ID, ip.Next(), post); err != ErrDenied {
		t.Fatal("observation changed source restrictions", err)
	}
	l, err := s.admit(ctx, f, d.ID, ip, post)
	if err != nil {
		t.Fatal(err)
	}
	defer s.workers.release(l)
	if l.class != unattended {
		t.Fatal("observation changed recovery mode")
	}
}

func TestVolumeChangeAndMigration(t *testing.T) {
	for _, migrate := range []bool{false, true} {
		s, f, d, p := localFixture(t)
		ctx := t.Context()
		query := func(r Request) []Device {
			t.Helper()
			r.Name = d.Name
			ds, _, err := s.Devices(ctx, f, r)
			if err != nil {
				t.Fatal(r.Action, err)
			}
			return ds
		}
		count := 255
		if migrate {
			count = 2
		}
		query(Request{Action: "set", Volumes: count})
		ip := netip.MustParseAddr("192.0.2.1")
		for _, action := range []string{"requests.deny", "requests.approve"} {
			if _, err := s.admit(ctx, f, d.ID, ip, p); err != ErrDenied {
				t.Fatal(err)
			}
			for _, r := range query(Request{Action: "requests.list"})[0].Requests {
				if r.Source == ip.String() {
					if r.Volumes != count {
						t.Fatal(r)
					}
					query(Request{Action: action, RequestID: r.ID})
				}
			}
			if action == "requests.deny" {
				ip = ip.Next()
			}
		}
		lease, err := s.admit(ctx, f, d.ID, ip, p)
		if err != nil {
			t.Fatal(err)
		}
		s.workers.release(lease)
		query(Request{Action: "set", Volumes: count})
		grant := s.authorization.devices[d.ID].primary().Current
		if grant.Spent != 1 || grant.Remaining() != count-1 {
			t.Fatal("incorrect grant after idempotent update", grant)
		}
		if migrate {
			for _, stmt := range []string{dropHistory, "ALTER TABLE devices DROP COLUMN volumes",
				"ALTER TABLE interactions RENAME TO fixture", interactionsV7,
				"INSERT INTO interactions SELECT * FROM fixture", "DROP TABLE fixture",
				"DROP TABLE interaction_summaries", summariesV7, "PRAGMA user_version=7"} {
				if _, err := s.conn.ExecContext(ctx, stmt); err != nil {
					t.Fatal(err)
				}
			}
			dir, pin := s.dir, s.Info().InstanceID
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s, err = Open(dir, pin)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if err := s.Prepare(f); err != nil {
				t.Fatal(err)
			}
		} else {
			query(Request{Action: "set", Volumes: 1})
		}
		got := query(Request{Action: "inspect"})[0]
		if got.Volumes != 1 || got.ID != d.ID || got.Signing != d.Signing || got.Exchange != d.Exchange ||
			got.Authorization.DeniedSources != 1 || got.Authorization.Remaining != 0 {
			t.Fatal("changed identity, denial or permit budget", got)
		}
		if _, err := s.admit(ctx, f, d.ID, ip, p); err != ErrDenied {
			t.Fatal("old grant survived", err)
		}
	}
}

func TestLocalRequestSelection(t *testing.T) {
	s, f, d, p := localFixture(t)
	ctx := t.Context()
	post := func(ip string, want error) {
		t.Helper()
		l, err := s.admit(ctx, f, d.ID, netip.MustParseAddr(ip), p)
		if l != nil {
			s.workers.release(l)
		}
		if err != want || (l == nil) != (want != nil) {
			t.Fatalf("admission: got %v want %v", err, want)
		}
	}
	list := func() []RecoveryRequest {
		t.Helper()
		ds, changed, err := s.Devices(ctx, f, Request{Action: "requests.list"})
		if err != nil || changed {
			t.Fatal(err)
		}
		if len(ds) == 0 {
			return nil
		}
		return ds[0].Requests
	}
	decide := func(action, id string, want error) {
		t.Helper()
		reason := "verified by phone"
		_, changed, err := s.Devices(ctx, f, Request{Action: "requests." + action, Name: d.Name, RequestID: id, Reason: &reason})
		if err != want || changed != (want == nil) {
			t.Fatalf("decision: got %v want %v", err, want)
		}
	}
	const first, second = "192.0.2.1", "192.0.2.2"
	decide("approve", "2222222222", ErrRequestStale)
	post("203.0.113.1", ErrDenied)
	if len(list()) != 0 {
		t.Fatal("out-of-scope demand")
	}
	post(first, ErrDenied)
	initial := list()[0].ID
	post(first, ErrDenied)
	if list()[0].ID != initial || len(s.workers.active) != 0 {
		t.Fatal("retry changed pending request")
	}
	post(second, ErrDenied)
	decide("approve", initial, ErrRequestStale)
	rows := list()
	if len(rows) != 2 || rows[1].Source != second {
		t.Fatal(rows)
	}
	decide("approve", strings.ToLower(rows[1].ID), nil)
	decide("deny", rows[1].ID, ErrRequestStale)
	post(first, ErrDenied)
	if got := list(); len(got) != 1 || got[0].Source != second || got[0].Remaining != 1 || got[0].Actor != "local" {
		t.Fatal(got)
	}
	decide("deny", list()[0].ID, nil)
	post(second, ErrDenied)
	decide("approve", list()[0].ID, nil)
	post(second, nil)
	if len(list()) != 0 {
		t.Fatal("grant replenished")
	}
	var n int
	if err := s.conn.QueryRowContext(ctx, `SELECT count(*) FROM administrative_events WHERE resource_id=? AND reason='local' AND comment='verified by phone' AND operation IN ('approval.local-approve','approval.local-deny')`, d.ID).Scan(&n); err != nil || n != 3 {
		t.Fatal(n, err)
	}
	events := expectHistory(t, s, "requests.created", "requests.created", "requests.approved",
		"requests.cancelled", "requests.revoked", "requests.denied", "requests.approved", "requests.consumed")
	if events[2].Source != second || events[2].Origin != "local" || events[3].Source != first ||
		events[4].Permits != 1 || events[5].Origin != "local" {
		t.Fatal(events)
	}
}

func TestLocalRestartAndExpiry(t *testing.T) {
	s, f, d, p := localFixture(t)
	ctx := t.Context()
	ip := netip.MustParseAddr("192.0.2.1")
	if _, err := s.admit(ctx, f, d.ID, ip, p); err != ErrDenied {
		t.Fatal(err)
	}
	r := Request{Action: "requests.list", Name: d.Name}
	ds, _, err := s.Devices(ctx, f, r)
	if err != nil {
		t.Fatal(err)
	}
	id := ds[0].Requests[0].ID
	dir, pin := s.dir, s.Info().InstanceID
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := Open(dir, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if err := next.Prepare(f); err != nil {
		t.Fatal(err)
	}
	ds, _, err = next.Devices(ctx, f, r)
	if err != nil || ds[0].Requests[0].ID != id {
		t.Fatal("changed on restart", err)
	}
	end := next.authorization.devices[d.ID].primary().Current.Until
	clock := auth.HostClock()
	clock.UTC = end
	next.authorization.clock = func() auth.Clock { return clock }
	if _, _, err := next.Devices(ctx, f, Request{Action: "requests.approve", Name: d.Name, RequestID: id}); err != ErrRequestStale {
		t.Fatal(err)
	}
	if _, err := next.admit(ctx, f, d.ID, ip, p); err != ErrDenied {
		t.Fatal(err)
	}
	clock.UTC = clock.UTC.Add(time.Second)
	ds, _, err = next.Devices(ctx, f, r)
	if err != nil || ds[0].Requests[0].ID == id {
		t.Fatal("reused expired ID", err)
	}
	expectHistory(t, next, "requests.created", "requests.expired", "requests.created")
	gen := filepath.Join(dir, "devices", d.ID, "generations", d.Generation)
	if err := os.Chmod(gen, 0700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := next.Devices(ctx, f, Request{Action: "requests.approve", Name: d.Name, RequestID: ds[0].Requests[0].ID}); err != ErrKeys {
		t.Fatal(err)
	}
}

func TestLocalDenialRestart(t *testing.T) {
	s, f, d, p := localFixture(t)
	ctx := t.Context()
	ip := netip.MustParseAddr("192.0.2.1")
	if _, err := s.admit(ctx, f, d.ID, ip, p); err != ErrDenied {
		t.Fatal(err)
	}
	rows, _, err := s.Devices(ctx, f, Request{Action: "inspect", Name: d.Name})
	if err != nil || rows[0].Authorization.Notification != nil {
		t.Fatal("local review advertised notification delivery", err)
	}
	list := Request{Action: "requests.list"}
	rows, _, err = s.Devices(ctx, f, list)
	if err != nil {
		t.Fatal(err)
	}
	deny := Request{Action: "requests.deny", Name: d.Name, RequestID: rows[0].Requests[0].ID}
	rows, _, err = s.Devices(ctx, f, deny)
	if err != nil {
		t.Fatal(err)
	}
	stale := Request{Action: "requests.approve", Name: d.Name, RequestID: rows[0].Requests[0].ID}
	dir, pin := s.dir, s.Info().InstanceID
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := Open(dir, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if err := next.Prepare(f); err != nil {
		t.Fatal(err)
	}
	if rows, _, err := next.Devices(ctx, f, list); err != nil || len(rows) != 0 {
		t.Fatal("restart replayed denied demand", err)
	}
	if _, err := next.admit(ctx, f, d.ID, ip, p); err != ErrDenied {
		t.Fatal(err)
	}
	if _, _, err := next.Devices(ctx, f, stale); err != ErrRequestStale {
		t.Fatal("old selector accepted", err)
	}
	rows, _, err = next.Devices(ctx, f, list)
	if err != nil || rows[0].Requests[0].Status != auth.Denied {
		t.Fatal("denial lost", err)
	}
}

func TestLocalDecisionRace(t *testing.T) {
	s, f, d, p := localFixture(t)
	ctx := t.Context()
	if _, err := s.admit(ctx, f, d.ID, netip.MustParseAddr("192.0.2.1"), p); err != ErrDenied {
		t.Fatal(err)
	}
	rows, _, err := s.Devices(ctx, f, Request{Action: "requests.list"})
	if err != nil {
		t.Fatal(err)
	}
	before := s.Info().Revision
	done := make(chan error, 2)
	for _, action := range []string{"requests.approve", "requests.deny"} {
		go func() {
			_, _, err := s.Devices(ctx, f, Request{Action: action, Name: d.Name, RequestID: rows[0].Requests[0].ID})
			done <- err
		}()
	}
	first, second := <-done, <-done
	if first == nil {
		first, second = second, first
	}
	if first != ErrRequestStale || second != nil || s.Info().Revision != before+1 {
		t.Fatal("expected one committed decision", first, second)
	}
	page, err := s.History(d.ID, nil, 3)
	if err != nil || len(page.Events) != 2 || (page.Events[0].Kind != "requests.approved" && page.Events[0].Kind != "requests.denied") {
		t.Fatal(page, err)
	}
}

func TestLocalAuditFailure(t *testing.T) {
	s, f, d, p := localFixture(t)
	ctx := t.Context()
	if _, err := s.admit(ctx, f, d.ID, netip.MustParseAddr("192.0.2.1"), p); err != ErrDenied {
		t.Fatal(err)
	}
	rows, _, err := s.Devices(ctx, f, Request{Action: "requests.list"})
	if err != nil {
		t.Fatal(err)
	}
	id := rows[0].Requests[0].ID
	dir, info := s.dir, s.Info()
	if _, err := s.conn.ExecContext(ctx, `CREATE TEMP TRIGGER fail_local BEFORE INSERT ON administrative_events
		BEGIN SELECT RAISE(ABORT,'audit unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	if _, changed, err := s.Devices(ctx, f, Request{Action: "requests.approve", Name: d.Name, RequestID: id}); err != ErrUncertain || changed || s.conn != nil {
		t.Fatal("unaudited approval published", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := Open(dir, info.InstanceID)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if err := next.Prepare(f); err != nil {
		t.Fatal(err)
	}
	rows, _, err = next.Devices(ctx, f, Request{Action: "requests.list"})
	if err != nil || next.Info() != info || rows[0].Requests[0].ID != id || rows[0].Requests[0].Status != auth.Pending {
		t.Fatal("grant escaped rollback", err)
	}
	expectHistory(t, next, "requests.created")
}

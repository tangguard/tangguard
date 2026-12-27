package storage

import (
	"bytes"
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	auth "github.com/tangguard/tangguard/internal/authorization"
	"github.com/tangguard/tangguard/internal/worker"
)

func expectHistory(t *testing.T, s *Store, kinds ...string) []HistoryEvent {
	t.Helper()
	var zero int64
	p, err := s.History("", &zero, 1000)
	if err != nil || len(p.Events) != len(kinds) {
		t.Fatalf("want %v, got %+v: %v", kinds, p.Events, err)
	}
	for i, e := range p.Events {
		if e.Kind != kinds[i] || e.ID != int64(i+1) || e.DeviceName == "" || e.Source == "" {
			t.Fatalf("want %v, got %+v", kinds, p.Events)
		}
	}
	return p.Events
}

func TestHistoryDebitAndOutcome(t *testing.T) {
	l := protectedFixture(newAuthorizationLab(t), 2)
	if err := l.s.prepareHistory(l.f.History); err != nil {
		t.Fatal(err)
	}
	l.pending()
	l.do(auth.Approve)
	held, err := l.admit(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := l.s.finishExchange(held, 200, nil); err != nil {
		t.Fatal(err)
	}
	held = l.race()
	l.edit(Request{Action: "set", NewName: "renamed"}, true)
	if err := l.s.finishExchange(held, 0, worker.ErrWorker); err != nil {
		t.Fatal(err)
	}
	l.restart()
	events := expectHistory(t, l.s, "requests.created", "requests.approved", "recovery.succeeded",
		"requests.consumed", "recovery.failed")
	if events[1].Origin != "backend" || events[1].Permits != 2 || events[2].Mode != "required" ||
		events[3].Permits != 2 || events[4].Mode != "required" ||
		events[3].DeviceName != "fixture" || events[4].DeviceName != "renamed" {
		t.Fatal(events)
	}
}

func TestHistoryOuterCommit(t *testing.T) {
	l := newAuthorizationLab(t)
	if err := l.s.prepareHistory(l.f.History); err != nil {
		t.Fatal(err)
	}
	l.pending()
	l.do(auth.Deny)
	clock := l.env.Clock
	l.env.Clock = auth.Clock{}
	l.edit(Request{Action: "denials.clear", All: true}, true)
	l.env.Clock = clock
	l.pending()
	l.advance(time.Second)
	until := l.do(auth.Observe).Current.Until
	l.advance(121 * time.Second)
	if err := l.a.Flush(); err != nil {
		t.Fatal(err)
	}
	events := expectHistory(t, l.s, "requests.created", "requests.denied", "requests.cleared",
		"requests.created", "requests.expired")
	if events[2].Origin != "local" || !events[4].OccurredAt.Equal(until) {
		t.Fatal(events)
	}
}

func TestHistoryRecordingGap(t *testing.T) {
	s, f, d, p := localFixture(t)
	ctx := t.Context()
	var log bytes.Buffer
	s.SetHistoryLogger(slog.New(slog.NewTextHandler(&log, nil)))
	ip := netip.MustParseAddr("192.0.2.1")
	if _, err := s.admit(ctx, f, d.ID, ip, p); err != ErrDenied {
		t.Fatal(err)
	}
	rows, _, err := s.Devices(ctx, f, Request{Action: "requests.list"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.conn.ExecContext(ctx, `CREATE TRIGGER broken BEFORE UPDATE ON history_metadata
		BEGIN SELECT RAISE(ABORT,'private diagnostic'); END`); err != nil {
		t.Fatal(err)
	}
	comment := "private comment"
	before := s.Info().Revision
	if _, _, err := s.Devices(ctx, f, Request{Action: "requests.approve", Name: d.Name,
		RequestID: rows[0].Requests[0].ID, Reason: &comment}); err != nil {
		t.Fatal(err)
	}
	held, err := s.admit(ctx, f, d.ID, ip, p)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.finishExchange(held, 200, nil); err != nil {
		t.Fatal(err)
	}
	if !s.historyDegraded || strings.Count(log.String(), "history incomplete") != 1 ||
		strings.Contains(log.String(), "private") || s.Info().Revision != before+1 {
		t.Fatal(log.String(), s.Info())
	}
	if _, err := s.conn.ExecContext(ctx, "DROP TRIGGER broken"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.admit(ctx, f, d.ID, ip, p); err != ErrDenied {
		t.Fatal("permit refunded", err)
	}
	expectHistory(t, s, "requests.created", "requests.created")
	if got := s.HistoryStatus(); got.Recording != "degraded" || got.HistoryUsage == nil || got.RetainedEvents != 2 {
		t.Fatal("lost gap diagnostic", got)
	}
}

func TestHistoryUnattended(t *testing.T) {
	l := newAuthorizationLab(t)
	if err := l.s.prepareHistory(l.f.History); err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("192.0.2.1")
	post := protectedFixture(l, 1).post
	adv, err := (worker.Request{Method: "GET", Path: "/adv"}).Prepare()
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		request worker.Prepared
		status  int
		err     error
	}{{adv, 200, nil}, {post, 0, context.Canceled}, {post, 400, nil}, {post, 200, nil}} {
		held, err := l.s.admit(t.Context(), l.f, l.d.ID, ip, step.request)
		if err != nil {
			t.Fatal(err)
		}
		if err := l.s.finishExchange(held, step.status, step.err); err != nil {
			t.Fatal(err)
		}
	}
	events := expectHistory(t, l.s, "recovery.failed", "recovery.succeeded")
	for _, e := range events {
		if e.Mode != "none" || e.Source != ip.String() || e.DeviceName != l.d.Name || e.DeviceID != l.d.ID {
			t.Fatal(e)
		}
	}
}

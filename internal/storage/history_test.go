package storage

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

const dropHistory = `DROP TABLE history_evictions; DROP TABLE operational_events; DROP TABLE history_metadata; `

func historyFact(d Device) HistoryEvent {
	return HistoryEvent{
		OccurredAt: time.Unix(100, 0).UTC(), DeviceID: d.ID, DeviceName: d.Name,
		Kind: "recovery.succeeded", Mode: "required", Source: "192.0.2.1",
	}
}

func TestSchemaEightHistoryUpgrade(t *testing.T) {
	s, f, d, _ := localFixture(t)
	ctx := t.Context()
	if _, _, err := s.Devices(ctx, f, Request{Action: "set", Name: d.Name, Volumes: 5}); err != nil {
		t.Fatal(err)
	}
	dir, before := s.dir, s.Info()
	if _, err := s.conn.ExecContext(ctx, dropHistory+"PRAGMA user_version=8"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, before.InstanceID)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.Info().Schema != 8 {
		t.Fatal("migrated before preparation")
	}
	if err := s.Prepare(f); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Snapshot(true); err != nil || got != before {
		t.Fatal(got, err)
	}
	ds, _, err := s.Devices(ctx, f, Request{Action: "inspect", Name: d.Name})
	if err != nil || ds[0].Volumes != 5 || ds[0].ID != d.ID || ds[0].Signing != d.Signing || ds[0].Exchange != d.Exchange {
		t.Fatal("migration changed registration", err)
	}
	p, err := s.History("", nil, 1)
	if err != nil || p.CurrentEventID != 0 || p.RetainedBytes != 0 || !uuid.MatchString(p.StreamID) {
		t.Fatal(p, err)
	}
}

func TestHistoryRetention(t *testing.T) {
	s, f, a, _ := localFixture(t)
	ds, _, err := s.Devices(t.Context(), f, Request{Action: "create", Name: "second", Disabled: true, Volumes: 1})
	if err != nil {
		t.Fatal(err)
	}
	b := ds[0]
	before := s.Info()
	for i := range 150 {
		e := historyFact(a)
		if i == 149 {
			e = historyFact(b)
		}
		if err := s.RecordHistory(e); err != nil {
			t.Fatal(err)
		}
	}
	all, err := s.History("", nil, 1000)
	if err != nil || len(all.Events) != 150 || all.Events[0].ID != 150 || s.Info() != before {
		t.Fatal("global order or revision", err)
	}
	var sum, budget int64
	for i, e := range all.Events {
		data, _ := json.Marshal(e)
		sum += int64(len(data))
		if i == 9 {
			budget = sum
		}
	}
	if sum != all.RetainedBytes {
		t.Fatal("incorrect byte accounting")
	}
	f.History.MaxSize = fmt.Sprint(budget)
	if err := s.prepareHistory(f.History); err != nil {
		t.Fatal(err)
	}
	status := s.HistoryStatus()
	if status.Recording != "ok" || status.HistoryUsage == nil || status.RetainedEvents != 10 ||
		status.RetainedBytes != budget || status.MaxBytes != budget {
		t.Fatal(status)
	}
	page, err := s.LocalHistory(t.Context(), HistoryRequest{Name: a.Name, Limit: 2})
	if err != nil || len(page.Events) != 2 || page.Events[0].ID != 149 || page.Events[1].ID != 148 {
		t.Fatal(page, err)
	}
	zero := int64(0)
	p, err := s.History(a.ID, &zero, 2)
	if err != nil || p.DiscardedThrough != 140 || p.RetainedBytes != budget || len(p.Events) != 2 || p.Events[0].ID != 141 || p.Events[1].ID != 142 {
		t.Fatal(p, err)
	}
	if err := s.RecordHistory(historyFact(a)); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Snapshot(true); err != nil || got != before {
		t.Fatal(got, err)
	}
	dir := s.dir
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, before.InstanceID)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p, err = s.History(b.ID, &zero, 20)
	if err != nil || p.DiscardedThrough != 0 || p.StreamID != all.StreamID || p.CurrentEventID != 151 || len(p.Events) != 1 || p.Events[0].ID != 150 {
		t.Fatal(p, err)
	}
	if err := s.RotateHistoryStream(before.Revision); err != nil {
		t.Fatal(err)
	}
	p, err = s.History(a.ID, &p.CurrentEventID, 20)
	if err != nil || p.StreamID == all.StreamID || p.DiscardedThrough != 141 || len(p.Events) != 0 || s.Info().Revision != before.Revision+1 {
		t.Fatal(p, err)
	}
}

func TestHistoryRollbackAndIntegrity(t *testing.T) {
	s, _, d, _ := localFixture(t)
	e := historyFact(d)
	if _, err := s.conn.ExecContext(t.Context(), `CREATE TRIGGER fail_history BEFORE UPDATE ON history_metadata BEGIN SELECT RAISE(ABORT,'fixture'); END`); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordHistory(e); err != ErrWrite {
		t.Fatal(err)
	}
	if _, err := s.conn.ExecContext(t.Context(), "DROP TRIGGER fail_history"); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordHistory(e); err != nil {
		t.Fatal(err)
	}
	p, err := s.History("", nil, 1)
	if err != nil || p.CurrentEventID != 1 || len(p.Events) != 1 {
		t.Fatal(p, err)
	}
	future := int64(2)
	if _, err := s.History("", &future, 1); err != ErrRequest {
		t.Fatal(err)
	}
	if _, err := s.conn.ExecContext(t.Context(), "UPDATE history_metadata SET retained_bytes=0"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Snapshot(true); err != ErrInvalid {
		t.Fatal("accepted incorrect accounting", err)
	}
}

func TestHistorySurvivesPurge(t *testing.T) {
	s, f, d, _ := purgeFixture(t)
	f.History.MaxSize = "1KiB"
	if err := s.Prepare(f); err != nil {
		t.Fatal(err)
	}
	for range 10 {
		if err := s.RecordHistory(historyFact(d)); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := s.Devices(t.Context(), f, confirmation(t, s, f, d)); err != nil {
		t.Fatal(err)
	}
	ds, _, err := s.Devices(t.Context(), f, Request{Action: "create", Name: d.Name, Disabled: true, Volumes: 1})
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.History(ds[0].ID, nil, 10)
	if err != nil || len(p.Events) != 0 || p.DiscardedThrough != 0 {
		t.Fatal(p, err)
	}
	p, err = s.History(d.ID, nil, 10)
	if err != nil || len(p.Events) == 0 || p.Events[0].DeviceName != d.Name {
		t.Fatal(p, err)
	}
	current, err := s.LocalHistory(t.Context(), HistoryRequest{Name: d.Name, Limit: 20})
	if err != nil || current.Events == nil || len(current.Events) != 0 {
		t.Fatal("name reuse exposed prior registration", current, err)
	}
	old, err := s.LocalHistory(t.Context(), HistoryRequest{DeviceID: d.ID, Limit: 1})
	if err != nil || len(old.Events) != 1 || old.Events[0].CurrentName != nil ||
		old.Events[0].Status != "deleted" || old.Events[0].DeviceName != d.Name {
		t.Fatal(old, err)
	}
	if _, err := s.Snapshot(true); err != nil {
		t.Fatal(err)
	}
}

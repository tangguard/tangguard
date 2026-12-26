package storage

import (
	"testing"
	"time"
)

const dropAuthorization = dropHistory + "DROP TABLE interactions; DROP TABLE device_reviews; DROP TABLE interaction_summaries; "

func TestUpgradeSchemaFour(t *testing.T) {
	s, f, d, _ := purgeFixture(t)
	ctx := t.Context()
	if _, err := s.conn.ExecContext(ctx, dropAuthorization+"ALTER TABLE devices DROP COLUMN volumes; PRAGMA user_version=4"); err != nil {
		t.Fatal(err)
	}
	want := s.Info()
	s.Close()
	next, err := Open(s.dir, want.InstanceID)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if next.Info().Schema != 4 {
		t.Fatal("opening migrated before readiness")
	}
	if err := next.Prepare(f); err != nil {
		t.Fatal(err)
	}
	if got, err := next.Snapshot(true); err != nil || got != want || !next.healthy(d) {
		t.Fatal("installation changed during migration", got, err)
	}
	var n int
	if err := next.conn.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM interactions)
		+ (SELECT count(*) FROM interaction_summaries)`).Scan(&n); err != nil || n != 0 {
		t.Fatal("migration invented authority or history", n, err)
	}
}

func TestUpgradeResumesSchemaFourPurge(t *testing.T) {
	s, f, d, _ := purgeFixture(t)
	if err := s.beginPurge(&d, 3, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.conn.ExecContext(t.Context(), dropAuthorization+"ALTER TABLE devices DROP COLUMN volumes; PRAGMA user_version=4"); err != nil {
		t.Fatal(err)
	}
	before := s.Info()
	s.Close()
	next, err := Open(s.dir, before.InstanceID)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if err := next.Prepare(f); err != nil {
		t.Fatal(err)
	}
	if got, err := next.Snapshot(true); err != nil || got.Revision != before.Revision+1 {
		t.Fatal("expected one purge completion", got, err)
	}
	if ds, err := registrations(next.conn, Schema); err != nil || len(ds) != 0 {
		t.Fatal("purge did not finish", err)
	}
}

func TestInteractionValidation(t *testing.T) {
	s, f := setupDevices(t)
	ctx := t.Context()
	ds, _, err := s.Devices(ctx, f, Request{Action: "create", Volumes: 1, Name: "fixture", Policy: "unattended", Sources: []string{"192.0.2.1/32"}})
	if err != nil {
		t.Fatal(err)
	}
	d := ds[0]
	now := time.Date(2030, 1, 1, 0, 0, 0, 123, time.UTC)
	end := now.Add(120 * time.Second).Format(instant)
	if _, err := s.conn.ExecContext(ctx, `INSERT INTO device_reviews VALUES(?,1,'AAAAAAAAAAAAAAAAAAAAAA',0,NULL,0)`, d.ID); err != nil {
		t.Fatal(err)
	}
	insert := `INSERT INTO interactions (` + targetColumns + `) VALUES (
		?,'AAAAAAAAAAAAAAAAAAAAAA',1,'pending','home','binding','192.0.2.1',?,
		120000000000,0,120000000000,1,0,0,?,?,?,NULL,NULL)`
	args := []any{d.ID, d.Exchange, now.Format(instant), now.Format(instant), end}
	if _, err := s.conn.ExecContext(ctx, insert, args...); err != nil {
		t.Fatal(err)
	}
	if err := s.Prepare(f); err != ErrInvalid {
		t.Fatal("served pending interaction without session resolver", err)
	}
	if _, err := s.conn.ExecContext(ctx, insert, args...); err == nil {
		t.Fatal("duplicate target ID")
	}
	for _, change := range []string{"spent=1", "phase='denied'", "device_id='unknown'", "permits=256", "grant_ns=120000000001"} {
		if _, err := s.conn.ExecContext(ctx, "UPDATE interactions SET "+change); err == nil {
			t.Fatal("accepted", change)
		}
	}
	if _, err := s.conn.ExecContext(ctx, "UPDATE device_reviews SET acknowledged=1"); err == nil {
		t.Fatal("acknowledged without dispatch")
	}
	for _, change := range []string{
		"UPDATE device_reviews SET attempts=1, retry_at=(SELECT until_at FROM interactions), acknowledged=1",
		"UPDATE device_reviews SET notice=NULL,attempts=0,retry_at=NULL,acknowledged=0; UPDATE interactions SET version=3, phase='approved', decision_at=last_at, actor='operator'",
		"UPDATE interactions SET version=4, phase='denied', scope=source, until_at=NULL",
	} {
		if _, err := s.Snapshot(true); err != nil {
			t.Fatal(err)
		}
		if _, err := s.conn.ExecContext(ctx, change); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Snapshot(true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.conn.ExecContext(ctx, `UPDATE interactions SET phase='approved', scope='', until_at=?`, now.Add(121*time.Second).Format(instant)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Snapshot(true); err != ErrInvalid {
		t.Fatal("accepted extended grant", err)
	}
}

func TestSummaryIsolation(t *testing.T) {
	s, f, d, _ := purgeFixture(t)
	ctx := t.Context()
	const insert = `INSERT INTO interaction_summaries VALUES (
		?,'AAAAAAAAAAAAAAAAAAAAAA',3,'consumed','2030-01-01T00:00:01.000000000Z',
		'home','operator','2030-01-01T00:00:00.000000000Z',1)`
	if _, err := s.conn.ExecContext(ctx, insert, d.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.conn.ExecContext(ctx, insert, d.ID); err == nil {
		t.Fatal("unbounded terminal history")
	}
	if _, err := s.conn.ExecContext(ctx, "UPDATE interaction_summaries SET outcome='approved'"); err == nil {
		t.Fatal("summary accepted positive authority")
	}
	if err := s.Prepare(f); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Devices(ctx, f, confirmation(t, s, f, d)); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.conn.QueryRowContext(ctx, "SELECT count(*) FROM interaction_summaries").Scan(&n); err != nil || n != 0 {
		t.Fatal("purge left summary", n, err)
	}
}

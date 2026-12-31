package storage

import (
	"database/sql"
	"time"

	auth "github.com/tangguard/tangguard/internal/authorization"
)

func optionalInstant(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.Format(instant)
}

func denialScope(r auth.Record, previous string) string {
	if r.Phase != auth.Denied {
		return ""
	}
	if previous == "*" {
		return "*"
	}
	return r.Target.Source.String()
}

func insertInteraction(tx *sql.Tx, r auth.Record, previous string) error {
	p, t := r.Policy, r.Policy.Timing
	if !encoded(r.Target.Key, 32) || !validLabel(p.Backend) || !validLabel(p.Binding) || !validLabel(r.Actor) {
		return ErrInvalid
	}
	result, err := tx.Exec(`INSERT INTO interactions (scope,`+targetColumns+`)
		SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULLIF(?,'')
		FROM devices WHERE id=? AND enabled=1`,
		denialScope(r, previous), p.Device, r.ID, r.Version, r.Phase, p.Backend, p.Binding, r.Target.Source.String(), r.Target.Key,
		t.Inactivity, t.Absolute, t.Grant, t.MaxRecoveries, r.Spent, r.Bounded,
		r.Created.Format(instant), r.Last.Format(instant), optionalInstant(r.Until),
		optionalInstant(r.DecisionAt), r.Actor, p.Device)
	if err != nil {
		return err
	}
	return changedOne(result)
}

func changedOne(result sql.Result) error {
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return ErrStale
	}
	return nil
}

// One writer per immediate transaction, shared across every dirty device.
// Commit or rollback closes statements prepared through sql.Tx.
type batchWriter struct {
	tx               *sql.Tx
	decision         *decisionContext
	header, activity *sql.Stmt
	events           []HistoryEvent
}

func (w *batchWriter) writeBatch(id string, b auth.Batch, clock auth.Clock, legacy bool) error {
	if err := w.writeHeader(id, b.Before, b.After); err != nil {
		return err
	}
	if b.Before.Notice != "" && b.Before.Notice != b.After.Notice {
		if _, err := w.tx.Exec("DELETE FROM responder_delivery WHERE device_id=?", id); err != nil {
			return err
		}
	}
	for _, c := range b.Changes {
		if c.Op == auth.Checkpoint {
			if err := w.checkpoint(id, c, legacy); err != nil {
				return err
			}
		} else if err := writeInteraction(w.tx, id, c, clock, legacy); err != nil {
			return err
		} else if !legacy {
			if err := w.decisionResponders(id, c); err != nil {
				return err
			}
			w.capture(id, c, clock.UTC)
		}
	}
	return nil
}

// Delivery progress does not advance the displayed version. Compare all
// header fields even on a target-only checkpoint or a header-only dispatch.
func (w *batchWriter) writeHeader(id string, prev, next auth.Review) error {
	const match = ` WHERE device_id=? AND review_version=? AND notice IS NULLIF(?,'') AND attempts=? AND retry_at IS ? AND acknowledged=?`
	tx := w.tx
	var result sql.Result
	var err error
	if prev.Version == 0 {
		result, err = tx.Exec(`INSERT INTO device_reviews VALUES(?,?,NULLIF(?,''),?,?,?)`, id, next.Version, next.Notice, next.Attempts, optionalInstant(next.RetryAt), next.Acknowledged)
	} else if prev == next {
		// The transaction owns the writer until commit. Validate without
		// rewriting an unchanged header or adding its page to the journal.
		if w.header == nil {
			w.header, err = tx.Prepare("SELECT 1 FROM device_reviews" + match)
			if err != nil {
				return err
			}
		}
		var one int
		err = w.header.QueryRow(id, prev.Version, prev.Notice, prev.Attempts, optionalInstant(prev.RetryAt), prev.Acknowledged).Scan(&one)
		if err == sql.ErrNoRows {
			return ErrStale
		}
		return err
	} else {
		result, err = tx.Exec(`UPDATE device_reviews SET review_version=?,notice=NULLIF(?,''),attempts=?,retry_at=?,acknowledged=?`+match,
			next.Version, next.Notice, next.Attempts, optionalInstant(next.RetryAt), next.Acknowledged,
			id, prev.Version, prev.Notice, prev.Attempts, optionalInstant(prev.RetryAt), prev.Acknowledged)
	}
	if err != nil {
		return err
	}
	return changedOne(result)
}

// Match the complete schema 7 target, including nulls and activity fields
// that can change without advancing either version. The engine has already
// validated both records. A mismatched or missing row aborts the whole flush.
func (w *batchWriter) checkpoint(id string, c auth.Change, legacy bool) error {
	r := c.Before
	want := r
	want.Last, want.Until = c.After.Last, c.After.Until
	if legacy || r.Policy.Device != id || (r.Phase != auth.Pending && r.Phase != auth.Denied) || want != c.After {
		return ErrInvalid
	}
	if w.activity == nil {
		var err error
		w.activity, err = w.tx.Prepare(`UPDATE interactions SET last_at=?,until_at=?
			WHERE device_id=? AND interaction_id=? AND version=? AND phase=?
			AND backend=? AND binding=? AND source=? AND exchange_key=?
			AND inactivity_ns=? AND absolute_ns=? AND grant_ns=? AND permits=?
			AND spent=? AND bounded=? AND created_at=? AND last_at=? AND until_at IS ?
			AND decision_at IS ? AND actor IS NULLIF(?,'') AND scope=?`)
		if err != nil {
			return err
		}
	}
	p, t := r.Policy, r.Policy.Timing
	result, err := w.activity.Exec(c.After.Last.Format(instant), optionalInstant(c.After.Until),
		id, r.ID, r.Version, r.Phase, p.Backend, p.Binding, r.Target.Source.String(), r.Target.Key,
		t.Inactivity, t.Absolute, t.Grant, t.MaxRecoveries, r.Spent, r.Bounded,
		r.Created.Format(instant), r.Last.Format(instant), optionalInstant(r.Until),
		optionalInstant(r.DecisionAt), r.Actor, denialScope(r, ""))
	if err != nil {
		return err
	}
	return changedOne(result)
}

// The immediate transaction holds the sole writer. Compare the durable
// target preimage, including activity that need not advance the version.
func writeInteraction(tx *sql.Tx, id string, c auth.Change, clock auth.Clock, legacy bool) error {
	r := c.Before
	if c.After.Phase != auth.Idle && c.After.Policy.Device != id {
		return ErrInvalid
	}
	if r.Phase == auth.Idle {
		if legacy {
			return ErrInvalid
		}
		return insertInteraction(tx, c.After, "")
	}
	var scope string
	got, err := scanInteraction(tx.QueryRow("SELECT "+targetColumns+",0,NULL,0,scope FROM interactions WHERE device_id=? AND interaction_id=?", id, r.ID), &scope)
	if err != nil || got != r || legacy != (scope == "*") {
		return ErrStale
	}
	deleted, err := tx.Exec("DELETE FROM interactions WHERE device_id=? AND interaction_id=?", id, r.ID)
	if err != nil {
		return err
	}
	if err := changedOne(deleted); err != nil {
		return err
	}
	if c.After.Phase != auth.Idle {
		return insertInteraction(tx, c.After, scope)
	}
	return endInteraction(tx, c, clock)
}

const summaryLifetime = 24 * time.Hour

func summaryWindow(clock auth.Clock) (early, late time.Time, ok bool) {
	if !clock.Trusted || clock.Error < 0 || clock.Elapsed < 0 || clock.UTC.Location() != time.UTC || clock.UTC.IsZero() {
		return
	}
	early, late = clock.UTC.Add(-clock.Error), clock.UTC.Add(clock.Error)
	return early, late, early.Year() >= 1 && late.Year() <= 9999 && late.Before(early.Add(summaryLifetime))
}

func endInteraction(tx *sql.Tx, c auth.Change, clock auth.Clock) error {
	r := c.Before
	var outcome string
	switch c.Op {
	case auth.Debit:
		outcome = "consumed"
		r.Spent++
	case auth.Expire:
		outcome = "expired"
	case auth.Invalidate, auth.Disable:
		outcome = "cancelled"
	case auth.Clear, auth.LocalClear:
		outcome = "cleared"
	default:
		return ErrInvalid
	}
	id := r.Policy.Device
	end, _, ok := summaryWindow(clock)
	if !ok || end.Before(r.Last) || end.Before(r.DecisionAt) {
		// Do not invent a timestamp or report an older outcome as current.
		_, err := tx.Exec("DELETE FROM interaction_summaries WHERE device_id=?", id)
		return err
	}
	if c.Op == auth.Expire && !c.LiveUntil.IsZero() && c.LiveUntil.Before(end) {
		end = c.LiveUntil // delayed cleanup must not restart retention
	}
	if c.Op == auth.Clear || c.Op == auth.LocalClear {
		r.Actor, r.DecisionAt = c.Actor, end
		if c.Op == auth.LocalClear {
			r.Actor = "local"
		}
	}
	_, err := tx.Exec(`INSERT INTO interaction_summaries
		(device_id,interaction_id,version,outcome,ended_at,backend,actor,decision_at,spent)
		VALUES(?,?,?,?,?,?,NULLIF(?,''),?,?)
		ON CONFLICT(device_id) DO UPDATE SET interaction_id=excluded.interaction_id,
		version=excluded.version,outcome=excluded.outcome,ended_at=excluded.ended_at,
		backend=excluded.backend,actor=excluded.actor,decision_at=excluded.decision_at,spent=excluded.spent
		WHERE excluded.ended_at>=interaction_summaries.ended_at`,
		id, r.ID, r.Version+1, outcome, end.Format(instant), r.Policy.Backend, r.Actor,
		optionalInstant(r.DecisionAt), r.Spent)
	return err
}

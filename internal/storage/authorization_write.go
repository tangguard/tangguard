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
	result, err := tx.Exec(`INSERT INTO interactions (scope,`+interactionColumns+`)
		SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULLIF(?,''),?,?,?
		FROM devices WHERE id=? AND enabled=1`,
		denialScope(r, previous), p.Device, r.ID, r.Version, r.Phase, p.Backend, p.Binding, r.Target.Source.String(), r.Target.Key,
		t.Inactivity, t.Absolute, t.Grant, t.MaxRecoveries, r.Spent, r.Bounded,
		r.Created.Format(instant), r.Last.Format(instant), optionalInstant(r.Until),
		optionalInstant(r.DecisionAt), r.Actor, r.Attempts, optionalInstant(r.RetryAt), r.Acknowledged, p.Device)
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

// The immediate transaction holds the sole writer. Compare the entire
// durable preimage: attempts, acknowledgement and activity can all change
// without changing the displayed version.
func writeInteraction(tx *sql.Tx, c auth.Change, clock auth.Clock) error {
	r := c.Before
	if r.Phase == auth.Idle {
		return insertInteraction(tx, c.After, "")
	}
	id := r.Policy.Device
	if c.Op == auth.Checkpoint {
		// Only activity changes. Do not recreate deleted or replaced work.
		result, err := tx.Exec(`UPDATE interactions SET last_at=?,until_at=?
			WHERE device_id=? AND interaction_id=? AND version=? AND phase=?
			AND last_at=? AND until_at IS ? AND attempts=? AND acknowledged=?`,
			c.After.Last.Format(instant), optionalInstant(c.After.Until),
			id, r.ID, r.Version, r.Phase, r.Last.Format(instant), optionalInstant(r.Until),
			r.Attempts, r.Acknowledged)
		if err != nil {
			return err
		}
		return changedOne(result)
	}
	var scope string
	got, err := scanInteraction(tx.QueryRow("SELECT "+interactionColumns+",scope FROM interactions WHERE device_id=? AND interaction_id=?", id, r.ID), &scope)
	if err != nil || got != r {
		return ErrStale
	}
	if _, err := tx.Exec("DELETE FROM interactions WHERE device_id=? AND scope=?", id, scope); err != nil {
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
		backend=excluded.backend,actor=excluded.actor,decision_at=excluded.decision_at,spent=excluded.spent`,
		id, r.ID, r.Version+1, outcome, end.Format(instant), r.Policy.Backend, r.Actor,
		optionalInstant(r.DecisionAt), r.Spent)
	return err
}

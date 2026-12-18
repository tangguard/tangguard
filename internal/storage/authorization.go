package storage

import (
	"context"
	"database/sql"
	"time"

	auth "github.com/tangguard/tangguard/internal/authorization"
)

// Authorization is owned by one open Store. Store.mu always precedes the
// engine lock. No caller can publish a result before its transaction commits.
type Authorization struct {
	store   *Store
	clock   func() auth.Clock
	resolve func(string) auth.Environment
	slots   map[string]*authorizationSlot
	dirty   map[string]bool
	// Non-nil only under Store.mu during a checkpoint batch or device edit.
	outer *sql.Tx
}

type authorizationSlot struct {
	engine *auth.Engine
	saved  auth.Record
	sample auth.Clock
}

// StartAuthorization restores the protected engine before admitting work.
// The owner supplies freshly resolved scope and a suspend-aware clock. Both
// callbacks run under Store.mu and must not perform I/O or call into Store.
// Sessions are never restored from SQLite.
func (s *Store) StartAuthorization(clock func() auth.Clock, resolve func(string) auth.Environment) (*Authorization, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil || s.info.Schema != Schema || s.authorization != nil || clock == nil || resolve == nil {
		return nil, ErrInvalid
	}
	a := &Authorization{store: s, clock: clock, resolve: resolve, slots: make(map[string]*authorizationSlot), dirty: make(map[string]bool)}
	rows, err := s.conn.QueryContext(context.Background(), "SELECT "+interactionColumns+" FROM interactions")
	if err != nil {
		return nil, ErrInvalid
	}
	defer rows.Close()
	for rows.Next() {
		r, err := scanInteraction(rows)
		if err != nil {
			return nil, err
		}
		if _, err := a.attach(r.Policy.Device, r); err != nil {
			return nil, err
		}
	}
	if rows.Err() != nil {
		return nil, ErrInvalid
	}
	// Exhaust the read cursor before reconciliation writes on this connection.
	for id := range a.slots {
		if _, err := a.apply(id, auth.Event{Op: auth.Check}); err != nil {
			return nil, err
		}
	}
	if err := a.prune(); err != nil {
		return nil, err
	}
	s.authorization = a
	return a, nil
}

func (a *Authorization) attach(id string, saved auth.Record) (*authorizationSlot, error) {
	slot := &authorizationSlot{saved: saved}
	engine, err := auth.New(id, saved, func() auth.Environment {
		env := a.resolve(id)
		slot.sample = a.clock()
		env.Clock = slot.sample
		return env
	}, func(c auth.Change) error {
		if err := a.persist(c, slot.sample); err != nil {
			return err
		}
		slot.saved = c.After
		delete(a.dirty, id)
		return nil
	})
	if err != nil {
		return nil, ErrInvalid
	}
	slot.engine = engine
	a.slots[id] = slot
	return slot, nil
}

// Apply accepts trusted internal events only. Worker admission and local
// administrative transitions must use their own serialized Store boundaries.
func (a *Authorization) Apply(id string, e auth.Event) (auth.Result, error) {
	s := a.store
	s.mu.Lock()
	defer s.mu.Unlock()
	switch e.Op {
	case auth.Check, auth.Observe, auth.Dispatch, auth.Present, auth.Acknowledge, auth.Approve, auth.Deny, auth.Clear:
		return a.apply(id, e)
	default:
		return auth.Result{}, auth.ErrRejected
	}
}

func (a *Authorization) apply(id string, e auth.Event) (auth.Result, error) {
	s := a.store
	if s.conn == nil {
		return auth.Result{}, ErrUncertain
	}
	if !encoded(id, 16) || len(e.Actor) > 256 || !validLabel(e.Actor) {
		return auth.Result{}, ErrInvalid
	}
	if (e.Op == auth.Observe || e.Op == auth.Debit) && !encoded(e.Target.Key, 32) {
		return auth.Result{}, ErrInvalid
	}
	slot := a.slots[id]
	if slot == nil {
		if e.Op == auth.Observe {
			// A queued POST may have lost the race to disablement or purge.
			var enabled bool
			err := s.conn.QueryRowContext(context.Background(), "SELECT EXISTS(SELECT 1 FROM devices WHERE id=? AND enabled=1)", id).Scan(&enabled)
			if err != nil {
				return auth.Result{}, ErrInvalid
			}
			if !enabled {
				return auth.Result{}, auth.ErrRejected
			}
		}
		var err error
		slot, err = a.attach(id, auth.Record{})
		if err != nil {
			return auth.Result{}, err
		}
	}
	out, err := slot.engine.Apply(e)
	if err == auth.ErrUncertain {
		if a.outer == nil && s.conn != nil {
			return auth.Result{}, s.poison()
		}
		return auth.Result{}, ErrUncertain
	}
	if slot.saved.Phase == auth.Idle {
		delete(a.slots, id)
	} else if err == nil && e.Op == auth.Observe && out.Current != slot.saved {
		a.dirty[id] = true
	}
	return out, err
}

// Summary contains no authorization material. The caller must independently
// enforce read scope on the current session before disclosing it.
type Summary struct {
	auth.Ref
	Backend             string
	Outcome, Actor      string
	EndedAt, DecisionAt time.Time
	Spent               int
}

func (a *Authorization) Latest(id, backend string) (Summary, bool, error) {
	s := a.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if backend == "" {
		return Summary{}, false, ErrInvalid
	}
	return a.latest(id, backend)
}

// An empty filter is reserved for local administration under Store.mu.
func (a *Authorization) latest(id, backend string) (Summary, bool, error) {
	s := a.store
	if s.conn == nil {
		return Summary{}, false, ErrUncertain
	}
	_, late, ok := summaryWindow(a.clock())
	if !ok {
		return Summary{}, false, nil
	}
	var result Summary
	var ended string
	var decision, actor sql.NullString
	err := s.conn.QueryRowContext(context.Background(), `SELECT interaction_id,version,outcome,
		ended_at,actor,decision_at,spent,backend FROM interaction_summaries
		WHERE device_id=? AND (?='' OR backend=?) AND ended_at>? AND ended_at<=?`,
		id, backend, backend, late.Add(-summaryLifetime).Format(instant), late.Format(instant)).
		Scan(&result.ID, &result.Version, &result.Outcome, &ended, &actor, &decision, &result.Spent, &result.Backend)
	if err == sql.ErrNoRows {
		return Summary{}, false, nil
	}
	if err != nil || !parseInstant(ended, &result.EndedAt) || !parseInstant(decision.String, &result.DecisionAt) {
		return Summary{}, false, ErrInvalid
	}
	result.Actor = actor.String
	return result, true, nil
}

func (a *Authorization) persist(c auth.Change, clock auth.Clock) error {
	s := a.store
	if a.outer != nil {
		// Checkpoint may also reconcile expiry or scope loss.
		switch c.Op {
		case auth.Checkpoint, auth.Expire, auth.Invalidate, auth.Check, auth.Disable, auth.LocalClear:
			return writeInteraction(a.outer, c, clock)
		default:
			return ErrInvalid
		}
	}
	if err := s.checkPath(); err != nil {
		return err
	}
	if c.Op == auth.Deny || c.Op == auth.Clear || c.Op == auth.LocalClear ||
		(c.Op == auth.Approve && c.Before.Phase == auth.Denied) {
		ev := deviceEvent("approval."+string(c.Op), c.Before.Policy.Device, nil)
		ev.Reason = "backend"
		if c.Op == auth.LocalClear {
			ev.Reason = "admin"
		}
		return s.update(s.info.Revision, ev, func(tx *sql.Tx) error { return writeInteraction(tx, c, clock) })
	}
	tx, err := s.conn.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := writeInteraction(tx, c, clock); err != nil {
		return err
	}
	return tx.Commit()
}

// Flush is also the barrier for coordinated backups. A batch advances
// private engine preimages under the store lock. On any failure discard the
// entire owner, never expose a partially advanced batch or retry it.
func (a *Authorization) Flush() error {
	a.store.mu.Lock()
	defer a.store.mu.Unlock()
	return a.flush()
}

func (a *Authorization) flush() error {
	s := a.store
	if s.conn == nil {
		return ErrUncertain
	}
	if len(a.dirty) == 0 {
		return nil
	}
	if s.checkPath() != nil {
		return s.poison()
	}
	tx, err := s.conn.BeginTx(context.Background(), nil)
	if err != nil {
		return s.poison()
	}
	a.outer = tx
	defer func() { a.outer = nil }()
	for id := range a.dirty {
		if _, err := a.apply(id, auth.Event{Op: auth.Checkpoint}); err != nil {
			tx.Rollback()
			return s.poison()
		}
	}
	if tx.Commit() != nil {
		return s.poison()
	}
	return nil
}

// Check even quiet slots so an acknowledged request can expire without
// another POST. Dirty slots reconcile in the shared checkpoint transaction.
func (a *Authorization) tick() error {
	a.store.mu.Lock()
	defer a.store.mu.Unlock()
	for id := range a.slots {
		if !a.dirty[id] {
			if _, err := a.apply(id, auth.Event{Op: auth.Check}); err != nil {
				return err
			}
		}
	}
	return a.flush()
}

// Run provides one maintenance loop for the whole installation. The owner
// cancels it before Close, which performs the final activity flush.
func (a *Authorization) Run(ctx context.Context) error {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	cleanup := time.NewTicker(time.Minute)
	defer cleanup.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
			if err := a.tick(); err != nil {
				return err
			}
		case <-cleanup.C:
			a.store.mu.Lock()
			err := a.prune()
			a.store.mu.Unlock()
			if err != nil {
				return err
			}
		}
	}
}

func (a *Authorization) prune() error {
	s := a.store
	if s.conn == nil {
		return ErrUncertain
	}
	_, late, ok := summaryWindow(a.clock())
	if !ok {
		return nil
	}
	if s.checkPath() != nil {
		return s.poison()
	}
	_, err := s.conn.ExecContext(context.Background(), "DELETE FROM interaction_summaries WHERE ended_at<=?", late.Add(-summaryLifetime).Format(instant))
	if err != nil {
		return s.poison()
	}
	return nil
}

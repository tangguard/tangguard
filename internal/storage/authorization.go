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
	slots   map[string]deviceSlots
	dirty   map[*authorizationSlot]bool
	// Non-nil only under Store.mu during a checkpoint batch or device edit.
	outer *sql.Tx
}

type authorizationSlot struct {
	scope  string
	engine *auth.Engine
	saved  auth.Record
	sample auth.Clock
}

const maxDenials = auth.MaxDenials

// Each device has at most one positive slot ("") and separate prohibitions.
type deviceSlots map[string]*authorizationSlot

func (slots deviceSlots) denied(source string) *authorizationSlot {
	if slots["*"] != nil {
		return slots["*"]
	}
	return slots[source]
}

func (slots deviceSlots) countDenied() int {
	n := len(slots)
	if slots[""] != nil {
		n--
	}
	return n
}

func (slots deviceSlots) forEvent(e auth.Event) *authorizationSlot {
	if e.Op == auth.Observe {
		if d := slots.denied(e.Target.Source.String()); d != nil {
			return d
		}
	} else if e.ID != "" {
		for _, slot := range slots {
			if slot.saved.ID == e.ID {
				return slot
			}
		}
	}
	return slots[""]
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
	a := &Authorization{store: s, clock: clock, resolve: resolve, slots: make(map[string]deviceSlots), dirty: make(map[*authorizationSlot]bool)}
	// A shared notice can outlive its original target. The legacy adapter
	// cannot safely reissue that notice using a surviving target's ID.
	if s.conn.QueryRowContext(context.Background(), `SELECT 1 FROM interactions JOIN device_reviews USING(device_id)
		WHERE phase='pending' AND notice IS NOT interaction_id LIMIT 1`).Scan() != sql.ErrNoRows {
		return nil, ErrInvalid
	}
	rows, err := s.conn.QueryContext(context.Background(), singleTargetQuery)
	if err != nil {
		return nil, ErrInvalid
	}
	defer rows.Close()
	for rows.Next() {
		var scope string
		r, err := scanInteraction(rows, &scope)
		if err != nil {
			return nil, err
		}
		if a.slots[r.Policy.Device][scope] != nil {
			return nil, ErrInvalid
		}
		if _, err := a.attach(r.Policy.Device, r, scope); err != nil {
			return nil, err
		}
	}
	if rows.Err() != nil {
		return nil, ErrInvalid
	}
	// Exhaust the read cursor before reconciliation writes on this connection.
	for id, slots := range a.slots {
		for _, slot := range slots {
			if _, err := a.apply(id, auth.Event{Op: auth.Check, Ref: slot.saved.Ref}); err != nil {
				return nil, err
			}
		}
	}
	if err := a.prune(); err != nil {
		return nil, err
	}
	s.authorization = a
	return a, nil
}

func (a *Authorization) attach(id string, saved auth.Record, scope string) (*authorizationSlot, error) {
	slot := &authorizationSlot{saved: saved, scope: scope}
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
		delete(a.dirty, slot)
		return nil
	})
	if err != nil {
		return nil, ErrInvalid
	}
	slot.engine = engine
	if a.slots[id] == nil {
		a.slots[id] = make(deviceSlots)
	}
	a.slots[id][scope] = slot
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
	slots := a.slots[id]
	slot := slots.forEvent(e)
	if slots["*"] != nil {
		// Pre-migration denials can only be lifted by local reconciliation.
		switch e.Op {
		case auth.Check, auth.Disable, auth.Invalidate, auth.LocalClear:
		default:
			return auth.Result{}, auth.ErrRejected
		}
	}
	if e.Op == auth.Deny && slots.countDenied() >= maxDenials {
		return auth.Result{}, ErrDenialLimit
	}
	if e.Op == auth.Approve && slot != nil && slot.scope != "" && slots[""] != nil {
		return auth.Result{}, auth.ErrConflict
	}
	if slot == nil {
		if e.Op == auth.Check {
			return auth.Result{}, nil
		}
		if e.Op != auth.Observe {
			return auth.Result{}, auth.ErrConflict
		}
		// A queued POST may have lost the race to disablement or purge.
		var enabled bool
		err := s.conn.QueryRowContext(context.Background(), "SELECT EXISTS(SELECT 1 FROM devices WHERE id=? AND enabled=1)", id).Scan(&enabled)
		if err != nil {
			return auth.Result{}, ErrInvalid
		}
		if !enabled {
			return auth.Result{}, auth.ErrRejected
		}
		slot, err = a.attach(id, auth.Record{}, "")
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
	slots = a.slots[id]
	next := denialScope(slot.saved, slot.scope)
	if slot.saved.Phase == auth.Idle || next != slot.scope {
		delete(slots, slot.scope)
		if slot.saved.Phase != auth.Idle {
			slot.scope = next
			slots[next] = slot
		}
		if len(slots) == 0 {
			delete(a.slots, id)
		}
	}
	if err == nil && e.Op == auth.Observe && out.Current != slot.saved {
		a.dirty[slot] = true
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
	for slot := range a.dirty {
		if _, err := a.apply(slot.saved.Policy.Device, auth.Event{Op: auth.Checkpoint, Ref: slot.saved.Ref}); err != nil {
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
	for id, slots := range a.slots {
		for _, slot := range slots {
			if !a.dirty[slot] {
				if _, err := a.apply(id, auth.Event{Op: auth.Check, Ref: slot.saved.Ref}); err != nil {
					return err
				}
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

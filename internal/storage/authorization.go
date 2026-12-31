package storage

import (
	"context"
	"database/sql"
	"net/netip"
	"time"

	auth "github.com/tangguard/tangguard/internal/authorization"
)

// Authorization is owned by one open Store. Store.mu always precedes the
// engine lock. No caller can publish a result before its transaction commits.
type Authorization struct {
	store   *Store
	clock   func() auth.Clock
	resolve func(string) auth.Environment
	devices map[string]*deviceReview
	dirty   map[string]bool
	// Set only by the daemon's local authority, under Store.mu.
	local        map[string]auth.Policy
	localComment *string
	// Snapshot of eligible registrations for the decision being committed.
	decision *decisionContext
	// Non-nil only under Store.mu during a checkpoint batch or device edit.
	outer *batchWriter
}

type deviceReview struct {
	readyBackend string
	engine       *auth.Device
	header       auth.Review
	targets      []auth.Result // pending or granted only; denials live in engine
	legacy       bool
	sample       auth.Clock
}

const maxDenials = auth.MaxDenials

func (d *deviceReview) denied(source netip.Addr) bool {
	if d == nil {
		return false
	}
	return d.legacy || d.engine.Denies(source)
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
	a := &Authorization{store: s, clock: clock, resolve: resolve, devices: make(map[string]*deviceReview), dirty: make(map[string]bool)}
	if !readReviews(s.conn, a.attach) {
		return nil, ErrInvalid
	}
	// Exhaust the read cursor before reconciliation writes on this connection.
	for id := range a.devices {
		if _, err := a.apply(id, auth.Event{Op: auth.Check}, 0); err != nil {
			return nil, err
		}
	}
	if err := a.prune(); err != nil {
		return nil, err
	}
	s.authorization = a
	return a, nil
}

func (a *Authorization) attach(id string, header auth.Review, records []auth.Record, legacy bool) bool {
	d := &deviceReview{header: header, legacy: legacy}
	engine, err := auth.NewDevice(id, header, records, func() auth.Environment {
		env := a.resolve(id)
		d.readyBackend = ""
		if env.Session != "" {
			d.readyBackend = env.Policy.Backend
		}
		d.sample = a.clock()
		env.Clock = d.sample
		return env
	}, func(b auth.Batch) error {
		return a.persist(id, b, d.sample, d.legacy)
	})
	if err != nil {
		return false
	}
	d.engine = engine
	a.devices[id] = d
	return true
}

// Observe records eligible demand without exporting a review. Success never
// grants permission to forward or dispatch; both require separate transitions.
func (a *Authorization) Observe(id string, target auth.Target) error {
	a.store.mu.Lock()
	defer a.store.mu.Unlock()
	_, err := a.apply(id, auth.Event{Op: auth.Observe, Target: target}, 0)
	return err
}

// Apply accepts trusted internal events only. Worker admission and local
// administrative transitions must use their own serialized Store boundaries.
func (a *Authorization) Apply(id string, e auth.Event, expected uint64) (auth.DeviceResult, error) {
	s := a.store
	s.mu.Lock()
	defer s.mu.Unlock()
	switch e.Op {
	case auth.Check, auth.Observe, auth.Dispatch, auth.Present, auth.Acknowledge, auth.Approve, auth.Deny, auth.Clear:
		out, err := a.apply(id, e, expected)
		// The cached view drives admission and local administration.
		// Do not let a caller mutate its backing array.
		if d := a.devices[id]; d != nil && (out.Version != 0 || err == nil) {
			dst := make([]auth.Result, len(out.Targets), len(out.Targets)+d.countDenied())
			copy(dst, out.Targets)
			out.Targets = d.engine.AppendDenials(dst)
		}
		return out, err
	default:
		return auth.DeviceResult{}, auth.ErrRejected
	}
}

// The returned targets belong to the store and are valid only under Store.mu
// until the next transition for this device.
func (a *Authorization) apply(id string, e auth.Event, expected uint64) (auth.DeviceResult, error) {
	out, err := a.transition(id, e, expected)
	if err == ErrUncertain && a.outer == nil && a.store.conn != nil {
		return auth.DeviceResult{}, a.store.poison()
	}
	return out, err
}

// transition leaves retirement to the caller. A worker admission must
// release its own reservation before poison can drain the worker pool.
func (a *Authorization) transition(id string, e auth.Event, expected uint64) (auth.DeviceResult, error) {
	s := a.store
	if s.conn == nil {
		return auth.DeviceResult{}, ErrUncertain
	}
	if !encoded(id, 16) || len(e.Actor) > 256 || !validLabel(e.Actor) {
		return auth.DeviceResult{}, ErrInvalid
	}
	if (e.Op == auth.Observe || e.Op == auth.Debit) && !encoded(e.Target.Key, 32) {
		return auth.DeviceResult{}, ErrInvalid
	}
	d := a.devices[id]
	if d != nil && d.legacy {
		// Pre-migration denials can only be lifted by local reconciliation.
		switch e.Op {
		case auth.Check, auth.Disable, auth.Invalidate, auth.LocalClearAll:
		default:
			return auth.DeviceResult{}, auth.ErrRejected
		}
	}
	if d == nil {
		if e.Op == auth.Check {
			return auth.DeviceResult{}, nil
		}
		if e.Op != auth.Observe {
			return auth.DeviceResult{}, auth.ErrConflict
		}
		// A queued POST may have lost the race to disablement or purge.
		var header auth.Review
		err := s.conn.QueryRowContext(context.Background(), `SELECT coalesce(review_version,0) FROM devices
			LEFT JOIN device_reviews ON device_id=id WHERE id=? AND enabled=1 AND notice IS NULL`, id).Scan(&header.Version)
		if err == sql.ErrNoRows {
			return auth.DeviceResult{}, auth.ErrRejected
		}
		if err != nil || !a.attach(id, header, nil, false) {
			return auth.DeviceResult{}, ErrInvalid
		}
		d = a.devices[id]
	}
	out, err := d.engine.ApplyActiveInto(e, expected, d.targets)
	if err == auth.ErrUncertain {
		return auth.DeviceResult{}, ErrUncertain
	}
	// Early rejections carry no snapshot. Never drop a live restriction.
	if out.Version != 0 || err == nil {
		d.header = out.Review
		d.targets = out.Targets
		if out.Dirty {
			a.dirty[id] = true
		} else {
			delete(a.dirty, id)
		}
	}
	if len(d.targets) == 0 && d.countDenied() == 0 {
		delete(a.devices, id)
		delete(a.local, id)
	}
	if err == auth.ErrDenialsFull {
		err = ErrDenialLimit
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

func (a *Authorization) persist(id string, b auth.Batch, clock auth.Clock, legacy bool) error {
	s := a.store
	if a.outer != nil {
		for _, c := range b.Changes {
			switch c.Op {
			case auth.Checkpoint, auth.Expire, auth.Invalidate, auth.Check, auth.Disable, auth.LocalClear:
			default:
				return ErrInvalid
			}
		}
		return a.outer.writeBatch(id, b, clock, legacy)
	}
	if err := s.checkPath(); err != nil {
		return err
	}
	w := batchWriter{decision: a.decision}
	write := func(tx *sql.Tx) error {
		w.tx = tx
		return w.writeBatch(id, b, clock, legacy)
	}
	audit := func(ev Event) error {
		if err := s.update(s.info.Revision, ev, write); err != nil {
			return err
		}
		return s.recordFacts(w.events)
	}
	for _, c := range b.Changes {
		if c.Op == auth.LocalApprove || c.Op == auth.LocalDeny {
			ev := deviceEvent("approval."+string(c.Op), id, a.localComment)
			ev.Reason = "local"
			return audit(ev)
		}
		if c.Op == auth.Deny || c.Op == auth.Clear || (c.Op == auth.Approve && c.Before.Phase == auth.Denied) {
			ev := deviceEvent("approval."+string(c.Op), id, nil)
			ev.Reason = "backend"
			return audit(ev)
		}
	}
	tx, err := s.conn.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := write(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return s.recordFacts(w.events)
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
	a.outer = &batchWriter{tx: tx}
	defer func() { a.outer = nil }()
	for id := range a.dirty {
		if _, err := a.apply(id, auth.Event{Op: auth.Checkpoint}, 0); err != nil {
			tx.Rollback()
			return s.poison()
		}
	}
	if tx.Commit() != nil {
		return s.poison()
	}
	if err := s.recordFacts(a.outer.events); err != nil {
		return s.poison()
	}
	return nil
}

// Check even quiet slots so an acknowledged request can expire without
// another POST. Dirty slots reconcile in the shared checkpoint transaction.
func (a *Authorization) tick() error {
	a.store.mu.Lock()
	defer a.store.mu.Unlock()
	for id := range a.devices {
		if !a.dirty[id] {
			if _, err := a.apply(id, auth.Event{Op: auth.Check}, 0); err != nil {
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

package authorization

import (
	"sync"
	"time"
)

// Environment is read from the current registration, not a queued event.
// Empty Session means no authenticated, ready responder. Session generations
// must never be reused. Eligible includes current issuer, credential and
// scope checks independent of connectivity. For a committed capped grant,
// Bounded reports continued ability to enforce the cap, not peer presence.
type Environment struct {
	Clock                       Clock
	Policy                      Policy
	Session                     string
	Eligible, Override, Bounded bool
}

type Operation string

const (
	Check         Operation = "check"
	Observe       Operation = "observe"
	Checkpoint    Operation = "checkpoint"
	Dispatch      Operation = "dispatch"
	Present       Operation = "present"
	Acknowledge   Operation = "acknowledge"
	Approve       Operation = "approve"
	Deny          Operation = "deny"
	Clear         Operation = "clear"
	Debit         Operation = "debit"
	LocalApprove  Operation = "local-approve"
	LocalDeny     Operation = "local-deny"
	LocalClear    Operation = "local-clear"
	LocalClearAll Operation = "local-clear-all"
	Disable       Operation = "disable"
	Invalidate    Operation = "invalidate"
	Expire        Operation = "expire"
)

// Event is internal, not a wire message. Only Observe can create demand.
// Approve with a cap takes the already negotiated, conservatively shortened
// absolute upper bound. Debit is called only with a verified worker lease.
type Event struct {
	Op Operation
	Ref
	Session, Actor string
	Target         Target
	Cap            time.Time
	Canceled       <-chan struct{} // worker lease cancellation, checked before debit
}

// Change is a conditional write against the last committed record. An empty
// After removes the interaction. The owner includes audit and administrative
// effects in that same transaction. No session or action tokens cross it.
type Change struct {
	Op            Operation
	Before, After Record
	Actor         string
	// LiveUntil includes any unflushed pending activity. Before remains
	// the durable write precondition, not the observed expiry timestamp.
	LiveUntil time.Time
}

type Result struct {
	Current           Record
	Suspended, Recent bool
	Send, Forward     bool
}

// Engine owns one target. Callbacks run inside its lock; they must not
// reenter the engine, acquire locks in reverse order or perform network I/O.
type Engine struct {
	mu          sync.Mutex
	device      string
	read        func() Environment
	commit      func(Change) error
	saved, live Record
	clock       window
	session     string
	presented   Ref
	recent      bool
	blocked     bool
}

func New(device string, saved Record, read func() Environment, commit func(Change) error) (*Engine, error) {
	if device == "" || read == nil || commit == nil || !saved.Valid(device) {
		return nil, ErrUncertain
	}
	return &Engine{device: device, read: read, commit: commit, saved: saved, live: saved}, nil
}

func (m *Engine) write(op Operation, next Record, actor string) error {
	change := Change{Op: op, Before: m.saved, After: next, Actor: actor, LiveUntil: m.live.Until}
	if !next.Valid(m.device) || m.commit(change) != nil {
		// Even an apparent failure may have reached disk. Reopen from
		// reconciled storage rather than retrying or publishing an effect.
		m.blocked = true
		return ErrUncertain
	}
	if next.Ref != m.live.Ref {
		m.presented = Ref{}
	}
	if next.Phase == Idle {
		m.recent = false
	}
	m.saved, m.live = next, next
	return nil
}

// Apply expires first, including on reads and decisions. A failed operation
// never returns a send or forward permit. ErrConflict carries the current
// internal snapshot; the transport must independently scope its presentation.
func (m *Engine) Apply(e Event) (Result, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.blocked {
		return Result{}, ErrUncertain
	}
	env := m.read()
	before := m.live
	out, err := m.transition(e, env, false)
	if err != nil || (e.Op != Debit && e.Op != Dispatch) {
		return out, err
	}
	return m.effect(e.Op, before, env, m.read(), out)
}

// transition can also stage a target change inside a device transaction.
// Only the outermost owner may release effects, after its durable commit.
func (m *Engine) transition(e Event, env Environment, dispatched bool) (Result, error) {
	if env.Policy.Device != m.device {
		return Result{}, ErrRejected
	}
	if e.Op == Disable || e.Op == Invalidate {
		if e.Op == Invalidate && m.live.Phase == Denied {
			r := m.live
			r.Version++
			if err := m.write(Invalidate, r, e.Actor); err != nil {
				return Result{}, err
			}
			m.recent = false
			return Result{Current: r, Suspended: true}, nil
		}
		return Result{}, m.write(e.Op, Record{}, e.Actor)
	}
	if e.Op == LocalClear {
		if m.live.Phase != Denied || e.Ref != m.live.Ref {
			return Result{}, ErrConflict
		}
		return Result{}, m.write(LocalClear, Record{}, e.Actor)
	}
	validTime := m.clock.sample(env.Clock)
	if env.Session != m.session {
		m.session = env.Session
		m.presented = Ref{}
		m.recent = false
	}
	if err := m.reconcile(env, validTime); err != nil {
		return Result{}, err
	}
	eligible := validTime && env.Eligible && env.Policy.valid() &&
		(m.live.Phase == Idle || env.Policy == m.live.Policy)
	var err error
	switch {
	case !e.Cap.IsZero() && e.Op != Approve:
		err = ErrRejected
	case e.Op == Check:
	case e.Op == Checkpoint:
		if m.live != m.saved {
			err = m.write(Checkpoint, m.live, "")
		}
	case !eligible || (e.Op != Debit && env.Session == ""):
		err = ErrRejected
	case e.Op == Observe:
		err = m.observe(e.Target, env.Policy)
	case e.Ref != m.live.Ref || m.live.Phase == Idle:
		err = ErrConflict
	case e.Op == Debit:
		// A matching recovery POST spends committed consent. It is not
		// an action sent by the responder that issued the grant.
		select {
		case <-e.Canceled:
			err = ErrRejected
		default:
			err = m.debit(e.Target)
		}
	case e.Session != env.Session:
		err = ErrRejected
	default:
		err = m.action(e, env, dispatched)
	}
	if m.blocked {
		return Result{}, ErrUncertain
	}
	out := Result{Current: m.live, Recent: m.recent, Suspended: m.live.suspended(env, validTime)}
	return out, err
}

func (r Record) suspended(env Environment, trusted bool) bool {
	return r.Phase != Idle && (!trusted || !env.Eligible || r.Policy != env.Policy ||
		(r.Phase != Granted && env.Session == ""))
}

func (m *Engine) effect(op Operation, before Record, env, after Environment, out Result) (Result, error) {
	// A commit can outlast the session or the grant. Never refund a
	// committed debit or delivery attempt, even if its effect is suppressed.
	trusted := m.clock.sample(after.Clock)
	if !trusted || !after.Eligible || after.Policy != env.Policy || (before.Bounded && !after.Bounded) ||
		(op == Dispatch && after.Session != env.Session) || !m.clock.late.Before(before.Until) {
		if err := m.reconcile(after, trusted); err != nil {
			return Result{}, err
		}
		return Result{}, ErrRejected
	}
	out.Send = op == Dispatch
	out.Forward = op == Debit
	return out, nil
}

func (m *Engine) reconcile(env Environment, trusted bool) error {
	r := m.live
	if r.Phase == Idle {
		return nil
	}
	current := env.Eligible && env.Policy == r.Policy
	if r.Phase != Denied {
		if !current || (r.Bounded && !env.Bounded) {
			return m.write(Invalidate, Record{}, "")
		}
		if !trusted || m.clock.late.Before(r.Last) || m.clock.late.Before(r.DecisionAt) || !m.clock.late.Before(r.Until) {
			return m.write(Expire, Record{}, "")
		}
	}
	if m.recent && demandExpired(env, trusted, m.clock.late, r.Policy, r.Last) {
		m.recent = false
		if r.Phase == Denied {
			r.Version++
			return m.write(Check, r, "")
		}
	}
	return nil
}

func demandExpired(env Environment, trusted bool, late time.Time, policy Policy, last time.Time) bool {
	return !trusted || !env.Eligible || env.Policy != policy || !late.Before(last.Add(policy.Timing.Inactivity))
}

func (m *Engine) observe(t Target, p Policy) error {
	r := m.live
	if !t.valid() || (r.Phase != Idle && t != r.Target) {
		return ErrRejected
	}
	now := m.clock.early
	if now.Before(r.Last) || now.Before(r.DecisionAt) {
		return ErrRejected
	}
	switch r.Phase {
	case Idle:
		r = Record{Ref: Ref{newID(), 1}, Phase: Pending, Policy: p, Target: t, Created: now, Last: now}
		r.Until = r.pendingEnd()
		if !m.clock.late.Before(r.Until) {
			return ErrRejected
		}
		if err := m.write(Observe, r, ""); err != nil {
			return err
		}
	case Pending:
		r.Last = now
		r.Until = r.pendingEnd()
		m.live = r
	case Denied:
		r.Last = now
		if !m.clock.late.Before(now.Add(p.Timing.Inactivity)) {
			return ErrRejected
		}
		if !m.recent {
			r.Version++
			if err := m.write(Observe, r, ""); err != nil {
				return err
			}
		} else {
			m.live = r
		}
	case Granted:
		// A pre-admission observation is never itself a debit.
		return nil
	}
	m.recent = true
	return nil
}

func (m *Engine) debit(t Target) error {
	r := m.live
	if r.Phase != Granted || r.Target != t || m.clock.early.Before(r.Last) || m.clock.early.Before(r.DecisionAt) {
		return ErrRejected
	}
	r.Spent++
	r.Version++
	r.Last = m.clock.early
	if r.Remaining() == 0 {
		return m.write(Debit, Record{}, "")
	}
	m.recent = true
	return m.write(Debit, r, "")
}

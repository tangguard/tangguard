package authorization

import "time"

const (
	MaxAttempts = 3
	retryDelay  = 10 * time.Second
)

func (m *Engine) action(e Event, env Environment, dispatched bool) error {
	r := m.live
	switch e.Op {
	case Dispatch:
		if r.Phase != Pending || r.Acknowledged || r.Attempts >= MaxAttempts || m.clock.early.Before(r.RetryAt) {
			return ErrRejected
		}
		r.Attempts++
		r.RetryAt = m.clock.late.Add(retryDelay)
		return m.write(Dispatch, r, "")
	case Present:
		// The transport marks presentation on this session, including
		// silent reconciliation. Reservation alone cannot enable decisions.
		if r.Phase == Pending && r.Attempts == 0 && !dispatched {
			return ErrRejected
		}
		m.presented = r.Ref
		return nil
	case Acknowledge:
		if r.Phase != Pending || m.presented != r.Ref {
			return ErrRejected
		}
		if r.Acknowledged {
			return nil
		}
		r.Acknowledged = true
		return m.write(Acknowledge, r, "")
	}
	// The restricted administrative socket supplies a version-bound
	// selector directly. No external presentation or dispatch is implied.
	local := e.Op == LocalApprove || e.Op == LocalDeny
	if local && e.Actor != "local" || !local && m.presented != r.Ref {
		return ErrRejected
	}
	if e.Actor == "" || (r.Phase != Pending && !env.Override) {
		return ErrRejected
	}
	now := m.clock.early
	if now.Before(r.Last) || now.Before(r.DecisionAt) {
		return ErrRejected
	}
	switch e.Op {
	case Clear:
		if r.Phase != Denied {
			return ErrRejected
		}
		return m.write(Clear, Record{}, e.Actor)
	case Deny, LocalDeny:
		if r.Phase == Denied {
			return ErrRejected
		}
		r.Phase = Denied
		r.Until = time.Time{}
	case Approve, LocalApprove:
		if r.Phase == Granted || (r.Phase == Denied && !m.recent) {
			return ErrRejected
		}
		// Only a newly presented, individually authorized override can
		// replace a denial. Group approvals are pending-only.
		r.Bounded = false
		r.Until = now.Add(r.Policy.Timing.Grant)
		if !e.Cap.IsZero() {
			if !env.Bounded || r.Phase != Pending || r.Policy.Timing.MaxRecoveries != 1 || !timestamp(e.Cap) {
				return ErrRejected
			}
			r.Bounded = true
			if e.Cap.Before(r.Until) {
				r.Until = e.Cap
			}
		}
		if !m.clock.late.Before(r.Until) {
			return ErrRejected
		}
		r.Phase = Granted
	default:
		return ErrRejected
	}
	r.Version++
	r.Actor = e.Actor
	r.DecisionAt = now
	r.Attempts = 0
	r.Acknowledged = false
	r.RetryAt = time.Time{}
	return m.write(e.Op, r, e.Actor)
}

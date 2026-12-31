package storage

import (
	"context"
	"database/sql"

	auth "github.com/tangguard/tangguard/internal/authorization"
	"github.com/tangguard/tangguard/internal/config"
)

type presentation struct {
	notice  string
	written bool
}

// responderLocked is for authenticated session work only. Never use session
// readiness to decide whether a committed grant may be spent (ADR-0050).
func (s *Store) responderLocked(f config.File, session *BackendSession, device string) (config.Permissions, error) {
	var none config.Permissions
	if s.conn == nil || s.authorization == nil {
		return none, ErrUncertain
	}
	if session == nil || !session.ready.Load() || session.pin == nil || f.Backend == nil {
		return none, auth.ErrRejected
	}
	p := session.pin
	pins := s.backendPins.Load()
	k := p.reg.Credential
	if pins == nil || pins.active[k.Pin] != p || p.owner.Load() != session {
		return none, auth.ErrRejected
	}
	early, late, ok := summaryWindow(s.authorization.clock())
	if !ok || early.Unix() < k.ValidFrom || late.Unix() >= k.ValidUntil {
		return none, auth.ErrRejected
	}
	var policy string
	err := s.conn.QueryRowContext(context.Background(), "SELECT policy FROM devices WHERE id=? AND enabled=1", device).Scan(&policy)
	if err != nil && err != sql.ErrNoRows {
		return none, ErrInvalid
	}
	role := f.Policies[policy].Backends[p.reg.Alias]
	if err != nil || !role.Respond || f.Policies[policy].Approval.Mode != "required" {
		return none, auth.ErrRejected
	}
	return role, nil
}

// MayReverse checks membership and ownership only. The caller must still
// check presentation, version, demand and scope at the serialized decision.
// Never infer ownership from a display actor. No row means no continuity.
func (s *Store) MayReverse(f config.File, session *BackendSession, device string, target auth.Ref) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	role, err := s.responderLocked(f, session, device)
	if err != nil {
		return false, err
	}
	if _, err := s.authorization.apply(device, auth.Event{Op: auth.Check}, 0); err != nil {
		return false, err
	}
	var origin sql.NullString
	err = s.conn.QueryRowContext(context.Background(), `SELECT b.resource_id FROM interactions
		JOIN decision_responders USING(device_id,interaction_id)
		JOIN decision_origins o USING(device_id,interaction_id)
		LEFT JOIN backend_changes b ON b.revision=o.credential_revision
		WHERE device_id=? AND interaction_id=? AND version=? AND backend_id=? AND phase!='pending'`,
		device, target.ID, target.Version, session.pin.ID()).Scan(&origin)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, ErrInvalid
	}
	return origin.String == session.pin.ID() || role.AllowOverride, nil
}

// Delivery is a storage boundary, not a wire handler. The caller supplies
// the daemon configuration and authenticated owner, never a claimed alias.
// Check reads progress, Dispatch reserves before sending, Present records
// a completed notify write (not reconcile/update), Acknowledge confirms it.
// Only a successful Dispatch permits one send. No network I/O under mu.
func (s *Store) Delivery(f config.File, session *BackendSession, device, notice string, op auth.Operation) (auth.Review, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var empty auth.Review
	if _, err := s.responderLocked(f, session, device); err != nil {
		return empty, err
	}
	a := s.authorization
	if _, err := a.apply(device, auth.Event{Op: auth.Check}, 0); err != nil {
		return empty, err
	}
	d := a.devices[device]
	if d == nil || notice == "" || d.header.Notice != notice {
		return empty, auth.ErrConflict
	}
	ctx := context.Background()
	id := session.pin.ID()
	out := auth.Review{Version: d.header.Version, Notice: notice}
	var retry string
	err := s.conn.QueryRowContext(ctx, `SELECT attempts,retry_at,acknowledged FROM responder_delivery
		WHERE device_id=? AND backend_id=? AND notice=?`, device, id, notice).Scan(&out.Attempts, &retry, &out.Acknowledged)
	if err != sql.ErrNoRows && (err != nil || !parseInstant(retry, &out.RetryAt) || out.RetryAt.IsZero()) {
		return empty, ErrInvalid
	}
	switch op {
	case auth.Check:
		return out, nil
	case auth.Dispatch:
		early, late, ok := summaryWindow(d.sample)
		if !ok || out.Acknowledged || out.Attempts >= auth.MaxAttempts || early.Before(out.RetryAt) {
			return empty, auth.ErrRejected
		}
		out.Attempts++
		out.RetryAt = late.Add(auth.RetryDelay)
	case auth.Present:
		if session.notices[device].notice != notice || out.Attempts == 0 {
			return empty, auth.ErrRejected
		}
		session.notices[device] = presentation{notice, true}
		return out, nil
	case auth.Acknowledge:
		if session.notices[device] != (presentation{notice, true}) || out.Attempts == 0 {
			return empty, auth.ErrRejected
		}
		if out.Acknowledged {
			return out, nil
		}
		out.Acknowledged = true
	default:
		return empty, auth.ErrRejected
	}
	if err := s.checkPath(); err != nil {
		return empty, err
	}
	// A single autocommit statement under the sole writer. Do not retry
	// an uncertain reservation. Progress never changes either version.
	_, err = s.conn.ExecContext(ctx, `INSERT INTO responder_delivery VALUES(?,?,?,?,?,?)
		ON CONFLICT(device_id,backend_id) DO UPDATE SET attempts=excluded.attempts,
		retry_at=excluded.retry_at,acknowledged=excluded.acknowledged`,
		device, id, notice, out.Attempts, out.RetryAt.Format(instant), out.Acknowledged)
	if err != nil {
		return empty, s.poison()
	}
	if op == auth.Dispatch && session.notices[device].notice != notice {
		if session.notices == nil {
			session.notices = make(map[string]presentation)
		}
		// Cap session memory at the device limit even across purges.
		if len(session.notices) >= 1024 {
			for key, prev := range session.notices {
				if review := a.devices[key]; review == nil || review.header.Notice != prev.notice {
					delete(session.notices, key)
				}
			}
		}
		session.notices[device] = presentation{notice: notice}
	}
	return out, nil
}

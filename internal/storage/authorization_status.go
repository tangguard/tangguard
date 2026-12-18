package storage

import (
	"context"
	"database/sql"
	"time"

	auth "github.com/tangguard/tangguard/internal/authorization"
)

// Until the daemon has a qualified clock and session resolver, attach only
// prohibitions. Neither a session nor a trusted timestamp is needed to enforce
// or locally clear a denial. Never silently discard positive work on startup.
func (s *Store) prepareDenials() error {
	var total, denied int
	if err := s.conn.QueryRowContext(context.Background(), `SELECT count(*),
		count(*) FILTER(WHERE phase='denied' AND devices.enabled=1)
		FROM interactions JOIN devices ON devices.id=device_id`).Scan(&total, &denied); err != nil || total != denied {
		return ErrInvalid
	}
	if total == 0 || s.authorization != nil {
		return nil
	}
	_, err := s.StartAuthorization(func() auth.Clock { return auth.Clock{} }, func(id string) auth.Environment {
		return auth.Environment{Policy: auth.Policy{Device: id}}
	})
	return err
}

// Local status deliberately omits interaction IDs, versions, session data,
// policy bindings and key material. A terminal outcome is not current state.
type AuthorizationStatus struct {
	State       string          `json:"state"`
	Suspended   bool            `json:"suspended"`
	Backend     string          `json:"backend,omitempty"`
	Source      string          `json:"source,omitempty"`
	RequestedAt string          `json:"requested_at,omitempty"`
	LastAt      string          `json:"last_request_at,omitempty"`
	Recent      *bool           `json:"recent_demand,omitempty"`
	Actor       string          `json:"actor,omitempty"`
	DecisionAt  string          `json:"decision_at,omitempty"`
	Until       string          `json:"expires_at,omitempty"`
	Spent       int             `json:"consumed"`
	Remaining   int             `json:"remaining"`
	Latest      *TerminalStatus `json:"latest,omitempty"`
}

type TerminalStatus struct {
	Outcome    string `json:"outcome"`
	Backend    string `json:"backend"`
	Actor      string `json:"actor,omitempty"`
	DecisionAt string `json:"decision_at,omitempty"`
	EndedAt    string `json:"ended_at"`
	Spent      int    `json:"consumed"`
}

type AuthorizationChange struct {
	Previous string `json:"previous_state"`
	Cleared  bool   `json:"denial_cleared"`
	Revoked  int    `json:"revoked_permits"`
}

func decisionTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339Nano)
}

func (s *Store) authorizationStatus(id string, detail bool) (*AuthorizationStatus, error) {
	status := &AuthorizationStatus{State: "idle"}
	a := s.authorization
	if a == nil {
		return status, nil
	}
	if a.slots[id] != nil {
		out, err := a.apply(id, auth.Event{Op: auth.Check})
		if err != nil {
			return nil, err
		}
		r := out.Current
		if r.Phase != auth.Idle {
			status.State = string(r.Phase)
			status.Suspended = out.Suspended && r.Phase != auth.Denied
			status.Spent, status.Remaining = r.Spent, r.Remaining()
			if detail {
				status.Backend, status.Source = r.Policy.Backend, r.Target.Source.String()
				status.RequestedAt, status.LastAt = decisionTime(r.Created), decisionTime(r.Last)
				status.Actor, status.DecisionAt = r.Actor, decisionTime(r.DecisionAt)
				status.Until = decisionTime(r.Until)
				if r.Phase == auth.Denied {
					status.Recent = &out.Recent
				}
			}
			return status, nil
		}
	}
	if detail {
		last, ok, err := a.latest(id, "")
		if err != nil {
			return nil, err
		}
		if ok {
			status.Latest = &TerminalStatus{Outcome: last.Outcome, Backend: last.Backend, Actor: last.Actor,
				DecisionAt: decisionTime(last.DecisionAt), EndedAt: decisionTime(last.EndedAt), Spent: last.Spent}
		}
	}
	return status, nil
}

func (s *Store) authorizationChange(id string) *AuthorizationChange {
	if a := s.authorization; a != nil && a.slots[id] != nil {
		r := a.slots[id].saved
		return &AuthorizationChange{Previous: string(r.Phase), Cleared: r.Phase == auth.Denied, Revoked: r.Remaining()}
	}
	return &AuthorizationChange{Previous: "idle"}
}

func (s *Store) clearDenial(d Device, reason *string) ([]Device, bool, error) {
	change := s.authorizationChange(d.ID)
	if !change.Cleared {
		return []Device{d}, false, nil
	}
	event := deviceEvent("approval.local-clear", d.ID, reason)
	if err := s.editInteraction(event, auth.LocalClear, func(*sql.Tx) error { return nil }); err != nil {
		return nil, false, err
	}
	d.AuthorizationChange = change
	return []Device{d}, true, nil
}

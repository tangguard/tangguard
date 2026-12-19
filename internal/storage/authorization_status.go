package storage

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	auth "github.com/tangguard/tangguard/internal/authorization"
)

// Until the daemon has a qualified clock and session resolver, attach only
// prohibitions. Neither a session nor a trusted timestamp is needed to enforce
// or locally clear a denial. Never silently discard positive work on startup.
func (s *Store) prepareDenials() error {
	total, err := denialsOnly(s.conn)
	if err != nil {
		return err
	}
	if total == 0 || s.authorization != nil {
		return nil
	}
	_, err = s.StartAuthorization(func() auth.Clock { return auth.Clock{} }, func(id string) auth.Environment {
		return auth.Environment{Policy: auth.Policy{Device: id}}
	})
	return err
}

func denialsOnly(conn *sql.Conn) (int, error) {
	var total, denied int
	if err := conn.QueryRowContext(context.Background(), `SELECT count(*),
		count(*) FILTER(WHERE phase='denied' AND devices.enabled=1)
		FROM interactions JOIN devices ON devices.id=device_id`).Scan(&total, &denied); err != nil || total != denied {
		return 0, ErrInvalid
	}
	return total, nil
}

// Local status deliberately omits interaction IDs, versions, session data,
// policy bindings and key material. A terminal outcome is not current state.
type AuthorizationStatus struct {
	DeniedSources int             `json:"denied_sources"`
	DeviceWide    bool            `json:"legacy_device_denial,omitempty"`
	State         string          `json:"state"`
	Suspended     bool            `json:"suspended"`
	Backend       string          `json:"backend,omitempty"`
	Source        string          `json:"source,omitempty"`
	RequestedAt   string          `json:"requested_at,omitempty"`
	LastAt        string          `json:"last_request_at,omitempty"`
	Recent        *bool           `json:"recent_demand,omitempty"`
	Actor         string          `json:"actor,omitempty"`
	DecisionAt    string          `json:"decision_at,omitempty"`
	Until         string          `json:"expires_at,omitempty"`
	Spent         int             `json:"consumed"`
	Remaining     int             `json:"remaining"`
	Latest        *TerminalStatus `json:"latest,omitempty"`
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
	Count    int    `json:"denials_cleared"`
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
	if _, err := a.apply(id, auth.Event{Op: auth.Check}, 0); err != nil {
		return nil, err
	}
	if d := a.devices[id]; d != nil {
		status.DeniedSources = d.countDenied()
		if d.legacy {
			status.DeviceWide = true
			status.DeniedSources = 0
		}
		out := d.primary()
		r := out.Current
		if r.Phase != auth.Idle {
			status.State = string(r.Phase)
			status.Suspended = out.Suspended && r.Phase != auth.Denied
			status.Spent, status.Remaining = r.Spent, r.Remaining()
			if detail && len(d.targets)-d.countDenied() <= 1 {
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
		status.State = "denied"
		return status, nil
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
	if a := s.authorization; a != nil && a.devices[id] != nil {
		d := a.devices[id]
		n := d.countDenied()
		change := &AuthorizationChange{Previous: "denied", Cleared: n > 0, Count: n}
		if r := d.primary().Current; r.Phase != auth.Idle {
			change.Previous = string(r.Phase)
			change.Revoked = r.Remaining()
		}
		return change
	}
	return &AuthorizationChange{Previous: "idle"}
}

func (d *deviceReview) countDenied() int {
	n := 0
	for _, t := range d.targets {
		if t.Current.Phase == auth.Denied {
			n++
		}
	}
	return n
}

func (d *deviceReview) primary() auth.Result {
	if d != nil {
		for _, t := range d.targets {
			if t.Current.Phase != auth.Denied || len(d.targets) == 1 {
				return t
			}
		}
	}
	return auth.Result{}
}

var ErrLegacyDenial = errors.New("device_wide_denial_requires_all")
var ErrDenialLimit = errors.New("source_denial_limit")

type Denial struct {
	Scope      string `json:"scope"`
	Source     string `json:"source,omitempty"`
	Backend    string `json:"backend"`
	Actor      string `json:"actor"`
	DecisionAt string `json:"decision_at"`
}

func (s *Store) listDenials(id string) []Denial {
	var out []Denial
	if s.authorization == nil || s.authorization.devices[id] == nil {
		return nil
	}
	review := s.authorization.devices[id]
	for _, target := range review.targets {
		r := target.Current
		if r.Phase != auth.Denied {
			continue
		}
		d := Denial{Scope: "source", Source: r.Target.Source.String(), Backend: r.Policy.Backend, Actor: r.Actor, DecisionAt: decisionTime(r.DecisionAt)}
		if review.legacy {
			d.Scope = "device"
			d.Source = ""
		}
		out = append(out, d)
	}
	slices.SortFunc(out, func(a, b Denial) int { return strings.Compare(a.Source, b.Source) })
	return out
}

func (s *Store) clearDenials(d Device, req Request) ([]Device, bool, error) {
	if s.authorization == nil || s.authorization.devices[d.ID] == nil {
		return []Device{d}, false, nil
	}
	review := s.authorization.devices[d.ID]
	if review.legacy && !req.All {
		return nil, false, ErrLegacyDenial
	}
	addr, _ := netip.ParseAddr(req.Source) // validated by Request.Valid
	var selected auth.Record
	count := 0
	for _, t := range review.targets {
		if t.Current.Phase == auth.Denied && (req.All || t.Current.Target.Source == addr) {
			selected = t.Current
			count++
		}
	}
	if count == 0 {
		return []Device{d}, false, nil
	}
	event := deviceEvent("approval.local-clear", d.ID, req.Reason)
	e := auth.Event{Op: auth.LocalClear, Ref: selected.Ref, Actor: "local"}
	if req.All {
		event.Operation = "approval.local-clear-all"
		e = auth.Event{Op: auth.LocalClearAll, Actor: "local"}
	}
	if err := s.editInteraction(event, e, selected, count, func(*sql.Tx) error { return nil }); err != nil {
		return nil, false, err
	}
	d.AuthorizationChange = &AuthorizationChange{Previous: "denied", Cleared: true, Count: count}
	return []Device{d}, true, nil
}

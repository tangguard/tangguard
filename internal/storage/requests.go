package storage

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base32"
	"errors"
	"fmt"
	"regexp"
	"strings"

	auth "github.com/tangguard/tangguard/internal/authorization"
	"github.com/tangguard/tangguard/internal/config"
)

// Reserved internal identity, outside the backend alias alphabet. Never
// interpret an unavailable or unregistered named backend as local.
const localAuthority = "@local"

var (
	requestEncoding = base32.NewEncoding("23456789ABCDEFGHJKLMNPQRSTUVWXYZ")
	requestPattern  = regexp.MustCompile(`^[2-9A-HJ-NP-Za-hj-np-z]{10}$`)
	ErrRequestStale = errors.New("request_changed_or_missing_list_again")
	ErrRequestLimit = errors.New("too_many_requests_list_by_device")
)

// A selector, not a credential. Bind both versions, so review membership
// changes and reversals invalidate old commands but routine retries do not.
func requestID(version uint64, r auth.Record) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%s:%d", r.Policy.Device, version, r.ID, r.Version)))
	return requestEncoding.EncodeToString(sum[:])[:10]
}

type RecoveryRequest struct {
	Volumes   int        `json:"volumes"`
	Spent     int        `json:"spent"`
	ID        string     `json:"id"`
	Source    string     `json:"source"`
	Status    auth.Phase `json:"status"`
	Expires   string     `json:"expires_at,omitempty"`
	Remaining int        `json:"remaining"`
	Actor     string     `json:"actor,omitempty"`
}

func requestView(id string, r auth.Record) RecoveryRequest {
	return RecoveryRequest{ID: id, Source: r.Target.Source.String(), Status: r.Phase, Expires: decisionTime(r.Until),
		Volumes: r.Policy.Timing.MaxRecoveries, Spent: r.Spent, Remaining: r.Remaining(), Actor: r.Actor}
}

// Unsupported positive work must not be promoted by a migration or
// silently assigned local authority. Denials apply regardless of issuer.
func supportedReviews(conn *sql.Conn) error {
	var invalid bool
	if err := conn.QueryRowContext(context.Background(), `SELECT EXISTS(
		SELECT 1 FROM interactions JOIN devices ON devices.id=device_id
		WHERE enabled=0 OR (phase!='denied' AND (backend!=? OR (phase='approved' AND actor!='local'))))
		OR EXISTS(SELECT 1 FROM decision_origins JOIN interactions USING(device_id,interaction_id)
			WHERE phase='approved' AND credential_revision IS NOT NULL)`, localAuthority).Scan(&invalid); err != nil || invalid {
		return ErrInvalid
	}
	return nil
}

func (s *Store) prepareLocal(f config.File) error {
	if err := supportedReviews(s.conn); err != nil {
		return err
	}
	if s.authorization != nil {
		return nil
	}
	ds, err := registrations(s.conn, Schema)
	if err != nil {
		return err
	}
	all, err := assignments(f, ds)
	if err != nil {
		return err
	}
	policies := make(map[string]auth.Policy)
	for _, d := range ds {
		if a := all[d.ID]; a.Mode == "required" && a.BackendID == "" {
			p, err := s.protectedPolicy(d, a)
			if err != nil {
				return err
			}
			policies[d.ID] = p
		}
	}
	session := rand.Text()
	a, err := s.StartAuthorization(auth.HostClock, func(id string) auth.Environment {
		p, ok := policies[id]
		if !ok {
			return auth.Environment{Policy: auth.Policy{Device: id}}
		}
		return auth.Environment{Policy: p, Session: session, Eligible: true, Override: true}
	})
	if err != nil {
		return err
	}
	a.local = policies
	for id := range policies {
		if a.devices[id] == nil {
			delete(policies, id)
		}
	}
	return nil
}

func (s *Store) RunAuthorization(ctx context.Context) error {
	return s.authorization.Run(ctx)
}

// The same lock covers observation and admission. Only a grant already
// matching this POST can proceed; the initiating request always returns 403.
func (s *Store) observeLocal(ctx context.Context, d Device, assignment config.Assignment, target auth.Target) error {
	a := s.authorization
	if assignment.BackendID != "" || target.Key != d.Exchange {
		return ErrDenied
	}
	p, err := s.protectedPolicy(d, assignment)
	if err != nil {
		return err
	}
	if review := a.devices[d.ID]; review != nil {
		if review.legacy {
			return ErrDenied
		}
		a.local[d.ID] = p
		if _, err := a.apply(d.ID, auth.Event{Op: auth.Check}, 0); err != nil {
			return err
		}
		grant := a.devices[d.ID].primary().Current
		if grant.Phase == auth.Granted && grant.Target == target && grant.Policy == p && grant.Actor == "local" {
			return nil
		}
	}
	if !s.healthy(d) {
		return ErrKeys
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	a.local[d.ID] = p
	_, err = a.apply(d.ID, auth.Event{Op: auth.Observe, Target: target}, 0)
	if a.devices[d.ID] == nil {
		delete(a.local, d.ID)
	}
	switch err {
	case nil, auth.ErrRejected, auth.ErrConflict:
		return ErrDenied
	case auth.ErrCandidatesFull:
		return ErrCapacity
	default:
		return err
	}
}

func (s *Store) requests(f config.File, ds []Device, all map[string]config.Assignment, req Request) ([]Device, bool, error) {
	a := s.authorization
	if a == nil || a.local == nil {
		return nil, false, ErrInvalid
	}
	var result []Device
	found := req.Name == ""
	count := 0
	for _, d := range ds {
		if req.Name != "" && d.Name != req.Name {
			continue
		}
		found = true
		assignment := all[d.ID]
		if assignment.Mode != "required" || assignment.BackendID != "" || a.devices[d.ID] == nil || a.devices[d.ID].legacy {
			continue
		}
		p, err := s.protectedPolicy(d, assignment)
		if err != nil {
			return nil, false, err
		}
		a.local[d.ID] = p
		if _, err := a.apply(d.ID, auth.Event{Op: auth.Check}, 0); err != nil {
			return nil, false, err
		}
		review := a.devices[d.ID]
		if review == nil {
			continue
		}
		row := Device{ID: d.ID, Name: d.Name}
		seen := make(map[string]bool)
		var selected auth.Record
		for _, x := range review.engine.AppendDenials(append([]auth.Result(nil), review.targets...)) {
			r := x.Current
			if x.Suspended || r.Policy != p || r.Target.Key != d.Exchange || r.Phase == auth.Denied && !x.Recent {
				continue
			}
			id := requestID(review.header.Version, r)
			if seen[id] {
				return nil, false, ErrRequestStale
			}
			seen[id] = true
			if strings.EqualFold(req.RequestID, id) {
				selected = r
			}
			row.Requests = append(row.Requests, requestView(id, r))
		}
		if req.Action != "requests.list" {
			if selected.Phase == auth.Idle {
				return nil, false, ErrRequestStale
			}
			return s.decideLocal(f, d, req, selected, review.header.Version)
		}
		if len(row.Requests) > 0 {
			count += len(row.Requests)
			// Leave room for device envelopes within the 8 MiB socket limit.
			if count > 16384 {
				return nil, false, ErrRequestLimit
			}
			result = append(result, row)
		}
	}
	if !found {
		return nil, false, ErrNotFound
	}
	if req.Action != "requests.list" {
		return nil, false, ErrRequestStale
	}
	return result, false, nil
}

func (s *Store) decideLocal(f config.File, d Device, req Request, r auth.Record, version uint64) ([]Device, bool, error) {
	a := s.authorization
	op := auth.LocalDeny
	if req.Action == "requests.approve" {
		if !s.healthy(d) {
			return nil, false, ErrKeys
		}
		op = auth.LocalApprove
	}
	a.localComment = req.Reason
	a.decision = &decisionContext{responders: s.eligibleResponders(f, d)}
	defer func() { a.localComment, a.decision = nil, nil }()
	_, err := a.apply(d.ID, auth.Event{Op: op, Ref: r.Ref, Target: r.Target, Actor: "local", Session: a.resolve(d.ID).Session}, version)
	if err == auth.ErrRejected || err == auth.ErrConflict {
		return nil, false, ErrRequestStale
	}
	if err != nil {
		return nil, false, err
	}
	review := a.devices[d.ID]
	for _, x := range review.engine.AppendDenials(append([]auth.Result(nil), review.targets...)) {
		if x.Current.ID == r.ID {
			view := requestView(requestID(review.header.Version, x.Current), x.Current)
			return []Device{{ID: d.ID, Name: d.Name, Requests: []RecoveryRequest{view}}}, true, nil
		}
	}
	return nil, false, s.poison()
}

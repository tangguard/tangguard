package storage

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"slices"
	"sync"

	auth "github.com/tangguard/tangguard/internal/authorization"
	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/worker"
)

var (
	ErrCapacity = errors.New("worker_capacity")
	ErrDenied   = errors.New("worker_denied")
	ErrSpent    = errors.New("worker_debit_suppressed")
)

type traffic uint8

const (
	advertisement traffic = iota
	approved
	unattended
)

type lease struct {
	id     string
	name   string
	source string
	class  traffic
	ctx    context.Context
	fd     *os.File
	cancel context.CancelFunc
	done   chan struct{}
}

// One pool per exclusively owned installation. Only completion takes this
// lock without Store.mu; it must never need the database to release a lease.
type admission struct {
	mu     sync.Mutex
	active map[*lease]struct{}
}

// Nested quotas, not a threshold on total occupancy. An unattended POST
// arriving first must not reduce the six available advertisement positions.
func (a *admission) full(id string, class traffic) bool {
	var same, ads, shared int
	for l := range a.active {
		if l.id == id {
			same++
		}
		if l.class == advertisement {
			ads++
		}
		if l.class != unattended {
			shared++
		}
	}
	return len(a.active) >= 8 || same >= 2 || (class != unattended && shared >= 7) || (class == advertisement && ads >= 6)
}

func (a *admission) reserve(ctx context.Context, id string, class traffic) (*lease, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.full(id, class) {
		return nil, ErrCapacity
	}
	if a.active == nil {
		a.active = make(map[*lease]struct{})
	}
	child, cancel := context.WithCancel(ctx)
	l := &lease{id: id, class: class, ctx: child, cancel: cancel, done: make(chan struct{})}
	a.active[l] = struct{}{}
	return l, nil
}

func (a *admission) release(l *lease) {
	if l.fd != nil {
		l.fd.Close()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	l.cancel()
	delete(a.active, l)
	close(l.done)
}

// Called with Store.mu held, excluding new reservations. Empty ID drains all.
func (a *admission) drain(id string) {
	a.mu.Lock()
	var pending []*lease
	for l := range a.active {
		if id == "" || l.id == id {
			l.cancel()
			pending = append(pending, l)
		}
	}
	a.mu.Unlock()
	for _, l := range pending {
		<-l.done
	}
}

// Exchange takes the daemon's active configuration and verified source, never
// a client-selected priority. Pending approval retries belong upstream.
func (s *Store) Exchange(ctx context.Context, f config.File, id string, source netip.Addr, r worker.Request) (worker.Response, error) {
	p, err := r.Prepare()
	if err != nil {
		return worker.Response{}, err
	}
	// Reject definite overload before contending for the registration lock.
	// Until policy is known, assume the most permissive POST class.
	class := unattended
	if p.Advertisement() {
		class = advertisement
	}
	s.workers.mu.Lock()
	full := s.workers.full(id, class)
	s.workers.mu.Unlock()
	if full {
		return worker.Response{}, ErrCapacity
	}
	l, err := s.admit(ctx, f, id, source, p)
	if err != nil {
		return worker.Response{}, err
	}
	response, err := p.Run(l.ctx, l.fd)
	if failure := s.finishExchange(l, response.Status, err); failure != nil {
		return worker.Response{}, failure
	}
	return response, err
}

func (s *Store) admit(ctx context.Context, f config.File, id string, source netip.Addr, p worker.Prepared) (*lease, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.conn == nil {
		return nil, ErrUncertain
	}
	if s.info.Schema != Schema {
		return nil, ErrSchema
	}
	if err := s.checkPath(); err != nil {
		return nil, err
	}
	ds, err := registrations(s.conn, Schema)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(ds, func(d Device) bool { return d.ID == id })
	if i < 0 {
		return nil, ErrNotFound
	}
	d := ds[i]
	if !d.Enabled || d.Pending {
		return nil, ErrDisabled
	}
	all, err := assignments(f, ds)
	if err != nil {
		return nil, err
	}
	assignment, ok := all[id]
	if !ok {
		return nil, ErrDenied
	}
	return s.pin(ctx, d, source, assignment, p)
}

func (s *Store) pin(ctx context.Context, d Device, source netip.Addr, a config.Assignment, p worker.Prepared) (*lease, error) {
	if source.Is4In6() || source.Zone() != "" || !slices.ContainsFunc(a.Sources, func(n netip.Prefix) bool { return n.Contains(source) }) {
		return nil, ErrDenied
	}
	// Denials survive even an unattended reassignment. Protected retries
	// can establish recent demand for reversal without lifting a denial.
	if !p.Advertisement() && s.authorization != nil {
		if a.Mode == "required" && s.authorization.local != nil {
			if err := s.observeLocal(ctx, d, a, auth.Target{Source: source, Key: p.ExchangeKey()}); err != nil {
				return nil, err
			}
		}
		if s.authorization.devices[d.ID].denied(source) {
			return nil, ErrDenied
		}
	}
	var class traffic
	switch {
	case p.Advertisement():
		class = advertisement
	case a.Mode == "none":
		class = unattended
	case a.Mode == "required" && s.authorization != nil:
		review := s.authorization.devices[d.ID]
		if review == nil || review.primary().Current.Phase != auth.Granted {
			return nil, ErrDenied
		}
		class = approved
	default:
		return nil, ErrDenied
	}
	l, err := s.workers.reserve(ctx, d.ID, class)
	if err != nil {
		return nil, err
	}
	l.name, l.source = d.Name, source.String()
	l.fd, err = s.openGeneration(d)
	if err == nil {
		err = l.ctx.Err()
		if err == nil && class == approved {
			err = s.debit(l.ctx, d, a, auth.Target{Source: source, Key: p.ExchangeKey()})
		}
	}
	if err != nil {
		s.workers.release(l)
		if err == ErrUncertain && s.conn != nil {
			return nil, s.poison()
		}
		return nil, err
	}
	return l, nil
}

// protectedPolicy binds authority to the pinned installation, inventory and
// effective assignment, never to the mutable device alias or audit revision.
// The session resolver must supply this same policy when creating a review.
func (s *Store) protectedPolicy(d Device, a config.Assignment) (auth.Policy, error) {
	raw, err := json.Marshal(struct {
		Instance, Generation, Signing, Exchange, Policy string
		Sources                                         []netip.Prefix
	}{s.info.InstanceID, d.Generation, d.Signing, d.Exchange, d.Policy, a.Sources})
	if err != nil {
		return auth.Policy{}, ErrInvalid
	}
	sum := sha256.Sum256(raw)
	if a.BackendID == "" && a.Mode == "required" {
		a.BackendID = localAuthority
	}
	return auth.Policy{Device: d.ID, Backend: a.BackendID, Binding: b64.EncodeToString(sum[:]), Timing: a.Timing}, nil
}

// Called only under Store.mu with capacity and a verified descriptor held.
// The engine resamples session, policy and time before and after the commit.
func (s *Store) debit(ctx context.Context, d Device, assignment config.Assignment, target auth.Target) error {
	a := s.authorization
	review := a.devices[d.ID]
	grant := review.primary().Current
	policy, err := s.protectedPolicy(d, assignment)
	if err != nil {
		return err
	}
	if grant.Target != target || target.Key != d.Exchange || grant.Policy != policy {
		return ErrDenied
	}
	session := a.resolve(d.ID).Session
	if err := ctx.Err(); err != nil {
		return err
	}
	out, err := a.transition(d.ID, auth.Event{
		Op: auth.Debit, Ref: grant.Ref, Target: target, Session: session, Canceled: ctx.Done(),
	}, review.header.Version)
	switch {
	case err == ErrUncertain:
		return err
	case out.Debited && (err != nil || !out.Forward || ctx.Err() != nil):
		return ErrSpent
	case err == auth.ErrRejected || err == auth.ErrConflict:
		return ErrDenied
	case err != nil:
		return err
	case !out.Debited || !out.Forward:
		return ErrDenied
	default:
		return nil
	}
}

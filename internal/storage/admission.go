package storage

import (
	"context"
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
)

type traffic uint8

const (
	advertisement traffic = iota
	approved
	unattended
)

// Debit must atomically recheck and spend one matching live grant. It runs
// under Store.mu: no I/O or calls back into Store. No debit means no approval.
type Debit func(id string, source netip.Addr, assignment config.Assignment) bool

type lease struct {
	id     string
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
func (s *Store) Exchange(ctx context.Context, f config.File, id string, source netip.Addr, r worker.Request, debit Debit) (worker.Response, error) {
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
	l, err := s.admit(ctx, f, id, source, p, debit)
	if err != nil {
		return worker.Response{}, err
	}
	defer s.workers.release(l)
	return p.Run(l.ctx, l.fd)
}

func (s *Store) admit(ctx context.Context, f config.File, id string, source netip.Addr, p worker.Prepared, debit Debit) (*lease, error) {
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
	// A changed assignment, including unattended recovery, cannot lift
	// an explicit denial. Advertisements remain independently eligible.
	if !p.Advertisement() && s.authorization != nil {
		if slot := s.authorization.slots[id]; slot != nil && slot.saved.Phase == auth.Denied {
			return nil, ErrDenied
		}
	}
	all, err := assignments(f, ds)
	if err != nil {
		return nil, err
	}
	return s.pin(ctx, d, source, all[id], p, debit)
}

func (s *Store) pin(ctx context.Context, d Device, source netip.Addr, a config.Assignment, p worker.Prepared, debit Debit) (*lease, error) {
	if source.Is4In6() || source.Zone() != "" || !slices.ContainsFunc(a.Sources, func(n netip.Prefix) bool { return n.Contains(source) }) {
		return nil, ErrDenied
	}
	var class traffic
	switch {
	case p.Advertisement():
		class = advertisement
	case a.Mode == "none":
		class = unattended
	case a.Mode == "required" && debit != nil:
		class = approved
	default:
		return nil, ErrDenied
	}
	l, err := s.workers.reserve(ctx, d.ID, class)
	if err != nil {
		return nil, err
	}
	l.fd, err = s.openGeneration(d)
	if err == nil {
		err = l.ctx.Err()
		if err == nil && class == approved && !debit(d.ID, source, a) {
			err = ErrDenied
		}
	}
	if err != nil {
		s.workers.release(l)
		return nil, err
	}
	return l, nil
}

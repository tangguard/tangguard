package authorization

import (
	"errors"
	"slices"
	"sync"
	"time"
)

// Provisional ADR-0041 bounds. No live target is evicted to admit another.
const (
	MaxCandidates = 8
	MaxDenials    = 64
)

var (
	ErrCandidatesFull = errors.New("pending candidate limit")
	ErrDenialsFull    = errors.New("source denial limit")
)

// Review is the durable device header. Notice is stable while any candidate
// remains, even if the candidate that caused the first alert is gone.
type Review struct {
	Version      uint64
	Notice       string
	Attempts     int
	RetryAt      time.Time
	Acknowledged bool
}

// Batch is one conditional transaction. Compare the header and apply Changes
// in order, including audit and terminal effects, or commit none of them.
// Dispatch and acknowledgement may change only the header.
type Batch struct {
	Before, After Review
	Changes       []Change
}

type DeviceResult struct {
	Review
	Targets       []Result
	Send, Forward bool
	Debited       bool // committed even if the post-commit check suppresses Forward
	Dirty         bool // at least one target has uncheckpointed activity
}

// Device serializes all targets for one registration. read resolves the
// device policy and session under the owner's lock. Only validated eligible
// sources and keys may reach Observe. The binding covers the entire inventory.
// Callbacks must not reenter Device or perform network I/O.
type Device struct {
	mu      sync.Mutex
	id      string
	read    func() Environment
	commit  func(Batch) error
	review  Review
	targets []*Engine
	denials []denial
	session string
	staged  []Change
	blocked bool
	clock   window
}

// NewDevice accepts source-scoped records only. A legacy device-wide
// prohibition must be enforced outside this engine, never narrowed here.
func NewDevice(id string, review Review, records []Record, read func() Environment, commit func(Batch) error) (*Device, error) {
	if read == nil || commit == nil || !review.Valid(id, records) {
		return nil, ErrUncertain
	}
	n := 0
	for _, r := range records {
		if r.Phase == Denied {
			n++
		}
	}
	d := &Device{id: id, read: read, commit: commit, review: review,
		targets: make([]*Engine, 0, len(records)-n), denials: make([]denial, 0, n)}
	for _, r := range records {
		if r.Phase == Denied {
			d.remember(r)
		} else {
			d.add(r)
		}
	}
	return d, nil
}

// Valid validates a complete review without attaching sessions or engines.
func (review Review) Valid(id string, records []Record) bool {
	if id == "" || len(records) > MaxCandidates+MaxDenials || (len(records) > 0 && review.Version == 0) {
		return false
	}
	var pending, denied int
	for i, r := range records {
		if !r.Valid(id) || r.Phase == Idle || r.Attempts != 0 {
			return false
		}
		for _, p := range records[:i] {
			if p.ID == r.ID || p.Target == r.Target ||
				(p.Target.Source == r.Target.Source && (p.Phase == Denied || r.Phase == Denied)) ||
				(p.Phase != Denied && r.Phase != Denied && (p.Phase == Granted || r.Phase == Granted || p.Policy != r.Policy)) {
				return false
			}
		}
		switch r.Phase {
		case Pending:
			pending++
		case Denied:
			denied++
		}
	}
	return pending <= MaxCandidates && denied <= MaxDenials && review.valid(pending)
}

func (r Review) valid(pending int) bool {
	if pending == 0 {
		return r == (Review{Version: r.Version})
	}
	if !validID(r.Notice) {
		return false
	}
	if r.Attempts == 0 {
		return !r.Acknowledged && r.RetryAt.IsZero()
	}
	return r.Attempts > 0 && r.Attempts <= MaxAttempts && timestamp(r.RetryAt)
}

func (d *Device) add(r Record) *Engine {
	m := &Engine{device: d.id, saved: r, live: r, clock: d.clock, commit: func(c Change) error {
		d.staged = append(d.staged, c)
		return nil
	}}
	d.targets = append(d.targets, m)
	return m
}

func (d *Device) count(phase Phase) int {
	n := 0
	if phase == Denied {
		n = len(d.denials)
	}
	for _, m := range d.targets {
		if m.live.Phase == phase {
			n++
		}
	}
	return n
}

// Finish a group of staged transitions before accepting another action.
// Routine activity and delivery progress leave displayed versions usable.
func (d *Device) finish(start int) {
	d.targets = slices.DeleteFunc(d.targets, func(m *Engine) bool { return m.live.Phase == Idle })
	for _, c := range d.staged[start:] {
		if c.Before.Ref != c.After.Ref {
			d.review.Version++
			if d.review.Version == 0 {
				d.blocked = true
			}
			for _, m := range d.targets {
				m.presented = Ref{}
			}
			for i := range d.denials {
				d.denials[i].presented = false
			}
			break
		}
	}
	if d.count(Pending) == 0 {
		d.review = Review{Version: d.review.Version}
	} else if d.review.Notice == "" {
		d.review.Notice = newID()
	}
}

func (d *Device) publish(before Review) error {
	if d.blocked {
		return ErrUncertain
	}
	if len(d.staged) > 0 || before != d.review {
		if err := d.commit(Batch{before, d.review, d.staged}); err != nil {
			d.blocked = true
			return ErrUncertain
		}
	}
	d.staged = nil
	return nil
}

// Apply requires both the displayed device version and the selected Ref for
// session actions. Never infer a target from display order or an event IP.
func (d *Device) Apply(e Event, expected uint64) (DeviceResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out, err := d.apply(e, expected, nil)
	if out.Version != 0 || err == nil {
		out.Targets = d.appendDenials(out.Targets)
	}
	return out, err
}

// ApplyActiveInto returns only positive work. Denials stay in the device
// index; use AppendDenials under the same owner lock for a full review. The
// caller must exclusively own dst and invalidate old views before reuse.
// Device never retains dst. Early failures without a snapshot leave it intact.
func (d *Device) ApplyActiveInto(e Event, expected uint64, dst []Result) (DeviceResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.apply(e, expected, dst)
}

func (d *Device) apply(e Event, expected uint64, dst []Result) (DeviceResult, error) {
	if d.blocked {
		return DeviceResult{}, ErrUncertain
	}
	env := d.read()
	if env.Policy.Device != d.id {
		return DeviceResult{}, ErrRejected
	}
	before := d.review
	if e.Op == LocalClear || e.Op == LocalClearAll {
		// Local reconciliation is independent of clock and backend readiness.
		// Do not expire or invalidate unrelated positive work as a side effect.
		if expected != before.Version || e.Op == LocalClearAll && e.Ref != (Ref{}) {
			return DeviceResult{}, ErrConflict
		}
		d.expandDenials(e, env, env.Clock.Trusted)
		for _, m := range d.targets {
			if m.live.Phase == Denied && (e.Op == LocalClearAll || e.Ref == m.live.Ref) {
				if err := m.write(LocalClear, Record{}, e.Actor); err != nil {
					d.blocked = true
					return DeviceResult{}, ErrUncertain
				}
			}
		}
		if len(d.staged) == 0 {
			return DeviceResult{}, ErrConflict
		}
		d.finish(0)
		if err := d.publish(before); err != nil {
			return DeviceResult{}, err
		}
		return d.snapshot(dst, env, env.Clock.Trusted, Result{}), nil
	}
	trusted := d.clock.sample(env.Clock)
	d.expandDenials(e, env, trusted)
	op := Check
	switch e.Op {
	case Disable, Invalidate, Checkpoint:
		op = e.Op
	}
	// On disable, retire denials before positive work so a cancelled grant
	// and its spent count take precedence in the single terminal summary.
	if op == Disable {
		slices.SortStableFunc(d.targets, func(a, b *Engine) int {
			if (a.live.Phase == Denied) == (b.live.Phase == Denied) {
				return 0
			}
			if a.live.Phase == Denied {
				return -1
			}
			return 1
		})
	}
	for _, m := range d.targets {
		if _, err := m.transition(Event{Op: op, Actor: e.Actor}, env, false); err != nil {
			d.blocked = true
			return DeviceResult{}, ErrUncertain
		}
	}
	d.finish(0)
	start := len(d.staged)
	m, err := d.selectTarget(e, expected)
	var prior Record
	if err == nil && m != nil {
		prior = m.live
		err = d.act(m, e, env)
	}
	if err == ErrUncertain {
		d.blocked = true
	}
	d.finish(start)
	if d.publish(before) != nil {
		return DeviceResult{}, ErrUncertain
	}

	debited := err == nil && e.Op == Debit
	var effect Result
	if err == nil && (e.Op == Debit || e.Op == Dispatch) {
		// The transaction may have outlasted the grant or the session.
		after := d.read()
		trusted = d.clock.sample(after.Clock)
		effect, err = m.effect(e.Op, prior, env, after, Result{})
		before = d.review
		d.finish(0)
		if err == ErrUncertain {
			d.blocked = true
		}
		if d.publish(before) != nil {
			return DeviceResult{}, ErrUncertain
		}
		env = after
	}
	out := d.snapshot(dst, env, trusted, effect)
	out.Debited = debited
	return out, err
}

func (d *Device) snapshot(dst []Result, env Environment, trusted bool, effect Result) DeviceResult {
	out := DeviceResult{Review: d.review, Send: effect.Send, Forward: effect.Forward}
	d.compactDenials()
	for i := range d.denials {
		x := &d.denials[i]
		out.Dirty = out.Dirty || x.savedLast != nil
		x.suspended = env.Session == "" || !env.Eligible || x.metadata.policy != env.Policy || !trusted
	}
	n := len(d.targets)
	if n == 0 {
		return out
	}
	// Release large backing arrays after selection or bulk clearance.
	if cap(dst) < n || cap(dst) > 2*n {
		dst = make([]Result, n)
	} else if len(dst) > n {
		clear(dst[n:])
	}
	out.Targets = dst[:n]
	for i, slot := range d.targets {
		out.Dirty = out.Dirty || slot.live != slot.saved
		out.Targets[i] = Result{Current: slot.live, Recent: slot.recent,
			Suspended: env.Session == "" || !env.Eligible || slot.live.Policy != env.Policy || !trusted}
	}
	return out
}

func (d *Device) selectTarget(e Event, expected uint64) (*Engine, error) {
	switch e.Op {
	case Check, Checkpoint, Disable, Invalidate:
		return nil, nil
	case Observe:
		if !e.Target.valid() {
			return nil, ErrRejected
		}
		for _, m := range d.targets {
			r := m.live
			if r.Target == e.Target {
				return m, nil
			}
			if r.Phase == Denied && r.Target.Source == e.Target.Source {
				return nil, ErrRejected
			}
		}
		if d.count(Granted) > 0 {
			return nil, ErrRejected
		}
		if d.count(Pending) >= MaxCandidates {
			return nil, ErrCandidatesFull
		}
		return d.add(Record{}), nil
	}
	if expected != d.review.Version {
		return nil, ErrConflict
	}
	for _, m := range d.targets {
		if m.live.Ref == e.Ref {
			if e.Target != (Target{}) && e.Target != m.live.Target {
				return nil, ErrRejected
			}
			return m, nil
		}
	}
	return nil, ErrConflict
}

func (d *Device) act(m *Engine, e Event, env Environment) error {
	approve, deny := e.Op == Approve || e.Op == LocalApprove, e.Op == Deny || e.Op == LocalDeny
	if approve && d.count(Granted) > 0 {
		return ErrConflict
	}
	if deny && d.count(Denied) >= MaxDenials {
		return ErrDenialsFull
	}
	if e.Op == Dispatch || e.Op == Acknowledge {
		r := &d.review
		if m.live.Phase != Pending || env.Session == "" || e.Session != env.Session || !e.Cap.IsZero() {
			return ErrRejected
		}
		if e.Op == Acknowledge {
			if m.presented != m.live.Ref {
				return ErrRejected
			}
			r.Acknowledged = true
			return nil
		}
		if r.Acknowledged || r.Attempts >= MaxAttempts || m.clock.early.Before(r.RetryAt) {
			return ErrRejected
		}
		r.Attempts++
		r.RetryAt = m.clock.late.Add(retryDelay)
		return nil
	}
	if _, err := m.transition(e, env, d.review.Attempts > 0); err != nil {
		return err
	}
	if approve || deny {
		for _, other := range d.targets {
			if other.live.Phase == Pending && (approve || other.live.Target.Source == m.live.Target.Source) {
				if err := other.write(Invalidate, Record{}, e.Actor); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

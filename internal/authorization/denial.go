package authorization

import (
	"net/netip"
	"slices"
	"time"
)

// Denials have no grant or delivery deadline. Keep one lossless preimage
// instead of a pair of records, a clock, a writer and a cached result. Only
// Last can differ from SQLite between commits. Dates retain full UTC precision.
type denial struct {
	Ref
	source                                netip.Addr
	metadata                              *denialMetadata
	created, last, decision               time.Time
	savedLast                             *time.Time
	spent                                 uint8
	bounded, recent, presented, suspended bool
}

// Immutable and shared only within this bounded review. Historical settings
// must never be replaced with current policy when reconstructing a target.
type denialMetadata struct {
	policy     Policy
	key, actor string
}

func (d *Device) remember(r Record) *denial {
	meta := denialMetadata{r.Policy, r.Target.Key, r.Actor}
	var shared *denialMetadata
	for i := range d.denials {
		if *d.denials[i].metadata == meta {
			shared = d.denials[i].metadata
			break
		}
	}
	if shared == nil {
		shared = &meta
	}
	d.denials = append(d.denials, denial{
		Ref: r.Ref, source: r.Target.Source, metadata: shared,
		created: r.Created, last: r.Last, decision: r.DecisionAt,
		spent: uint8(r.Spent), bounded: r.Bounded,
	})
	return &d.denials[len(d.denials)-1]
}

func (x denial) record() Record {
	return Record{
		Ref: x.Ref, Target: Target{x.source, x.metadata.key}, Policy: x.metadata.policy,
		Phase: Denied, Created: x.created, Last: x.last, DecisionAt: x.decision,
		Actor: x.metadata.actor, Spent: int(x.spent), Bounded: x.bounded,
	}
}

// Expand only targets that need the normal transactional state machine.
// The device clock has already sampled this event; transition samples the
// same instant. No expansion survives a successful operation.
func (d *Device) expandDenials(e Event, env Environment, trusted bool) {
	local := e.Op == LocalClear || e.Op == LocalClearAll
	if !local && env.Session != d.session {
		d.session = env.Session
		for i := range d.denials {
			d.denials[i].presented = false
			d.denials[i].recent = false
		}
	}
	d.denials = slices.DeleteFunc(d.denials, func(x denial) bool {
		all := e.Op == Disable || e.Op == Invalidate || e.Op == LocalClearAll
		selected := e.Ref == x.Ref || e.Op == Observe && e.Target.Source == x.source
		flush := e.Op == Checkpoint && x.savedLast != nil
		expire := !local && x.recent && demandExpired(env, trusted, d.clock.late, x.metadata.policy, x.last)
		if !all && !selected && !flush && !expire {
			return false
		}
		m := d.add(x.record())
		m.session, m.recent = d.session, x.recent
		if x.presented {
			m.presented = x.Ref
		}
		if x.savedLast != nil {
			m.saved.Last = *x.savedLast
		}
		return true
	})
}

func (d *Device) compactDenials() {
	d.targets = slices.DeleteFunc(d.targets, func(m *Engine) bool {
		if m.live.Phase != Denied {
			return false
		}
		x := d.remember(m.live)
		x.recent, x.presented = m.recent, m.presented == m.live.Ref
		if m.saved.Last != m.live.Last {
			last := m.saved.Last
			x.savedLast = &last
		}
		return true
	})
}

// Denies checks the exact address across exchange keys without loading a view.
func (d *Device) Denies(source netip.Addr) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.blocked {
		return true
	}
	for i := range d.denials {
		if d.denials[i].source == source {
			return true
		}
	}
	return false
}

func (d *Device) DenialCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.denials)
}

// AppendDenials returns independent values for a caller holding the owner lock.
func (d *Device) AppendDenials(dst []Result) []Result {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.appendDenials(dst)
}

func (d *Device) appendDenials(dst []Result) []Result {
	dst = slices.Grow(dst, len(d.denials))
	for _, x := range d.denials {
		dst = append(dst, Result{Current: x.record(), Recent: x.recent, Suspended: x.suspended})
	}
	return dst
}

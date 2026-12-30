package config

import (
	"fmt"
	"net/netip"
	"slices"
)

// Snapshot is the CLI-owned state at a single revision, never YAML input.
// The storage adapter must hold the revision stable through activation.
type Snapshot struct {
	Devices  []Device
	Backends []Backend
}

type Device struct {
	ID, Alias, Policy string
	Enabled           bool
	Sources           []string
	BackendID         string // immutable registration pinned at assignment
	Overrides         Overrides
	Consent           *UnrestrictedConsent
}

// UnrestrictedConsent records a separate administrator decision. A mutation
// must not generate consent automatically from the resulting source list.
type UnrestrictedConsent struct {
	DeviceID, Policy string
	Sources          []string
	Families         Families
}

type Backend struct {
	ID, Alias     string
	Enabled       bool
	ApprovalScope []string // immutable device IDs
}

type Assignment struct {
	Sources         []netip.Prefix
	Mode, BackendID string
	Timing          Timing
}

// ValidateSnapshot returns a complete set of enabled assignments or none.
// It verifies static permissions, not live session readiness or key health.
func (f File) ValidateSnapshot(s *Snapshot) (map[string]Assignment, error) {
	return f.resolve(s, false)
}

// ResolveExisting omits stored registrations whose named policy disappeared.
// Never use the omission to authorize a new assignment or enable a device.
func (f File) ResolveExisting(s *Snapshot) (map[string]Assignment, error) {
	return f.resolve(s, true)
}

func (f File) resolve(s *Snapshot, existing bool) (map[string]Assignment, error) {
	if err := f.Validate(); err != nil {
		return nil, err
	}
	if s == nil {
		return nil, invalid("registrations", "snapshot required")
	}
	devices := make(map[string]bool)
	aliases := make(map[string]bool)
	for i, d := range s.Devices {
		if d.ID == "" || d.Alias == "" || devices[d.ID] || aliases[d.Alias] {
			return nil, invalid(fmt.Sprintf("devices[%d]", i), "missing or duplicate identity or alias")
		}
		devices[d.ID], aliases[d.Alias] = true, true
	}
	backends := make(map[string]Backend)
	clear(aliases)
	scopes := make(map[string]map[string]bool)
	for i, b := range s.Backends {
		field := fmt.Sprintf("backends[%d]", i)
		if _, exists := backends[b.ID]; exists || b.ID == "" || !namePattern.MatchString(b.Alias) || aliases[b.Alias] {
			return nil, invalid(field, "invalid or duplicate identity or alias")
		}
		backends[b.ID], aliases[b.Alias] = b, true
		scope := make(map[string]bool)
		for _, id := range b.ApprovalScope {
			if !devices[id] || scope[id] {
				return nil, invalid(field+".approval_scope", "unknown or duplicate device")
			}
			scope[id] = true
		}
		scopes[b.ID] = scope
	}
	result := make(map[string]Assignment)
	for i, d := range s.Devices {
		field := fmt.Sprintf("devices[%d]", i)
		p, ok := f.Policies[d.Policy]
		plain := d.BackendID == "" && d.Overrides == (Overrides{}) && d.Consent == nil
		if !ok && existing && plain && namePattern.MatchString(d.Policy) {
			// A missing policy must not mask invalid source configuration.
			if d.Enabled || len(d.Sources) > 0 {
				if _, _, err := sources(field+".sources", d.Sources); err != nil {
					return nil, err
				}
			}
			continue
		}
		if !d.Enabled && plain {
			// A disabled registration can be commissioned in either order.
			if d.Policy == "" {
				if len(d.Sources) > 0 {
					if _, _, err := sources(field+".sources", d.Sources); err != nil {
						return nil, err
					}
				}
				continue
			}
			if len(d.Sources) == 0 {
				if !ok {
					return nil, invalid(field+".policy", "unknown policy")
				}
				continue
			}
		}
		if !ok {
			return nil, invalid(field+".policy", "unknown policy")
		}
		nets, all, err := sources(field+".sources", d.Sources)
		if err != nil {
			return nil, err
		}
		a := Assignment{Sources: nets, Mode: p.Approval.Mode, BackendID: d.BackendID}
		if a.Mode == "none" {
			if err := d.validateUnattended(field, nets, all); err != nil {
				return nil, err
			}
		} else {
			if d.Consent != nil {
				return nil, invalid(field+".consent", "not applicable to protected recovery")
			}
			if p.Approval.Backend == nil {
				if d.BackendID != "" {
					return nil, invalid(field+".backend", "local approval cannot retain a backend pin")
				}
			} else {
				b, exists := backends[d.BackendID]
				if (d.Enabled || d.BackendID != "") && (!exists || b.Alias != *p.Approval.Backend) {
					return nil, invalid(field+".backend", "missing or mismatched backend identity")
				}
				if d.Enabled && (f.Backend == nil || !b.Enabled || !scopes[b.ID][d.ID]) {
					return nil, invalid(field+".backend", "active assignment requires listener, enabled backend and approval scope")
				}
			}
			timing, err := p.Approval.resolve(field + ".policy")
			if err != nil {
				return nil, err
			}
			a.Timing, err = timing.apply(field+".overrides", d.Overrides)
			if err != nil {
				return nil, err
			}
		}
		if d.Enabled {
			result[d.ID] = a
		}
	}
	return result, nil
}

func (d Device) validateUnattended(field string, nets []netip.Prefix, all Families) error {
	if d.BackendID != "" || d.Overrides != (Overrides{}) {
		return invalid(field+".policy", "unattended assignments cannot retain backend pins or approval overrides")
	}
	c := d.Consent
	if c == nil && all == 0 {
		return nil
	}
	if c == nil || all == 0 || c.DeviceID != d.ID || c.Policy != d.Policy || c.Families != all {
		return invalid(field+".consent", "unrestricted access requires explicit consent for this assignment and each unrestricted family")
	}
	confirmed, _, err := sources(field+".consent.sources", c.Sources)
	if err != nil {
		return err
	}
	if !slices.Equal(nets, confirmed) {
		return invalid(field+".consent.sources", "source set has changed")
	}
	return nil
}

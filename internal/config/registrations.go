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
	ID, Alias string
	State     BackendState
}

type BackendState string

const (
	Active    BackendState = "active"
	Suspended BackendState = "suspended"
	Revoked   BackendState = "revoked"
)

type Assignment struct {
	Sources []netip.Prefix
	Mode    string
	Timing  Timing
	// Legacy single-issuer engine input for isolated authorization fixtures.
	// YAML never selects a grant issuer or changes local authority.
	BackendID string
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
	backends := make(map[string]bool)
	clear(aliases)
	for i, b := range s.Backends {
		field := fmt.Sprintf("backends[%d]", i)
		if backends[b.ID] || b.ID == "" || !namePattern.MatchString(b.Alias) || aliases[b.Alias] {
			return nil, invalid(field, "invalid or duplicate identity or alias")
		}
		if b.State != Active && b.State != Suspended && b.State != Revoked {
			return nil, invalid(field+".state", "unknown registration state")
		}
		backends[b.ID], aliases[b.Alias] = true, true
	}
	result := make(map[string]Assignment)
	for i, d := range s.Devices {
		field := fmt.Sprintf("devices[%d]", i)
		p, ok := f.Policies[d.Policy]
		plain := d.Overrides == (Overrides{}) && d.Consent == nil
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
		a := Assignment{Sources: nets, Mode: p.Approval.Mode}
		if a.Mode == "none" {
			if err := d.validateUnattended(field, nets, all); err != nil {
				return nil, err
			}
		} else {
			if d.Consent != nil {
				return nil, invalid(field+".consent", "not applicable to protected recovery")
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
	if d.Overrides != (Overrides{}) {
		return invalid(field+".policy", "unattended assignments cannot retain approval overrides")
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

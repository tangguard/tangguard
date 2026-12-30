package config

import "maps"

// Access is a point-in-time view. Rebuild under the owner's revision lock
// after policy, device or registration changes. No session state is implied.
type Access struct {
	policies map[string]map[string]Permissions
	devices  map[string]deviceAccess
	active   map[string]string
}

type deviceAccess struct {
	policy  string
	enabled bool
}

// ResolveAccess validates the entire snapshot before exposing any grants.
// Share each policy's roles across devices rather than expanding the fleet
// into a device-by-backend matrix. Disabled devices can still be observed.
func (f File) ResolveAccess(s *Snapshot) (Access, error) {
	assignments, err := f.ResolveExisting(s)
	if err != nil {
		return Access{}, err
	}
	a := Access{
		policies: make(map[string]map[string]Permissions),
		devices:  make(map[string]deviceAccess),
		active:   make(map[string]string),
	}
	for name, policy := range f.Policies {
		a.policies[name] = maps.Clone(policy.Backends)
	}
	for _, d := range s.Devices {
		_, enabled := assignments[d.ID]
		a.devices[d.ID] = deviceAccess{d.Policy, enabled}
	}
	if f.Backend != nil {
		for _, b := range s.Backends {
			if b.State == Active {
				a.active[b.ID] = b.Alias
			}
		}
	}
	return a, nil
}

// Configured is for local previews, including policies with no devices.
func (a Access) Configured(policy, alias string) Permissions {
	return a.policies[policy][alias]
}

// Effective requires an authenticated immutable registration ID, never a
// caller-supplied alias. Session readiness and decision ownership are separate.
func (a Access) Effective(backendID, deviceID string) Permissions {
	d := a.devices[deviceID]
	return a.Configured(d.policy, a.active[backendID]).ForDevice(d.enabled)
}

// ForDevice applies the same device restriction to previews and active roles.
func (p Permissions) ForDevice(enabled bool) Permissions {
	if !enabled {
		p.Respond, p.AllowOverride = false, false
	}
	return p
}

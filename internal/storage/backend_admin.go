package storage

import (
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/tangguard/tangguard/internal/config"
)

var ErrBackendNotFound = errors.New("backend_not_found")

type BackendRequest struct {
	Action  string               `json:"action"`
	Alias   string               `json:"alias,omitempty"`
	Pin     string               `json:"instance_id,omitempty"`
	Confirm *BackendConfirmation `json:"confirm,omitempty"`
}

func (r BackendRequest) Valid() bool {
	if r.Confirm != nil && (!r.Destructive() || !uuid.MatchString(r.Pin) || !encoded(r.Confirm.ID, 16) || !backendDigest.MatchString(r.Confirm.Digest)) {
		return false
	}
	switch r.Action {
	case "init", "list":
		return r.Alias == ""
	case "show", "access", "suspend", "resume", "revoke", "remove":
		return config.ValidBackendAlias(r.Alias)
	}
	return false
}

type BackendReport struct {
	ListenerConfigured bool              `json:"listener_configured"`
	Origin             string            `json:"origin,omitempty"`
	SessionsAvailable  bool              `json:"sessions_available"`
	PKI                string            `json:"pki"`
	Generation         int64             `json:"generation"`
	Registrations      []BackendSummary  `json:"registrations"`
	Access             *BackendAccess    `json:"access,omitempty"`
	Lifecycle          *BackendLifecycle `json:"lifecycle,omitempty"`
}

type BackendSummary struct {
	Connection         string              `json:"connection"`
	Alias              string              `json:"alias"`
	ID                 string              `json:"backend_id"`
	State              config.BackendState `json:"state"`
	Suspended          bool                `json:"suspended"`
	CredentialRevision int64               `json:"credential_revision"`
	Generation         int64               `json:"generation,omitempty"`
	Pin                string              `json:"certificate_sha256,omitempty"`
	ValidFrom          string              `json:"valid_from,omitempty"`
	ValidUntil         string              `json:"valid_until,omitempty"`
}

type BackendAccess struct {
	Alias      string          `json:"alias"`
	Enrolled   bool            `json:"enrolled"`
	Configured int             `json:"configured_devices"`
	Effective  int             `json:"effective_devices"`
	Policies   []BackendPolicy `json:"policies"`
}

type BackendPolicy struct {
	Name       string             `json:"policy"`
	Configured config.Permissions `json:"configured"`
	Devices    []BackendDevice    `json:"devices"`
}

type BackendDevice struct {
	Name      string             `json:"name"`
	ID        string             `json:"device_id"`
	Enabled   bool               `json:"enabled"`
	Effective config.Permissions `json:"effective"`
}

func (v BackendSnapshot) accessReport(f config.File, alias string) *BackendAccess {
	a := &BackendAccess{Alias: alias, Policies: []BackendPolicy{}}
	_, a.Enrolled = v.ByAlias[alias]
	byPolicy := make(map[string]int)
	for _, name := range slices.Sorted(maps.Keys(f.Policies)) {
		p := v.Access.Configured(name, alias)
		if p == (config.Permissions{}) {
			continue
		}
		byPolicy[name] = len(a.Policies)
		a.Policies = append(a.Policies, BackendPolicy{name, p, []BackendDevice{}})
	}
	for _, d := range v.devices {
		n, ok := byPolicy[d.Policy]
		if !ok {
			continue
		}
		p := &a.Policies[n]
		rights := v.Access.Effective(v.ByAlias[alias].ID, d.ID)
		p.Devices = append(p.Devices, BackendDevice{d.Alias, d.ID, d.Enabled, rights})
		a.Configured++
		if rights != (config.Permissions{}) {
			a.Effective++
		}
	}
	return a
}

// BackendAdmin uses only the active configuration. Keep the revision, roles,
// public credential metadata and any initialization under one writer lock.
func (s *Store) BackendAdmin(f config.File, r BackendRequest) (Info, *BackendReport, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !r.Valid() {
		return Info{}, nil, false, ErrRequest
	}
	if r.Pin != "" && r.Pin != s.info.InstanceID {
		return Info{}, nil, false, ErrPin
	}
	v, err := s.backendsLocked(f)
	if err != nil {
		return Info{}, nil, false, err
	}
	if r.Lifecycle() {
		return s.lifecycleLocked(v, f, r)
	}
	out := &BackendReport{ListenerConfigured: f.Backend != nil, Generation: v.PKI.Generation, PKI: "uninitialized", Registrations: []BackendSummary{}}
	if f.Backend != nil {
		out.Origin = f.Backend.PublicURL
	}
	if r.Action == "init" && f.Backend == nil {
		return Info{}, nil, false, ErrConfig
	}
	changed := false
	switch {
	case s.checkPKIRef(v.PKI, out.Origin) != nil:
		if r.Action == "init" {
			return Info{}, nil, false, ErrKeys
		}
		out.PKI = "invalid"
	case v.PKI.Started:
		out.PKI = "ready"
	case r.Action == "init":
		if err := s.initBackendLocked(v.Info, f); err != nil {
			return Info{}, nil, false, err
		}
		out.PKI, out.Generation, changed = "ready", 1, true
	}
	if r.Action == "init" {
		return s.info, out, changed, nil
	}
	if r.Action == "access" {
		out.Access = v.accessReport(f, r.Alias)
	}
	for _, alias := range slices.Sorted(maps.Keys(v.ByAlias)) {
		if r.Alias != "" && alias != r.Alias {
			continue
		}
		b := v.ByAlias[alias]
		c := b.Credential
		row := BackendSummary{Alias: alias, ID: b.ID, State: b.State(), Suspended: b.Suspended, CredentialRevision: b.CredentialRevision}
		row.Connection = s.connection(b)
		if c.Pin != "" {
			row.Generation = c.Generation
			row.ValidFrom = time.Unix(c.ValidFrom, 0).UTC().Format(time.RFC3339)
			row.ValidUntil = time.Unix(c.ValidUntil, 0).UTC().Format(time.RFC3339)
			if r.Action == "show" {
				row.Pin = c.Pin
			}
		}
		out.Registrations = append(out.Registrations, row)
	}
	if r.Action == "show" && len(out.Registrations) == 0 {
		return Info{}, nil, false, ErrBackendNotFound
	}
	return s.info, out, false, nil
}

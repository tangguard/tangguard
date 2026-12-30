package storage

import (
	"encoding/json"

	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/pki"
)

func (r BackendRequest) Destructive() bool {
	return r.Action == "revoke" || r.Action == "remove"
}

func ValidBackendID(id string) bool { return encoded(id, 16) }

func (r BackendRequest) Lifecycle() bool {
	return r.Destructive() || r.Action == "suspend" || r.Action == "resume"
}

type BackendConfirmation struct {
	ID     string `json:"backend_id"`
	Digest string `json:"digest"`
}

// State and Suspended describe the registration at the returned revision.
// The configured count remains meaningful after removal: YAML is independent.
type BackendLifecycle struct {
	Action     string `json:"action"`
	Alias      string `json:"alias"`
	ID         string `json:"backend_id"`
	State      string `json:"state"`
	Suspended  bool   `json:"suspended"`
	Configured int    `json:"configured_devices"`
	Digest     string `json:"digest,omitempty"`
}

func (l *BackendLifecycle) ValidFor(r BackendRequest, changed bool) bool {
	if l == nil || l.Action != r.Action || l.Alias != r.Alias || !encoded(l.ID, 16) || l.Configured < 0 || l.Configured > 1024 ||
		r.Confirm != nil && l.ID != r.Confirm.ID {
		return false
	}
	if !changed {
		return r.Destructive() && r.Confirm == nil && backendDigest.MatchString(l.Digest) &&
			(l.State == "active" && !l.Suspended || l.State == "suspended" && l.Suspended || l.State == "revoked" && r.Action == "remove")
	}
	if l.Digest != "" || r.Destructive() != (r.Confirm != nil) {
		return false
	}
	switch r.Action {
	case "suspend":
		return l.Suspended && (l.State == "suspended" || l.State == "revoked")
	case "resume":
		return !l.Suspended && (l.State == "active" || l.State == "revoked")
	case "revoke":
		return l.State == "revoked"
	case "remove":
		return l.State == "removed" && !l.Suspended
	}
	return false
}

// Containment must work even when listener credentials cannot be loaded.
// Recompute the review from the active configuration, never client counts.
func (s *Store) lifecycleLocked(v BackendSnapshot, f config.File, r BackendRequest) (Info, *BackendReport, bool, error) {
	b, ok := v.ByAlias[r.Alias]
	if !ok {
		if r.Confirm != nil {
			return Info{}, nil, false, ErrStale
		}
		return Info{}, nil, false, ErrBackendNotFound
	}
	access := v.accessReport(f, r.Alias)
	l := &BackendLifecycle{Action: r.Action, Alias: r.Alias, ID: b.ID, State: string(b.State()), Suspended: b.Suspended, Configured: access.Configured}
	report := &BackendReport{Lifecycle: l, Registrations: []BackendSummary{}}
	if r.Destructive() {
		raw, err := json.Marshal([]any{"backend-lifecycle-v1", r.Action, v.Info, b, f, access})
		if err != nil {
			return Info{}, nil, false, ErrInvalid
		}
		digest := pki.Digest(raw)
		if r.Confirm == nil {
			if r.Action == "revoke" && b.State() == config.Revoked {
				return Info{}, nil, false, ErrBackendConflict
			}
			l.Digest = digest
			return v.Info, report, false, nil
		}
		if r.Confirm.ID != b.ID || r.Confirm.Digest != digest {
			return Info{}, nil, false, ErrStale
		}
	}
	c := backendChange{operation: r.Action, id: b.ID, alias: b.Alias}
	// Compute the receipt on a private copy before committing. No fallible
	// read after commit, and replay uses the same transition rules.
	next := backendState{pki: v.PKI, byAlias: map[string]BackendRegistration{b.Alias: b}}
	if !next.apply(c, v.Info.Revision+1, v.Info.InstanceID) {
		return Info{}, nil, false, ErrBackendConflict
	}
	if after, ok := next.byAlias[b.Alias]; ok {
		l.State, l.Suspended = string(after.State()), after.Suspended
	} else {
		l.State, l.Suspended = "removed", false
	}
	if err := s.commitBackendLocked(v.Info, c); err != nil {
		return Info{}, nil, false, err
	}
	return s.info, report, true, nil
}

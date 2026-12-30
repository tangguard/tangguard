package storage

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/pki"
)

// A confirmation is a precondition, not a bearer credential. Only the local
// administrator can submit either request. No pending state is retained.
type PairRequest struct {
	Operation string `json:"operation"`
	Alias     string `json:"alias"`
	Request   string `json:"request"`
	Pin       string `json:"instance_id,omitempty"`
	Confirm   string `json:"confirm,omitempty"`
}

func (r PairRequest) Valid() bool {
	return (r.Operation == "pair" || r.Operation == "replace" || r.Operation == "reactivate") && config.ValidBackendAlias(r.Alias) &&
		len(r.Request) > 0 && len(r.Request) <= pki.MaxRequest && (r.Confirm == "" || backendDigest.MatchString(r.Confirm))
}

type PairPreview struct {
	Digest             string         `json:"digest"`
	Origin             string         `json:"origin"`
	Generation         int64          `json:"generation"`
	BackendID          string         `json:"backend_id,omitempty"`
	CredentialRevision int64          `json:"credential_revision,omitempty"`
	Access             *BackendAccess `json:"access"`
}

// Reject incomplete or contradictory reviews before asking for confirmation.
func (p *PairPreview) ValidFor(r PairRequest) bool {
	if p == nil || !backendDigest.MatchString(p.Digest) || !config.ValidBackendOrigin(p.Origin) || p.Generation < 1 || p.Access == nil {
		return false
	}
	a := p.Access
	if a.Alias != r.Alias || a.Policies == nil || a.Enrolled != (r.Operation != "pair") {
		return false
	}
	if a.Enrolled {
		if !encoded(p.BackendID, 16) || p.CredentialRevision <= 0 {
			return false
		}
	} else if p.BackendID != "" || p.CredentialRevision != 0 {
		return false
	}
	seen := map[string]bool{}
	current := 0
	last := ""
	for _, policy := range a.Policies {
		c := policy.Configured
		if !config.ValidBackendAlias(policy.Name) || policy.Name <= last || policy.Devices == nil ||
			!c.Observe && !c.Respond || c.AllowOverride && !c.Respond {
			return false
		}
		last = policy.Name
		for _, d := range policy.Devices {
			if seen[d.ID] || !encoded(d.ID, 16) || !namePattern.MatchString(d.Name) {
				return false
			}
			seen[d.ID] = true
			var want config.Permissions
			if r.Operation == "replace" {
				want = c.ForDevice(d.Enabled)
			}
			if d.Effective != want {
				return false
			}
			if want != (config.Permissions{}) {
				current++
			}
		}
	}
	return len(seen) == a.Configured && current == a.Effective
}

func (s *Store) Pair(f config.File, r PairRequest) (Info, *PairPreview, string, error) {
	if !r.Valid() {
		return Info{}, nil, "", ErrRequest
	}
	req, err := pki.ReadRequest(strings.NewReader(r.Request), false)
	if err != nil {
		return Info{}, nil, "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Pin != "" && r.Pin != s.info.InstanceID {
		return Info{}, nil, "", ErrPin
	}
	v, err := s.backendsLocked(f)
	if err != nil {
		return Info{}, nil, "", err
	}
	b := v.ByAlias[r.Alias]
	a := v.accessReport(f, r.Alias)
	// Bind the exact signed envelope (not just the public key), loaded YAML,
	// installation, credentials and device snapshot. Map keys are sorted by JSON.
	raw, err := json.Marshal([]any{"pair-v1", r.Operation, r.Alias, r.Request, v.Info, v.PKI, b, f, a})
	if err != nil {
		return Info{}, nil, "", ErrInvalid
	}
	digest := pki.Digest(raw)
	if r.Confirm != "" && r.Confirm != digest {
		return Info{}, nil, "", ErrStale
	}
	if f.Backend == nil {
		return Info{}, nil, "", ErrConfig
	}
	if err := s.checkEnrollment(v, r, req); err != nil {
		return Info{}, nil, "", err
	}
	origin := f.Backend.PublicURL
	issuer, anchor, err := s.loadPKI(v.PKI, origin, time.Now().UTC())
	if err != nil {
		return Info{}, nil, "", err
	}
	if !issuer.Accepts(req) {
		return Info{}, nil, "", pki.ErrCredential
	}
	if r.Confirm == "" {
		return v.Info, &PairPreview{digest, origin, v.PKI.Generation, b.ID, b.CredentialRevision, a}, "", nil
	}
	text, err := s.issueLocked(v, r, req, issuer, anchor, origin)
	if err != nil {
		return Info{}, nil, "", err
	}
	return s.info, nil, text, nil
}

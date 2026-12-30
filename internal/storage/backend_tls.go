package storage

import (
	"crypto/tls"
	"crypto/x509"
	"time"

	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/pki"
)

// Immutable after publication. Untrusted handshakes never acquire the
// installation writer, replay the journal or read private files.
type backendPins struct {
	pki    BackendPKI
	active map[string]BackendRegistration
}

func activePins(state backendState) *backendPins {
	pins := &backendPins{pki: state.pki, active: make(map[string]BackendRegistration)}
	for _, b := range state.byAlias {
		if b.State() != config.Active {
			continue
		}
		if _, duplicate := pins.active[b.Credential.Pin]; duplicate {
			return nil
		}
		pins.active[b.Credential.Pin] = b
	}
	return pins
}

// BackendTLS is opened after Prepare and before accepting traffic. Pin
// checks supplement, never replace, normal TLS chain and proof checks.
type BackendTLS struct {
	Config *tls.Config
	Origin string
	store  *Store
	ref    BackendPKI
	server *x509.Certificate
}

func (s *Store) BackendTLS() (*BackendTLS, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		return nil, ErrUncertain
	}
	if s.backendOrigin == "" {
		return nil, ErrConfig
	}
	if err := s.checkPath(); err != nil {
		return nil, err
	}
	state, err := readBackends(s.conn)
	if err != nil {
		return nil, err
	}
	issuer, _, err := s.loadPKI(state.pki, s.backendOrigin, time.Now())
	if err != nil {
		return nil, err
	}
	pins := activePins(state)
	if pins == nil {
		return nil, ErrInvalid
	}
	cfg, server := issuer.ServerTLS()
	s.backendPins.Store(pins)
	return &BackendTLS{cfg, s.backendOrigin, s, state.pki, server}, nil
}

// Lookup is a pin precondition, not proof of possession. Check again
// after CertificateVerify and Finished, before dispatching any work.
func (b *BackendTLS) Lookup(client *x509.Certificate) (BackendRegistration, error) {
	return b.lookupAt(client, time.Now())
}

func (b *BackendTLS) lookupAt(client *x509.Certificate, now time.Time) (BackendRegistration, error) {
	pins := b.store.backendPins.Load()
	if pins == nil || pins.pki != b.ref || now.Before(b.server.NotBefore) || !now.Before(b.server.NotAfter) ||
		now.Before(client.NotBefore) || !now.Before(client.NotAfter) {
		return BackendRegistration{}, pki.ErrCredential
	}
	pin := pki.Digest(client.Raw)
	reg, ok := pins.active[pin]
	k := reg.Credential
	if !ok || k.Generation != b.ref.Generation || k.KeyDigest != pki.Digest(client.RawSubjectPublicKeyInfo) ||
		k.ValidFrom != client.NotBefore.Unix() || k.ValidUntil != client.NotAfter.Unix() {
		return BackendRegistration{}, pki.ErrCredential
	}
	return reg, nil
}

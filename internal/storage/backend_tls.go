package storage

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"sync/atomic"
	"time"

	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/pki"
)

// The index is immutable after publication. Untrusted handshakes never
// acquire the installation writer, replay the journal or read private files.
type backendPins struct {
	pki     BackendPKI
	active  map[string]*BackendPin
	blocked string
}

// BackendPin identifies one continuous period of eligibility. Even when
// resume restores the same certificate it cannot restore an old socket.
type BackendPin struct {
	reg      BackendRegistration
	lifetime context.Context
	cancel   context.CancelCauseFunc
	owner    atomic.Pointer[BackendSession]
}

func (p *BackendPin) ID() string                { return p.reg.ID }
func (p *BackendPin) Lifetime() context.Context { return p.lifetime }

// BackendSession is process-local. Only the exact connection that acquired
// this reservation can publish readiness or release it.
type BackendSession struct {
	pin   *BackendPin
	ready atomic.Bool
	// Session-local notification reservations, guarded by Store.mu.
	notices map[string]presentation
}

func (p *BackendPin) Reserve() *BackendSession {
	s := &BackendSession{pin: p}
	if !p.owner.CompareAndSwap(nil, s) {
		return nil
	}
	return s
}

func (s *BackendSession) Ready() {
	s.ready.Store(true)
}

func (s *BackendSession) Release() {
	s.pin.owner.CompareAndSwap(s, nil)
}

func (s *Store) connection(b BackendRegistration) string {
	if pins := s.backendPins.Load(); pins != nil {
		if p := pins.active[b.Credential.Pin]; p != nil && p.reg == b {
			if owner := p.owner.Load(); owner != nil {
				if owner.ready.Load() {
					return "ready"
				}
				return "connecting"
			}
		}
	}
	return "disconnected"
}

func activePins(state backendState, previous *backendPins) *backendPins {
	pins := &backendPins{pki: state.pki, active: make(map[string]*BackendPin)}
	for _, b := range state.byAlias {
		if b.State() != config.Active {
			continue
		}
		if _, duplicate := pins.active[b.Credential.Pin]; duplicate {
			return nil
		}
		key := b.Credential.Pin
		if previous != nil && previous.pki == state.pki {
			if p := previous.active[key]; p != nil && p.reg == b {
				pins.active[key] = p
				continue
			}
		}
		ctx, cancel := context.WithCancelCause(context.Background())
		pins.active[key] = &BackendPin{reg: b, lifetime: ctx, cancel: cancel}
	}
	return pins
}

// Called only by the serialized writer. Publish the new authority before
// signaling retirement. Never wait here for a client or a network write.
func (s *Store) publishPins(next *backendPins) {
	old := s.backendPins.Swap(next)
	if old == nil {
		return
	}
	for key, p := range old.active {
		if next == nil {
			p.cancel(ErrUncertain)
		} else if next.active[key] != p {
			p.cancel(ErrStale)
		}
	}
}

// BackendTLS is opened after Prepare and before accepting traffic. Pin
// checks supplement, never replace, normal TLS chain and proof checks.
type BackendTLS struct {
	Config     *tls.Config
	Origin     string
	InstanceID string
	store      *Store
	ref        BackendPKI
	server     *x509.Certificate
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
	pins := activePins(state, s.backendPins.Load())
	if pins == nil {
		return nil, ErrInvalid
	}
	cfg, server := issuer.ServerTLS()
	s.publishPins(pins)
	return &BackendTLS{Config: cfg, Origin: s.backendOrigin, InstanceID: s.info.InstanceID, store: s, ref: state.pki, server: server}, nil
}

// Expires returns the first invalid instant. Managed leaves are strictly
// contained within their common issuer's validity interval.
func (b *BackendTLS) Expires(client *x509.Certificate) time.Time {
	if client.NotAfter.Before(b.server.NotAfter) {
		return client.NotAfter
	}
	return b.server.NotAfter
}

// Lookup is a pin precondition, not proof of possession. Check again
// after CertificateVerify and Finished, before dispatching any work.
func (b *BackendTLS) Lookup(client *x509.Certificate) (*BackendPin, error) {
	return b.lookupAt(client, time.Now())
}

func (b *BackendTLS) lookupAt(client *x509.Certificate, now time.Time) (*BackendPin, error) {
	pins := b.store.backendPins.Load()
	// Withheld during a commit or on writer loss. Fail closed without
	// reporting permanent revocation to an unrelated connected backend.
	if pins == nil {
		return nil, ErrUncertain
	}
	if pins.pki != b.ref || now.Before(b.server.NotBefore) || !now.Before(b.server.NotAfter) ||
		now.Before(client.NotBefore) || !now.Before(client.NotAfter) {
		return nil, pki.ErrCredential
	}
	pin := pki.Digest(client.Raw)
	p := pins.active[pin]
	if p == nil {
		return nil, pki.ErrCredential
	}
	if p.ID() == pins.blocked {
		return nil, ErrUncertain
	}
	k := p.reg.Credential
	if k.Generation != b.ref.Generation || k.KeyDigest != pki.Digest(client.RawSubjectPublicKeyInfo) ||
		k.ValidFrom != client.NotBefore.Unix() || k.ValidUntil != client.NotAfter.Unix() {
		return nil, pki.ErrCredential
	}
	return p, nil
}

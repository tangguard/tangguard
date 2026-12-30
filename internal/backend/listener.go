// Package backend owns the private backend transport, separate from recovery.
package backend

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/tangguard/tangguard/internal/pki"
	"github.com/tangguard/tangguard/internal/storage"
)

const (
	handshakeTimeout = 5 * time.Second
	handshakeLimit   = 16
)

type Listener struct {
	listener net.Listener
	identity *storage.BackendTLS
	owners   sync.Map // registration ID -> owning TLS connection
	protocol protocol
}

// Listen takes the validated numeric bind address. An explicit wildcard
// must not silently open the other address family.
func Listen(address string, store *storage.Store) (*Listener, error) {
	// Go 1.27 reads this immutable policy at startup. The daemon embeds
	// tlsauth=pq; a conflicting override breaks OpenSSL interoperability.
	for field := range strings.SplitSeq(os.Getenv("GODEBUG"), ",") {
		if value, ok := strings.CutPrefix(field, "tlsauth="); ok && value != "pq" {
			return nil, pki.ErrCredential
		}
	}
	identity, err := store.BackendTLS()
	if err != nil {
		return nil, err
	}
	network := "tcp"
	if ap, err := netip.ParseAddrPort(address); err == nil {
		network = "tcp6"
		if ap.Addr().Is4() {
			network = "tcp4"
		}
	}
	l, err := net.Listen(network, address)
	if err != nil {
		return nil, err
	}
	return &Listener{listener: l, identity: identity, protocol: protocol{unavailable, pingInterval, pongTimeout}}, nil
}

func (l *Listener) handshake(ctx context.Context, raw net.Conn, deadline time.Time) (*tls.Conn, storage.BackendRegistration, error) {
	if err := raw.SetDeadline(deadline); err != nil {
		return nil, storage.BackendRegistration{}, err
	}
	cfg := l.identity.Config.Clone()
	profile := cfg.VerifyConnection
	var pending storage.BackendRegistration
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if err := profile(cs); err != nil {
			return err
		}
		var err error
		pending, err = l.identity.Lookup(cs.PeerCertificates[0])
		return err
	}
	conn := tls.Server(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, storage.BackendRegistration{}, err
	}
	// VerifyConnection runs before proof of possession in Go TLS 1.3.
	// Never dispatch from the callback. Recheck the live pin after Finished.
	cs := conn.ConnectionState()
	if !cs.HandshakeComplete || len(cs.LocalCertificate) != 1 || len(cs.PeerCertificates) == 0 {
		return nil, storage.BackendRegistration{}, pki.ErrCredential
	}
	current, err := l.identity.Lookup(cs.PeerCertificates[0])
	if err != nil || current != pending || ctx.Err() != nil || !time.Now().Before(deadline) {
		return nil, storage.BackendRegistration{}, pki.ErrCredential
	}
	return conn, current, nil
}

// Serve owns the listener and drains all connections before returning.
func (l *Listener) Serve(parent context.Context) error {
	ctx, cancel := context.WithCancel(parent)
	var wg sync.WaitGroup
	stop := context.AfterFunc(ctx, func() { l.listener.Close() })
	defer func() { cancel(); stop(); l.listener.Close(); wg.Wait() }()
	slots := make(chan struct{}, handshakeLimit)
	upgrades := make(chan struct{}, handshakeLimit)
	sessions := make(chan struct{}, 64)
	for {
		raw, err := l.listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		deadline := time.Now().Add(handshakeTimeout)
		select {
		case slots <- struct{}{}:
			wg.Go(func() {
				defer raw.Close()
				conn, reg, err := l.handshake(ctx, raw, deadline)
				if err != nil {
					<-slots
					return
				}
				select {
				case upgrades <- struct{}{}:
					<-slots
				default:
					rejectBusy(conn)
					<-slots
					return
				}
				l.upgrade(ctx, conn, reg, upgrades, sessions)
			})
		default:
			raw.Close()
		}
	}
}

package recovery

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/storage"
	"github.com/tangguard/tangguard/internal/worker"
)

const (
	connectionLimit = 256
	headerLimit     = 8 << 10
)

type listener struct {
	net.Listener
	slots chan struct{}
}

type conn struct {
	net.Conn
	release func()
}

func (c *conn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}

func (l *listener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.slots <- struct{}{}:
			return &conn{c, sync.OnceFunc(func() { <-l.slots })}, nil
		default:
			c.Close()
		}
	}
}

// Listen binds before storage migration, but the caller starts Serve only
// after preflight. Explicit wildcard IPs must not widen to the other family.
func Listen(address string) (net.Listener, error) {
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
	return &listener{l, make(chan struct{}, connectionLimit)}, nil
}

// Server takes the validated, immutable startup configuration.
func Server(active config.File, store *storage.Store) *http.Server {
	return newServer(active.Recovery, handler{forward: func(ctx context.Context, x exchange) (worker.Response, error) {
		// No grant authority yet: storage rejects protected recovery.
		return store.Exchange(ctx, active, x.id, x.source, x.request, nil)
	}})
}

func newServer(cfg config.Recovery, h handler) *http.Server {
	if cfg.TrustedProxies != nil {
		h.proxies = make([]netip.Prefix, len(cfg.TrustedProxies))
		for i, raw := range cfg.TrustedProxies {
			h.proxies[i] = netip.MustParsePrefix(raw)
		}
	}
	s := &http.Server{
		Handler:                      h,
		DisableGeneralOptionsHandler: true,
		ReadHeaderTimeout:            5 * time.Second,
		ReadTimeout:                  10 * time.Second,
		WriteTimeout:                 15 * time.Second,
		// The pinned net/http adds 4096 bytes of buffer slack to the
		// initial read limit. Test the actual wire boundary on Go updates.
		MaxHeaderBytes: headerLimit - 4096,
		ErrorLog:       log.New(io.Discard, "", 0),
	}
	s.SetKeepAlivesEnabled(false)
	return s
}

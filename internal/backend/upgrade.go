package backend

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/tangguard/tangguard/internal/storage"
)

const (
	subprotocol  = "tangguard.v1"
	setupTimeout = 5 * time.Second
)

func validUpgrade(r *http.Request, origin string) bool {
	if r.Method != "GET" || r.Proto != "HTTP/1.1" || r.RequestURI != "/" ||
		r.Body != http.NoBody || len(r.TransferEncoding) != 0 ||
		!strings.EqualFold(strings.TrimSuffix(r.Host, ":443"), strings.TrimSuffix(strings.TrimPrefix(origin, "wss://"), ":443")) {
		return false
	}
	h := r.Header
	for _, name := range []string{"Authorization", "Proxy-Authorization", "Cookie", "Origin", "Expect", "Sec-WebSocket-Extensions", "Trailer"} {
		if h.Values(name) != nil {
			return false
		}
	}
	for _, name := range []string{"Connection", "Upgrade", "Sec-WebSocket-Version", "Sec-WebSocket-Protocol", "Sec-WebSocket-Key"} {
		if len(h.Values(name)) != 1 {
			return false
		}
	}
	key, err := base64.StdEncoding.Strict().DecodeString(h.Get("Sec-WebSocket-Key"))
	return err == nil && len(key) == 16 && strings.EqualFold(h.Get("Connection"), "upgrade") &&
		strings.EqualFold(h.Get("Upgrade"), "websocket") && h.Get("Sec-WebSocket-Version") == "13" &&
		h.Get("Sec-WebSocket-Protocol") == subprotocol
}

// One bounded HTTP exchange on an already authenticated connection. Keep
// the same buffered reader through Coder's hijack. Never echo peer errors.
type exchange struct {
	c      net.Conn
	br     *bufio.Reader
	header http.Header
	err    error
}

func (w *exchange) Header() http.Header         { return w.header }
func (w *exchange) Write(p []byte) (int, error) { return len(p), w.err }
func (w *exchange) WriteHeader(code int) {
	r := http.Response{ProtoMajor: 1, ProtoMinor: 1, StatusCode: code, Header: w.header}
	if code != http.StatusSwitchingProtocols {
		r.Header = nil
		r.Close = true
	}
	w.err = r.Write(w.c)
}
func (w *exchange) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return w.c, bufio.NewReadWriter(w.br, bufio.NewWriter(w.c)), w.err
}

func rejectBusy(c *tls.Conn) {
	if c.SetWriteDeadline(time.Now().Add(setupTimeout)) == nil {
		w := exchange{c: c}
		w.WriteHeader(http.StatusServiceUnavailable)
	}
}

func (l *Listener) upgrade(ctx context.Context, c *tls.Conn, reg *storage.BackendPin, upgrades, sessions chan struct{}) {
	release := sync.OnceFunc(func() { <-upgrades })
	defer release()
	deadline := time.Now().Add(setupTimeout)
	if c.SetDeadline(deadline) != nil {
		return
	}
	stop := context.AfterFunc(ctx, func() { c.NetConn().Close() })
	defer stop()
	retire := context.AfterFunc(reg.Lifetime(), func() { c.NetConn().Close() })
	defer retire()
	w := &exchange{c: c, header: make(http.Header)}
	w.br = bufio.NewReader(io.LimitReader(c, 8192))
	r, err := http.ReadRequest(w.br)
	if err != nil || !validUpgrade(r, l.identity.Origin) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if !time.Now().Before(deadline) || ctx.Err() != nil {
		return
	}
	if current, err := l.identity.Lookup(c.ConnectionState().PeerCertificates[0]); err != nil || current != reg {
		if err == storage.ErrUncertain {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusForbidden)
		return
	}
	owner := reg.Reserve()
	if owner == nil {
		w.WriteHeader(http.StatusConflict)
		return
	}
	defer owner.Release()
	select {
	case sessions <- struct{}{}:
		defer func() { <-sessions }()
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{subprotocol}, CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		return
	}
	defer ws.CloseNow()
	if !stop() || !retire() || !time.Now().Before(deadline) || ws.Subprotocol() != subprotocol || c.SetDeadline(time.Time{}) != nil {
		return
	}
	release()
	state := c.ConnectionState()
	client := state.PeerCertificates[0]
	l.protocol.run(ctx, ws, c.NetConn(), peer{
		installation: l.identity.InstanceID, backend: reg.ID(), expires: l.identity.Expires(client),
		lifetime: reg.Lifetime(), owner: owner,
		check: func() error {
			current, err := l.identity.Lookup(client)
			if err != nil {
				return err
			}
			if current != reg {
				return storage.ErrStale
			}
			return nil
		},
	})
}

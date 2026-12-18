// Package recovery implements the public HTTP boundary for Clevis.
package recovery

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/tangguard/tangguard/internal/worker"
)

type handler struct {
	proxies []netip.Prefix
}

// RemoteAddr is set by net/http from the accepted TCP connection. Only a
// configured proxy can replace it, and there is no fallback in proxy mode.
func (h handler) source(r *http.Request) (netip.Addr, bool) {
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || peer.Addr().Zone() != "" || peer.Addr().Is4In6() {
		return netip.Addr{}, false
	}
	if h.proxies == nil {
		return peer.Addr(), true
	}
	values := r.Header.Values("X-Forwarded-For")
	if len(values) != 1 || !slices.ContainsFunc(h.proxies, func(p netip.Prefix) bool {
		return p.Contains(peer.Addr())
	}) {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(values[0])
	return addr, err == nil && addr.Zone() == "" && !addr.Is4In6()
}

type exchange struct {
	id      string
	source  netip.Addr
	request worker.Request
}

func (h handler) parse(r *http.Request) (exchange, int) {
	// Never route on URL.Path: it is already percent-decoded.
	raw, prefix := strings.CutPrefix(r.RequestURI, "/d/")
	id, suffix, slash := strings.Cut(raw, "/")
	req := worker.Request{Method: r.Method, Path: "/" + suffix}
	if !prefix || !slash || len(id) != 22 || !req.ValidRoute() {
		return exchange{}, http.StatusNotFound
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(id)
	if err != nil || len(decoded) != 16 {
		return exchange{}, http.StatusNotFound
	}
	source, ok := h.source(r)
	if !ok {
		return exchange{}, http.StatusForbidden
	}
	if len(r.TransferEncoding) != 0 || r.ContentLength < 0 ||
		len(r.Header.Values("Trailer")) != 0 || len(r.Header.Values("Content-Encoding")) != 0 {
		return exchange{}, http.StatusBadRequest
	}
	if r.ContentLength > worker.RecoveryLimit {
		return exchange{}, http.StatusRequestEntityTooLarge
	}
	types := r.Header.Values("Content-Type")
	if r.Method == http.MethodGet {
		if r.ContentLength != 0 || len(types) != 0 {
			return exchange{}, http.StatusBadRequest
		}
	} else {
		if len(types) != 1 || types[0] != worker.JWK {
			return exchange{}, http.StatusUnsupportedMediaType
		}
		req.ContentType = worker.JWK
		req.Body, err = io.ReadAll(io.LimitReader(r.Body, worker.RecoveryLimit+1))
		if err != nil || int64(len(req.Body)) != r.ContentLength || !worker.ValidObject(req.Body) {
			return exchange{}, http.StatusBadRequest
		}
	}
	return exchange{id, source, req}, 0
}

func (h handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	_, status := h.parse(r)
	if status == 0 {
		// Ingress only. Do not start a worker until routing is connected.
		status = http.StatusServiceUnavailable
	}
	w.WriteHeader(status)
}

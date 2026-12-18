package recovery

import (
	"context"
	"net/http"
	"net/netip"
	"strconv"

	"github.com/tangguard/tangguard/internal/storage"
	"github.com/tangguard/tangguard/internal/worker"
)

type handler struct {
	proxies []netip.Prefix
	forward func(context.Context, exchange) (worker.Response, error)
}

func (h handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	x, status := h.parse(r)
	if status != 0 {
		w.WriteHeader(status)
		return
	}
	// Recovery POSTs stay unavailable until their authorization path lands.
	if x.request.Method != http.MethodGet || h.forward == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	resp, err := h.forward(r.Context(), x)
	switch err {
	case storage.ErrNotFound, storage.ErrDisabled, storage.ErrDenied:
		w.WriteHeader(http.StatusForbidden)
	case nil:
		// The worker already validated status, media type, framing and body.
		// Never relay arbitrary headers or reserialize the signed advertisement.
		if resp.ContentType != "" {
			w.Header().Set("Content-Type", resp.ContentType)
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(resp.Body)))
		w.WriteHeader(resp.Status)
		if len(resp.Body) != 0 {
			_, _ = w.Write(resp.Body)
		}
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
	}
}

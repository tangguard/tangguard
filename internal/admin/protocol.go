package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	auth "github.com/tangguard/tangguard/internal/authorization"
	"github.com/tangguard/tangguard/internal/backend"
	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/pki"
	"github.com/tangguard/tangguard/internal/recovery"
	"github.com/tangguard/tangguard/internal/sqlite"
	"github.com/tangguard/tangguard/internal/storage"
)

const (
	Status               = "/v1/status"
	Inspect              = "/v1/storage/inspect"
	Check                = "/v1/storage/check"
	ConfigCheck          = "/v1/config/check"
	devices              = "/v1/devices"
	backends             = "/v1/backends"
	pairing              = "/v1/backends/pair"
	pairRequestLimit     = pki.MaxRequest + 1024
	history              = "/v1/history"
	historyResponseLimit = 2 << 20
	protocolVersion      = 1
	deviceResponseLimit  = 8 << 20
)

type Response struct {
	Version         int                     `json:"protocol_version"`
	Storage         storage.Info            `json:"storage"`
	SQLite          string                  `json:"sqlite_version"`
	RecoveryReady   bool                    `json:"recovery_ready"`
	Error           string                  `json:"error,omitempty"`
	Devices         []storage.Device        `json:"devices,omitempty"`
	Backend         *storage.BackendReport  `json:"backend,omitempty"`
	Preview         *storage.PairPreview    `json:"preview,omitempty"`
	Pairing         string                  `json:"pairing,omitempty"`
	Changed         bool                    `json:"changed,omitempty"`
	History         *storage.LocalHistory   `json:"history,omitempty"`
	HistoryStatus   *storage.HistoryStatus  `json:"history_status,omitempty"`
	MissingPolicies []storage.MissingPolicy `json:"missing_policies,omitempty"`
}

type handler struct {
	store      *storage.Store
	configPath string
	active     config.File
	logger     *slog.Logger
	listening  *atomic.Bool
}

func (h handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if (r.RequestURI == devices || r.RequestURI == history || r.RequestURI == backends || r.RequestURI == pairing) && r.Method == http.MethodPost {
		h.post(w, r)
		return
	}
	if r.Method != http.MethodGet || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	switch r.RequestURI {
	case Status, Inspect, Check, ConfigCheck:
	default:
		w.WriteHeader(http.StatusNotFound)
		return
	}
	res := Response{Version: protocolVersion, SQLite: sqlite.Version()}
	code := http.StatusOK
	info, err := h.store.Snapshot(r.RequestURI == Check)
	if err != nil {
		res.Error = "storage_unhealthy"
		code = http.StatusServiceUnavailable
	} else {
		res.Storage = info
		res.RecoveryReady = true
		if r.RequestURI == ConfigCheck {
			res.MissingPolicies, err = h.checkConfig()
			if err != nil || len(res.MissingPolicies) != 0 {
				res.Error = storage.ErrConfig.Error()
				code = http.StatusUnprocessableEntity
			}
		}
		if r.RequestURI == Status {
			res.HistoryStatus = h.store.HistoryStatus()
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(res)
}

// Validate the configured file without
// activating it or accepting a client-supplied filesystem path.
func (h handler) checkConfig() ([]storage.MissingPolicy, error) {
	fi, err := os.Stat(h.configPath)
	if err != nil || !fi.Mode().IsRegular() {
		return nil, storage.ErrConfig
	}
	f, err := config.ReadDeployment(h.configPath)
	if err != nil {
		return nil, err
	}
	return h.store.CheckConfig(f)
}

func (h handler) post(w http.ResponseWriter, r *http.Request) {
	var req storage.Request
	var filter storage.HistoryRequest
	var backend storage.BackendRequest
	var pair storage.PairRequest
	var limit int64 = 4096
	var target any = &req
	if r.RequestURI == history {
		target = &filter
	} else if r.RequestURI == backends {
		target = &backend
	} else if r.RequestURI == pairing {
		target = &pair
		limit = pairRequestLimit
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil || int64(len(raw)) > limit || r.Header.Get("Content-Type") != "application/json" || json.Unmarshal(raw, target) != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	canonical, _ := json.Marshal(target)
	if !bytes.Equal(raw, canonical) || r.RequestURI == history && !filter.Valid() || r.RequestURI == backends && !backend.Valid() || r.RequestURI == pairing && !pair.Valid() {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	res := Response{Version: protocolVersion, SQLite: sqlite.Version()}
	if r.RequestURI == pairing {
		res.Storage, res.Preview, res.Pairing, err = h.store.Pair(h.active, pair)
		res.Changed = err == nil && pair.Confirm != ""
	} else if r.RequestURI == backends {
		res.Storage, res.Backend, res.Changed, err = h.store.BackendAdmin(h.active, backend)
		if err == nil && h.listening != nil && !backend.Lifecycle() {
			res.Backend.SessionsAvailable = h.listening.Load()
		}
	} else if r.RequestURI == history {
		res.History, err = h.store.LocalHistory(r.Context(), filter)
	} else {
		res.Devices, res.Changed, err = h.store.Devices(r.Context(), h.active, req)
	}
	if err == nil && res.Changed && (req.Action == "requests.approve" || req.Action == "requests.deny") {
		x := res.Devices[0].Requests[0]
		h.logger.Info("local recovery decision", "origin", "local", "device", req.Name,
			"device_id", res.Devices[0].ID, "request_id", req.RequestID, "source", x.Source, "decision", x.Status)
	}
	if r.RequestURI != backends && r.RequestURI != pairing {
		res.Storage = h.store.Info()
	}
	res.RecoveryReady = err == nil
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		res.Error = err.Error()
		w.WriteHeader(http.StatusUnprocessableEntity)
	}
	_ = json.NewEncoder(w).Encode(res)
}

func Serve(ctx context.Context, active config.File, configPath string, store *storage.Store, logger *slog.Logger) error {
	public, err := recovery.Listen(active.Recovery.Listen)
	if err != nil {
		logger.Error("cannot bind recovery.listen")
		return err
	}
	return serve(ctx, public, active.Admin.Socket, active, configPath, store, logger, storage.CheckWorker)
}

func serve(ctx context.Context, public net.Listener, socket string, active config.File, configPath string, store *storage.Store, logger *slog.Logger, checkWorker func(context.Context, string) error) error {
	defer public.Close()
	l, err := listen(socket)
	if err != nil {
		return err
	}
	defer l.Close()
	if err := checkWorker(ctx, filepath.Dir(socket)); err != nil {
		logger.Error("confined Tang recovery preflight failed")
		return err
	}
	if !auth.HostClock().Trusted {
		logger.Error("protected recovery unavailable; check host time and CLOCK_BOOTTIME access")
	}
	store.SetLogger(logger)
	if err := store.Prepare(active); err != nil {
		logger.Error("storage, JOSE or registration preflight failed", "reason", err.Error())
		return err
	}
	if _, err := store.Snapshot(true); err == storage.ErrKeys {
		logger.Error("key inventory degraded; inspect device and backend PKI directories")
	} else if err != nil {
		return err
	}
	var listening atomic.Bool
	srv := http.Server{
		Handler: handler{store, configPath, active, logger, &listening}, ReadTimeout: 3 * time.Second, WriteTimeout: 10 * time.Second,
		MaxHeaderBytes: 4096, ErrorLog: log.New(io.Discard, "", 0),
	}
	srv.SetKeepAlivesEnabled(false)
	ingress := recovery.Server(active, store)
	maintenance, stopMaintenance := context.WithCancel(context.Background())
	var backendWorkers sync.WaitGroup
	if active.Backend != nil {
		listener, err := backend.Listen(active.Backend.Listen, store)
		if err != nil {
			logger.Error("backend TLS unavailable; check backend.listen, TLS policy and managed credentials, then restart")
		} else {
			listening.Store(true)
			backendWorkers.Go(func() {
				defer listening.Store(false)
				if err := listener.Serve(maintenance); err != nil {
					logger.Error("backend TLS listener stopped")
				}
			})
			logger.Info("backend sessions enabled; no application capabilities in this build")
		}
	}
	done := make(chan error, 3)
	go func() { done <- store.RunAuthorization(maintenance) }()
	go func() { done <- srv.Serve(l) }()
	go func() { done <- ingress.Serve(public) }()
	if active.Backend == nil && active.HasBackendConfig() {
		logger.Warn("backend policies configured without a backend listener")
	}
	logger.Info("local administration and recovery ready", "recovery_ready", true)
	pending := 3
	var failure error
	select {
	case failure = <-done:
		pending--
	case <-ctx.Done():
	}
	// Stop public admission and interrupt partial requests before releasing
	// the administrative socket or installation ownership.
	failure = errors.Join(failure, ingress.Close())
	stopMaintenance()
	backendWorkers.Wait()
	stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(stop); err != nil {
		srv.Close()
		failure = errors.Join(failure, err)
	}
	for range pending {
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			failure = errors.Join(failure, err)
		}
	}
	return failure
}

var (
	ErrUnavailable = errors.New("admin_unavailable")
	ErrProtocol    = errors.New("invalid_admin_response")
	ErrHealth      = errors.New("storage_unhealthy")
)

// Query never uses a proxy, redirects, TCP, retries or direct database fallback.
func Query(socket, endpoint string) (Response, error) {
	return query(socket, endpoint, nil)
}

func HistoryQuery(socket string, filter storage.HistoryRequest) (Response, error) {
	if !filter.Valid() {
		return Response{}, storage.ErrRequest
	}
	raw, err := json.Marshal(filter)
	if err != nil {
		return Response{}, storage.ErrRequest
	}
	res, err := query(socket, history, raw)
	if err != nil {
		return Response{}, err
	}
	if !res.History.ValidFor(filter) {
		return Response{}, ErrProtocol
	}
	return res, nil
}

func PairQuery(socket string, r storage.PairRequest) (Response, error) {
	if !r.Valid() {
		return Response{}, storage.ErrRequest
	}
	raw, err := json.Marshal(r)
	if err != nil || len(raw) > pairRequestLimit {
		return Response{}, storage.ErrRequest
	}
	res, err := query(socket, pairing, raw)
	if err != nil {
		return Response{}, err
	}
	if r.Pin != "" && res.Storage.InstanceID != r.Pin {
		return Response{}, storage.ErrPin
	}
	if res.Devices != nil || res.Changed != (r.Confirm != "") {
		return Response{}, ErrProtocol
	}
	if r.Confirm == "" {
		if res.Pairing != "" || !res.Preview.ValidFor(r) {
			return Response{}, ErrProtocol
		}
	} else if res.Preview != nil || len(res.Pairing) > pki.MaxResponse || res.Pairing == "" {
		return Response{}, ErrProtocol
	}
	return res, nil
}

func BackendQuery(socket string, req storage.BackendRequest) (Response, error) {
	if !req.Valid() {
		return Response{}, storage.ErrRequest
	}
	raw, err := json.Marshal(req)
	if err != nil || len(raw) > 4096 {
		return Response{}, storage.ErrRequest
	}
	res, err := query(socket, backends, raw)
	if err != nil {
		return Response{}, err
	}
	if req.Pin != "" && res.Storage.InstanceID != req.Pin {
		return Response{}, storage.ErrPin
	}
	b := res.Backend
	if b == nil || b.Registrations == nil || res.Devices != nil {
		return Response{}, ErrProtocol
	}
	if req.Lifecycle() {
		if len(b.Registrations) != 0 || b.Access != nil || !b.Lifecycle.ValidFor(req, res.Changed) {
			return Response{}, ErrProtocol
		}
		return res, nil
	}
	if b.Lifecycle != nil || res.Changed && req.Action != "init" ||
		(b.Access != nil) != (req.Action == "access") || b.Access != nil && (b.Access.Alias != req.Alias || b.Access.Policies == nil || b.Access.Enrolled != (len(b.Registrations) == 1)) ||
		req.Action == "init" && (b.PKI != "ready" || len(b.Registrations) != 0) ||
		req.Action == "show" && len(b.Registrations) != 1 ||
		req.Alias != "" && (len(b.Registrations) > 1 || len(b.Registrations) == 1 && b.Registrations[0].Alias != req.Alias) {
		return Response{}, ErrProtocol
	}
	return res, nil
}

func DeviceQuery(socket string, req storage.Request) (Response, error) {
	if !req.Valid() {
		return Response{}, storage.ErrRequest
	}
	raw, err := json.Marshal(req)
	if err != nil || len(raw) > 4096 {
		return Response{}, storage.ErrRequest
	}
	res, err := query(socket, devices, raw)
	if err != nil {
		return Response{}, err
	}
	if req.Pin != "" && res.Storage.InstanceID != req.Pin {
		return Response{}, storage.ErrPin
	}
	if req.Action != "list" && req.Action != "requests.list" && len(res.Devices) != 1 {
		return Response{}, ErrProtocol
	}
	if (req.Action == "requests.approve" || req.Action == "requests.deny") && (!res.Changed || len(res.Devices[0].Requests) != 1) {
		return Response{}, ErrProtocol
	}
	return res, nil
}

func query(socket, endpoint string, body []byte) (Response, error) {
	fi, err := os.Lstat(socket)
	if err != nil || !ownSocket(fi) || !privateDir(socket) {
		return Response{}, ErrUnavailable
	}
	client := http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 4096,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				c, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
				if err != nil {
					return nil, err
				}
				if !sameUser(c.(*net.UnixConn)) {
					c.Close()
					return nil, ErrUnavailable
				}
				return c, nil
			},
		},
	}
	var resp *http.Response
	var limit int64 = 4096
	if body != nil {
		limit = deviceResponseLimit
		if endpoint == history {
			limit = historyResponseLimit
		}
		resp, err = client.Post("http://admin"+endpoint, "application/json", bytes.NewReader(body))
	} else {
		if endpoint == ConfigCheck {
			limit = 192 << 10 // Up to 1,024 pairs of 63-byte names.
		}
		resp, err = client.Get("http://admin" + endpoint)
	}
	if err != nil {
		return Response{}, ErrUnavailable
	}
	defer resp.Body.Close()
	var result Response
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(raw)) > limit || resp.Header.Get("Content-Type") != "application/json" || json.Unmarshal(raw, &result) != nil || result.Version != protocolVersion {
		return Response{}, ErrProtocol
	}
	// v1 uses a fixed wire encoding. Reject duplicate, missing, case-folded
	// and unknown fields rather than trusting encoding/json's defaults.
	canonical, err := json.Marshal(result)
	if err != nil || !bytes.Equal(raw, append(canonical, '\n')) {
		return Response{}, ErrProtocol
	}
	if result.History != nil && endpoint != history || result.HistoryStatus != nil && endpoint != Status || result.Backend != nil && endpoint != backends {
		return Response{}, ErrProtocol
	}
	if endpoint != pairing && (result.Preview != nil || result.Pairing != "") {
		return Response{}, ErrProtocol
	}
	if result.MissingPolicies != nil && (endpoint != ConfigCheck || resp.StatusCode != http.StatusUnprocessableEntity ||
		result.Error != storage.ErrConfig.Error() || !result.Storage.Valid() || len(result.MissingPolicies) > 1024) {
		return Response{}, ErrProtocol
	}
	switch {
	case (endpoint == backends || endpoint == pairing) && resp.StatusCode == http.StatusUnprocessableEntity:
		for _, e := range []error{pki.ErrCredential, pki.ErrTransfer, storage.ErrBackendNotFound, storage.ErrBackendConflict, storage.ErrPin, storage.ErrConfig, storage.ErrKeys, storage.ErrInvalid, storage.ErrUnsafe, storage.ErrWrite, storage.ErrMissing, storage.ErrUncertain, storage.ErrStale, storage.ErrSchema} {
			if result.Error == e.Error() {
				return Response{}, e
			}
		}
		return Response{}, ErrProtocol
	case (endpoint == devices || endpoint == history) && resp.StatusCode == http.StatusUnprocessableEntity:
		for _, e := range []error{storage.ErrRequestStale, storage.ErrRequestLimit, storage.ErrDenialLimit, storage.ErrLegacyDenial, storage.ErrEnabled, storage.ErrPending, storage.ErrMissingAck, storage.ErrStale, storage.ErrRequest, storage.ErrDisabled, storage.ErrConflict, storage.ErrKeys, storage.ErrNotFound, storage.ErrConfig, storage.ErrPin, storage.ErrInvalid, storage.ErrUnsafe, storage.ErrWrite, storage.ErrMissing, storage.ErrUncertain} {
			if result.Error == e.Error() {
				return Response{}, e
			}
		}
		return Response{}, ErrProtocol
	case resp.StatusCode == http.StatusOK && result.Error == "" && result.Storage.Valid() && result.SQLite != "":
		return result, nil
	case resp.StatusCode == http.StatusServiceUnavailable && result.Error == "storage_unhealthy":
		return Response{}, ErrHealth
	case resp.StatusCode == http.StatusUnprocessableEntity && result.Error == "invalid_configuration" && endpoint == ConfigCheck:
		return result, storage.ErrConfig
	default:
		return Response{}, ErrProtocol
	}
}

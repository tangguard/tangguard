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
	"time"

	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/sqlite"
	"github.com/tangguard/tangguard/internal/storage"
)

const (
	Status      = "/v1/status"
	Inspect     = "/v1/storage/inspect"
	Check       = "/v1/storage/check"
	ConfigCheck = "/v1/config/check"
)

type Response struct {
	Version       int          `json:"protocol_version"`
	Storage       storage.Info `json:"storage"`
	SQLite        string       `json:"sqlite_version"`
	RecoveryReady bool         `json:"recovery_ready"`
	Error         string       `json:"error,omitempty"`
}

type handler struct {
	store      *storage.Store
	configPath string
}

func (h handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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
	res := Response{Version: 1, SQLite: sqlite.Version()}
	code := http.StatusOK
	info, err := h.store.Snapshot(r.RequestURI == Check)
	if err != nil {
		res.Error = "storage_unhealthy"
		code = http.StatusServiceUnavailable
	} else if r.RequestURI == ConfigCheck && !validConfig(h.configPath) {
		res.Error = "invalid_configuration"
		code = http.StatusUnprocessableEntity
	} else {
		res.Storage = info
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(res)
}

// Schema 1 cannot contain registrations. Validate the configured file without
// activating it or accepting a client-supplied filesystem path.
func validConfig(path string) bool {
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	f, err := config.ReadFile(path)
	if err != nil {
		return false
	}
	_, err = f.ValidateSnapshot(&config.Snapshot{})
	return err == nil
}

func Serve(ctx context.Context, path, configPath string, store *storage.Store, logger *slog.Logger) error {
	l, err := listen(path)
	if err != nil {
		return err
	}
	srv := http.Server{
		Handler: handler{store, configPath}, ReadTimeout: 3 * time.Second, WriteTimeout: 10 * time.Second,
		MaxHeaderBytes: 4096, ErrorLog: log.New(io.Discard, "", 0),
	}
	srv.SetKeepAlivesEnabled(false)
	done := make(chan error, 1)
	go func() { done <- srv.Serve(l) }()
	logger.Info("local administration ready", "recovery_ready", false)
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(stop); err != nil {
		srv.Close()
		return err
	}
	if err := <-done; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

var (
	ErrUnavailable = errors.New("admin_unavailable")
	ErrProtocol    = errors.New("invalid_admin_response")
	ErrHealth      = errors.New("storage_unhealthy")
)

// Query never uses a proxy, redirects, TCP, retries or direct database fallback.
func Query(socket, endpoint string) (Response, error) {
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
	resp, err := client.Get("http://admin" + endpoint)
	if err != nil {
		return Response{}, ErrUnavailable
	}
	defer resp.Body.Close()
	var result Response
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err != nil || len(raw) > 4096 || resp.Header.Get("Content-Type") != "application/json" || json.Unmarshal(raw, &result) != nil || result.Version != 1 {
		return Response{}, ErrProtocol
	}
	// v1 uses a fixed wire encoding. Reject duplicate, missing, case-folded
	// and unknown fields rather than trusting encoding/json's defaults.
	canonical, err := json.Marshal(result)
	if err != nil || !bytes.Equal(raw, append(canonical, '\n')) {
		return Response{}, ErrProtocol
	}
	switch {
	case resp.StatusCode == http.StatusOK && result.Error == "" && result.Storage.Valid() && result.SQLite != "":
		return result, nil
	case resp.StatusCode == http.StatusServiceUnavailable && result.Error == "storage_unhealthy":
		return Response{}, ErrHealth
	case resp.StatusCode == http.StatusUnprocessableEntity && result.Error == "invalid_configuration" && endpoint == ConfigCheck:
		return Response{}, storage.ErrConfig
	default:
		return Response{}, ErrProtocol
	}
}

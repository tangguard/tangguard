package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/storage"
	"github.com/tangguard/tangguard/internal/worker"
)

// Stop at the actual response write, independent of OS socket buffer sizes.
type stalledHistoryWriter struct {
	*httptest.ResponseRecorder
	started chan struct{}
	resume  chan struct{}
}

func (w stalledHistoryWriter) Write(b []byte) (int, error) {
	close(w.started)
	<-w.resume
	return w.ResponseRecorder.Write(b)
}

func TestHistorySlowReader(t *testing.T) {
	root := t.TempDir()
	info, _, err := storage.Init(root, "")
	if err != nil {
		t.Fatal(err)
	}
	s, err := storage.Open(filepath.Join(root, "data"), info.InstanceID)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	f, err := config.ReadFile(filepath.Join(root, "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	f.History.MaxSize = "1KiB"
	if err := s.Prepare(f); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	devices, _, err := s.Devices(ctx, f, storage.Request{Action: "create", Name: "fixture",
		Volumes: 1, Policy: "manual", Sources: []string{"192.0.2.1/32"}})
	if err != nil {
		t.Fatal(err)
	}
	d := devices[0]
	defer os.Chmod(filepath.Join(root, "data", "devices", d.ID, "generations", d.Generation), 0700)
	source := netip.MustParseAddr("192.0.2.1")
	for range 10 {
		if err := s.RecordHistory(storage.HistoryEvent{DeviceID: d.ID, DeviceName: d.Name, Source: source.String(),
			OccurredAt: time.Now().UTC(), Kind: "recovery.failed", Mode: "required"}); err != nil {
			t.Fatal(err)
		}
	}
	before, err := s.History(d.ID, nil, 20)
	if err != nil || before.DiscardedThrough == 0 {
		t.Fatal(before, err)
	}
	w := stalledHistoryWriter{httptest.NewRecorder(), make(chan struct{}), make(chan struct{})}
	req := httptest.NewRequest("POST", history, strings.NewReader(`{"limit":1000}`))
	req.Header.Set("Content-Type", "application/json")
	done := make(chan struct{})
	go func() {
		handler{store: s}.ServeHTTP(w, req)
		close(done)
	}()
	select {
	case <-w.started:
	case <-done:
		t.Fatal("no history response")
	case <-time.After(5 * time.Second):
		close(w.resume)
		t.Fatal("history read stalled")
	}

	// A real protected POST and a local decision must both commit while
	// the historical page is still blocked, even as its rows are evicted.
	advance := func() error {
		post := worker.Request{Method: "POST", Path: "/rec/" + d.Exchange, ContentType: worker.JWK, Body: []byte("{}")}
		if _, err := s.Exchange(ctx, f, d.ID, source, post); err != storage.ErrDenied {
			return errors.New("expected pending POST")
		}
		rows, _, err := s.Devices(ctx, f, storage.Request{Action: "requests.list", Name: d.Name})
		if err != nil || len(rows) != 1 || len(rows[0].Requests) != 1 {
			return errors.New("missing candidate")
		}
		_, _, err = s.Devices(ctx, f, storage.Request{Action: "requests.deny", Name: d.Name, RequestID: rows[0].Requests[0].ID})
		return err
	}
	progress := make(chan error, 1)
	go func() { progress <- advance() }()
	select {
	case err = <-progress:
		close(w.resume)
	case <-time.After(5 * time.Second):
		close(w.resume)
		t.Fatal("slow history client blocked recovery or decision")
	}
	<-done
	var response Response
	if err != nil || w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &response) != nil ||
		response.History == nil || len(response.History.Events) != len(before.Events) {
		t.Fatal("failed to complete concurrent operations", err)
	}
	for i, e := range response.History.Events {
		if e.HistoryEvent != before.Events[i] {
			t.Fatal("response changed during eviction")
		}
	}
	after, err := s.History(d.ID, &before.CurrentEventID, 20)
	if err != nil || after.DiscardedThrough <= before.DiscardedThrough || len(after.Events) != 2 ||
		after.Events[0].Kind != "requests.created" || after.Events[1].Kind != "requests.denied" {
		t.Fatal(after, err)
	}
}

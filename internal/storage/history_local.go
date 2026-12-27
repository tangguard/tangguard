package storage

import (
	"context"
	"database/sql"
)

const MaxHistoryLimit = 1000

type HistoryRequest struct {
	Name     string `json:"name,omitempty"`
	DeviceID string `json:"device_id,omitempty"`
	Limit    int    `json:"limit"`
}

func (r HistoryRequest) Valid() bool {
	return r.Limit >= 1 && r.Limit <= MaxHistoryLimit &&
		(r.Name == "" || namePattern.MatchString(r.Name)) &&
		(r.DeviceID == "" || r.Name == "" && encoded(r.DeviceID, 16))
}

// LocalHistoryEvent includes names which must not be sent to observers.
type LocalHistoryEvent struct {
	HistoryEvent
	CurrentName *string `json:"current_name"`
	Status      string  `json:"device_status"`
}

type LocalHistory struct {
	StreamID string              `json:"stream_id"`
	Events   []LocalHistoryEvent `json:"events"`
}

// Check the daemon's response before rendering names and labels in a terminal.
func (p *LocalHistory) ValidFor(req HistoryRequest) bool {
	if p == nil || !uuid.MatchString(p.StreamID) || p.Events == nil || len(p.Events) > req.Limit {
		return false
	}
	for i, e := range p.Events {
		if !e.valid() || i > 0 && e.ID >= p.Events[i-1].ID || req.DeviceID != "" && e.DeviceID != req.DeviceID {
			return false
		}
		if e.CurrentName == nil {
			if e.Status != "deleted" || req.Name != "" {
				return false
			}
		} else if !namePattern.MatchString(*e.CurrentName) || e.Status != "enabled" && e.Status != "disabled" ||
			req.Name != "" && (*e.CurrentName != req.Name || e.DeviceID != p.Events[0].DeviceID) {
			return false
		}
	}
	return true
}

// Resolve the selector and annotate the page under one writer lock.
// Only the immutable ID links a retained fact to a current registration.
func (s *Store) LocalHistory(ctx context.Context, req HistoryRequest) (*LocalHistory, error) {
	if !req.Valid() {
		return nil, ErrRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		return nil, ErrUncertain
	}
	if s.info.Schema != Schema {
		return nil, ErrSchema
	}
	if req.Name != "" {
		err := s.conn.QueryRowContext(ctx, "SELECT id FROM devices WHERE name=?", req.Name).Scan(&req.DeviceID)
		if err == sql.ErrNoRows {
			return nil, ErrNotFound
		}
		if err != nil {
			return nil, ErrInvalid
		}
	}
	meta, err := historyMetadata(s.conn, "")
	if err != nil {
		return nil, err
	}
	query := `SELECT e.event_id,e.device_id,e.payload,e.size_bytes,d.name,
		CASE WHEN d.id IS NULL THEN 'deleted' WHEN d.enabled THEN 'enabled' ELSE 'disabled' END
		FROM operational_events e LEFT JOIN devices d ON d.id=e.device_id`
	var args []any
	if req.DeviceID != "" {
		query += " WHERE e.device_id=?"
		args = append(args, req.DeviceID)
	}
	rows, err := s.conn.QueryContext(ctx, query+" ORDER BY e.event_id DESC LIMIT ?", append(args, req.Limit)...)
	if err != nil {
		return nil, ErrInvalid
	}
	defer rows.Close()
	page := &LocalHistory{StreamID: meta.StreamID, Events: []LocalHistoryEvent{}}
	for rows.Next() {
		var e LocalHistoryEvent
		e.HistoryEvent, _, err = readHistoryEvent(rows, &e.CurrentName, &e.Status)
		if err != nil || e.CurrentName != nil && !namePattern.MatchString(*e.CurrentName) {
			return nil, ErrInvalid
		}
		page.Events = append(page.Events, e)
	}
	if rows.Err() != nil {
		return nil, ErrInvalid
	}
	return page, nil
}

type HistoryStatus struct {
	Recording string `json:"recording"`
	MaxBytes  int64  `json:"max_bytes"`
	*HistoryUsage
}

type HistoryUsage struct {
	RetainedEvents int64 `json:"retained_events"`
	RetainedBytes  int64 `json:"retained_bytes"`
}

// Eviction removes only a contiguous prefix. Use the first primary key
// and high-water mark rather than counting a potentially large table.
func (s *Store) HistoryStatus() *HistoryStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	status := &HistoryStatus{Recording: "unavailable", MaxBytes: s.historyLimit}
	if s.conn == nil || s.historyLimit == 0 {
		return status
	}
	var usage HistoryUsage
	err := s.conn.QueryRowContext(context.Background(), `SELECT retained_bytes,
		coalesce(current_event_id-(SELECT min(event_id) FROM operational_events)+1,0)
		FROM history_metadata WHERE singleton=1`).Scan(&usage.RetainedBytes, &usage.RetainedEvents)
	if err != nil {
		return status
	}
	status.HistoryUsage = &usage
	status.Recording = "ok"
	if s.historyDegraded {
		status.Recording = "degraded"
	}
	return status
}

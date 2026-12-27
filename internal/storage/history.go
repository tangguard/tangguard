package storage

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"math"
	"net/netip"
	"time"

	"github.com/tangguard/tangguard/internal/config"
)

// HistoryEvent is the complete, allowlisted local representation charged to
// the history budget. It is not a wire message or an authorization record.
type HistoryEvent struct {
	ID         int64     `json:"event_id"`
	OccurredAt time.Time `json:"occurred_at"`
	DeviceID   string    `json:"device_id"`
	DeviceName string    `json:"device_name"`
	Kind       string    `json:"event"`
	Source     string    `json:"source,omitempty"`
	Mode       string    `json:"mode,omitempty"`
	Origin     string    `json:"origin,omitempty"`
	Permits    uint8     `json:"permits,omitempty"`
}

func (e HistoryEvent) valid() bool {
	if e.ID <= 0 || e.OccurredAt.IsZero() || e.OccurredAt.Location() != time.UTC ||
		!encoded(e.DeviceID, 16) || !namePattern.MatchString(e.DeviceName) {
		return false
	}
	if e.Source != "" {
		ip, err := netip.ParseAddr(e.Source)
		if err != nil || ip.Zone() != "" || ip.Is4In6() || ip.String() != e.Source {
			return false
		}
	}
	switch e.Kind {
	case "recovery.succeeded", "recovery.failed":
		return e.Source != "" && (e.Mode == "none" || e.Mode == "required") && e.Origin == ""
	case "requests.created", "requests.approved", "requests.denied", "requests.cleared",
		"requests.expired", "requests.cancelled", "requests.revoked", "requests.consumed":
		return e.Mode == "" && (e.Origin == "" || namePattern.MatchString(e.Origin))
	default:
		return false
	}
}

// No foreign key on operational_events: purging a registration must not
// erase retained local history. Only its live replay marker is disposable.
var historyDDL = []string{
	`CREATE TABLE history_metadata (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 stream_id TEXT NOT NULL,
 current_event_id INTEGER NOT NULL CHECK(current_event_id>=0),
 retained_bytes INTEGER NOT NULL CHECK(retained_bytes>=0)
) STRICT`,
	`CREATE TABLE operational_events (
 event_id INTEGER PRIMARY KEY CHECK(event_id>0),
 device_id TEXT NOT NULL,
 payload BLOB NOT NULL CHECK(length(payload) BETWEEN 1 AND 1024),
 size_bytes INTEGER GENERATED ALWAYS AS (length(payload)) STORED
) STRICT`,
	`CREATE INDEX history_device ON operational_events(device_id,event_id)`,
	`CREATE TABLE history_evictions (
 device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
 discarded_through INTEGER NOT NULL CHECK(discarded_through>0)
) STRICT, WITHOUT ROWID`,
}

func createHistory(tx *sql.Tx) error {
	for _, stmt := range historyDDL {
		if _, err := tx.Exec(stmt); err != nil {
			return err
		}
	}
	if _, err := tx.Exec("INSERT INTO history_metadata VALUES(1,?,0,0)", newUUID()); err != nil {
		return err
	}
	_, err := tx.Exec("PRAGMA user_version=9")
	return err
}

type HistoryPage struct {
	StreamID         string
	CurrentEventID   int64
	RetainedBytes    int64
	DiscardedThrough int64 // for the selected registration only
	Events           []HistoryEvent
}

func historyMetadata(conn *sql.Conn, device string) (HistoryPage, error) {
	var p HistoryPage
	err := conn.QueryRowContext(context.Background(), `SELECT stream_id,current_event_id,retained_bytes,
		coalesce((SELECT discarded_through FROM history_evictions WHERE device_id=?),0)
		FROM history_metadata WHERE singleton=1`, device).Scan(&p.StreamID, &p.CurrentEventID, &p.RetainedBytes, &p.DiscardedThrough)
	if err != nil || !uuid.MatchString(p.StreamID) {
		return HistoryPage{}, ErrInvalid
	}
	return p, nil
}

func readHistoryEvent(rows *sql.Rows, extra ...any) (HistoryEvent, int64, error) {
	var id, size int64
	var device string
	var data []byte
	var e HistoryEvent
	fields := []any{&id, &device, &data, &size}
	if rows.Scan(append(fields, extra...)...) != nil || size != int64(len(data)) ||
		json.Unmarshal(data, &e) != nil || !e.valid() || e.ID != id || e.DeviceID != device {
		return HistoryEvent{}, 0, ErrInvalid
	}
	canonical, err := json.Marshal(e)
	if err != nil || !bytes.Equal(data, canonical) {
		return HistoryEvent{}, 0, ErrInvalid
	}
	return e, size, nil
}

func validHistory(conn *sql.Conn) bool {
	ctx := context.Background()
	for _, ddl := range historyDDL {
		var count int
		if conn.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_schema WHERE sql=?", ddl).Scan(&count) != nil || count != 1 {
			return false
		}
	}
	p, err := historyMetadata(conn, "")
	if err != nil {
		return false
	}
	var discarded int64
	if conn.QueryRowContext(ctx, "SELECT coalesce(max(discarded_through),0) FROM history_evictions").Scan(&discarded) != nil {
		return false
	}
	rows, err := conn.QueryContext(ctx, "SELECT event_id,device_id,payload,size_bytes FROM operational_events ORDER BY event_id")
	if err != nil {
		return false
	}
	defer rows.Close()
	remaining := p.RetainedBytes
	var last int64
	for rows.Next() {
		e, size, err := readHistoryEvent(rows)
		if err != nil || e.ID <= discarded || remaining < size || (last != 0 && e.ID != last+1) {
			return false
		}
		last = e.ID
		remaining -= size
	}
	return rows.Err() == nil && remaining == 0 && last == p.CurrentEventID && discarded <= last
}

// History returns a bounded local snapshot. A nil after selects newest
// first; replay uses an exclusive cursor, including zero, oldest first.
// The backend layer must check current scope and project only public fields.
func (s *Store) History(device string, after *int64, limit int) (HistoryPage, error) {
	if limit < 1 || limit > MaxHistoryLimit || device != "" && !encoded(device, 16) {
		return HistoryPage{}, ErrRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		return HistoryPage{}, ErrUncertain
	}
	if s.info.Schema != Schema {
		return HistoryPage{}, ErrSchema
	}
	p, err := historyMetadata(s.conn, device)
	if err != nil {
		return HistoryPage{}, err
	}
	query := "SELECT event_id,device_id,payload,size_bytes FROM operational_events WHERE event_id>?"
	var cursor int64
	order := " DESC"
	if after != nil {
		cursor, order = *after, " ASC"
		if cursor < 0 || cursor > p.CurrentEventID {
			return HistoryPage{}, ErrRequest
		}
	}
	args := []any{cursor}
	if device != "" {
		query += " AND device_id=?"
		args = append(args, device)
	}
	rows, err := s.conn.QueryContext(context.Background(), query+" ORDER BY event_id"+order+" LIMIT ?", append(args, limit)...)
	if err != nil {
		return HistoryPage{}, ErrInvalid
	}
	defer rows.Close()
	for rows.Next() {
		e, _, err := readHistoryEvent(rows)
		if err != nil {
			return HistoryPage{}, err
		}
		p.Events = append(p.Events, e)
	}
	if rows.Err() != nil {
		return HistoryPage{}, ErrInvalid
	}
	return p, nil
}

// RotateHistoryStream is the audited cutover step for an explicitly
// fenced restore. A normal open or migration never rotates existing IDs.
func (s *Store) RotateHistoryStream(expected int64) error {
	return s.Update(expected, Event{Operation: "rotate", ResourceType: "history", ResourceID: "stream", Reason: "restore"}, func(tx *sql.Tx) error {
		result, err := tx.Exec("UPDATE history_metadata SET stream_id=? WHERE singleton=1", newUUID())
		if err != nil {
			return err
		}
		return changedOne(result)
	})
}

// RecordHistory serializes with the pinned writer but never increments
// administrative revision. Call only for facts already known to be committed.
func (s *Store) RecordHistory(e HistoryEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e.ID != 0 || e.DeviceName == "" {
		return ErrRequest
	}
	if s.historyLimit == 0 {
		return ErrConfig
	}
	_, err := s.writeHistory(s.historyLimit, []HistoryEvent{e})
	if err == ErrUncertain && s.conn != nil {
		return s.poison()
	}
	return err
}

func (s *Store) prepareHistory(h config.History) error {
	limit, err := h.Bytes()
	if err != nil {
		return ErrConfig
	}
	p, err := historyMetadata(s.conn, "")
	if err != nil {
		return err
	}
	for p.RetainedBytes > limit {
		p.RetainedBytes, err = s.writeHistory(limit, nil)
		if err == ErrUncertain {
			return s.poison()
		}
		if err != nil {
			return err
		}
	}
	s.historyLimit = limit
	return nil
}

// A nil batch performs one startup shrink step. Leave retirement to the
// caller: a debit may still hold a reservation which poison would drain.
func (s *Store) writeHistory(limit int64, events []HistoryEvent) (int64, error) {
	if s.conn == nil {
		return 0, ErrUncertain
	}
	tx, err := s.conn.BeginTx(context.Background(), nil)
	if err != nil {
		return 0, ErrWrite
	}
	var size int64
	if events == nil {
		size, err = appendAndTrim(tx, limit, nil)
	}
	for i := range events {
		e := &events[i]
		if e.DeviceName == "" {
			if i > 0 && events[i-1].DeviceID == e.DeviceID {
				e.DeviceName = events[i-1].DeviceName
			} else if err = tx.QueryRow("SELECT name FROM devices WHERE id=?", e.DeviceID).Scan(&e.DeviceName); err != nil {
				err = ErrWrite
				break
			}
		}
		size, err = appendAndTrim(tx, limit, e)
		if err != nil {
			break
		}
	}
	if err != nil {
		if tx.Rollback() != nil {
			return 0, ErrUncertain
		}
		return 0, err
	}
	if tx.Commit() != nil {
		return 0, ErrUncertain
	}
	return size, nil
}

func appendAndTrim(tx *sql.Tx, limit int64, e *HistoryEvent) (int64, error) {
	var id, total int64
	if tx.QueryRow("SELECT current_event_id,retained_bytes FROM history_metadata WHERE singleton=1").Scan(&id, &total) != nil {
		return 0, ErrInvalid
	}
	if e != nil {
		if id == math.MaxInt64 {
			return 0, ErrWrite
		}
		id++
		e.ID = id
		e.OccurredAt = e.OccurredAt.UTC()
		if !e.valid() {
			return 0, ErrRequest
		}
		data, err := json.Marshal(e)
		if err != nil || len(data) > config.MaxHistoryEvent || total > math.MaxInt64-int64(len(data)) {
			return 0, ErrInvalid
		}
		if _, err := tx.Exec("INSERT INTO operational_events(event_id,device_id,payload) VALUES(?,?,?)", id, e.DeviceID, data); err != nil {
			return 0, ErrWrite
		}
		total += int64(len(data))
	}
	if total > limit {
		var err error
		total, err = evictHistory(tx, total, limit)
		if err != nil || e != nil && total > limit {
			return 0, ErrWrite
		}
	}
	if _, err := tx.Exec("UPDATE history_metadata SET current_event_id=?,retained_bytes=? WHERE singleton=1", id, total); err != nil {
		return 0, ErrWrite
	}
	return total, nil
}

func evictHistory(tx *sql.Tx, total, limit int64) (int64, error) {
	rows, err := tx.Query("SELECT event_id,size_bytes FROM operational_events ORDER BY event_id LIMIT 128")
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var through int64
	for total > limit && rows.Next() {
		var size int64
		if err := rows.Scan(&through, &size); err != nil {
			return 0, err
		}
		total -= size
	}
	if rows.Close() != nil || rows.Err() != nil || through == 0 {
		return 0, ErrInvalid
	}
	if _, err := tx.Exec(`INSERT INTO history_evictions
		SELECT device_id,max(event_id) FROM operational_events
		WHERE event_id<=? AND device_id IN (SELECT id FROM devices) GROUP BY device_id
		ON CONFLICT(device_id) DO UPDATE SET discarded_through=excluded.discarded_through`, through); err != nil {
		return 0, err
	}
	_, err = tx.Exec("DELETE FROM operational_events WHERE event_id<=?", through)
	return total, err
}

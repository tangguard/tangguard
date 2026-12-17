package storage

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

var (
	ErrEnabled    = errors.New("device_enabled")
	ErrPending    = errors.New("purge_pending")
	ErrMissingAck = errors.New("missing_keys_acknowledgement_required")
)

const purgesSQL = `CREATE TABLE purge_intents (
 device_id TEXT PRIMARY KEY REFERENCES devices(id),
 requested_at TEXT NOT NULL,
 revision INTEGER NOT NULL REFERENCES administrative_events(revision) DEFERRABLE INITIALLY DEFERRED,
 inventory TEXT NOT NULL,
 present INTEGER NOT NULL CHECK(present BETWEEN 0 AND 3)
) STRICT, WITHOUT ROWID`

// Each device has exactly one creation and is either registered (possibly
// with an outstanding start) or has one ordered start/completion pair.
func validPurgeHistory(conn *sql.Conn) bool {
	var ok bool
	err := conn.QueryRowContext(context.Background(), `WITH history AS (
 SELECT resource_id id, count(*) FILTER(WHERE operation='create') creates,
 count(*) FILTER(WHERE operation='purge.start') starts,
 count(*) FILTER(WHERE operation='purge.done') finishes,
 min(revision) first, max(revision) last,
 max(revision) FILTER(WHERE operation='create') created,
 max(revision) FILTER(WHERE operation='purge.start') started,
 max(revision) FILTER(WHERE operation='purge.done') finished
 FROM administrative_events WHERE resource_type='device' GROUP BY resource_id)
 SELECT NOT EXISTS(SELECT 1 FROM devices d LEFT JOIN history h ON d.id=h.id WHERE h.id IS NULL)
 AND NOT EXISTS(SELECT 1 FROM history h LEFT JOIN devices d ON h.id=d.id
 LEFT JOIN purge_intents p ON h.id=p.device_id WHERE creates<>1 OR created<>first OR
 CASE WHEN d.id IS NULL THEN finishes<>1 OR starts<>1 OR started>=finished OR finished<>last
 WHEN p.device_id IS NULL THEN starts<>0 OR finishes<>0
 ELSE d.enabled<>0 OR starts<>1 OR finishes<>0 OR started<>p.revision OR started<>last END)`).Scan(&ok)
	return err == nil && ok
}

type purgeIntent struct {
	at        string
	revision  int64
	inventory string
	present   int
}

type PurgePreview struct {
	Revision int64  `json:"revision"`
	Digest   string `json:"inventory_digest"`
	Present  int    `json:"present_mask"`
}

type Confirmation struct {
	ID       string `json:"device_id"`
	Revision int64  `json:"revision"`
	Digest   string `json:"inventory_digest"`
	KeyLoss  bool   `json:"acknowledge_key_loss"`
	Missing  bool   `json:"acknowledge_missing_keys"`
}

// Hash only durable fields. Neither a changed assignment nor a different
// subset of missing keys may silently inherit an earlier confirmation.
func purgeDigest(d Device, mask int) string {
	raw, _ := json.Marshal([]any{d.ID, d.Name, d.Created, d.DisabledAt, d.Reason, d.Policy, d.Sources, d.Generation, d.Signing, d.Exchange, mask})
	digest := sha256.Sum256(raw)
	return b64.EncodeToString(digest[:])
}

func loadIntents(conn *sql.Conn, ds []Device) error {
	rows, err := conn.QueryContext(context.Background(), "SELECT device_id,requested_at,revision,inventory,present FROM purge_intents")
	if err != nil {
		return ErrInvalid
	}
	defer rows.Close()
	byID := make(map[string]*Device, len(ds))
	for i := range ds {
		byID[ds[i].ID] = &ds[i]
	}
	for rows.Next() {
		var id string
		var p purgeIntent
		if rows.Scan(&id, &p.at, &p.revision, &p.inventory, &p.present) != nil {
			return ErrInvalid
		}
		d := byID[id]
		if _, err := time.Parse(time.RFC3339Nano, p.at); err != nil || d == nil || d.Enabled || p.inventory != purgeDigest(*d, p.present) {
			return ErrInvalid
		}
		d.Pending, d.RequestedAt, d.intent = true, p.at, &p
	}
	if rows.Err() != nil {
		return ErrInvalid
	}
	return nil
}

func (s *Store) purge(ctx context.Context, d Device, r Request) ([]Device, bool, error) {
	if d.Enabled {
		return nil, false, ErrEnabled
	}
	mask, err := s.purgeTree(d, false)
	if err != nil {
		return nil, false, err
	}
	preview := &PurgePreview{s.info.Revision, purgeDigest(d, mask), mask}
	d.Purge = preview
	if r.Action == "purge.preview" {
		return []Device{d}, false, nil
	}
	c := r.Confirmation
	if c.ID != d.ID || c.Revision != preview.Revision || c.Digest != preview.Digest {
		return nil, false, ErrStale
	}
	if ctx.Err() != nil {
		return nil, false, ErrUncertain
	}
	if !d.Pending {
		if mask != 3 && !c.Missing {
			return nil, false, ErrMissingAck
		}
		if err := s.beginPurge(&d, mask, r.Reason); err != nil {
			return nil, false, err
		}
	} else if r.Reason != nil {
		return nil, false, ErrRequest
	}
	if err := s.finishPurge(d); err != nil {
		return nil, false, err
	}
	d.Pending = false
	d.Healthy = false
	return []Device{d}, true, nil
}

// Once committed, cancellation cannot reverse the decision.
func (s *Store) beginPurge(d *Device, mask int, reason *string) error {
	if d.Enabled || d.Pending {
		return ErrInvalid
	}
	p := &purgeIntent{time.Now().UTC().Format(time.RFC3339Nano), s.info.Revision + 1, purgeDigest(*d, mask), mask}
	err := s.update(s.info.Revision, deviceEvent("purge.start", d.ID, reason), func(tx *sql.Tx) error {
		_, err := tx.Exec("INSERT INTO purge_intents VALUES(?,?,?,?,?)", d.ID, p.at, p.revision, p.inventory, p.present)
		return err
	})
	if err == nil {
		d.Pending, d.RequestedAt, d.intent = true, p.at, p
	}
	return err
}

func (s *Store) finishPurge(d Device) error {
	if d.Enabled || !d.Pending || d.intent == nil || d.intent.inventory != purgeDigest(d, d.intent.present) {
		return ErrInvalid
	}
	if err := s.checkPath(); err != nil {
		return err
	}
	if _, err := s.purgeTree(d, true); err != nil {
		return ErrPending
	}
	if err := s.checkPath(); err != nil {
		return err
	}
	return s.update(s.info.Revision, deviceEvent("purge.done", d.ID, nil), func(tx *sql.Tx) error {
		for _, q := range []string{"DELETE FROM purge_intents WHERE device_id=?", "DELETE FROM devices WHERE id=? AND enabled=0"} {
			result, err := tx.Exec(q, d.ID)
			if err != nil {
				return err
			}
			if n, err := result.RowsAffected(); err != nil || n != 1 {
				return ErrInvalid
			}
		}
		return nil
	})
}

func (s *Store) resumePurges() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkPath(); err != nil {
		return err
	}
	ds, err := registrations(s.conn, Schema)
	if err != nil {
		return err
	}
	for _, d := range ds {
		if d.Pending {
			if err := s.finishPurge(d); err != nil && err != ErrPending {
				return err
			}
		}
	}
	return nil
}

// Missing keys on disabled devices must not prevent an upgrade to the
// version that can explicitly acknowledge them. Reject unexplained trees.
func (s *Store) upgradeInventory(ds []Device) bool {
	entries, err := os.ReadDir(filepath.Join(s.dir, "devices"))
	if err != nil {
		return false
	}
	known := map[string]bool{}
	for _, d := range ds {
		known[d.ID] = true
		if d.Enabled {
			if !s.healthy(d) {
				return false
			}
		} else if _, err := s.purgeTree(d, false); err != nil {
			return false
		}
	}
	for _, entry := range entries {
		if !known[entry.Name()] {
			return false
		}
	}
	return true
}

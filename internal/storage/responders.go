package storage

import (
	"context"
	"database/sql"
	"time"

	auth "github.com/tangguard/tangguard/internal/authorization"
	"github.com/tangguard/tangguard/internal/config"
)

// Sparse evidence, never a permission source. The notice belongs to the
// device review. The decision origin belongs to the target, not its actor.
// The deferred key survives writeInteraction's delete/reinsert on a debit.
var responderDDL = []string{
	`CREATE TABLE responder_delivery (
 device_id TEXT NOT NULL REFERENCES device_reviews(device_id) ON DELETE CASCADE,
 backend_id TEXT NOT NULL CHECK(length(backend_id)=22),
 notice TEXT NOT NULL CHECK(length(notice)=22),
 attempts INTEGER NOT NULL CHECK(attempts BETWEEN 1 AND 3),
 retry_at TEXT NOT NULL,
 acknowledged INTEGER NOT NULL CHECK(acknowledged IN (0,1)),
 PRIMARY KEY(device_id,backend_id)
) STRICT, WITHOUT ROWID`,
	`CREATE TABLE decision_origins (
 device_id TEXT NOT NULL,
 interaction_id TEXT NOT NULL,
 credential_revision INTEGER REFERENCES backend_changes(revision),
 used_override INTEGER NOT NULL CHECK(used_override IN (0,1)),
 CHECK(credential_revision IS NOT NULL OR used_override=0),
 PRIMARY KEY(device_id,interaction_id),
 FOREIGN KEY(device_id,interaction_id) REFERENCES interactions(device_id,interaction_id) DEFERRABLE INITIALLY DEFERRED
) STRICT, WITHOUT ROWID`,
	`CREATE TABLE decision_responders (
 device_id TEXT NOT NULL,
 interaction_id TEXT NOT NULL,
 backend_id TEXT NOT NULL CHECK(length(backend_id)=22),
 PRIMARY KEY(device_id,interaction_id,backend_id),
 FOREIGN KEY(device_id,interaction_id) REFERENCES decision_origins(device_id,interaction_id) ON DELETE CASCADE
) STRICT, WITHOUT ROWID`,
}

func createResponders(tx *sql.Tx) error {
	for _, ddl := range responderDDL {
		if _, err := tx.Exec(ddl); err != nil {
			return err
		}
	}
	_, err := tx.Exec("PRAGMA user_version=11")
	return err
}

func validResponders(conn *sql.Conn, state backendState) bool {
	ctx := context.Background()
	// A credential revision identifies both the immutable issuer and the
	// exact credential. Never resolve a historical origin through an alias.
	if conn.QueryRowContext(ctx, `SELECT 1 FROM decision_origins o
		JOIN interactions i USING(device_id,interaction_id)
		LEFT JOIN backend_changes b ON b.revision=o.credential_revision
		WHERE i.phase='pending' OR i.scope='*'
		OR (o.credential_revision IS NULL AND (i.backend!=? OR i.actor!='local'))
		OR (o.credential_revision IS NOT NULL AND b.operation NOT IN ('pair','replace','reactivate'))
		LIMIT 1`, localAuthority).Scan() != sql.ErrNoRows {
		return false
	}
	ids := make(map[string]config.BackendState)
	for _, b := range state.byAlias {
		ids[b.ID] = b.State()
	}
	rows, err := conn.QueryContext(ctx, `SELECT backend_id,d.retry_at,d.notice IS r.notice
		FROM responder_delivery d JOIN device_reviews r USING(device_id)
		UNION ALL SELECT backend_id,NULL,1 FROM decision_responders`)
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var retry sql.NullString
		var matches bool
		if rows.Scan(&id, &retry, &matches) != nil || !matches {
			return false
		}
		if retry.Valid {
			var at time.Time
			if ids[id] == "" || !parseInstant(retry.String, &at) || at.IsZero() {
				return false
			}
		} else if ids[id] != config.Active {
			return false
		}
	}
	return rows.Err() == nil
}

// Capture all current responders, including disconnected ones. A later
// override permission cannot compensate for a missing assignment here.
func (s *Store) eligibleResponders(f config.File, d Device) []string {
	pins := s.backendPins.Load()
	if f.Backend == nil || pins == nil {
		return nil
	}
	early, late, ok := summaryWindow(s.authorization.clock())
	if !ok {
		return nil
	}
	var ids []string
	for _, p := range pins.active {
		b := p.reg
		if f.Policies[d.Policy].Backends[b.Alias].Respond && early.Unix() >= b.Credential.ValidFrom && late.Unix() < b.Credential.ValidUntil {
			ids = append(ids, b.ID)
		}
	}
	return ids
}

// A zero credential revision is reserved for an explicit local operation.
// The isolated single-issuer engine fixtures supply no decision context.
type decisionContext struct {
	responders         []string
	credentialRevision int64
	usedOverride       bool
}

func (w *batchWriter) decisionResponders(id string, c auth.Change) error {
	decision := c.Op == auth.LocalApprove || c.Op == auth.LocalDeny || c.Op == auth.Approve || c.Op == auth.Deny
	if c.Before.Phase == auth.Granted || c.Before.Phase == auth.Denied {
		if decision || c.After.Phase == auth.Idle {
			if _, err := w.tx.Exec("DELETE FROM decision_origins WHERE device_id=? AND interaction_id=?", id, c.Before.ID); err != nil {
				return err
			}
		} else if c.Op == auth.Invalidate {
			// Retain the origin of a surviving denial, but never let a
			// later assignment restore its former reversal rights.
			_, err := w.tx.Exec("DELETE FROM decision_responders WHERE device_id=? AND interaction_id=?", id, c.Before.ID)
			return err
		}
	}
	if decision && w.decision != nil {
		d := w.decision
		if (c.Op == auth.LocalApprove || c.Op == auth.LocalDeny) != (d.credentialRevision == 0) {
			return ErrInvalid
		}
		if _, err := w.tx.Exec("INSERT INTO decision_origins VALUES(?,?,NULLIF(?,0),?)", id, c.After.ID, d.credentialRevision, d.usedOverride); err != nil {
			return err
		}
		for _, backend := range d.responders {
			if _, err := w.tx.Exec("INSERT INTO decision_responders VALUES(?,?,?)", id, c.After.ID, backend); err != nil {
				return err
			}
		}
	}
	return nil
}

// Activation may only subtract continuity. In particular, restoring YAML
// later cannot restore authority over a retained denial. Do not reset the
// notification budget of a still-existing identity during a scope outage.
func (s *Store) reconcileResponders(f config.File) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, err := s.backendsLocked(f)
	if err != nil {
		return err
	}
	// Local decisions must be able to record assignment continuity before
	// the listener starts and even if it cannot load its private key.
	pins := activePins(backendState{pki: v.PKI, byAlias: v.ByAlias}, s.backendPins.Load())
	if pins == nil {
		return ErrInvalid
	}
	s.publishPins(pins)
	ctx := context.Background()
	rows, err := s.conn.QueryContext(ctx, `SELECT DISTINCT device_id,backend_id FROM decision_responders`)
	if err != nil {
		return err
	}
	defer rows.Close()
	type assignment struct{ device, backend string }
	expired := make(map[string]bool)
	now := time.Now().Unix()
	for _, b := range v.ByAlias {
		expired[b.ID] = now >= b.Credential.ValidUntil
	}
	var lost []assignment
	for rows.Next() {
		var a assignment
		if err := rows.Scan(&a.device, &a.backend); err != nil {
			return err
		}
		if expired[a.backend] || !v.Access.Effective(a.backend, a.device).Respond {
			lost = append(lost, a)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	tx, err := s.conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, d := range v.devices {
		review := s.authorization.devices[d.ID]
		if review == nil {
			continue
		}
		policy := s.authorization.local[d.ID]
		targets := review.engine.AppendDenials(append([]auth.Result(nil), review.targets...))
		for _, t := range targets {
			r := t.Current
			if r.Phase == auth.Pending {
				continue
			}
			if r.Policy != policy {
				if _, err := tx.Exec("DELETE FROM decision_responders WHERE device_id=? AND interaction_id=?", d.ID, r.ID); err != nil {
					return err
				}
			}
		}
	}
	for _, a := range lost {
		if _, err := tx.Exec("DELETE FROM decision_responders WHERE device_id=? AND backend_id=?", a.device, a.backend); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return s.poison()
	}
	return nil
}

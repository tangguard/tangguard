package storage

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/tangguard/tangguard/internal/config"
)

// This append-only extension of the administrative audit stores public
// references only. The audit insert follows the change in Store.update.
// Retain retired IDs, pins and public key digests across alias reuse.
var backendDDL = []string{
	`CREATE TABLE backend_changes (
 revision INTEGER PRIMARY KEY REFERENCES administrative_events(revision) DEFERRABLE INITIALLY DEFERRED,
 operation TEXT NOT NULL,
 resource_id TEXT NOT NULL,
 alias TEXT NOT NULL,
 generation INTEGER NOT NULL,
 anchor_pin TEXT NOT NULL,
 server_pin TEXT NOT NULL,
 leaf_pin TEXT NOT NULL,
 key_digest TEXT NOT NULL,
 valid_from INTEGER NOT NULL,
 valid_until INTEGER NOT NULL
) STRICT`,
	`CREATE UNIQUE INDEX backend_identity ON backend_changes(resource_id) WHERE operation='pair'`,
	`CREATE UNIQUE INDEX backend_leaf ON backend_changes(leaf_pin) WHERE leaf_pin<>''`,
	`CREATE UNIQUE INDEX backend_key ON backend_changes(key_digest) WHERE key_digest<>''`,
	`CREATE INDEX backend_audit ON administrative_events(revision) WHERE resource_type IN ('backend','backend_pki')`,
}

func createBackends(tx *sql.Tx) error {
	for _, ddl := range backendDDL {
		if _, err := tx.Exec(ddl); err != nil {
			return err
		}
	}
	_, err := tx.Exec("PRAGMA user_version=10")
	return err
}

func validBackends(conn *sql.Conn, schema int) bool {
	definitions := backendDDL
	if schema >= 11 {
		definitions = slices.Concat(backendDDL, responderDDL)
	}
	for _, ddl := range definitions {
		var count int
		if conn.QueryRowContext(context.Background(), "SELECT count(*) FROM sqlite_schema WHERE sql=?", ddl).Scan(&count) != nil || count != 1 {
			return false
		}
	}
	state, err := readBackends(conn)
	return err == nil && (schema < 11 || validResponders(conn, state))
}

// A committed start without a matching publication requires reconciliation.
// Only the all-zero state permits the first initialization attempt.
type BackendPKI struct {
	Started              bool
	Generation           int64
	AnchorPin, ServerPin string
}

// Lowercase SHA-256 of certificate DER and SubjectPublicKeyInfo DER.
// Validity times are UTC Unix seconds, with an exclusive upper bound.
type BackendCredential struct {
	Generation            int64
	Pin, KeyDigest        string
	ValidFrom, ValidUntil int64
}

type BackendRegistration struct {
	ID, Alias          string
	Suspended          bool
	CredentialRevision int64
	Credential         BackendCredential
}

func (b BackendRegistration) State() config.BackendState {
	switch {
	case b.Credential.Pin == "":
		return config.Revoked
	case b.Suspended:
		return config.Suspended
	default:
		return config.Active
	}
}

type backendState struct {
	pki     BackendPKI
	byAlias map[string]BackendRegistration
}

type backendChange struct {
	operation, id, alias string
	anchorPin, serverPin string
	credential           BackendCredential
}

var (
	backendDigest      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	ErrBackendConflict = errors.New("backend_conflict")
)

// Bind the public metadata to its audit event so a damaged alias or
// credential cannot silently select different authority on reopen.
func (c backendChange) reason(instance string, revision int64) string {
	k := c.credential
	data := fmt.Sprintf("%s:%d:%s:%s:%s:%d:%s:%s:%s:%s:%d:%d", instance, revision,
		c.operation, c.id, c.alias, k.Generation, c.anchorPin, c.serverPin, k.Pin, k.KeyDigest, k.ValidFrom, k.ValidUntil)
	return fmt.Sprintf("admin.%x", sha256.Sum256([]byte(data)))
}

func newBackendID() string {
	var id [16]byte
	rand.Read(id[:])
	return b64.EncodeToString(id[:])
}

// apply is shared by the serialized writer and integrity checks. Never
// evaluate historical validity against the current wall clock during replay.
func (s *backendState) apply(c backendChange, revision int64, instance string) bool {
	if c.operation == "begin" || c.operation == "publish" {
		if c.id != instance || c.alias != "" || c.credential != (BackendCredential{}) {
			return false
		}
		if c.operation == "begin" {
			if s.pki.Started || c.anchorPin != "" || c.serverPin != "" {
				return false
			}
			s.pki.Started = true
			return true
		}
		if !s.pki.Started || s.pki.Generation != 0 || !backendDigest.MatchString(c.anchorPin) ||
			!backendDigest.MatchString(c.serverPin) || c.anchorPin == c.serverPin {
			return false
		}
		s.pki = BackendPKI{Started: true, Generation: 1, AnchorPin: c.anchorPin, ServerPin: c.serverPin}
		return true
	}
	if s.pki.Generation == 0 || !encoded(c.id, 16) || !config.ValidBackendAlias(c.alias) || c.anchorPin != "" || c.serverPin != "" {
		return false
	}
	b, exists := s.byAlias[c.alias]
	if c.operation == "pair" {
		if exists {
			return false
		}
		b = BackendRegistration{ID: c.id, Alias: c.alias}
	} else if !exists || b.ID != c.id {
		return false
	}
	k := c.credential
	switch c.operation {
	case "pair", "replace", "reactivate":
		if b.Suspended || c.operation == "replace" && b.State() != config.Active ||
			c.operation == "reactivate" && b.State() != config.Revoked {
			return false
		}
		if k.Generation != s.pki.Generation || !backendDigest.MatchString(k.Pin) ||
			!backendDigest.MatchString(k.KeyDigest) || k.Pin == s.pki.AnchorPin || k.Pin == s.pki.ServerPin ||
			k.ValidFrom <= 0 || k.ValidUntil <= k.ValidFrom {
			return false
		}
		b.Credential, b.CredentialRevision = k, revision
	default:
		if k != (BackendCredential{}) {
			return false
		}
		switch c.operation {
		case "suspend":
			if b.Suspended {
				return false
			}
			b.Suspended = true
		case "resume":
			if !b.Suspended {
				return false
			}
			b.Suspended = false
		case "revoke":
			if b.State() == config.Revoked {
				return false
			}
			b.Credential, b.CredentialRevision = BackendCredential{}, revision
		case "remove":
			delete(s.byAlias, c.alias)
			return true
		default:
			return false
		}
	}
	s.byAlias[c.alias] = b
	return true
}

func (c backendChange) resource() string {
	if c.operation == "begin" || c.operation == "publish" {
		return "backend_pki"
	}
	return "backend"
}

// Stream only backend audit entries. Memory scales with current registrations,
// not the number of retired credentials. Neither recovery nor worker admission
// reads this journal.
func readBackends(conn *sql.Conn) (backendState, error) {
	ctx := context.Background()
	var instance string
	var count int64
	if conn.QueryRowContext(ctx, `SELECT id,(SELECT count(*) FROM backend_changes) FROM instance WHERE singleton=1`).Scan(&instance, &count) != nil {
		return backendState{}, ErrInvalid
	}
	rows, err := conn.QueryContext(ctx, `SELECT e.revision,e.resource_type,e.reason,c.operation,c.resource_id,c.alias,c.generation,
		c.anchor_pin,c.server_pin,c.leaf_pin,c.key_digest,c.valid_from,c.valid_until
		FROM administrative_events e LEFT JOIN backend_changes c
		ON c.revision=e.revision AND c.operation=e.operation AND c.resource_id=e.resource_id
		WHERE e.resource_type IN ('backend','backend_pki') ORDER BY e.revision`)
	if err != nil {
		return backendState{}, ErrInvalid
	}
	defer rows.Close()
	state := backendState{byAlias: make(map[string]BackendRegistration)}
	for rows.Next() {
		var revision int64
		var resource, reason string
		var c backendChange
		k := &c.credential
		if rows.Scan(&revision, &resource, &reason, &c.operation, &c.id, &c.alias, &k.Generation,
			&c.anchorPin, &c.serverPin, &k.Pin, &k.KeyDigest, &k.ValidFrom, &k.ValidUntil) != nil ||
			resource != c.resource() || !state.apply(c, revision, instance) || reason != c.reason(instance, revision) {
			return backendState{}, ErrInvalid
		}
		count--
	}
	if rows.Err() != nil || count != 0 {
		return backendState{}, ErrInvalid
	}
	return state, nil
}

// commitBackend is internal to the trusted issuer and local administration.
// Verify the CSR, confirmation and published material before calling it.
// A failed/stale commit must never cause a credential to be returned.
func (s *Store) commitBackend(expected Info, c backendChange) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.commitBackendLocked(expected, c)
}

func (s *Store) commitBackendLocked(expected Info, c backendChange) error {
	if s.conn == nil {
		return ErrUncertain
	}
	if s.info.Schema != Schema {
		return ErrSchema
	}
	if expected != s.info {
		return ErrStale
	}
	if err := s.checkPath(); err != nil {
		return err
	}
	state, err := readBackends(s.conn)
	if err != nil {
		return err
	}
	prior := state.byAlias[c.alias]
	if !state.apply(c, expected.Revision+1, expected.InstanceID) {
		return ErrBackendConflict
	}
	k := c.credential
	if k.Pin != "" {
		var reused bool
		if s.conn.QueryRowContext(context.Background(), `SELECT
			EXISTS(SELECT 1 FROM backend_changes WHERE operation='pair' AND resource_id=?) AND ?
			OR EXISTS(SELECT 1 FROM backend_changes WHERE leaf_pin<>'' AND leaf_pin=?)
			OR EXISTS(SELECT 1 FROM backend_changes WHERE key_digest<>'' AND key_digest=?)`,
			c.id, c.operation == "pair", k.Pin, k.KeyDigest).Scan(&reused) != nil {
			return ErrInvalid
		}
		if now := time.Now().Unix(); reused || now < k.ValidFrom || now >= k.ValidUntil {
			return ErrBackendConflict
		}
	}
	event := Event{Operation: c.operation, ResourceType: c.resource(), ResourceID: c.id, Reason: c.reason(expected.InstanceID, expected.Revision+1)}
	// No network handshake may observe an old pin after the durable
	// transition. Withhold only the affected registration across commit.
	previous := s.backendPins.Load()
	if previous != nil {
		pending := *previous
		pending.blocked = c.id
		s.backendPins.Store(&pending)
	}
	err = s.update(expected.Revision, event, func(tx *sql.Tx) error {
		if c.operation == "suspend" || c.operation == "revoke" || c.operation == "remove" ||
			(c.operation == "replace" && time.Now().Unix() >= prior.Credential.ValidUntil) {
			if _, err := tx.Exec("DELETE FROM decision_responders WHERE backend_id=?", c.id); err != nil {
				return err
			}
		}
		if c.operation == "remove" {
			if _, err := tx.Exec("DELETE FROM responder_delivery WHERE backend_id=?", c.id); err != nil {
				return err
			}
		}
		_, err := tx.Exec(`INSERT INTO backend_changes VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
			expected.Revision+1, c.operation, c.id, c.alias, k.Generation, c.anchorPin, c.serverPin,
			k.Pin, k.KeyDigest, k.ValidFrom, k.ValidUntil)
		return err
	})
	if previous != nil && s.conn != nil {
		if err == nil {
			s.publishPins(activePins(state, previous))
		} else {
			s.backendPins.Store(previous)
		}
	}
	return err
}

// BackendSnapshot is local-only. The active role view is not proof of
// certificate validity, a live session, or continuous decision ownership.
type BackendSnapshot struct {
	Info    Info
	PKI     BackendPKI
	ByAlias map[string]BackendRegistration
	Access  config.Access
	devices []config.Device
}

func (s *Store) Backends(f config.File) (BackendSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.backendsLocked(f)
}

func (s *Store) backendsLocked(f config.File) (BackendSnapshot, error) {
	if s.conn == nil {
		return BackendSnapshot{}, ErrUncertain
	}
	if s.info.Schema != Schema {
		return BackendSnapshot{}, ErrSchema
	}
	if err := s.checkPath(); err != nil {
		return BackendSnapshot{}, err
	}
	state, err := readBackends(s.conn)
	if err != nil {
		return BackendSnapshot{}, err
	}
	ds, err := registrations(s.conn, Schema)
	if err != nil {
		return BackendSnapshot{}, err
	}
	snapshot := deviceSnapshot(ds)
	for _, b := range state.byAlias {
		snapshot.Backends = append(snapshot.Backends, config.Backend{ID: b.ID, Alias: b.Alias, State: b.State()})
	}
	access, err := f.ResolveAccess(&snapshot)
	if err != nil {
		return BackendSnapshot{}, ErrConfig
	}
	return BackendSnapshot{Info: s.info, PKI: state.pki, ByAlias: state.byAlias, Access: access, devices: snapshot.Devices}, nil
}

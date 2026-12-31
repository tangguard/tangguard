package storage

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	auth "github.com/tangguard/tangguard/internal/authorization"
	"github.com/tangguard/tangguard/internal/config"
)

// Schema 2 publishes exactly one pair per registration. Both roles share
// the original creation timestamp. No historical generation can be selected.
const deviceColumns = `CREATE TABLE devices (
 id TEXT PRIMARY KEY,
 name TEXT NOT NULL UNIQUE,
 enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
 policy TEXT NOT NULL,
 sources TEXT NOT NULL,
 created_at TEXT NOT NULL,
 generation TEXT NOT NULL CHECK(generation='1'),
 signing TEXT NOT NULL,
 exchange TEXT NOT NULL CHECK(exchange<>signing)`
const devicesV2 = deviceColumns + `
) STRICT, WITHOUT ROWID`
const volumeColumn = "volumes INTEGER NOT NULL DEFAULT 1 CHECK(volumes BETWEEN 1 AND 255)"
const deviceState = deviceColumns + `,
 disabled_at TEXT,
 disabled_reason TEXT`
const deviceChecks = `,
 CHECK((enabled=1 AND disabled_at IS NULL AND disabled_reason IS NULL)
    OR (enabled=0 AND disabled_at IS NOT NULL))
) STRICT, WITHOUT ROWID`

const devicesV7 = deviceState + deviceChecks
const devicesSQL = deviceState + ", " + volumeColumn + deviceChecks

var (
	ErrConflict = errors.New("device_conflict")
	ErrNotFound = errors.New("device_not_found")
	ErrDisabled = errors.New("device_disabled")
	ErrRequest  = errors.New("invalid_device_request")
	namePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`)
)

type Device struct {
	Volumes             int                  `json:"volumes"`
	ID                  string               `json:"device_id"`
	Name                string               `json:"name"`
	Enabled             bool                 `json:"enabled"`
	DisabledAt          *string              `json:"disabled_at"`
	Reason              *string              `json:"disabled_reason"`
	Maintenance         *config.Maintenance  `json:"key_maintenance,omitempty"`
	Policy              string               `json:"policy"`
	MissingPolicy       bool                 `json:"missing_policy,omitempty"`
	Sources             []string             `json:"allowed_sources"`
	Created             string               `json:"created_at"`
	Generation          string               `json:"generation"`
	Signing             string               `json:"signing_thumbprint"`
	Exchange            string               `json:"exchange_thumbprint"`
	Healthy             bool                 `json:"inventory_verified"`
	URL                 string               `json:"url"`
	Pending             bool                 `json:"purge_pending,omitempty"`
	RequestedAt         string               `json:"purge_requested_at,omitempty"`
	PurgeError          string               `json:"purge_error,omitempty"`
	Purge               *PurgePreview        `json:"purge,omitempty"`
	Authorization       *AuthorizationStatus `json:"authorization,omitempty"`
	AuthorizationChange *AuthorizationChange `json:"authorization_change,omitempty"`
	Requests            []RecoveryRequest    `json:"requests,omitempty"`
	Denials             []Denial             `json:"denials,omitempty"`
	intent              *purgeIntent
}

type Request struct {
	Volumes      int           `json:"volumes,omitempty"`
	Action       string        `json:"action"`
	Name         string        `json:"name,omitempty"`
	NewName      string        `json:"new_name,omitempty"`
	Enabled      *bool         `json:"enabled,omitempty"`
	Disabled     bool          `json:"disabled,omitempty"`
	Reason       *string       `json:"reason,omitempty"`
	IfAbsent     bool          `json:"if_not_exists,omitempty"`
	Policy       string        `json:"policy,omitempty"`
	Sources      []string      `json:"allowed_sources,omitempty"`
	Pin          string        `json:"instance_id,omitempty"`
	Confirmation *Confirmation `json:"confirmation,omitempty"`
	Source       string        `json:"source,omitempty"`
	All          bool          `json:"all,omitempty"`
	RequestID    string        `json:"request_id,omitempty"`
}

func (r Request) Valid() bool {
	if r.Volumes < 0 || r.Volumes > 255 || r.Action == "create" && r.Volumes == 0 ||
		r.Volumes != 0 && r.Action != "create" && r.Action != "set" {
		return false
	}
	if r.Enabled != nil && r.Action != "set" {
		return false
	}
	if r.Action == "requests.list" || r.Action == "requests.approve" || r.Action == "requests.deny" {
		if r.Confirmation != nil || r.Disabled || r.IfAbsent || r.NewName != "" || r.Policy != "" || len(r.Sources) != 0 || r.Source != "" || r.All {
			return false
		}
		if r.Action == "requests.list" {
			return r.RequestID == "" && r.Reason == nil && (r.Name == "" || namePattern.MatchString(r.Name))
		}
		return namePattern.MatchString(r.Name) && requestPattern.MatchString(r.RequestID) && (r.Reason == nil || validReason(*r.Reason))
	}
	if r.RequestID != "" {
		return false
	}
	if r.Action == "denials.clear" {
		if !namePattern.MatchString(r.Name) || r.Confirmation != nil || r.Disabled || r.IfAbsent || r.NewName != "" || r.Policy != "" || len(r.Sources) > 0 || r.Reason != nil && !validReason(*r.Reason) {
			return false
		}
		if r.All {
			return r.Source == ""
		}
		addr, err := netip.ParseAddr(r.Source)
		return err == nil && addr.Zone() == "" && !addr.Is4In6()
	}
	if r.Source != "" || r.All {
		return false
	}
	if r.Action == "purge.preview" || r.Action == "purge.commit" {
		if !namePattern.MatchString(r.Name) || r.Disabled || r.IfAbsent || r.NewName != "" || r.Policy != "" || len(r.Sources) > 0 {
			return false
		}
		if r.Action == "purge.preview" {
			return r.Confirmation == nil && r.Reason == nil
		}
		c := r.Confirmation
		return c != nil && c.KeyLoss && encoded(c.ID, 16) && encoded(c.Digest, 32) && c.Revision > 0 && uuid.MatchString(r.Pin) && (r.Reason == nil || validReason(*r.Reason))
	}
	if r.Confirmation != nil {
		return false
	}
	if r.Reason != nil && !validReason(*r.Reason) {
		return false
	}
	if r.Action == "list" {
		return r.Reason == nil && r.Name == "" && r.NewName == "" && !r.Disabled && !r.IfAbsent && r.Policy == "" && len(r.Sources) == 0
	}
	if !namePattern.MatchString(r.Name) {
		return false
	}
	if r.Action == "create" {
		return r.NewName == "" && ((r.Disabled && r.Policy == "" && len(r.Sources) == 0) ||
			(!r.Disabled && namePattern.MatchString(r.Policy) && len(r.Sources) > 0 && len(r.Sources) <= 32))
	}
	if r.Disabled || r.IfAbsent || len(r.Sources) > 32 {
		return false
	}
	if r.Action == "set" {
		return (r.Volumes != 0 || r.Enabled != nil || r.NewName != "" || r.Policy != "" || len(r.Sources) > 0) &&
			(r.NewName == "" || namePattern.MatchString(r.NewName)) &&
			(r.Policy == "" || namePattern.MatchString(r.Policy))
	}
	if r.NewName != "" && r.Action != "rename" {
		return false
	}
	switch r.Action {
	case "enable":
		return r.Policy == "" || namePattern.MatchString(r.Policy)
	case "source.add", "source.remove":
		return len(r.Sources) == 1 && r.Policy == ""
	case "source.set":
		return len(r.Sources) > 0 && r.Policy == ""
	case "policy.set":
		return len(r.Sources) == 0 && namePattern.MatchString(r.Policy)
	}
	if r.Policy != "" || len(r.Sources) != 0 {
		return false
	}
	if r.Action == "rename" {
		return namePattern.MatchString(r.NewName)
	}
	return r.Action == "disable" || r.Reason == nil && (r.Action == "inspect" || r.Action == "binding" || r.Action == "keys.list" || r.Action == "denials.list")
}

func encoded(text string, size int) bool {
	b, err := b64.DecodeString(text)
	return err == nil && len(b) == size && b64.EncodeToString(b) == text
}

func normalize(sources []string) error {
	for i, v := range sources {
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return ErrRequest
		}
		sources[i] = p.String()
	}
	slices.Sort(sources)
	return nil
}

func registrations(conn *sql.Conn, schema int) ([]Device, error) {
	fields := "disabled_at,disabled_reason"
	if schema == 2 {
		fields = "CASE WHEN enabled=0 THEN created_at END,NULL"
	}
	if schema >= 8 {
		fields += ",volumes"
	} else {
		fields += ",1"
	}
	rows, err := conn.QueryContext(context.Background(), "SELECT id,name,enabled,policy,sources,created_at,generation,signing,exchange,"+fields+" FROM devices ORDER BY name LIMIT 1025")
	if err != nil {
		return nil, ErrInvalid
	}
	defer rows.Close()
	ds := []Device{}
	seen := map[string]bool{}
	for rows.Next() {
		var d Device
		var src string
		if rows.Scan(&d.ID, &d.Name, &d.Enabled, &d.Policy, &src, &d.Created, &d.Generation, &d.Signing, &d.Exchange, &d.DisabledAt, &d.Reason, &d.Volumes) != nil ||
			d.Volumes < 1 || d.Volumes > 255 ||
			len(ds) >= 1024 || !encoded(d.ID, 16) || !encoded(d.Signing, 32) || !encoded(d.Exchange, 32) ||
			d.Signing == d.Exchange || seen[d.Signing] || seen[d.Exchange] || d.Generation != "1" ||
			len(src) > 2048 || json.Unmarshal([]byte(src), &d.Sources) != nil || normalize(d.Sources) != nil {
			return nil, ErrInvalid
		}
		canonical, _ := json.Marshal(d.Sources)
		if _, err := time.Parse(time.RFC3339Nano, d.Created); err != nil || !d.validState(schema) || string(canonical) != src {
			return nil, ErrInvalid
		}
		seen[d.Signing], seen[d.Exchange] = true, true
		ds = append(ds, d)
	}
	if rows.Err() != nil {
		return nil, ErrInvalid
	}
	if schema >= 4 {
		if err := loadIntents(conn, ds); err != nil {
			return nil, err
		}
	}
	return ds, nil
}

func validate(f config.File, ds []Device) error {
	_, err := assignments(f, ds)
	return err
}

func deviceSnapshot(ds []Device) config.Snapshot {
	var snapshot config.Snapshot
	for _, d := range ds {
		if d.Pending {
			continue
		}
		snapshot.Devices = append(snapshot.Devices, config.Device{ID: d.ID, Alias: d.Name, Enabled: d.Enabled, Policy: d.Policy, Sources: d.Sources})
	}
	return snapshot
}

func assignments(f config.File, ds []Device) (map[string]config.Assignment, error) {
	snapshot := deviceSnapshot(ds)
	a, err := f.ResolveExisting(&snapshot)
	if err != nil {
		return nil, ErrConfig
	}
	for _, d := range ds {
		if assignment := a[d.ID]; assignment.Mode == "required" {
			assignment.Timing.MaxRecoveries = d.Volumes
			a[d.ID] = assignment
		}
	}
	return a, nil
}

type MissingPolicy struct {
	Device string `json:"device"`
	Policy string `json:"policy"`
}

// CheckConfig separates unavailable registrations from fatal preflight errors.
func (s *Store) CheckConfig(f config.File) ([]MissingPolicy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		return nil, ErrUncertain
	}
	ds, err := registrations(s.conn, s.info.Schema)
	if err != nil {
		return nil, err
	}
	if err := validate(f, ds); err != nil {
		return nil, err
	}
	var missing []MissingPolicy
	for _, d := range ds {
		if _, ok := f.Policies[d.Policy]; !ok && d.Policy != "" && !d.Pending {
			missing = append(missing, MissingPolicy{Device: d.Name, Policy: d.Policy})
		}
	}
	return missing, nil
}

// Prepare runs only during startup after binding the administrative socket,
// before accepting requests. Schema 1 cannot contain any device references.
func (s *Store) Prepare(f config.File) error {
	if !joseReady() {
		return ErrUnsafe
	}
	if s.info.Schema < Schema {
		pin := s.info.InstanceID
		from := s.info.Schema
		if from >= 2 {
			if _, err := registrations(s.conn, from); err != nil {
				return err
			}
		}
		err := s.Migrate(Migration{From: from, To: Schema, Apply: func(tx *sql.Tx) error {
			if from < 3 {
				if _, err := tx.Exec("ALTER TABLE administrative_events ADD COLUMN comment TEXT"); err != nil {
					return err
				}
				if from == 2 {
					if _, err := tx.Exec("ALTER TABLE devices RENAME TO old_devices"); err != nil {
						return err
					}
				}
				if _, err := tx.Exec(devicesV7); err != nil {
					return err
				}
				if from == 2 {
					// Schema 2 only allowed disabling at creation.
					if _, err := tx.Exec(`INSERT INTO devices SELECT *,CASE WHEN enabled=0 THEN created_at END,NULL FROM old_devices`); err != nil {
						return err
					}
					if _, err := tx.Exec("DROP TABLE old_devices"); err != nil {
						return err
					}
				}
			}
			if from < 4 {
				if _, err := tx.Exec(purgesSQL); err != nil {
					return err
				}
			}
			return upgradeState(tx, from)
		}, Ready: func(conn *sql.Conn, source Info) error {
			got, err := verify(conn, pin)
			source.Schema = Schema
			if err != nil || got != source {
				return ErrInvalid
			}
			ds, err := registrations(conn, Schema)
			if err != nil {
				return ErrInvalid
			}
			if !s.upgradeInventory(ds) {
				return ErrKeys
			}
			// Do not promote a candidate the current daemon cannot resume.
			if err := supportedReviews(conn); err != nil {
				return err
			}
			return validate(f, ds)
		}})
		if err != nil {
			return err
		}
		if err = s.validate(pin, false); err != nil {
			return err
		}
	}
	missing, err := s.CheckConfig(f)
	if err != nil {
		return err
	}
	if f.Backend != nil {
		s.backendOrigin = f.Backend.PublicURL
	}
	if s.logger != nil {
		for _, m := range missing {
			s.logger.Warn("device recovery blocked", "device", m.Device, "policy", m.Policy, "status", "missing_policy")
		}
	}
	// Startup reconciliation may itself expire or revoke live work.
	if err := s.prepareHistory(f.History); err != nil {
		return err
	}
	if err := s.prepareLocal(f); err != nil {
		return err
	}
	if err := s.reconcileResponders(f); err != nil {
		return err
	}
	return s.resumePurges()
}

// Unregistered trees remain isolated and cause a visible health failure.
func (s *Store) inventory(ds []Device) bool {
	root := filepath.Join(s.dir, "devices")
	if private(root, os.ModeDir|0700) != nil {
		return false
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != len(ds) {
		return false
	}
	for _, d := range ds {
		if d.Pending || !s.healthy(d) {
			return false
		}
	}
	return true
}

func (s *Store) Devices(ctx context.Context, f config.File, r Request) ([]Device, bool, error) {
	r.Sources = slices.Clone(r.Sources)
	if !r.Valid() || normalize(r.Sources) != nil {
		return nil, false, ErrRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil || ctx.Err() != nil {
		return nil, false, ErrUncertain
	}
	if s.info.Schema != Schema {
		return nil, false, ErrSchema
	}
	if r.Pin != "" && r.Pin != s.info.InstanceID {
		return nil, false, ErrPin
	}
	if err := s.checkPath(); err != nil {
		return nil, false, err
	}
	ds, err := registrations(s.conn, s.info.Schema)
	if err != nil {
		return nil, false, err
	}
	all, err := assignments(f, ds)
	if err != nil {
		return nil, false, err
	}
	if r.Action == "requests.list" || r.Action == "requests.approve" || r.Action == "requests.deny" {
		return s.requests(f, ds, all, r)
	}
	if _, ok := f.Policies[r.Policy]; r.Policy != "" && !ok {
		return nil, false, ErrConfig
	}
	var found *Device
	for i := range ds {
		d := &ds[i]
		if f.Recovery.PublicURL != "" {
			d.URL = f.Recovery.PublicURL + "/d/" + d.ID
		}
		if r.Action == "list" || d.Name == r.Name {
			policy, ok := f.Policies[d.Policy]
			d.MissingPolicy = !ok && d.Policy != "" && !d.Pending
			d.Healthy = !d.Pending && s.healthy(*d)
			if r.Action == "list" || r.Action == "inspect" {
				d.Authorization, err = s.authorizationStatus(*d, r.Action == "inspect")
				if err != nil {
					return nil, false, err
				}
			}
			if d.Pending {
				if _, err := s.purgeTree(*d, false); err != nil {
					d.PurgeError = err.Error()
				} else {
					d.PurgeError = ErrPending.Error()
				}
			} else if !d.MissingPolicy && (r.Action == "list" || r.Action == "inspect" || r.Action == "keys.list") {
				d.Maintenance = policy.Rotation.Status(d.Created, time.Now().UTC())
			}
		}
		if d.Name == r.Name {
			found = d
		}
		if d.Name == r.NewName && d.Name != r.Name {
			return nil, false, ErrConflict
		}
	}
	if r.Action == "list" {
		return ds, false, nil
	}
	if found == nil {
		if r.Action != "create" {
			return nil, false, ErrNotFound
		}
		return s.provision(ctx, f, r, ds)
	}
	d := *found
	if r.Action == "inspect" || r.Action == "keys.list" {
		return []Device{d}, false, nil
	}
	if r.Action == "purge.preview" || r.Action == "purge.commit" {
		return s.purge(ctx, d, r)
	}
	if d.Pending {
		return nil, false, ErrPending
	}
	if r.Action == "denials.list" {
		if s.authorization != nil {
			if _, err := s.authorization.apply(d.ID, auth.Event{Op: auth.Check}, 0); err != nil {
				return nil, false, err
			}
		}
		d.Denials = s.listDenials(d.ID)
		return []Device{d}, false, nil
	}
	if r.Action == "denials.clear" {
		return s.clearDenials(d, r)
	}
	disableOnly := r.Enabled != nil && !*r.Enabled && r.Volumes == 0 && r.NewName == "" && r.Policy == "" && len(r.Sources) == 0
	if !d.Healthy && r.Action != "disable" && !disableOnly {
		return nil, false, ErrKeys
	}
	switch r.Action {
	case "binding":
		if !d.Enabled {
			return nil, false, ErrDisabled
		}
		if d.MissingPolicy {
			return nil, false, ErrConfig
		}
	case "create":
		if !r.IfAbsent || d.Volumes != r.Volumes || d.Policy != r.Policy || d.Enabled == r.Disabled || (r.Disabled && !sameReason(d.Reason, r.Reason)) || !slices.Equal(d.Sources, r.Sources) {
			return nil, false, ErrConflict
		}
	default:
		return s.changeDevice(ctx, f, ds, found, r)
	}
	return []Device{d}, false, nil
}

func (s *Store) provision(ctx context.Context, f config.File, r Request, ds []Device) ([]Device, bool, error) {
	if len(ds) >= 1024 {
		return nil, false, ErrRequest
	}
	var id [16]byte
	rand.Read(id[:])
	d := Device{
		ID: b64.EncodeToString(id[:]), Name: r.Name, Enabled: !r.Disabled, Volumes: r.Volumes,
		Policy: r.Policy, Sources: r.Sources, Generation: "1",
		Created: time.Now().UTC().Format(time.RFC3339Nano),
	}
	if f.Recovery.PublicURL != "" {
		d.URL = f.Recovery.PublicURL + "/d/" + d.ID
	}
	var reused bool
	if err := s.conn.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM administrative_events WHERE resource_type='device' AND resource_id=?)", d.ID).Scan(&reused); err != nil || reused {
		return nil, false, ErrInvalid
	}
	if !d.Enabled {
		d.DisabledAt = &d.Created
		d.Reason = r.Reason
	}
	if err := validate(f, append(ds, d)); err != nil {
		return nil, false, err
	}
	if err := s.publish(ctx, &d); err != nil {
		return nil, false, err
	}
	for _, old := range ds {
		if old.Signing == d.Signing || old.Signing == d.Exchange || old.Exchange == d.Signing || old.Exchange == d.Exchange {
			return nil, false, ErrKeys
		}
	}
	src, _ := json.Marshal(d.Sources)
	if ctx.Err() != nil || s.checkPath() != nil {
		return nil, false, ErrUncertain
	}
	err := s.update(s.info.Revision, deviceEvent("create", d.ID, r.Reason), func(tx *sql.Tx) error {
		_, err := tx.Exec("INSERT INTO devices VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", d.ID, d.Name, d.Enabled, d.Policy, string(src), d.Created, d.Generation, d.Signing, d.Exchange, d.DisabledAt, d.Reason, d.Volumes)
		return err
	})
	if err != nil {
		return nil, false, err
	}
	d.Healthy = true
	return []Device{d}, true, nil
}

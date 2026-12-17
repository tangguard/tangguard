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

	"github.com/tangguard/tangguard/internal/config"
)

// Schema 2 publishes exactly one pair per registration. Both roles share
// the original creation timestamp. No historical generation can be selected.
const devicesSQL = `CREATE TABLE devices (
 id TEXT PRIMARY KEY,
 name TEXT NOT NULL UNIQUE,
 enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
 policy TEXT NOT NULL,
 sources TEXT NOT NULL,
 created_at TEXT NOT NULL,
 generation TEXT NOT NULL CHECK(generation='1'),
 signing TEXT NOT NULL,
 exchange TEXT NOT NULL CHECK(exchange<>signing)
) STRICT, WITHOUT ROWID`

var (
	ErrConflict = errors.New("device_conflict")
	ErrNotFound = errors.New("device_not_found")
	ErrDisabled = errors.New("device_disabled")
	ErrRequest  = errors.New("invalid_device_request")
	namePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`)
)

type Device struct {
	ID         string   `json:"device_id"`
	Name       string   `json:"name"`
	Enabled    bool     `json:"enabled"`
	Policy     string   `json:"policy"`
	Sources    []string `json:"allowed_sources"`
	Created    string   `json:"created_at"`
	Generation string   `json:"generation"`
	Signing    string   `json:"signing_thumbprint"`
	Exchange   string   `json:"exchange_thumbprint"`
	Healthy    bool     `json:"inventory_verified"`
	URL        string   `json:"url"`
}

type Request struct {
	Action   string   `json:"action"`
	Name     string   `json:"name,omitempty"`
	NewName  string   `json:"new_name,omitempty"`
	Disabled bool     `json:"disabled,omitempty"`
	IfAbsent bool     `json:"if_not_exists,omitempty"`
	Policy   string   `json:"policy,omitempty"`
	Sources  []string `json:"allowed_sources,omitempty"`
	Pin      string   `json:"instance_id,omitempty"`
}

func (r Request) Valid() bool {
	if r.Action == "list" {
		return r.Name == "" && r.NewName == "" && !r.Disabled && !r.IfAbsent && r.Policy == "" && len(r.Sources) == 0
	}
	if !namePattern.MatchString(r.Name) {
		return false
	}
	if r.Action == "create" {
		return r.NewName == "" && ((r.Disabled && r.Policy == "" && len(r.Sources) == 0) ||
			(!r.Disabled && namePattern.MatchString(r.Policy) && len(r.Sources) > 0 && len(r.Sources) <= 32))
	}
	if r.Policy != "" || r.Disabled || r.IfAbsent || len(r.Sources) != 0 {
		return false
	}
	if r.Action == "rename" {
		return namePattern.MatchString(r.NewName)
	}
	return (r.Action == "inspect" || r.Action == "binding") && r.NewName == ""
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

func registrations(conn *sql.Conn) ([]Device, error) {
	rows, err := conn.QueryContext(context.Background(), "SELECT id,name,enabled,policy,sources,created_at,generation,signing,exchange FROM devices ORDER BY name LIMIT 1025")
	if err != nil {
		return nil, ErrInvalid
	}
	defer rows.Close()
	ds := []Device{}
	seen := map[string]bool{}
	for rows.Next() {
		var d Device
		var src string
		if rows.Scan(&d.ID, &d.Name, &d.Enabled, &d.Policy, &src, &d.Created, &d.Generation, &d.Signing, &d.Exchange) != nil ||
			len(ds) >= 1024 || !encoded(d.ID, 16) || !encoded(d.Signing, 32) || !encoded(d.Exchange, 32) ||
			d.Signing == d.Exchange || seen[d.Signing] || seen[d.Exchange] || d.Generation != "1" ||
			len(src) > 2048 || json.Unmarshal([]byte(src), &d.Sources) != nil || normalize(d.Sources) != nil {
			return nil, ErrInvalid
		}
		canonical, _ := json.Marshal(d.Sources)
		r := Request{Action: "create", Name: d.Name, Disabled: !d.Enabled, Policy: d.Policy, Sources: d.Sources}
		if _, err := time.Parse(time.RFC3339Nano, d.Created); err != nil || !r.Valid() || string(canonical) != src {
			return nil, ErrInvalid
		}
		seen[d.Signing], seen[d.Exchange] = true, true
		ds = append(ds, d)
	}
	if rows.Err() != nil {
		return nil, ErrInvalid
	}
	return ds, nil
}

func validate(f config.File, ds []Device) error {
	var snapshot config.Snapshot
	for _, d := range ds {
		snapshot.Devices = append(snapshot.Devices, config.Device{ID: d.ID, Alias: d.Name, Enabled: d.Enabled, Policy: d.Policy, Sources: d.Sources})
	}
	if _, err := f.ValidateSnapshot(&snapshot); err != nil {
		return ErrConfig
	}
	return nil
}

func (s *Store) ValidateConfig(f config.File) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		return ErrUncertain
	}
	ds, err := registrations(s.conn)
	if err != nil {
		return err
	}
	return validate(f, ds)
}

// Prepare runs only during startup after binding the administrative socket,
// before accepting requests. Schema 1 cannot contain any device references.
func (s *Store) Prepare(f config.File) error {
	if !joseReady() {
		return ErrUnsafe
	}
	if s.info.Schema == 1 {
		pin := s.info.InstanceID
		err := s.Migrate(Migration{From: 1, To: 2, Apply: func(tx *sql.Tx) error {
			if _, err := tx.Exec(devicesSQL); err != nil {
				return err
			}
			_, err := tx.Exec("PRAGMA user_version=2")
			return err
		}, Ready: func(conn *sql.Conn, source Info) error {
			got, err := verify(conn, pin)
			source.Schema = 2
			if err != nil || got != source {
				return ErrInvalid
			}
			ds, err := registrations(conn)
			if err != nil || len(ds) != 0 {
				return ErrInvalid
			}
			if !s.inventory(ds) {
				return ErrKeys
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
	return s.ValidateConfig(f)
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
		if !s.healthy(d) {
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
	if r.Pin != "" && r.Pin != s.info.InstanceID {
		return nil, false, ErrPin
	}
	if err := s.checkPath(); err != nil {
		return nil, false, err
	}
	ds, err := registrations(s.conn)
	if err != nil {
		return nil, false, err
	}
	if err = validate(f, ds); err != nil {
		return nil, false, err
	}
	var found *Device
	for i := range ds {
		d := &ds[i]
		d.URL = f.Recovery.PublicURL + "/d/" + d.ID
		if r.Action == "list" || d.Name == r.Name {
			d.Healthy = s.healthy(*d)
		}
		if d.Name == r.Name {
			found = d
		}
		if d.Name == r.NewName {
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
	if r.Action == "inspect" {
		return []Device{d}, false, nil
	}
	if !d.Healthy {
		return nil, false, ErrKeys
	}
	switch r.Action {
	case "binding":
		if !d.Enabled {
			return nil, false, ErrDisabled
		}
	case "create":
		if !r.IfAbsent || d.Policy != r.Policy || d.Enabled == r.Disabled || !slices.Equal(d.Sources, r.Sources) {
			return nil, false, ErrConflict
		}
	case "rename":
		if ctx.Err() != nil {
			return nil, false, ErrUncertain
		}
		d.Name = r.NewName
		err = s.update(s.info.Revision, Event{"rename", "device", d.ID, "admin"}, func(tx *sql.Tx) error {
			_, err := tx.Exec("UPDATE devices SET name=? WHERE id=?", d.Name, d.ID)
			return err
		})
		if err != nil {
			return nil, false, err
		}
		return []Device{d}, true, nil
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
		ID: b64.EncodeToString(id[:]), Name: r.Name, Enabled: !r.Disabled,
		Policy: r.Policy, Sources: r.Sources, Generation: "1",
		Created: time.Now().UTC().Format(time.RFC3339Nano),
	}
	d.URL = f.Recovery.PublicURL + "/d/" + d.ID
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
	err := s.update(s.info.Revision, Event{"create", "device", d.ID, "admin"}, func(tx *sql.Tx) error {
		_, err := tx.Exec("INSERT INTO devices VALUES(?,?,?,?,?,?,?,?,?)", d.ID, d.Name, d.Enabled, d.Policy, string(src), d.Created, d.Generation, d.Signing, d.Exchange)
		return err
	})
	if err != nil {
		return nil, false, err
	}
	d.Healthy = true
	return []Device{d}, true, nil
}

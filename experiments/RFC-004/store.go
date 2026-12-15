// Disposable comparison, not a production schema or administration API.
package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	_ "github.com/mattn/go-sqlite3"
)

type device struct {
	ID                       int
	Alias, Policy, Inventory string
	Until                    int64
	Suspended                bool
}

type snapshot struct {
	Revision   int
	LastAction string
	Devices    []device
}

// One writer under the controller's lock. Each change includes a device and
// the corresponding revision/action marker. Never open a missing store as new.
type store struct {
	path string
	db   *sql.DB
}

func open(dir, kind string, count int) (*store, error) {
	s := &store{path: filepath.Join(dir, kind)}
	if count > 0 {
		if _, err := os.Lstat(s.path); !os.IsNotExist(err) {
			return nil, errors.New("refuse reinitialization")
		}
	}
	if kind == "sqlite" {
		mode := "rw"
		if count > 0 {
			mode = "rwc"
		}
		db, err := sql.Open("sqlite3", "file:"+s.path+"?mode="+mode+"&_journal_mode=DELETE&_synchronous=EXTRA&_txlock=immediate")
		if err != nil {
			return nil, err
		}
		db.SetMaxOpenConns(1)
		s.db = db
	}
	if count > 0 {
		v := snapshot{Revision: 1, LastAction: "create"}
		for i := range count {
			v.Devices = append(v.Devices, device{ID: i, Alias: fmt.Sprintf("device-%d", i), Policy: "protected", Inventory: "generation-1"})
		}
		if err := s.save(v, -1, func() {}); err != nil {
			s.close()
			return nil, err
		}
	}
	if _, err := s.load(); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

func (s *store) close() {
	if s.db != nil {
		s.db.Close()
	}
}

func (s *store) load() (snapshot, error) {
	var v snapshot
	if s.db == nil {
		b, err := os.ReadFile(s.path)
		if err != nil {
			return v, err
		}
		if err = json.Unmarshal(b, &v); err != nil {
			return v, err
		}
	} else {
		if err := s.db.QueryRow("SELECT rev,action FROM marker WHERE id=1").Scan(&v.Revision, &v.LastAction); err != nil {
			return v, err
		}
		rows, err := s.db.Query("SELECT id,alias,policy,inventory,until,suspended FROM device ORDER BY id")
		if err != nil {
			return v, err
		}
		defer rows.Close()
		for rows.Next() {
			var d device
			if err := rows.Scan(&d.ID, &d.Alias, &d.Policy, &d.Inventory, &d.Until, &d.Suspended); err != nil {
				return v, err
			}
			v.Devices = append(v.Devices, d)
		}
		if err := rows.Err(); err != nil {
			return v, err
		}
	}
	if v.Revision < 1 || len(v.Devices) == 0 {
		return v, errors.New("empty state")
	}
	for i, d := range v.Devices {
		if d.ID != i || d.Inventory == "" || d.Policy == "" {
			return v, errors.New("invalid device")
		}
	}
	return v, nil
}

// stop simulates interruption before the publish point. Discard the candidate
// on any error and fence the writer until the outcome has been reconciled.
func (s *store) save(v snapshot, index int, stop func()) error {
	if s.db == nil {
		dir := filepath.Dir(s.path)
		f, err := os.CreateTemp(dir, ".stage-")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		err = json.NewEncoder(f).Encode(v)
		if err == nil {
			err = f.Sync()
		}
		closeErr := f.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		stop()
		if err = os.Rename(f.Name(), s.path); err != nil {
			return err
		}
		parent, err := os.Open(dir)
		if err != nil {
			return err
		}
		defer parent.Close()
		return parent.Sync()
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if index < 0 {
		_, err = tx.Exec(`CREATE TABLE marker(id INTEGER PRIMARY KEY, rev INTEGER, action TEXT);
			CREATE TABLE device(id INTEGER PRIMARY KEY, alias TEXT UNIQUE, policy TEXT, inventory TEXT, until INTEGER, suspended BOOLEAN)`)
		if err != nil {
			return err
		}
	}
	if _, err = tx.Exec("INSERT OR REPLACE INTO marker VALUES(1,?,?)", v.Revision, v.LastAction); err != nil {
		return err
	}
	devices := v.Devices
	if index >= 0 {
		devices = devices[index : index+1]
	}
	for _, d := range devices {
		_, err = tx.Exec(`INSERT INTO device VALUES(?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
			alias=excluded.alias,policy=excluded.policy,inventory=excluded.inventory,until=excluded.until,suspended=excluded.suspended`, d.ID, d.Alias, d.Policy, d.Inventory, d.Until, d.Suspended)
		if err != nil {
			return err
		}
	}
	stop()
	return tx.Commit()
}

// Package storage owns offline initialization and exclusive access to state.
package storage

import (
	"context"
	"crypto/rand"
	"database/sql"
	"fmt"
	"regexp"
	"time"
)

const (
	applicationID = 0x54474c31 // TGL1
	Schema        = 11
	instanceSQL   = `CREATE TABLE instance (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 id TEXT NOT NULL,
 created_at TEXT NOT NULL,
 revision INTEGER NOT NULL CHECK(revision>=0)
) STRICT`
	eventColumns = `CREATE TABLE administrative_events (
 revision INTEGER PRIMARY KEY CHECK(revision>=0),
 occurred_at TEXT NOT NULL,
 operation TEXT NOT NULL,
 resource_type TEXT NOT NULL,
 resource_id TEXT NOT NULL,
 reason TEXT NOT NULL
`
	legacyEventsSQL = eventColumns + ") STRICT"
	// Match SQLite's stored SQL after ADD COLUMN, including whitespace.
	eventsSQL = eventColumns + ", comment TEXT) STRICT"
)

type Info struct {
	InstanceID string `json:"instance_id"`
	CreatedAt  string `json:"initialized_at"`
	Schema     int    `json:"database_schema"`
	Revision   int64  `json:"revision"`
}

var uuid = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// Valid checks the metadata shared across schema versions. A client does
// not need support for the daemon's database layout to display its status.
func (i Info) Valid() bool {
	_, err := time.Parse(time.RFC3339Nano, i.CreatedAt)
	return err == nil && uuid.MatchString(i.InstanceID) && i.Schema > 0 && i.Revision >= 0
}

func newUUID() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func create(conn *sql.Conn) (string, error) {
	id := newUUID()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	ctx := context.Background()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	for _, stmt := range []string{
		fmt.Sprintf("PRAGMA application_id=%d", applicationID),
		instanceSQL, eventsSQL, devicesSQL, purgesSQL,
		reviewsSQL, interactionsSQL, summariesSQL,
	} {
		if _, err := tx.Exec(stmt); err != nil {
			return "", err
		}
	}
	if err := upgradeState(tx, 8); err != nil {
		return "", err
	}
	if _, err := tx.Exec("INSERT INTO instance VALUES(1,?,?,0)", id, now); err != nil {
		return "", err
	}
	if _, err := tx.Exec("INSERT INTO administrative_events VALUES(0,?,'initialize','instance',?,'initial',NULL)", now, id); err != nil {
		return "", err
	}
	return id, tx.Commit()
}

// Fresh installations and provisional upgrades share the schema 8 base.
// Never reinitialize an existing history stream during later upgrades.
func upgradeState(tx *sql.Tx, from int) error {
	if from < 8 {
		if err := upgradeReviews(tx, from); err != nil {
			return err
		}
	}
	if from < 9 {
		if err := createHistory(tx); err != nil {
			return err
		}
	}
	if from < 10 {
		if err := createBackends(tx); err != nil {
			return err
		}
	}
	return createResponders(tx)
}

func verify(conn *sql.Conn, pin string) (Info, error) {
	ctx := context.Background()
	row := func(query string, args ...any) *sql.Row { return conn.QueryRowContext(ctx, query, args...) }
	var app int
	var info Info
	if row("PRAGMA application_id").Scan(&app) != nil || app != applicationID {
		return Info{}, ErrInvalid
	}
	if row("PRAGMA user_version").Scan(&info.Schema) != nil || info.Schema < 1 || info.Schema > Schema {
		return Info{}, ErrSchema
	}
	var healthy string
	var count int
	objects := 2
	if info.Schema >= 11 {
		objects += len(responderDDL)
	}
	if info.Schema >= 10 {
		objects += len(backendDDL)
		if !validBackends(conn, info.Schema) {
			return Info{}, ErrInvalid
		}
	}
	if info.Schema >= 9 {
		objects += len(historyDDL)
		if !validHistory(conn) {
			return Info{}, ErrInvalid
		}
	}
	if info.Schema >= 5 {
		objects += 2
		definition := interactionsV5
		if info.Schema == 6 {
			definition = interactionsV6
			if row(`SELECT device_id FROM interactions GROUP BY device_id
				HAVING count(DISTINCT interaction_id)<>count(*) OR count(DISTINCT source)<>count(*)
				OR (max(scope='*') AND count(*)>1) OR sum(phase='denied')>? LIMIT 1`, maxDenials).Scan() != sql.ErrNoRows {
				return Info{}, ErrInvalid
			}
		}
		summaries := summariesV7
		if info.Schema >= 7 {
			objects++
			definition = interactionsV7
			if info.Schema >= 8 {
				definition, summaries = interactionsSQL, summariesSQL
			}
			if row("SELECT count(*) FROM sqlite_schema WHERE type='table' AND sql=?", reviewsSQL).Scan(&count) != nil || count != 1 || !validReviews(conn) {
				return Info{}, ErrInvalid
			}
		} else if !validLegacyTargets(conn) {
			return Info{}, ErrInvalid
		}
		if row("SELECT count(*) FROM sqlite_schema WHERE type='table' AND sql IN (?,?)", definition, summaries).Scan(&count) != nil || count != 2 || !validSummaries(conn) {
			return Info{}, ErrInvalid
		}
	}
	if info.Schema >= 4 {
		objects++
		if row("SELECT count(*) FROM sqlite_schema WHERE type='table' AND sql=?", purgesSQL).Scan(&count) != nil || count != 1 || !validPurgeHistory(conn) {
			return Info{}, ErrInvalid
		}
	}
	if info.Schema >= 2 {
		definition := devicesSQL
		if info.Schema == 2 {
			definition = devicesV2
		} else if info.Schema < 8 {
			definition = devicesV7
		}
		objects += 2 // WITHOUT ROWID table and unique name index
		if row("SELECT count(*) FROM sqlite_schema WHERE type='table' AND sql=?", definition).Scan(&count) != nil || count != 1 ||
			row("SELECT count(*) FROM sqlite_schema WHERE type='index' AND tbl_name='devices' AND sql IS NULL").Scan(&count) != nil || count != 1 {
			return Info{}, ErrInvalid
		}
		var auditOK bool
		if info.Schema < 4 && (row(`SELECT count(*)=(SELECT count(*) FROM devices)
			AND count(DISTINCT resource_id)=count(*)
			AND count(devices.id)=count(*)
			FROM administrative_events LEFT JOIN devices ON devices.id=resource_id
			WHERE resource_type='device' AND operation='create'`).Scan(&auditOK) != nil || !auditOK) {
			return Info{}, ErrInvalid
		}
	}
	events := eventsSQL
	if info.Schema < 3 {
		events = legacyEventsSQL
	}
	if row("PRAGMA integrity_check").Scan(&healthy) != nil || healthy != "ok" ||
		row("PRAGMA foreign_key_check").Scan() != sql.ErrNoRows ||
		row("SELECT count(*) FROM sqlite_schema").Scan(&count) != nil || count != objects ||
		row("SELECT count(*) FROM sqlite_schema WHERE type='table' AND sql IN (?,?)", instanceSQL, events).Scan(&count) != nil || count != 2 {
		return Info{}, ErrInvalid
	}
	if row("SELECT id, created_at, revision FROM instance WHERE singleton=1").Scan(&info.InstanceID, &info.CreatedAt, &info.Revision) != nil || !info.Valid() {
		return Info{}, ErrInvalid
	}
	if pin != "" && pin != info.InstanceID {
		return Info{}, ErrPin
	}
	var consistent bool
	if row(`SELECT count(*)-1=? AND max(revision)=? AND
		EXISTS(SELECT 1 FROM administrative_events WHERE revision=0 AND operation='initialize'
		AND resource_type='instance' AND resource_id=? AND occurred_at=? AND reason='initial')
		FROM administrative_events`, info.Revision, info.Revision, info.InstanceID, info.CreatedAt).Scan(&consistent) != nil || !consistent {
		return Info{}, ErrInvalid
	}
	return info, nil
}

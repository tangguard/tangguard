package storage

import (
	"context"
	"database/sql"
	"net/netip"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/tangguard/tangguard/internal/authorization"
)

// Fixed-width UTC text preserves nanoseconds and chronological comparisons
// without restricting deadlines to the UnixNano range.
const instant = "2006-01-02T15:04:05.000000000Z"

// binding covers the installation, generation and resolved authorization
// inputs. Compare against freshly resolved policy before resuming authority.
const interactionsV5 = `CREATE TABLE interactions (
 device_id TEXT PRIMARY KEY REFERENCES devices(id),` + interactionFields + `
) STRICT, WITHOUT ROWID`

// Empty scope is the single pending/grant slot. Only migration may create
// a device-wide (*) denial; all new denials use the canonical address.
const interactionsV6 = `CREATE TABLE interactions (
 device_id TEXT NOT NULL REFERENCES devices(id),
 scope TEXT NOT NULL DEFAULT '',` + interactionFields + `,
 PRIMARY KEY(device_id,scope),
 CHECK((phase='denied' AND scope IN ('*',source)) OR (phase<>'denied' AND scope=''))
) STRICT, WITHOUT ROWID`

const targetFields = `
 interaction_id TEXT NOT NULL CHECK(length(interaction_id)=22),
 version INTEGER NOT NULL CHECK(version>0),
 phase TEXT NOT NULL CHECK(phase IN ('pending','approved','denied')),
 backend TEXT NOT NULL CHECK(length(CAST(backend AS BLOB)) BETWEEN 1 AND 256),
 binding TEXT NOT NULL CHECK(length(CAST(binding AS BLOB)) BETWEEN 1 AND 256),
 source TEXT NOT NULL CHECK(length(source) BETWEEN 2 AND 39),
 exchange_key TEXT NOT NULL CHECK(length(exchange_key)=43),
 inactivity_ns INTEGER NOT NULL CHECK(inactivity_ns>0),
 absolute_ns INTEGER NOT NULL CHECK(absolute_ns=0 OR absolute_ns>=inactivity_ns),
 grant_ns INTEGER NOT NULL CHECK(grant_ns BETWEEN 1 AND 120000000000),
 permits INTEGER NOT NULL CHECK(permits BETWEEN 1 AND 10),
 spent INTEGER NOT NULL CHECK(spent>=0 AND spent<permits),
 bounded INTEGER NOT NULL CHECK(bounded=0 OR (bounded=1 AND permits=1)),
 created_at TEXT NOT NULL,
 last_at TEXT NOT NULL CHECK(last_at>=created_at),
 until_at TEXT,
 decision_at TEXT,
 actor TEXT CHECK(length(CAST(actor AS BLOB)) BETWEEN 1 AND 256),`

const interactionFields = targetFields + `
 attempts INTEGER NOT NULL CHECK(attempts BETWEEN 0 AND 3),
 retry_at TEXT,
 acknowledged INTEGER NOT NULL CHECK(acknowledged IN (0,1)),
 CHECK((phase='denied')=(until_at IS NULL)),
 CHECK((attempts=0)=(retry_at IS NULL) AND acknowledged<=attempts),
 CHECK((phase='pending' AND decision_at IS NULL AND actor IS NULL AND spent=0 AND bounded=0)
    OR (phase<>'pending' AND decision_at IS NOT NULL AND actor IS NOT NULL AND attempts=0))`

// Summaries cannot reconstruct a grant. Purging a registration also removes
// its last summary, independently of the administrative audit.
const summariesSQL = `CREATE TABLE interaction_summaries (
 device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
 interaction_id TEXT NOT NULL CHECK(length(interaction_id)=22),
 version INTEGER NOT NULL CHECK(version>0),
 outcome TEXT NOT NULL CHECK(outcome IN ('consumed','expired','cancelled','cleared')),
 ended_at TEXT NOT NULL,
 backend TEXT NOT NULL CHECK(length(CAST(backend AS BLOB)) BETWEEN 1 AND 256),
 actor TEXT CHECK(length(CAST(actor AS BLOB)) BETWEEN 1 AND 256),
 decision_at TEXT,
 spent INTEGER NOT NULL CHECK(spent BETWEEN 0 AND 10),
 CHECK((actor IS NULL)=(decision_at IS NULL)),
 CHECK(decision_at IS NULL OR decision_at<=ended_at),
 CHECK(spent=0 OR decision_at IS NOT NULL),
 CHECK(outcome<>'consumed' OR spent>0),
 CHECK(outcome<>'cleared' OR decision_at IS NOT NULL)
) STRICT, WITHOUT ROWID`

func validLabel(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, c := range s {
		if unicode.IsControl(c) {
			return false
		}
	}
	return true
}

func parseInstant(s string, dst *time.Time) bool {
	if s == "" {
		return true // absent optional column
	}
	t, err := time.Parse(instant, s)
	if err != nil || t.IsZero() || t.Year() < 1 || t.Format(instant) != s {
		return false
	}
	*dst = t
	return true
}

const targetColumns = `device_id,interaction_id,version,phase,backend,binding,source,exchange_key,
 inactivity_ns,absolute_ns,grant_ns,permits,spent,bounded,created_at,last_at,until_at,
 decision_at,actor`

const interactionColumns = targetColumns + `,attempts,retry_at,acknowledged`

func scanInteraction(rows interface{ Scan(...any) error }, scope ...any) (authorization.Record, error) {
	var r authorization.Record
	var source, created, last string
	var until, decision, actor, retry sql.NullString
	p := &r.Policy
	t := &p.Timing
	fields := []any{&p.Device, &r.ID, &r.Version, &r.Phase, &p.Backend, &p.Binding, &source, &r.Target.Key,
		&t.Inactivity, &t.Absolute, &t.Grant, &t.MaxRecoveries, &r.Spent, &r.Bounded, &created, &last,
		&until, &decision, &actor, &r.Attempts, &retry, &r.Acknowledged}
	err := rows.Scan(append(fields, scope...)...)
	if err != nil {
		return authorization.Record{}, ErrInvalid
	}
	r.Actor = actor.String
	r.Target.Source, err = netip.ParseAddr(source)
	if err != nil || r.Target.Source.String() != source || !encoded(r.Target.Key, 32) ||
		!validLabel(p.Backend) || !validLabel(p.Binding) || !validLabel(r.Actor) ||
		!parseInstant(created, &r.Created) || !parseInstant(last, &r.Last) ||
		!parseInstant(until.String, &r.Until) || !parseInstant(decision.String, &r.DecisionAt) ||
		!parseInstant(retry.String, &r.RetryAt) || !r.Valid(p.Device) {
		return authorization.Record{}, ErrInvalid
	}
	return r, nil
}

func validLegacyTargets(conn *sql.Conn) bool {
	ctx := context.Background()
	rows, err := conn.QueryContext(ctx, "SELECT "+interactionColumns+" FROM interactions")
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		if _, err := scanInteraction(rows); err != nil {
			return false
		}
	}
	return rows.Err() == nil
}

func validSummaries(conn *sql.Conn) bool {
	ctx := context.Background()
	summaries, err := conn.QueryContext(ctx, `SELECT interaction_id,ended_at,backend,actor,decision_at
		FROM interaction_summaries`)
	if err != nil {
		return false
	}
	defer summaries.Close()
	for summaries.Next() {
		var id, ended, backend string
		var actor, decision sql.NullString
		var at time.Time
		if summaries.Scan(&id, &ended, &backend, &actor, &decision) != nil ||
			!encoded(id, 16) || !validLabel(backend) || !validLabel(actor.String) ||
			ended == "" || !parseInstant(ended, &at) ||
			(decision.Valid && (decision.String == "" || !parseInstant(decision.String, &at))) {
			return false
		}
	}
	return summaries.Err() == nil
}

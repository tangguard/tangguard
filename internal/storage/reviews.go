package storage

import (
	"context"
	"database/sql"
	"strings"

	auth "github.com/tangguard/tangguard/internal/authorization"
)

// A quiet registration may retain its last review version, never a notice.
const reviewsSQL = `CREATE TABLE device_reviews (
 device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
 review_version INTEGER NOT NULL CHECK(review_version>0),
 notice TEXT CHECK(length(notice)=22),
 attempts INTEGER NOT NULL CHECK(attempts BETWEEN 0 AND 3),
 retry_at TEXT,
 acknowledged INTEGER NOT NULL CHECK(acknowledged IN (0,1)),
 CHECK((attempts=0)=(retry_at IS NULL) AND acknowledged<=attempts),
 CHECK(notice IS NOT NULL OR attempts=0)
) STRICT, WITHOUT ROWID`

const interactionsV7 = `CREATE TABLE interactions (
 device_id TEXT NOT NULL REFERENCES device_reviews(device_id),
 scope TEXT NOT NULL DEFAULT '',` + targetFields + `
 PRIMARY KEY(device_id,interaction_id),
 CHECK((phase='denied' AND scope IN ('*',source)) OR (phase<>'denied' AND scope='')),
 CHECK((phase='denied')=(until_at IS NULL)),
 CHECK((phase='pending' AND decision_at IS NULL AND actor IS NULL AND spent=0 AND bounded=0)
    OR (phase<>'pending' AND decision_at IS NOT NULL AND actor IS NOT NULL))
) STRICT, WITHOUT ROWID`

// Preserve the exact DDL of older installations for schema verification.
var (
	interactionsSQL = strings.Replace(interactionsV7, "permits BETWEEN 1 AND 10", "permits BETWEEN 1 AND 255", 1)
	summariesSQL    = strings.Replace(summariesV7, "spent BETWEEN 0 AND 10", "spent BETWEEN 0 AND 255", 1)
)

func upgradeReviews(tx *sql.Tx, from int) error {
	stmts := []string{"ALTER TABLE devices ADD COLUMN " + volumeColumn}
	if from < 7 {
		stmts = append(stmts, reviewsSQL)
	}
	if from < 5 {
		stmts = append(stmts, interactionsSQL, summariesSQL)
	} else if from < 7 {
		scope := "scope"
		if from == 5 {
			scope = `CASE WHEN phase='denied' THEN '*' ELSE '' END`
		}
		// At most one pending record per old device. Keep its original
		// notification identity, even when a sibling denial has a higher version.
		stmts = append(stmts, "ALTER TABLE interactions RENAME TO old_interactions", interactionsSQL,
			`INSERT INTO device_reviews
			SELECT device_id,max(version),max(CASE WHEN phase='pending' THEN interaction_id END),
				max(attempts),max(retry_at),max(acknowledged)
			FROM old_interactions GROUP BY device_id`,
			`INSERT INTO interactions (scope,`+targetColumns+`) SELECT `+scope+`,`+targetColumns+` FROM old_interactions`,
			"DROP TABLE old_interactions")
	} else {
		stmts = append(stmts, "ALTER TABLE interactions RENAME TO old_interactions", interactionsSQL,
			"INSERT INTO interactions SELECT * FROM old_interactions", "DROP TABLE old_interactions")
	}
	if from >= 5 {
		stmts = append(stmts, "ALTER TABLE interaction_summaries RENAME TO old_summaries", summariesSQL,
			"INSERT INTO interaction_summaries SELECT * FROM old_summaries", "DROP TABLE old_summaries")
	}
	for _, stmt := range append(stmts, "PRAGMA user_version=8") {
		if _, err := tx.Exec(stmt); err != nil {
			return err
		}
	}
	return nil
}

// Validate one bounded registration at a time, including conflicts between
// otherwise well-formed targets. Foreign-key checks catch missing parents.
func validReviews(conn *sql.Conn) bool {
	return readReviews(conn, nil)
}

// visit runs while the cursor is open. It must not issue SQL or retain
// the scratch records slice. Idle headers are read lazily on new demand.
func readReviews(conn *sql.Conn, visit func(string, auth.Review, []auth.Record, bool) bool) bool {
	ctx := context.Background()
	var bad bool
	if err := conn.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM device_reviews r JOIN devices d ON d.id=r.device_id
		WHERE (notice IS NOT NULL AND NOT EXISTS(SELECT 1 FROM interactions i WHERE i.device_id=r.device_id AND phase='pending'))
		OR (d.enabled=0 AND EXISTS(SELECT 1 FROM interactions i WHERE i.device_id=r.device_id)))`).Scan(&bad); err != nil || bad {
		return false
	}
	rows, err := conn.QueryContext(ctx, `SELECT `+targetColumns+`,0,NULL,0,scope,review_version,notice,attempts,retry_at,acknowledged
		FROM interactions JOIN device_reviews USING(device_id) ORDER BY device_id,interaction_id`)
	if err != nil {
		return false
	}
	defer rows.Close()
	var id string
	var review auth.Review
	var legacy bool
	var records []auth.Record
	valid := func() bool {
		if id == "" {
			return true
		}
		if legacy && len(records) != 1 || !review.Valid(id, records) {
			return false
		}
		return visit == nil || visit(id, review, records, legacy)
	}
	for rows.Next() {
		var scope string
		var notice, retry sql.NullString
		var header auth.Review
		r, err := scanInteraction(rows, &scope, &header.Version, &notice, &header.Attempts, &retry, &header.Acknowledged)
		if err != nil {
			return false
		}
		if id != r.Policy.Device {
			if !valid() {
				return false
			}
			id, review, legacy, records = r.Policy.Device, header, false, records[:0]
			review.Notice = notice.String
			if retry.Valid && (retry.String == "" || !parseInstant(retry.String, &review.RetryAt)) {
				return false
			}
		}
		if len(records) >= auth.MaxCandidates+auth.MaxDenials {
			return false
		}
		legacy = legacy || scope == "*"
		records = append(records, r)
	}
	return rows.Err() == nil && valid()
}

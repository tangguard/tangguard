package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
)

// Open pins one physical connection. Losing it requires reopening and
// revalidating the store, never silently replacing its connection settings.
// The caller must exclusively create new files with private permissions.
func Open(path string) (*sql.Conn, error) {
	return open(path, "rw")
}

// Inspect cannot create, migrate or recover a database.
func Inspect(path string) (*sql.Conn, error) {
	return open(path, "ro")
}

func open(path, mode string) (*sql.Conn, error) {
	u := url.URL{Scheme: "file", Path: path}
	u.RawQuery = "mode=" + mode + "&cache=private&_busy_timeout=5000&_foreign_keys=on&_synchronous=EXTRA&_txlock=immediate"
	db, err := sql.Open("sqlite3", u.String())
	if err != nil {
		return nil, err
	}
	// Closing the pool prevents further checkouts. The checked-out connection
	// remains usable and releases its physical handle on Conn.Close.
	defer db.Close()
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := conn.ExecContext(ctx, "PRAGMA trusted_schema=OFF"); err != nil {
		conn.Close()
		return nil, err
	}
	for query, want := range map[string]string{
		"PRAGMA foreign_keys":   "1",
		"PRAGMA synchronous":    "3",
		"PRAGMA journal_mode":   "delete",
		"PRAGMA trusted_schema": "0",
		"PRAGMA busy_timeout":   "5000",
	} {
		var got string
		if err := conn.QueryRowContext(ctx, query).Scan(&got); err != nil || got != want {
			conn.Close()
			return nil, errors.New("unsafe SQLite connection settings")
		}
	}
	return conn, nil
}

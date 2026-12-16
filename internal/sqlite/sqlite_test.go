package sqlite

import (
	"database/sql"
	"path/filepath"
	"testing"
)

func TestSystemSQLite(t *testing.T) {
	// Exercise the storage profile on a disposable file, not an in-memory
	// database (which cannot use a DELETE journal).
	db, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "test.db")+"?_foreign_keys=on&_journal_mode=DELETE&_synchronous=EXTRA&_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("PRAGMA trusted_schema=OFF"); err != nil {
		t.Fatal(err)
	}
	for query, want := range map[string]string{
		"SELECT sqlite_version()": Version(),
		"PRAGMA foreign_keys":     "1",
		"PRAGMA journal_mode":     "delete",
		"PRAGMA synchronous":      "3",
		"PRAGMA trusted_schema":   "0",
	} {
		var got string
		if err := db.QueryRow(query).Scan(&got); err != nil || got != want {
			t.Errorf("%s: got %q, want %q (error: %v)", query, got, want, err)
		}
	}
	// A missing file error would mean SQLite actually attempted a load.
	_, err = db.Exec("SELECT load_extension('/nonexistent/tangguard-test')")
	if err == nil || (err.Error() != "not authorized" && err.Error() != "no such function: load_extension") {
		t.Fatalf("extension loading was not denied: %v", err)
	}
}

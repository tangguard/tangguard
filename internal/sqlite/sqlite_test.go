package sqlite

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestSystemSQLite(t *testing.T) {
	// Exercise the storage profile on a disposable file, not an in-memory
	// database (which cannot use a DELETE journal).
	path := filepath.Join(t.TempDir(), "test ?#.db")
	if _, err := Open(path); err == nil {
		t.Fatal("opened missing file")
	}
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	for query, want := range map[string]string{
		"SELECT sqlite_version()": Version(),
		"PRAGMA foreign_keys":     "1",
		"PRAGMA journal_mode":     "delete",
		"PRAGMA synchronous":      "3",
		"PRAGMA trusted_schema":   "0",
	} {
		var got string
		if err := db.QueryRowContext(ctx, query).Scan(&got); err != nil || got != want {
			t.Errorf("%s: got %q, want %q (error: %v)", query, got, want, err)
		}
	}
	// A missing file error would mean SQLite actually attempted a load.
	_, err = db.ExecContext(ctx, "SELECT load_extension('/nonexistent/tangguard-test')")
	if err == nil || (err.Error() != "not authorized" && err.Error() != "no such function: load_extension") {
		t.Fatalf("extension loading was not denied: %v", err)
	}
}

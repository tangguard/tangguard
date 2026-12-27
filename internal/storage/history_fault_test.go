package storage

import (
	"fmt"
	"testing"

	"github.com/mattn/go-sqlite3"
)

// Bound this disposable database, not the host filesystem. SQLITE_FULL
// automatically rolls back the transaction; the subsequent explicit
// rollback cannot confirm it. Reconcile from disk before using the writer.
func TestHistoryDatabaseFull(t *testing.T) {
	s, f, d, _ := localFixture(t)
	ctx := t.Context()
	info := s.Info()
	var pages, limit int
	if err := s.conn.QueryRowContext(ctx, "PRAGMA page_count").Scan(&pages); err != nil {
		t.Fatal(err)
	}
	if err := s.conn.QueryRowContext(ctx, fmt.Sprintf("PRAGMA max_page_count=%d", pages)).Scan(&limit); err != nil || limit != pages {
		t.Fatal(limit, pages, err)
	}
	var committed int64
	for range 1000 {
		err := s.RecordHistory(historyFact(d))
		if err == ErrUncertain {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		committed++
	}
	if committed == 0 || s.conn != nil {
		t.Fatal("expected writer retirement at page limit", committed)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := Open(s.dir, info.InstanceID)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if err := next.Prepare(f); err != nil {
		t.Fatal(err)
	}
	p, err := next.History(d.ID, nil, 1000)
	if err != nil || int64(len(p.Events)) != committed || p.CurrentEventID != committed || next.Info() != info {
		t.Fatal("partial append after full database", committed, p.CurrentEventID, err)
	}
	if err := next.RecordHistory(historyFact(d)); err != nil {
		t.Fatal(err)
	}
	if _, err := next.Snapshot(true); err != nil {
		t.Fatal(err)
	}
}

// Fail only the informational transaction after final debit. Even with
// a reservation held, retire without deadlocking, refunding or forwarding.
func TestHistoryUncertainDebit(t *testing.T) {
	for _, fault := range []string{"commit", "rollback"} {
		t.Run(fault, func(t *testing.T) {
			l := protectedGrant(t, 1)
			if err := l.s.prepareHistory(l.f.History); err != nil {
				t.Fatal(err)
			}
			if fault == "rollback" {
				if _, err := l.s.conn.ExecContext(t.Context(), `CREATE TEMP TRIGGER fail_history BEFORE UPDATE ON history_metadata
					BEGIN SELECT RAISE(ABORT,'fixture'); END`); err != nil {
					t.Fatal(err)
				}
			}
			injected := false
			if err := l.s.conn.Raw(func(driver any) error {
				conn := driver.(*sqlite3.SQLiteConn)
				if fault == "commit" {
					commits := 0
					conn.RegisterCommitHook(func() int {
						commits++
						if commits == 2 {
							injected = true
							return 1
						}
						return 0
					})
				} else {
					conn.RegisterAuthorizer(func(op int, action, _, _ string) int {
						if op == sqlite3.SQLITE_TRANSACTION && action == "ROLLBACK" {
							injected = true
							return sqlite3.SQLITE_DENY
						}
						return sqlite3.SQLITE_OK
					})
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			l.refuse(t.Context(), ErrUncertain)
			if !injected || l.s.conn != nil || len(l.s.workers.active) != 0 {
				t.Fatal("uncertain writer or reservation survived")
			}
			l.restart()
			l.env.Session = "replacement"
			l.refuse(t.Context(), ErrDenied)
			last, ok, err := l.a.Latest(l.d.ID, "home")
			if err != nil || !ok || last.Outcome != "consumed" || last.Spent != 1 {
				t.Fatal(last, err)
			}
			expectHistory(t, l.s)
		})
	}
}

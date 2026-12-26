package storage

import (
	"database/sql"
	"encoding/base64"
	"net/netip"
	"testing"
	"time"

	auth "github.com/tangguard/tangguard/internal/authorization"
)

func (l *authorizationLab) reopenStore() {
	l.t.Helper()
	dir, pin := l.s.dir, l.s.Info().InstanceID
	if err := l.s.Close(); err != nil {
		l.t.Fatal(err)
	}
	var err error
	l.s, err = Open(dir, pin)
	if err != nil {
		l.t.Fatal(err)
	}
}

// Recreate the old on-disk layout, including per-target delivery fields.
func (l *authorizationLab) schemaSix() {
	l.t.Helper()
	for _, stmt := range []string{
		dropHistory,
		"ALTER TABLE interactions RENAME TO fixture", interactionsV6,
		`INSERT INTO interactions (` + interactionColumns + `,scope)
		 SELECT ` + targetColumns + `,CASE WHEN phase='pending' THEN attempts ELSE 0 END,
		 CASE WHEN phase='pending' THEN retry_at END,CASE WHEN phase='pending' THEN acknowledged ELSE 0 END,scope
		 FROM fixture JOIN device_reviews USING(device_id)`,
		"DROP TABLE fixture", "DROP TABLE device_reviews", "ALTER TABLE devices DROP COLUMN volumes",
		"ALTER TABLE interaction_summaries RENAME TO previous", summariesV7,
		"INSERT INTO interaction_summaries SELECT * FROM previous", "DROP TABLE previous", "PRAGMA user_version=6",
	} {
		if _, err := l.s.conn.ExecContext(l.t.Context(), stmt); err != nil {
			l.t.Fatal(err)
		}
	}
	l.reopenStore()
	if l.s.Info().Schema != 6 {
		l.t.Fatal("fixture changed before migration")
	}
}

func TestReviewMigration(t *testing.T) {
	for _, phase := range []auth.Phase{auth.Pending, auth.Granted, auth.Denied} {
		t.Run(string(phase), func(t *testing.T) {
			l := newAuthorizationLab(t)
			l.pending()
			l.do(auth.Approve)
			l.do(auth.Debit)
			summary, ok, err := l.a.Latest(l.d.ID, "home")
			if err != nil || !ok {
				t.Fatal(err)
			}
			l.env.Policy.Timing.MaxRecoveries = 3
			denial := l.decideAt("192.0.2.2", auth.Deny).Current
			var positive auth.Record
			if phase != auth.Denied {
				l.pending()
				if phase == auth.Granted {
					l.do(auth.Approve)
					l.do(auth.Debit)
				}
				positive = l.a.devices[l.d.ID].primary().Current
			}
			want := l.s.Info()
			progress := l.a.devices[l.d.ID].header
			l.schemaSix()
			if phase == auth.Denied {
				if err := l.s.Prepare(l.f); err != nil {
					t.Fatal(err)
				}
			} else {
				// Production cannot resume positive work yet. A failed
				// readiness check must leave the original authoritative.
				if err := l.s.Prepare(l.f); err != ErrWrite {
					t.Fatal("promoted unsupported work", err)
				}
				l.reopenStore()
				if l.s.Info().Schema != 6 {
					t.Fatal("replaced source before readiness")
				}
				err := l.s.Migrate(Migration{From: 6, To: Schema, Apply: func(tx *sql.Tx) error {
					if err := upgradeReviews(tx, 6); err != nil {
						return err
					}
					return createHistory(tx)
				},
					Ready: func(conn *sql.Conn, source Info) error {
						got, err := verify(conn, source.InstanceID)
						if err != nil || got != want {
							return ErrInvalid
						}
						return nil
					}})
				if err != nil {
					t.Fatal(err)
				}
			}
			l.restart()
			if got := l.s.Info(); got != want || !l.s.healthy(l.d) {
				t.Fatal("changed identity, audit or keys", got)
			}
			d := l.a.devices[l.d.ID]
			if got := resultFor(auth.DeviceResult{Targets: d.engine.AppendDenials(nil)}, denial.Target); got.Current != denial {
				t.Fatal("changed source prohibition")
			}
			if got, ok, err := l.a.Latest(l.d.ID, "home"); err != nil || !ok || got != summary {
				t.Fatal("changed terminal history", err)
			}
			if phase != auth.Denied {
				if d.primary().Current != positive {
					t.Fatal("changed deadline, target, delivery or permit count")
				}
			}
			if phase == auth.Pending {
				var notice string
				if err := l.s.conn.QueryRowContext(t.Context(), "SELECT notice FROM device_reviews WHERE device_id=?", l.d.ID).Scan(&notice); err != nil || notice != positive.ID || !d.header.Acknowledged || d.header.RetryAt != progress.RetryAt || d.header.Attempts != progress.Attempts {
					t.Fatal("lost acknowledged notice", err)
				}
			}
		})
	}
}

func TestReviewValidation(t *testing.T) {
	l := newAuthorizationLab(t)
	l.pending()
	ctx := t.Context()
	add := func(r auth.Record) {
		t.Helper()
		tx, err := l.s.conn.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if err := insertInteraction(tx, r, ""); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	r := l.disk()
	r.Attempts, r.Acknowledged = 0, false
	r.RetryAt = time.Time{}
	r.ID = "BBBBBBBBBBBBBBBBBBBBBA"
	r.Target.Key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	add(r)
	if _, err := l.s.Snapshot(true); err != nil {
		t.Fatal("different keys behind one address", err)
	}
	l.reopenStore()
	if a, err := l.s.StartAuthorization(l.a.clock, l.a.resolve); err != nil || len(a.devices[l.d.ID].targets) != 2 {
		t.Fatal("did not restore both candidates", err)
	}
	for _, change := range []string{
		"UPDATE device_reviews SET notice=NULL,attempts=0,retry_at=NULL,acknowledged=0",
		"UPDATE device_reviews SET retry_at='invalid'",
		"UPDATE interactions SET exchange_key='AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'",
		"UPDATE interactions SET phase='approved',actor='operator',decision_at=last_at",
		"UPDATE interactions SET phase='denied',scope=source,until_at=NULL,actor='operator',decision_at=last_at WHERE interaction_id='" + r.ID + "'",
		"DELETE FROM interactions",
	} {
		if _, err := l.s.conn.ExecContext(ctx, "SAVEPOINT fixture; "+change); err != nil {
			t.Fatal(err)
		}
		if _, err := l.s.Snapshot(true); err != ErrInvalid {
			t.Fatal("accepted", change, err)
		}
		if _, err := l.s.conn.ExecContext(ctx, "ROLLBACK TO fixture; RELEASE fixture"); err != nil {
			t.Fatal(err)
		}
	}
	for i := 3; i <= auth.MaxCandidates+1; i++ {
		var id [16]byte
		id[0] = byte(i)
		r.ID = base64.RawURLEncoding.EncodeToString(id[:])
		r.Target.Source = netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})
		add(r)
		_, err := l.s.Snapshot(true)
		if i <= auth.MaxCandidates && err != nil || i > auth.MaxCandidates && err != ErrInvalid {
			t.Fatal("candidate bound", i, err)
		}
	}
}

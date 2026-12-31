package storage

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/mattn/go-sqlite3"
	auth "github.com/tangguard/tangguard/internal/authorization"
	"github.com/tangguard/tangguard/internal/config"
)

func reopenFixture(t *testing.T, dir, pin string, permits int) *protectedLab {
	t.Helper()
	s, err := Open(dir, pin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	f, err := config.ReadFile(filepath.Join(filepath.Dir(dir), "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	ds, err := registrations(s.conn, Schema)
	if err != nil || len(ds) != 1 {
		t.Fatal("expected one fixture registration", err)
	}
	l := protectedFixture(authorizationFixture(t, s, f, ds[0]), permits)
	l.env.Session = ""
	return l
}

func crashNow() {
	_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
	panic("SIGKILL failed")
}

// Kill the real writer either inside SQLite before commit or after the
// operation returns. Never close the store or run its shutdown flush.
func crashWriter(t *testing.T, op string) {
	l := reopenFixture(t, os.Getenv("TG_CRASH_DATA"), os.Getenv("TG_CRASH_PIN"), 2)
	if err := l.s.prepareHistory(l.f.History); err != nil {
		t.Fatal(err)
	}
	l.start()
	l.env.Session = "original"
	l.do(auth.Observe)
	if op != "dispatch" {
		l.do(auth.Dispatch)
		l.do(auth.Present)
		if op != "ack" {
			l.do(auth.Acknowledge)
		}
	}
	switch op {
	case "debit", "final", "history", "response", "disable", "reverse":
		l.do(auth.Approve)
		if op == "reverse" {
			l.do(auth.Present)
		}
		if op == "final" || op == "history" || op == "response" {
			held, err := l.admit(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			l.s.workers.release(held)
		}
	case "checkpoint", "dirty":
		l.advance(30 * time.Second)
		l.do(auth.Observe)
	}
	if os.Getenv("TG_CRASH_BEFORE") == "yes" || op == "history" {
		if err := l.s.conn.Raw(func(driver any) error {
			commits := 0
			driver.(*sqlite3.SQLiteConn).RegisterCommitHook(func() int {
				commits++
				if op == "history" && commits == 1 {
					return 0 // allow final debit, interrupt the separate history commit
				}
				crashNow()
				return 1
			})
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	switch op {
	case "dispatch":
		l.do(auth.Dispatch)
	case "ack":
		l.do(auth.Acknowledge)
	case "approve":
		l.do(auth.Approve)
	case "deny", "reverse":
		l.do(auth.Deny)
	case "disable":
		l.edit(Request{Action: "disable"}, true)
	case "checkpoint":
		if err := l.a.Flush(); err != nil {
			t.Fatal(err)
		}
	case "dirty":
		// Interrupt between matching activity and its next checkpoint.
	case "debit", "final", "history", "response":
		if op == "response" {
			dir := filepath.Join(l.s.dir, "devices", l.d.ID, "generations", l.d.Generation)
			body, err := runJOSE(t.Context(), dir, "jwk", "pub", "-i", "ECMR.jwk")
			if err != nil {
				t.Fatal(err)
			}
			l.post = l.prepare(l.d.Exchange, body)
		}
		held, err := l.admit(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if op == "response" {
			resp, err := l.post.Run(held.ctx, held.fd)
			if err != nil || resp.Status != 200 {
				t.Fatal("confined worker", resp.Status, err)
			}
		}
	default:
		t.Fatal(op)
	}
	if os.Getenv("TG_CRASH_BEFORE") == "yes" || op == "history" {
		t.Fatal("missed commit hook")
	}
	crashNow()
}

func TestAuthorizationCrash(t *testing.T) {
	if op := os.Getenv("TG_CRASH_OP"); op != "" {
		crashWriter(t, op)
		return
	}
	ops := []string{"dispatch", "ack", "approve", "deny", "reverse", "debit", "final", "history", "disable", "checkpoint", "dirty"}
	if os.Getenv("TG_WORKER_FIXTURE") == "1" {
		ops = append(ops, "response")
	}
	for _, op := range ops {
		for _, point := range []string{"before", "after"} {
			if (op == "dirty" || op == "response" || op == "history") && point == "before" {
				continue
			}
			t.Run(op+"/"+point, func(t *testing.T) {
				base := newAuthorizationLab(t)
				dir, info := base.s.dir, base.s.Info()
				if err := base.s.Close(); err != nil {
					t.Fatal(err)
				}
				cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestAuthorizationCrash$")
				cmd.Env = append(os.Environ(), "TG_CRASH_OP="+op, "TG_CRASH_DATA="+dir, "TG_CRASH_PIN="+info.InstanceID)
				after := point == "after"
				if !after {
					cmd.Env = append(cmd.Env, "TG_CRASH_BEFORE=yes")
				}
				output, err := cmd.CombinedOutput()
				if err == nil || cmd.ProcessState == nil || cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
					t.Fatalf("missed crash: %v %s", err, output)
				}
				l := reopenFixture(t, dir, info.InstanceID, 2)
				l.env.Clock.UTC = l.env.Clock.UTC.Add(45 * time.Second)
				l.start()
				if after && (op == "final" || op == "history" || op == "response") {
					if op == "history" {
						expectHistory(t, l.s, "requests.created", "requests.approved")
					} else {
						expectHistory(t, l.s, "requests.created", "requests.approved", "requests.consumed")
					}
					l.env.Session = "replacement"
					l.refuse(t.Context(), ErrDenied)
					last, ok, err := l.a.Latest(l.d.ID, "home")
					if err != nil || !ok || last.Outcome != "consumed" || last.Spent != 2 {
						t.Fatal("lost terminal debit", err)
					}
					return
				}
				if op == "disable" && after {
					if l.d.Enabled || l.a.devices[l.d.ID] != nil || l.s.Info().Revision != info.Revision+1 {
						t.Fatal("incomplete disable")
					}
					return
				}
				if !l.d.Enabled {
					t.Fatal("unexpected disable")
				}
				r := l.disk()
				want := auth.Pending
				switch {
				case after && (op == "deny" || op == "reverse"):
					want = auth.Denied
				case op == "debit" || op == "final" || op == "disable" || op == "reverse" || after && op == "approve":
					want = auth.Granted
				}
				if r.Phase != want || l.do(auth.Check).Suspended != (want != auth.Granted) {
					t.Fatal("wrong recovery state", r.Phase)
				}
				if want != auth.Granted {
					l.refuse(t.Context(), ErrDenied)
					l.env.Session = "replacement"
				}
				switch want {
				case auth.Granted:
					spent := 0
					if op == "debit" && after || op == "final" {
						spent = 1
					}
					if r.Spent != spent || !r.Until.Equal(r.Created.Add(120*time.Second)) {
						t.Fatal("changed budget or deadline")
					}
					held, err := l.admit(t.Context())
					if err != nil {
						t.Fatal(err)
					}
					l.s.workers.release(held)
					if spent == 1 {
						l.refuse(t.Context(), ErrDenied)
					}
				case auth.Denied:
					if !l.a.devices[l.d.ID].denied(l.source) || l.s.Info().Revision != info.Revision+1 {
						t.Fatal("missing denial or audit")
					}
				case auth.Pending:
					header := l.a.devices[l.d.ID].header
					attempts := 1
					if op == "dispatch" && !after {
						attempts = 0
					}
					ack := op != "dispatch" && (op != "ack" || after)
					last := r.Created
					if op == "checkpoint" && after {
						last = last.Add(30 * time.Second)
					}
					if header.Attempts != attempts || header.Acknowledged != ack || r.Last != last || r.Until != last.Add(120*time.Second) {
						t.Fatal("delivery or checkpoint drift")
					}
					if ack {
						l.do(auth.Present)
						stale := l.event(auth.Approve)
						stale.Session = "original"
						if _, err := l.a.Apply(l.d.ID, stale, l.version()); err != auth.ErrRejected {
							t.Fatal("accepted old session action", err)
						}
						if out, err := l.a.Apply(l.d.ID, l.event(auth.Dispatch), l.version()); err != auth.ErrRejected || out.Send {
							t.Fatal("duplicate alert", err)
						}
					}
				}
			})
		}
	}
}

// Restore only a closed fixture, with the original owner fenced and the
// same key tree. No local revision distinguishes a pre-debit copy.
func TestFencedSnapshots(t *testing.T) {
	for _, scenario := range []string{"pending", "known-spent", "undetected", "deadline", "post-debit", "bad-clock", "regression"} {
		t.Run(scenario, func(t *testing.T) {
			l := protectedFixture(newAuthorizationLab(t), 1)
			l.pending()
			if scenario != "pending" {
				l.do(auth.Approve)
			}
			dir, info := l.s.dir, l.s.Info()
			path := filepath.Join(dir, "state.db")
			if err := l.s.Close(); err != nil {
				t.Fatal(err)
			}
			snapshot, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			primary := reopenFixture(t, dir, info.InstanceID, 1)
			primary.start()
			primary.env.Session = "primary"
			if scenario == "pending" {
				primary.do(auth.Present)
				primary.do(auth.Approve)
			}
			held, err := primary.admit(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			primary.s.workers.release(held)
			if err := primary.s.Close(); err != nil {
				t.Fatal(err)
			}
			if scenario != "post-debit" {
				if err := os.WriteFile(path, snapshot, 0600); err != nil {
					t.Fatal(err)
				}
			}
			replacement := reopenFixture(t, dir, info.InstanceID, 1)
			c := &replacement.env.Clock
			switch scenario {
			case "pending", "known-spent":
				// Independent reconciliation withholds scope until the
				// stale positive record has been durably retired.
				replacement.env.Eligible = false
			case "bad-clock":
				c.Trusted = false
			case "regression":
				c.UTC = c.UTC.Add(-time.Second)
			case "deadline":
				c.UTC = c.UTC.Add(120 * time.Second)
			default:
				c.UTC = c.UTC.Add(119 * time.Second)
			}
			replacement.start()
			replacement.env.Eligible = true
			replacement.env.Session = "fresh"
			if scenario == "undetected" {
				held, err := replacement.admit(t.Context())
				if err != nil {
					t.Fatal("expected documented rollback window", err)
				}
				replacement.s.workers.release(held)
			}
			if replacement.a.devices[replacement.d.ID] != nil {
				t.Fatal("stale authorization survived reconciliation")
			}
			replacement.refuse(t.Context(), ErrDenied)
		})
	}
}

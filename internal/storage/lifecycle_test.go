package storage

import (
	"os"
	"testing"
	"time"

	auth "github.com/tangguard/tangguard/internal/authorization"
	"github.com/tangguard/tangguard/internal/config"
)

// Two separate test binaries share only the disposable installation and
// an external expectation. No policy, clock or session is read from the DB.
func TestAuthorizationLifecycle(t *testing.T) {
	stage := os.Getenv("TG_CONTINUITY")
	if stage != "seed" && stage != "resume" {
		t.Skip("requires disposable lifecycle runner")
	}
	const root = "/state/fixture"
	const data = root + "/data"
	const pinPath = "/state/pin"
	const deadlinePath = "/state/deadline"
	if stage == "seed" {
		if err := os.Mkdir(root, 0700); err != nil {
			t.Fatal(err)
		}
		info, _, err := Init(root, "")
		if err != nil {
			t.Fatal(err)
		}
		if err := newFile(pinPath, info.InstanceID); err != nil {
			t.Fatal(err)
		}
		f, err := config.ReadFile(root + "/config.yaml")
		if err != nil {
			t.Fatal(err)
		}
		s, err := Open(data, info.InstanceID)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = s.Devices(t.Context(), f, Request{Action: "create", Volumes: 1, Name: "fixture", Policy: "unattended", Sources: []string{"192.0.2.1/32"}})
		if err != nil || s.Close() != nil {
			t.Fatal("create fixture", err)
		}
	}
	pin, err := os.ReadFile(pinPath)
	if err != nil {
		t.Fatal(err)
	}
	l := reopenFixture(t, data, string(pin), 2)
	l.a, err = l.s.StartAuthorization(auth.HostClock, func(string) auth.Environment { return l.env })
	if err != nil {
		t.Fatal(err)
	}
	if stage == "seed" {
		l.env.Session = "original"
		l.pending()
		end := l.do(auth.Approve).Current.Until
		if err := newFile(deadlinePath, end.Format(instant)); err != nil {
			t.Fatal(err)
		}
	} else {
		end, err := os.ReadFile(deadlinePath)
		got := l.do(auth.Check)
		if err != nil || !got.Suspended || got.Current.Remaining() != 1 || got.Current.Until.Format(instant) != string(end) {
			t.Fatal("lost suspended budget or deadline", err)
		}
		l.refuse(t.Context(), ErrDenied)
		l.env.Session = "fresh"
	}
	held, err := l.admit(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	l.s.workers.release(held)
	if stage == "resume" {
		l.refuse(t.Context(), ErrDenied)
		last, ok, err := l.a.Latest(l.d.ID, "home")
		if err != nil || !ok || last.Spent != 2 || last.Outcome != "consumed" || last.EndedAt.Before(last.DecisionAt) {
			t.Fatal("incorrect final outcome", err)
		}
		t.Log("elapsed UTC since approval:", last.EndedAt.Sub(last.DecisionAt).Round(time.Millisecond))
	}
	if err := l.s.Close(); err != nil {
		t.Fatal(err)
	}
}

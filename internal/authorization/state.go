// Package authorization serializes protected recovery for one registration.
// The caller authenticates sessions, resolves policy and verifies sources,
// inventory and worker capacity. Only a committed Debit can authorize a forward.
package authorization

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/netip"
	"time"

	"github.com/tangguard/tangguard/internal/config"
)

var (
	ErrRejected  = errors.New("authorization rejected")
	ErrConflict  = errors.New("stale interaction")
	ErrUncertain = errors.New("authorization requires reconciliation")
)

type Phase string

const (
	Idle    Phase = ""
	Pending Phase = "pending"
	Granted Phase = "approved"
	Denied  Phase = "denied"
)

// Policy is supplied by the owner, never the requester. Binding identifies
// the installation, generation, resolved settings, sources, credentials and
// permissions; a relevant change must invalidate the old binding.
type Policy struct {
	Device, Backend, Binding string
	Timing                   config.Timing
}

func (p Policy) valid() bool {
	t := p.Timing
	return p.Device != "" && p.Backend != "" && p.Binding != "" &&
		t.Inactivity > 0 && (t.Absolute == 0 || t.Absolute >= t.Inactivity) &&
		t.Grant > 0 && t.Grant <= 120*time.Second && t.MaxRecoveries >= 1 && t.MaxRecoveries <= 10
}

type Target struct {
	Source netip.Addr
	Key    string
}

func (t Target) valid() bool {
	return t.Key != "" && t.Source.IsValid() && !t.Source.Is4In6() && t.Source.Zone() == ""
}

type Ref struct {
	ID      string
	Version uint64
}

// Record contains only restartable state. Last is the last eligible demand,
// not the checkpoint time. Until is exclusive; denials have no deadline.
type Record struct {
	Ref
	Policy               Policy
	Target               Target
	Phase                Phase
	Created, Last, Until time.Time
	DecisionAt           time.Time
	Actor                string
	Spent                int
	Bounded              bool
	Attempts             int
	RetryAt              time.Time
	Acknowledged         bool
}

func (r Record) Remaining() int {
	if r.Phase != Granted {
		return 0
	}
	return r.Policy.Timing.MaxRecoveries - r.Spent
}

func newID() string {
	var b [16]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func (r Record) pendingEnd() time.Time {
	end := r.Last.Add(r.Policy.Timing.Inactivity)
	if cap := r.Policy.Timing.Absolute; cap > 0 && r.Created.Add(cap).Before(end) {
		end = r.Created.Add(cap)
	}
	return end
}

func validID(s string) bool {
	if len(s) != 22 {
		return false
	}
	id, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil && len(id) == 16
}

// Valid rejects malformed snapshots rather than interpreting an unknown phase as idle.
func (r Record) Valid(device string) bool {
	if r == (Record{}) {
		return true
	}
	if !validID(r.ID) || r.Version == 0 ||
		!r.Policy.valid() || r.Policy.Device != device || !r.Target.valid() ||
		!timestamp(r.Created) || !timestamp(r.Last) || r.Last.Before(r.Created) ||
		r.Attempts < 0 || r.Attempts > attemptLimit || r.Spent < 0 || r.Spent >= r.Policy.Timing.MaxRecoveries {
		return false
	}
	if r.Phase == Pending {
		return r.Spent == 0 && !r.Bounded && r.Actor == "" && r.DecisionAt.IsZero() &&
			timestamp(r.Until) && r.Last.Before(r.Until) && r.Until.Equal(r.pendingEnd()) &&
			((r.Attempts == 0 && r.RetryAt.IsZero() && !r.Acknowledged) ||
				(r.Attempts > 0 && timestamp(r.RetryAt) && r.RetryAt.After(r.Created)))
	}
	if r.Actor == "" || !timestamp(r.DecisionAt) || r.DecisionAt.Before(r.Created) ||
		r.Attempts != 0 || !r.RetryAt.IsZero() || r.Acknowledged || (r.Bounded && r.Policy.Timing.MaxRecoveries != 1) {
		return false
	}
	switch r.Phase {
	case Denied:
		return r.Until.IsZero()
	case Granted:
		return timestamp(r.Until) && r.Last.Before(r.Until) && r.Until.After(r.DecisionAt) && !r.Until.After(r.DecisionAt.Add(r.Policy.Timing.Grant))
	default:
		return false
	}
}

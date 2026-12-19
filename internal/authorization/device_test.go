package authorization

import (
	"errors"
	"net/netip"
	"testing"
	"time"
)

var alternate = Target{netip.MustParseAddr("192.0.2.1"), "exchange"}

// Model one atomic conditional writer. Reject a stale header or record,
// including attempts to use uncheckpointed activity as a durable preimage.
type deviceLab struct {
	*lab
	device *Device
	header Review
	rows   map[string]Record
	last   Batch
	fail   bool
	delay  time.Duration
}

func newDeviceLab(t *testing.T) *deviceLab {
	l := &deviceLab{lab: setup(t), rows: map[string]Record{}}
	l.restart()
	return l
}

func (l *deviceLab) restart() {
	var records []Record
	for _, r := range l.rows {
		records = append(records, r)
	}
	var err error
	l.device, err = NewDevice("device", l.header, records, func() Environment { return l.env }, func(b Batch) error {
		if b.Before != l.header {
			return errors.New("stale header")
		}
		next := make(map[string]Record)
		for k, r := range l.rows {
			next[k] = r
		}
		for _, c := range b.Changes {
			if next[c.Before.ID] != c.Before {
				return errors.New("stale record")
			}
			delete(next, c.Before.ID)
			if c.After.Phase != Idle {
				next[c.After.ID] = c.After
			}
		}
		if l.fail {
			return errors.New("commit failed")
		}
		l.advance(l.delay)
		l.rows, l.header, l.last = next, b.After, b
		return nil
	})
	if err != nil {
		l.t.Fatal(err)
	}
}

func (l *deviceLab) eventFor(op Operation, target Target) Event {
	e := Event{Op: op, Session: l.env.Session, Actor: "alice", Target: target}
	for _, r := range l.rows {
		if r.Target == target {
			e.Ref = r.Ref
		}
	}
	return e
}

func (l *deviceLab) run(op Operation, target Target, want error) DeviceResult {
	l.t.Helper()
	got, err := l.device.Apply(l.eventFor(op, target), l.header.Version)
	if err != want || got.Send != (op == Dispatch && err == nil) || got.Forward != (op == Debit && err == nil) {
		l.t.Fatalf("%s: got %v, want %v, send=%t forward=%t", op, err, want, got.Send, got.Forward)
	}
	return got
}

func TestDeviceReview(t *testing.T) {
	l := newDeviceLab(t)
	first := l.run(Observe, target, nil)
	l.run(Dispatch, target, nil)
	l.run(Present, target, nil)
	l.run(Acknowledge, target, nil)
	stale := l.eventFor(Approve, target)
	l.advance(time.Minute)
	second := l.run(Observe, alternate, nil)
	if first.Notice != second.Notice || !second.Acknowledged || second.Version == first.Version {
		t.Fatal("notice replaced or stale shortcut retained")
	}
	if _, err := l.device.Apply(stale, first.Version); err != ErrConflict {
		t.Fatal(err)
	}
	l.run(Approve, target, ErrRejected)
	l.run(Dispatch, alternate, ErrRejected)
	l.run(Present, alternate, nil)
	l.advance(30 * time.Second)
	if got := l.run(Observe, alternate, nil); got.Version != second.Version {
		t.Fatal("retry invalidated presentation")
	}
	l.run(Checkpoint, target, nil)
	l.env.Session = "replacement"
	l.restart()
	l.run(Approve, alternate, ErrRejected)
	l.advance(30 * time.Second)
	got := l.run(Check, target, nil)
	if len(got.Targets) != 1 || got.Targets[0].Current.Target != alternate || got.Notice != first.Notice || !got.Acknowledged {
		t.Fatal("independent expiry or notice lost")
	}
	l.run(Dispatch, alternate, ErrRejected)
	l.run(Present, alternate, nil)
	l.run(Approve, alternate, nil)
	wrong := l.eventFor(Debit, alternate)
	wrong.Target = target
	if out, err := l.device.Apply(wrong, l.header.Version); err != ErrRejected || out.Forward {
		t.Fatal("wrong debit")
	}
	l.run(Observe, target, ErrRejected)
	l.run(Debit, alternate, nil)
}

func TestDeviceDenyAcrossKeys(t *testing.T) {
	l := newDeviceLab(t)
	otherKey := Target{target.Source, "historical"}
	for _, v := range []Target{target, otherKey, alternate} {
		l.run(Observe, v, nil)
	}
	l.run(Dispatch, target, nil)
	l.run(Present, target, nil)
	got := l.run(Deny, target, nil)
	if len(got.Targets) != 2 || len(l.last.Changes) != 2 || got.Attempts != 1 {
		t.Fatal("denial did not isolate one IP")
	}
	l.run(Observe, otherKey, ErrRejected)
	l.run(Dispatch, alternate, ErrRejected)
	l.run(Present, alternate, nil)
	l.run(Approve, alternate, nil)
	l.run(Present, target, nil)
	l.run(Approve, target, ErrConflict)
	l.run(Debit, alternate, nil)
	l.restart()
	l.run(Present, target, nil)
	l.run(Approve, target, ErrRejected)
	l.run(Observe, target, nil)
	l.run(Observe, alternate, nil)
	l.run(Present, target, nil)
	out := l.run(Approve, target, nil)
	if len(out.Targets) != 1 || out.Targets[0].Current.Phase != Granted || len(l.last.Changes) != 2 {
		t.Fatal("override left competitors")
	}
}

func TestDeviceCandidateCapacity(t *testing.T) {
	l := newDeviceLab(t)
	l.run(Observe, target, nil)
	l.advance(time.Second)
	for i := 1; i < MaxCandidates; i++ {
		l.run(Observe, Target{netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}), "key"}, nil)
	}
	full := l.run(Observe, alternate, ErrCandidatesFull)
	if len(full.Targets) != MaxCandidates {
		t.Fatal("eviction at capacity")
	}
	l.advance(119 * time.Second)
	got := l.run(Observe, alternate, nil)
	if len(got.Targets) != MaxCandidates || got.Notice != full.Notice || len(l.last.Changes) != 2 {
		t.Fatal("did not expire before admission")
	}
	l.run(Disable, target, nil)
	if len(l.rows) != 0 || l.header.Notice != "" {
		t.Fatal("disable retained demand")
	}
}

func TestDeviceConcurrentSelection(t *testing.T) {
	l := newDeviceLab(t)
	l.run(Observe, target, nil)
	l.run(Observe, alternate, nil)
	l.run(Dispatch, target, nil)
	l.run(Present, target, nil)
	l.run(Present, alternate, nil)
	version := l.header.Version
	events := []Event{l.eventFor(Approve, target), l.eventFor(Approve, alternate)}
	done := make(chan error, 2)
	for _, e := range events {
		go func() { _, err := l.device.Apply(e, version); done <- err }()
	}
	a, b := <-done, <-done
	if !(a == nil && b == ErrConflict || b == nil && a == ErrConflict) || len(l.rows) != 1 || len(l.last.Changes) != 2 {
		t.Fatal(a, b)
	}
	for _, r := range l.rows {
		if r.Phase != Granted {
			t.Fatal("missing winner")
		}
	}
}

func TestDeviceCommitBarrier(t *testing.T) {
	l := newDeviceLab(t)
	l.run(Observe, target, nil)
	l.run(Observe, alternate, nil)
	l.run(Dispatch, target, nil)
	l.run(Present, target, nil)
	l.fail = true
	l.run(Approve, target, ErrUncertain)
	l.run(Check, target, ErrUncertain)
	if len(l.rows) != 2 {
		t.Fatal("partial selection")
	}
	l.fail = false
	l.restart()
	l.run(Present, target, nil)
	l.run(Approve, target, nil)
	l.delay = 120 * time.Second
	l.run(Debit, target, ErrRejected)
	if len(l.rows) != 0 {
		t.Fatal("refunded late debit")
	}
}

func TestDeviceDeliveryBudget(t *testing.T) {
	l := newDeviceLab(t)
	l.run(Observe, target, nil)
	l.run(Dispatch, target, nil)
	l.advance(10 * time.Second)
	l.run(Observe, alternate, nil)
	l.run(Dispatch, alternate, nil)
	l.restart()
	l.advance(10 * time.Second)
	l.run(Dispatch, target, nil)
	l.advance(10 * time.Second)
	l.run(Dispatch, alternate, ErrRejected)
	if l.header.Attempts != 3 {
		t.Fatal("budget changed")
	}
}

func TestDeviceRestoreRejectsContradictions(t *testing.T) {
	l := newDeviceLab(t)
	a := l.run(Observe, target, nil).Targets[0].Current
	b := l.run(Observe, alternate, nil).Targets[1].Current
	header := l.header
	l.run(Dispatch, target, nil)
	l.run(Present, target, nil)
	grant := l.run(Approve, target, nil).Targets[0].Current
	duplicate := b
	duplicate.Target = a.Target
	other := b
	other.Policy.Binding = "different"
	for _, rows := range [][]Record{{a, a}, {a, duplicate}, {a, other}, {grant, b}, {grant}} {
		if _, err := NewDevice("device", header, rows, l.device.read, l.device.commit); err != ErrUncertain {
			t.Fatal("accepted inconsistent review", err)
		}
	}
}

func TestDeviceFailedDispatch(t *testing.T) {
	l := newDeviceLab(t)
	l.run(Observe, target, nil)
	l.run(Observe, alternate, nil)
	l.fail = true
	l.run(Dispatch, target, ErrUncertain)
	l.run(Dispatch, alternate, ErrUncertain)
	if l.header.Attempts != 0 {
		t.Fatal("failed dispatch changed durable budget")
	}
}

func TestDeviceDeadlineBeforeSelection(t *testing.T) {
	l := newDeviceLab(t)
	l.env.Policy.Timing.Absolute = 120 * time.Second
	l.run(Observe, target, nil)
	l.advance(time.Minute)
	l.run(Observe, alternate, nil)
	l.run(Dispatch, target, nil)
	l.run(Present, target, nil)
	l.run(Observe, target, nil)
	l.advance(time.Minute)
	got := l.run(Approve, target, ErrConflict)
	if len(got.Targets) != 1 || got.Targets[0].Current.Target != alternate {
		t.Fatal("expired candidate selected")
	}
	l.env.Session = ""
	l.run(Observe, alternate, ErrRejected)
	l.env.Session = "replacement"
	l.run(Approve, alternate, ErrRejected)
	l.run(Present, alternate, nil)
	l.run(Approve, alternate, nil)
}

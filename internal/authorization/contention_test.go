package authorization

import "testing"

func race(l *lab, events []Event) (accepted, forwards int) {
	l.t.Helper()
	start := make(chan struct{})
	type outcome struct {
		result Result
		err    error
	}
	done := make(chan outcome, len(events))
	for _, e := range events {
		go func() {
			<-start
			r, err := l.engine.Apply(e)
			done <- outcome{r, err}
		}()
	}
	close(start)
	for range events {
		o := <-done
		if o.err == nil {
			accepted++
		} else if o.err != ErrConflict {
			l.t.Fatal(o.err)
		}
		if o.result.Forward {
			forwards++
		}
	}
	return accepted, forwards
}

func TestContention(t *testing.T) {
	l := setup(t)
	l.pending()
	if n, f := race(l, []Event{l.event(Approve), l.event(Deny)}); n != 1 || f != 0 {
		t.Fatal("conflicting decisions")
	}
	for _, limit := range []int{1, 3} {
		l := setup(t)
		l.env.Policy.Timing.MaxRecoveries = limit
		l.pending()
		l.do(Approve)
		for range limit {
			events := make([]Event, 100)
			for i := range events {
				events[i] = l.event(Debit)
			}
			if n, f := race(l, events); n != 1 || f != 1 {
				t.Fatalf("%d accepted, %d forwards", n, f)
			}
		}
		if l.disk.Phase != Idle {
			t.Fatal("excess permits")
		}
	}
}

func TestDenialRacesFinalDebit(t *testing.T) {
	l := setup(t)
	l.pending()
	l.do(Approve)
	l.do(Present)
	n, f := race(l, []Event{l.event(Debit), l.event(Deny)})
	if n != 1 || (f == 1 && l.disk.Phase != Idle) || (f == 0 && l.disk.Phase != Denied) {
		t.Fatal("inconsistent terminal state")
	}
}

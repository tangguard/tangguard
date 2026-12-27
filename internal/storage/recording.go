package storage

import (
	"context"
	"log/slog"
	"time"

	auth "github.com/tangguard/tangguard/internal/authorization"
)

// SetHistoryLogger installs the daemon's local diagnostic sink before Prepare.
func (s *Store) SetHistoryLogger(logger *slog.Logger) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.historyLogger = logger
}

// Project only durable changes. Never carry the actor, key or request
// selector into history. The caller discards the batch on rollback.
func (w *batchWriter) capture(id string, c auth.Change, at time.Time) {
	if at.IsZero() {
		// Local reconciliation still works without CLOCK_BOOTTIME.
		// A wall timestamp for history must never authorize work.
		at = time.Now().UTC()
	}
	before, after := c.Before, c.After
	source := before.Target.Source
	if before.Phase == auth.Idle {
		source = after.Target.Source
	}
	emit := func(kind, origin string, permits int) {
		w.events = append(w.events, HistoryEvent{
			DeviceID: id, OccurredAt: at, Source: source.String(),
			Kind: "requests." + kind, Origin: origin, Permits: uint8(permits),
		})
	}
	switch c.Op {
	case auth.Observe:
		if before.Phase == auth.Idle {
			emit("created", "", 0)
		}
	case auth.Approve, auth.LocalApprove, auth.Deny, auth.LocalDeny:
		origin := "backend"
		if c.Op == auth.LocalApprove || c.Op == auth.LocalDeny {
			origin = "local"
		}
		if after.Phase == auth.Granted {
			emit("approved", origin, after.Remaining())
		} else {
			if before.Phase == auth.Granted {
				emit("revoked", origin, before.Remaining())
			}
			emit("denied", origin, 0)
		}
	case auth.Clear:
		emit("cleared", "backend", 0)
	case auth.LocalClear:
		emit("cleared", "local", 0)
	case auth.Expire:
		if !c.LiveUntil.IsZero() && c.LiveUntil.Before(at) {
			at = c.LiveUntil
		}
		emit("expired", "", before.Remaining())
	case auth.Disable, auth.Invalidate:
		switch before.Phase {
		case auth.Pending:
			emit("cancelled", "", 0)
		case auth.Granted:
			emit("revoked", "", before.Remaining())
		case auth.Denied:
			if after.Phase == auth.Idle {
				emit("cleared", "local", 0)
			}
		}
	case auth.Debit:
		if after.Phase == auth.Idle {
			emit("consumed", "", before.Spent+1)
		}
	}
}

// Under Store.mu, after the enclosing authority/audit transaction commits.
// Only an uncertain shared writer requires retirement by the lock owner.
func (s *Store) recordFacts(events []HistoryEvent) error {
	if len(events) == 0 || s.historyLimit == 0 {
		return nil
	}
	// A maintenance flush may cover many devices.
	var err error
	for len(events) > 0 {
		n := min(len(events), 128)
		if _, err = s.writeHistory(s.historyLimit, events[:n]); err != nil {
			break
		}
		events = events[n:]
	}
	if err != nil && !s.historyDegraded {
		s.historyDegraded = true
		if s.historyLogger != nil {
			s.historyLogger.Warn("operational history incomplete; one or more events could not be recorded")
		}
	}
	if err == ErrUncertain {
		return err
	}
	return nil
}

// Release before taking Store.mu: disablement and shutdown drain workers
// while holding it. Cancellation alone says nothing about Tang's result.
func (s *Store) finishExchange(l *lease, status int, err error) error {
	at := time.Now().UTC()
	s.workers.release(l)
	if l.class == advertisement || err == context.Canceled {
		return nil
	}
	e := HistoryEvent{OccurredAt: at, DeviceID: l.id, DeviceName: l.name,
		Source: l.source, Mode: "none", Kind: "recovery.failed"}
	if l.class == approved {
		e.Mode = "required"
	}
	if err == nil && status == 200 {
		e.Kind = "recovery.succeeded"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.recordFacts([]HistoryEvent{e}); err != nil {
		if s.conn != nil {
			return s.poison()
		}
		return err
	}
	return nil
}

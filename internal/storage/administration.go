package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	auth "github.com/tangguard/tangguard/internal/authorization"
	"github.com/tangguard/tangguard/internal/config"
)

func validReason(reason string) bool {
	if !utf8.ValidString(reason) || utf8.RuneCountInString(reason) > 256 || strings.TrimSpace(reason) == "" {
		return false
	}
	for _, c := range reason {
		if unicode.IsControl(c) || c == '\u2028' || c == '\u2029' || unicode.Is(unicode.Bidi_Control, c) {
			return false
		}
	}
	return true
}

func sameReason(a, b *string) bool {
	return a == b || a != nil && b != nil && *a == *b
}

func (d Device) validState(schema int) bool {
	if !namePattern.MatchString(d.Name) || len(d.Sources) > 32 || d.Policy != "" && !namePattern.MatchString(d.Policy) {
		return false
	}
	if d.Enabled {
		return d.DisabledAt == nil && d.Reason == nil && d.Policy != "" && len(d.Sources) > 0
	}
	if schema == 2 && (d.Policy != "" || len(d.Sources) > 0) {
		return false
	}
	if d.DisabledAt == nil || d.Reason != nil && !validReason(*d.Reason) {
		return false
	}
	_, err := time.Parse(time.RFC3339Nano, *d.DisabledAt)
	return err == nil
}

// changeDevice edits one candidate in the locked snapshot. Validate the entire
// result before committing that row and its audit event together.
func (s *Store) changeDevice(ctx context.Context, f config.File, ds []Device, d *Device, r Request) ([]Device, bool, error) {
	before := *d
	op := r.Action
	switch r.Action {
	case "disable":
		if d.Enabled {
			now := time.Now().UTC().Format(time.RFC3339Nano)
			d.DisabledAt = &now
			d.Enabled = false
		} else {
			op = "disable.reason"
		}
		if r.Reason != nil {
			d.Reason = r.Reason
		}
	case "enable":
		if r.Policy != "" {
			d.Policy = r.Policy
		}
		if len(r.Sources) > 0 {
			d.Sources = r.Sources
		}
		if d.Enabled && (d.Policy != before.Policy || !slices.Equal(d.Sources, before.Sources)) {
			return nil, false, ErrConflict
		}
		d.Enabled, d.DisabledAt, d.Reason = true, nil, nil
	case "policy.set":
		d.Policy = r.Policy
	case "source.set":
		d.Sources = r.Sources
	case "source.add":
		if !slices.Contains(d.Sources, r.Sources[0]) {
			d.Sources = append(slices.Clone(d.Sources), r.Sources[0])
			slices.Sort(d.Sources)
		}
	case "source.remove":
		if i := slices.Index(d.Sources, r.Sources[0]); i >= 0 {
			d.Sources = slices.Delete(slices.Clone(d.Sources), i, i+1)
		}
	default:
		return nil, false, ErrRequest
	}
	if d.Enabled == before.Enabled && sameReason(d.Reason, before.Reason) && d.Policy == before.Policy && slices.Equal(d.Sources, before.Sources) {
		return []Device{*d}, false, nil
	}
	if !d.validState(Schema) || validate(f, ds) != nil {
		return nil, false, ErrConfig
	}
	if ctx.Err() != nil {
		return nil, false, ErrUncertain
	}
	src, _ := json.Marshal(d.Sources)
	// No new admission while holding s.mu. Reap affected exchanges before
	// publishing a restriction or making the device eligible for purge.
	if before.Enabled {
		s.workers.drain(d.ID)
	}
	event := deviceEvent(op, d.ID, r.Reason)
	edit := func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE devices SET enabled=?,disabled_at=?,disabled_reason=?,policy=?,sources=? WHERE id=?`, d.Enabled, d.DisabledAt, d.Reason, d.Policy, string(src), d.ID)
		return err
	}
	var err error
	if op == "disable" {
		d.AuthorizationChange = s.authorizationChange(d.ID)
	}
	if before.Enabled && s.authorization != nil && s.authorization.slots[d.ID] != nil {
		action := auth.Invalidate
		if !d.Enabled {
			action = auth.Disable
		}
		err = s.editInteraction(event, action, s.authorization.slots[d.ID], edit)
	} else {
		err = s.update(s.info.Revision, event, edit)
	}
	if err != nil {
		return nil, false, err
	}
	return []Device{*d}, true, nil
}

// editInteraction shares the device transaction and administrative revision
// with the engine. Store.mu excludes observers until the audit commit. If the
// engine advanced but the outer transaction failed, discard the entire owner.
func (s *Store) editInteraction(event Event, op auth.Operation, targets deviceSlots, edit func(*sql.Tx) error) error {
	a := s.authorization
	id := event.ResourceID
	// Visit the positive slot last so its cancellation is the latest
	// device summary. Snapshot the targets before applying removals.
	keys := make([]string, 0, len(targets))
	for scope := range targets {
		keys = append(keys, scope)
	}
	slices.Sort(keys)
	slices.Reverse(keys)
	r := targets[keys[len(keys)-1]].saved
	outcome := "cancelled"
	if r.Phase == auth.Denied {
		outcome = "retained"
		if op == auth.Disable || op == auth.LocalClear {
			outcome = "cleared"
		}
	}
	event.Reason = fmt.Sprintf("admin.%s.%s.spent%d.revoked%d", r.Phase, outcome, r.Spent, r.Remaining())
	if len(keys) > 1 {
		event.Reason += fmt.Sprintf(".denials%d", targets.countDenied())
	}
	var attempted bool
	err := s.update(s.info.Revision, event, func(tx *sql.Tx) error {
		if err := edit(tx); err != nil {
			return err
		}
		a.outer = tx
		defer func() { a.outer = nil }()
		attempted = true
		for _, scope := range keys {
			if _, err := a.apply(id, auth.Event{Op: op, Ref: targets[scope].saved.Ref, Actor: "local"}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil && attempted && s.conn != nil {
		return s.poison()
	}
	return err
}

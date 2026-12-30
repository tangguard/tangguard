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
	if r.Volumes != 0 {
		d.Volumes = r.Volumes
	}
	op := r.Action
	if r.NewName != "" {
		d.Name = r.NewName
	}
	if r.Policy != "" {
		d.Policy = r.Policy
		d.MissingPolicy = false // Devices validated the explicit replacement.
	}
	if len(r.Sources) > 0 && r.Action != "source.add" && r.Action != "source.remove" {
		d.Sources = r.Sources
	}
	if r.Enabled != nil {
		op = "disable"
		if *r.Enabled {
			op = "enable"
		}
	}
	switch op {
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
		if d.MissingPolicy {
			return nil, false, ErrConfig
		}
		if r.Action == "enable" && d.Enabled && (d.Policy != before.Policy || !slices.Equal(d.Sources, before.Sources)) {
			return nil, false, ErrConflict
		}
		d.Enabled, d.DisabledAt, d.Reason = true, nil, nil
	case "policy.set", "source.set", "rename", "set":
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
	eligibilityChanged := d.Volumes != before.Volumes || d.Enabled != before.Enabled || d.Policy != before.Policy || !slices.Equal(d.Sources, before.Sources)
	if !eligibilityChanged && sameReason(d.Reason, before.Reason) && d.Name == before.Name {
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
	if before.Enabled && eligibilityChanged {
		s.workers.drain(d.ID)
	}
	if r.Action == "set" && before.Enabled == d.Enabled {
		op = "set"
	}
	event := deviceEvent(op, d.ID, r.Reason)
	edit := func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE devices SET name=?,enabled=?,disabled_at=?,disabled_reason=?,policy=?,sources=?,volumes=? WHERE id=?`, d.Name, d.Enabled, d.DisabledAt, d.Reason, d.Policy, string(src), d.Volumes, d.ID)
		return err
	}
	var err error
	if op == "disable" {
		d.AuthorizationChange = s.authorizationChange(d.ID)
	}
	if before.Enabled && eligibilityChanged && s.authorization != nil && s.authorization.devices[d.ID] != nil {
		action := auth.Invalidate
		if !d.Enabled {
			action = auth.Disable
		}
		review := s.authorization.devices[d.ID]
		r := review.primary().Current
		if r.Phase == auth.Idle {
			r = review.engine.AppendDenials(nil)[0].Current
		}
		err = s.editInteraction(event, auth.Event{Op: action, Actor: "local"}, r, review.countDenied(), edit)
	} else {
		err = s.update(s.info.Revision, event, edit)
	}
	if err != nil {
		return nil, false, err
	}
	if before.Name != d.Name {
		// Renames don't drain workers. Keep the name at completion, even
		// if the device is purged before the outcome acquires Store.mu.
		s.workers.mu.Lock()
		for l := range s.workers.active {
			if l.id == d.ID {
				l.name = d.Name
			}
		}
		s.workers.mu.Unlock()
	}
	return []Device{*d}, true, nil
}

// editInteraction shares the device transaction and administrative revision
// with the engine. Store.mu excludes observers until the audit commit. If the
// engine advanced but the outer transaction failed, discard the entire owner.
func (s *Store) editInteraction(event Event, e auth.Event, r auth.Record, denials int, edit func(*sql.Tx) error) error {
	a := s.authorization
	id := event.ResourceID
	expected := a.devices[id].header.Version
	outcome := "cancelled"
	if r.Phase == auth.Denied {
		outcome = "retained"
		if e.Op == auth.Disable || e.Op == auth.LocalClear || e.Op == auth.LocalClearAll {
			outcome = "cleared"
		}
	}
	event.Reason = fmt.Sprintf("admin.%s.%s.spent%d.revoked%d", r.Phase, outcome, r.Spent, r.Remaining())
	if denials > 1 || denials == 1 && r.Phase != auth.Denied {
		event.Reason += fmt.Sprintf(".denials%d", denials)
	}
	var attempted bool
	var w batchWriter
	err := s.update(s.info.Revision, event, func(tx *sql.Tx) error {
		if err := edit(tx); err != nil {
			return err
		}
		w.tx = tx
		a.outer = &w
		defer func() { a.outer = nil }()
		attempted = true
		_, err := a.apply(id, e, expected)
		return err
	})
	if err != nil && attempted && s.conn != nil {
		return s.poison()
	}
	if err == nil && s.recordFacts(w.events) != nil {
		return s.poison()
	}
	return err
}

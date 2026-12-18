package authorization

import "time"

// Clock is sampled under serialization. Elapsed includes system suspend.
// UTC is a wall reading without a process-local monotonic component.
type Clock struct {
	UTC            time.Time
	Elapsed, Error time.Duration
	Trusted        bool
}

type window struct {
	early, late time.Time
	elapsed     time.Duration
}

func timestamp(t time.Time) bool {
	return !t.IsZero() && t.Location() == time.UTC && t.Year() >= 1 && t.Year() <= 9999
}

// Start durations at the lower UTC bound, expire against the upper bound.
// Advancing the previous upper bound by elapsed time prevents wall clock
// adjustments from buying additional time. Never persist elapsed samples.
func (w *window) sample(c Clock) bool {
	if !c.Trusted || !timestamp(c.UTC) || c.Error < 0 || c.Elapsed < w.elapsed {
		return false
	}
	early, late := c.UTC.Add(-c.Error), c.UTC.Add(c.Error)
	if !timestamp(early) || !timestamp(late) || late.Before(w.early) {
		return false
	}
	if !w.late.IsZero() {
		if floor := w.late.Add(c.Elapsed - w.elapsed); floor.After(late) {
			late = floor
		}
	}
	*w = window{early, late, c.Elapsed}
	return true
}

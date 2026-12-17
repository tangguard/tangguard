package config

import "time"

type KeyStatus struct {
	State string     `json:"state"`
	Due   *time.Time `json:"due_at"`
}
type Maintenance struct {
	Signing  KeyStatus  `json:"signing"`
	Exchange KeyStatus  `json:"exchange"`
	Retained int        `json:"retained_exchange_count"`
	Reviews  *int       `json:"review_due_count"`
	Earliest *time.Time `json:"earliest_review_at"`
}

// Status describes the single generation currently supported. The two
// active roles share a generation timestamp and there are no retained keys.
func (r Rotation) Status(created string, now time.Time) *Maintenance {
	status := KeyStatus{State: "unknown"}
	reviews := new(int)
	start, err := time.Parse(time.RFC3339Nano, created)
	if r.Enabled != nil && !*r.Enabled {
		status.State = "disabled"
		reviews = nil
	} else if err == nil && !start.After(now) {
		interval, _ := duration("", r.Interval, 365*day, true)
		warning, _ := duration("", r.Warning, 30*day, true)
		due := start.UTC().Add(interval)
		if due.Year() <= 9999 {
			status.Due = &due
			switch {
			case !now.Before(due):
				status.State = "due"
			case !now.Before(due.Add(-warning)):
				status.State = "upcoming"
			default:
				status.State = "current"
			}
		}
	}
	return &Maintenance{Signing: status, Exchange: status, Reviews: reviews}
}

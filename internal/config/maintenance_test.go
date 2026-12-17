package config

import (
	"testing"
	"time"
)

func TestRotationBoundaries(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	interval, warning := "10d", "2d"
	r := Rotation{Interval: &interval, Warning: &warning}
	for age, want := range map[time.Duration]string{-1: "unknown", 8*day - 1: "current", 8 * day: "upcoming", 10 * day: "due"} {
		m := r.Status(start.Format(time.RFC3339), start.Add(age))
		if m.Signing.State != want || m.Exchange != m.Signing || *m.Reviews != 0 {
			t.Fatal(age, m)
		}
	}
	r.Enabled = new(bool)
	if m := r.Status(start.Format(time.RFC3339), start.Add(12*day)); m.Signing.State != "disabled" || m.Signing.Due != nil || m.Reviews != nil {
		t.Fatal(m)
	}
}

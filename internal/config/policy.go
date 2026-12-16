package config

import (
	"math"
	"strconv"
	"time"
)

type Policy struct {
	Approval Approval `yaml:"approval"`
	Rotation Rotation `yaml:"key_rotation"`
}

// Pointers distinguish omission from an explicitly empty or zero value.
type Approval struct {
	Mode          string  `yaml:"mode"`
	Backend       *string `yaml:"backend"`
	Inactivity    *string `yaml:"inactivity_timeout"`
	Absolute      *string `yaml:"absolute_lifetime"`
	Denial        *string `yaml:"denial_cooldown"`
	Grant         *string `yaml:"grant_lifetime"`
	MaxRecoveries *int    `yaml:"max_recoveries"`
}

type Rotation struct {
	Enabled    *bool   `yaml:"enabled"`
	Interval   *string `yaml:"recommended_interval"`
	Warning    *string `yaml:"warning_period"`
	Historical *string `yaml:"historical_review_after"`
}

type Overrides struct {
	Inactivity *string
	Absolute   *string
	Denial     *string
}

type Timing struct {
	Inactivity, Absolute, Denial, Grant time.Duration
	MaxRecoveries                       int
}

const (
	day      = 24 * time.Hour
	maxGrant = 120 * time.Second
)

func duration(field string, value *string, fallback time.Duration, daysOnly bool) (time.Duration, error) {
	if value == nil {
		return fallback, nil
	}
	s := *value
	if len(s) < 2 || s[0] < '1' || s[0] > '9' {
		return 0, invalid(field, "expected a positive whole duration with a unit")
	}
	unit := map[byte]time.Duration{'s': time.Second, 'm': time.Minute, 'h': time.Hour, 'd': day}[s[len(s)-1]]
	if daysOnly && unit != day {
		return 0, invalid(field, "expected whole days")
	}
	n, err := strconv.ParseUint(s[:len(s)-1], 10, 64)
	if err != nil || unit == 0 || n > uint64(math.MaxInt64/unit) {
		return 0, invalid(field, "expected a representable duration in s, m, h or d")
	}
	return time.Duration(n) * unit, nil
}

func (r Rotation) validate(field string) error {
	interval, err := duration(field+".recommended_interval", r.Interval, 365*day, true)
	if err != nil {
		return err
	}
	warning, err := duration(field+".warning_period", r.Warning, 30*day, true)
	if err != nil {
		return err
	}
	if warning >= interval {
		return invalid(field+".warning_period", "must be shorter than the rotation interval")
	}
	_, err = duration(field+".historical_review_after", r.Historical, 90*day, true)
	return err
}

func (a Approval) resolve(field string) (Timing, error) {
	switch a.Mode {
	case "none":
		if a != (Approval{Mode: "none"}) {
			return Timing{}, invalid(field, "unattended approval accepts only mode")
		}
		return Timing{}, nil
	case "required":
		if a.Backend == nil || !namePattern.MatchString(*a.Backend) {
			return Timing{}, invalid(field+".backend", "expected a backend alias")
		}
	default:
		return Timing{}, invalid(field+".mode", "expected none or required")
	}
	grant, err := duration(field+".grant_lifetime", a.Grant, maxGrant, false)
	if err != nil {
		return Timing{}, err
	}
	if grant > maxGrant {
		return Timing{}, invalid(field+".grant_lifetime", "maximum is 120 seconds")
	}
	count := 1
	if a.MaxRecoveries != nil {
		count = *a.MaxRecoveries
	}
	if count < 1 || count > 10 {
		return Timing{}, invalid(field+".max_recoveries", "expected 1 through 10")
	}
	defaults := Timing{Inactivity: 120 * time.Second, Denial: 12 * time.Hour, Grant: grant, MaxRecoveries: count}
	return defaults.apply(field, Overrides{a.Inactivity, a.Absolute, a.Denial})
}

func (t Timing) apply(field string, o Overrides) (Timing, error) {
	var err error
	t.Inactivity, err = duration(field+".inactivity_timeout", o.Inactivity, t.Inactivity, false)
	if err != nil {
		return Timing{}, err
	}
	cap, err := duration(field+".absolute_lifetime", o.Absolute, t.Absolute, false)
	if err != nil {
		return Timing{}, err
	}
	if t.Absolute != 0 && cap > t.Absolute {
		return Timing{}, invalid(field+".absolute_lifetime", "cannot extend the policy cap")
	}
	if cap != 0 && cap < t.Inactivity {
		return Timing{}, invalid(field+".absolute_lifetime", "cannot be shorter than inactivity")
	}
	t.Absolute = cap
	t.Denial, err = duration(field+".denial_cooldown", o.Denial, t.Denial, false)
	if err != nil {
		return Timing{}, err
	}
	return t, nil
}

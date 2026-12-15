package main

import (
	"errors"
	"testing"
)

// Model seconds since epoch at restart and elapsed monotonic seconds in
// process. A trusted clock and an independent recovery checkpoint are inputs,
// never inferred from the contents of the restored volume.
func remaining(v snapshot, checkpoint int, now, issued int64, trusted bool) (int64, error) {
	if v.Revision != checkpoint {
		return 0, errors.New("reconcile backup")
	}
	until := v.Devices[0].Until
	if until == 0 {
		return 0, nil
	}
	if !trusted || now < issued || until <= issued {
		return 0, errors.New("reconcile clock")
	}
	return max(until-now, 0), nil
}

func TestRestart(t *testing.T) {
	for _, kind := range []string{"json", "sqlite"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			s, err := open(dir, kind, 1)
			must(err)
			v, err := s.load()
			must(err)
			const hour = 3600
			const issued = deadline - 12*hour
			change(&v, deadline)
			v.Devices[0].Suspended = true
			must(s.save(v, 0, func() {}))
			s.close()
			s, err = open(dir, kind, 0)
			must(err)
			defer s.close()
			v, err = s.load()
			must(err)
			for _, tc := range []struct {
				at      int64
				trusted bool
				want    int64
			}{{issued + 2*hour, true, 10 * hour}, {deadline - 1, true, 1}, {deadline, true, 0}, {deadline + 1, true, 0}, {issued - 1, true, -1}, {deadline + hour, false, -1}} {
				got, err := remaining(v, 2, tc.at, issued, tc.trusted)
				if (tc.want < 0) != (err != nil) || err == nil && got != tc.want {
					t.Fatalf("%+v: %d %v", tc, got, err)
				}
			}
			change(&v, 0)
			must(s.save(v, 0, func() {}))
			v, err = s.load()
			must(err)
			verify(v, 3, 0, "clear-denial")
			if !v.Devices[0].Suspended {
				t.Fatal("reset lifted suspension")
			}
			if _, err = remaining(v, 4, deadline, issued, true); err == nil {
				t.Fatal("stale clear accepted")
			}
		})
	}
}

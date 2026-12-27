package config

import (
	"strings"
	"testing"
)

func TestHistoryLimit(t *testing.T) {
	for setting, want := range map[string]int64{
		"": 10 << 20, "1024": 1024, "1KiB": 1024, "20MiB": 20 << 20, "2GiB": 2 << 30,
		"0": 0, "1023": 0, "01MiB": 0, "10MB": 0, "1.5GiB": 0, "1mib": 0,
		"+2048": 0, "-1": 0, "null": 0, "''": 0, "8589934592GiB": 0, "9223372036854775808": 0,
	} {
		input := minimal
		if setting != "" {
			input += "history: {max_size: " + setting + "}\n"
		}
		f, err := Load(strings.NewReader(input))
		if want == 0 {
			if err == nil {
				t.Errorf("accepted %q", setting)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: %v", setting, err)
		} else if got, err := f.History.Bytes(); err != nil || got != want {
			t.Errorf("%q: got %d, %v", setting, got, err)
		}
	}
}

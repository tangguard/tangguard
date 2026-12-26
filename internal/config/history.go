package config

import (
	"math"
	"strconv"
	"strings"
)

// MaxHistoryEvent bounds a single compact event, including its envelope.
const MaxHistoryEvent = 1024

type History struct {
	MaxSize string `yaml:"max_size"`
}

func (h History) Bytes() (int64, error) {
	value := h.MaxSize
	scale := int64(1)
	for i, unit := range []string{"KiB", "MiB", "GiB"} {
		if number, found := strings.CutSuffix(value, unit); found {
			value, scale = number, 1<<(10*(i+1))
			break
		}
	}
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || !decimal.MatchString(value) || n > math.MaxInt64/scale || n*scale < MaxHistoryEvent {
		return 0, invalid("history.max_size", "expected at least 1024 bytes, optionally using KiB, MiB or GiB")
	}
	return n * scale, nil
}

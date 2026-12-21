//go:build linux

package main

import (
	"io"
	"testing"

	"github.com/tangguard/tangguard/internal/storage"
)

func parsePurge(args []string) (o purgeOptions, ok bool) {
	cmd := newPurgeCommand(func(_ storage.Request, opts purgeOptions, _, _ io.Writer) int {
		o, ok = opts, true
		return 0
	})
	strictFlags(cmd)
	execute(cmd, append([]string{"nas"}, args...), io.Discard, io.Discard)
	return
}

func TestPurgeConfirmationFlags(t *testing.T) {
	for _, args := range [][]string{
		{"--force"}, {"--yes"}, {"--json"}, {"--confirm-device-id", "id"}, {"--acknowledge-key-loss"},
		{"--dry-run", "--reason", "unused"}, {"--dry-run", "--confirm-device-id", "id", "--acknowledge-key-loss"},
		{"--acknowledge-missing-keys", "--json"}, {"--confirm-device-id", "id", "--confirm-device-id", "other", "--acknowledge-key-loss"},
	} {
		if _, ok := parsePurge(args); ok {
			t.Fatal(args)
		}
	}
	for _, args := range [][]string{
		{"--dry-run", "--json"}, {"--reason", "Disposal"}, {"--acknowledge-missing-keys"},
		{"--confirm-device-id", "-id", "--acknowledge-key-loss", "--json", "--reason", "Disposal"},
	} {
		if _, ok := parsePurge(args); !ok {
			t.Fatal(args)
		}
	}
}

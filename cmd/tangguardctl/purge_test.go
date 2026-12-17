//go:build linux

package main

import "testing"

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

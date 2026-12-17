//go:build linux

package main

import (
	"io"
	"os"
	"strings"
	"syscall"
	"unicode/utf8"
)

func bootstrapPath(flag, key, fallback string) string {
	if flag != "" {
		return flag
	}
	if value, set := os.LookupEnv(key); set {
		return value
	}
	return fallback
}

// Only an absent or demonstrably empty directory is a first-run candidate.
// Never infer a new installation from a missing database alone.
func emptyData(path string) bool {
	dir, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return os.IsNotExist(err)
	}
	defer dir.Close()
	_, err = dir.Readdirnames(1)
	return err == io.EOF
}

// Distributors may supply plain text outside writable installation storage.
func guidance(path string) string {
	const fallback = "No TangGuard installation found. Check your configuration and data paths. For a new installation, run tangguardctl init DIRECTORY and save the printed instance ID."
	const limit = 16 << 10
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fallback
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return fallback
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(b) > limit || !utf8.Valid(b) || strings.TrimSpace(string(b)) == "" {
		return fallback
	}
	return strings.TrimRight(string(b), "\r\n")
}

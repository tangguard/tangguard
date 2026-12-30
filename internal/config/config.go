// Package config validates candidate server settings and local registrations.
// Validation performs no I/O and never changes the active configuration.
package config

import (
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
)

// ValidationError contains only field names, indexes and fixed diagnostics.
// Never include untrusted configuration values or underlying parser errors.
type ValidationError struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

func (e *ValidationError) Error() string { return e.Path + ": " + e.Reason }

func invalid(field, reason string) error { return &ValidationError{field, reason} }

var namePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,62}$`)

func ValidBackendAlias(alias string) bool { return namePattern.MatchString(alias) }

type File struct {
	Version  int               `yaml:"version"`
	Recovery Recovery          `yaml:"recovery"`
	Backend  *Listener         `yaml:"backend"`
	Admin    Admin             `yaml:"admin"`
	Logging  Logging           `yaml:"logging"`
	History  History           `yaml:"history"`
	Policies map[string]Policy `yaml:"policies"`
}

type Listener struct {
	Listen    string `yaml:"listen"`
	PublicURL string `yaml:"public_url"`
}

type Recovery struct {
	Listen         string   `yaml:"listen"`
	PublicURL      string   `yaml:"-"` // Daemon environment only.
	TrustedProxies []string `yaml:"trusted_proxies"`
}

type Admin struct {
	Socket string `yaml:"socket"`
}

type Logging struct {
	Format string `yaml:"format"`
	Level  string `yaml:"level"`
}

// Defaults initializes optional server settings before decoding. Required
// fields remain invalid until supplied. Policy defaults are resolved separately.
func Defaults() File {
	return File{
		Admin:   Admin{Socket: "/run/tangguard/admin.sock"},
		Logging: Logging{Format: "json", Level: "info"},
		History: History{MaxSize: "10MiB"},
	}
}

func (f File) HasBackendConfig() bool {
	for _, p := range f.Policies {
		if len(p.Backends) != 0 {
			return true
		}
	}
	return f.Backend != nil
}

func (f File) Validate() error {
	if f.Version != 1 {
		return invalid("version", "expected version 1")
	}
	if err := f.validateListeners(); err != nil {
		return err
	}
	if _, err := f.History.Bytes(); err != nil {
		return err
	}
	socket := f.Admin.Socket
	if !strings.HasPrefix(socket, "/run/tangguard/") || path.Clean(socket) != socket ||
		strings.ContainsRune(socket, 0) || len(socket) > 107 {
		return invalid("admin.socket", "expected a clean Linux socket path below /run/tangguard/")
	}
	if f.Logging.Format != "json" && f.Logging.Format != "text" {
		return invalid("logging.format", "expected json or text")
	}
	switch f.Logging.Level {
	case "debug", "info", "warn", "error":
	default:
		return invalid("logging.level", "expected debug, info, warn or error")
	}
	if len(f.Policies) == 0 {
		return invalid("policies", "at least one policy is required")
	}
	for i, name := range slices.Sorted(maps.Keys(f.Policies)) {
		field := fmt.Sprintf("policies[%d]", i)
		if !namePattern.MatchString(name) {
			return invalid(field, "invalid policy name")
		}
		p := f.Policies[name]
		if _, err := p.Approval.resolve(field + ".approval"); err != nil {
			return err
		}
		for j, alias := range slices.Sorted(maps.Keys(p.Backends)) {
			entry := fmt.Sprintf("%s.backends[%d]", field, j)
			if !ValidBackendAlias(alias) {
				return invalid(entry, "invalid backend alias")
			}
			if err := p.Backends[alias].validate(entry, p.Approval.Mode); err != nil {
				return err
			}
		}
		if err := p.Rotation.validate(field + ".key_rotation"); err != nil {
			return err
		}
	}
	return nil
}

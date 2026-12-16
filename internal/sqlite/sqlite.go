//go:build linux && cgo && libsqlite3 && sqlite_omit_load_extension

// Package sqlite requires the system library and a driver without extension
// loading. Keep this package build-constrained: the driver's !cgo stub builds
// successfully but cannot open a database.
package sqlite

import "github.com/mattn/go-sqlite3"

// Version reports the loaded engine, not the driver or Debian package revision.
func Version() string {
	version, _, _ := sqlite3.Version()
	return version
}

// Package version reports local executable metadata without contacting a daemon.
package version

import (
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"runtime/debug"

	"github.com/tangguard/tangguard/internal/sqlite"
)

// Release builds set both values with -X. The container context omits .git.
var (
	release  = "dev"
	revision string
)

// Info is the version command's schema v1. A nil revision means no VCS stamp.
type Info struct {
	SchemaVersion int     `json:"schema_version"`
	Version       string  `json:"version"`
	Revision      *string `json:"revision"`
	GoVersion     string  `json:"go_version"`
	SQLiteVersion string  `json:"sqlite_version"`
	OS            string  `json:"os"`
	Arch          string  `json:"arch"`
}

func Current() Info {
	info := Info{
		SchemaVersion: 1,
		Version:       release,
		GoVersion:     runtime.Version(),
		SQLiteVersion: sqlite.Version(),
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
	}
	if revision != "" {
		info.Revision = new(revision)
	} else if build, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range build.Settings {
			if setting.Key == "vcs.revision" && setting.Value != "" {
				info.Revision = &setting.Value
			}
		}
	}
	return info
}

func (i Info) Write(w io.Writer, structured bool) error {
	if structured {
		return json.NewEncoder(w).Encode(i)
	}
	revision := "unknown"
	if i.Revision != nil {
		revision = *i.Revision
	}
	_, err := fmt.Fprintf(w, "TangGuard %s\nRevision: %s\nGo: %s\nSQLite: %s\nPlatform: %s/%s\n",
		i.Version, revision, i.GoVersion, i.SQLiteVersion, i.OS, i.Arch)
	return err
}

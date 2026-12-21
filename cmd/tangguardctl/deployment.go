//go:build linux

package main

import (
	_ "embed"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/storage"
	"github.com/tangguard/tangguard/internal/version"
)

// Keep user input out of systemd specifiers, volume options and unit directives.
var hostPath = regexp.MustCompile(`^/[a-zA-Z0-9_./-]+$`)

func validHost(path string) bool {
	return hostPath.MatchString(path) && filepath.Clean(path) == path
}

//go:embed quadlet.tmpl
var quadlet string

//go:embed compose.tmpl
var compose string

//go:embed start.tmpl
var startInstructions string

//go:embed guide.tmpl
var guide string

func generateDeployment(dir, host, id, origin string) error {
	if !validHost(host) {
		return storage.ErrUnsafe
	}
	image := "localhost/tangguard:dev"
	if v := version.Current().Version; v != "dev" {
		image = "ghcr.io/tangguard/tangguard:" + v
	}
	unit := func(network, target, mount string) string {
		return strings.NewReplacer("@IMAGE@", image, "@HOST@", host, "@NETWORK@", network,
			"@TARGET@", target, "@MOUNT@", mount).Replace(quadlet)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return storage.ErrWrite
	}
	defer root.Close()
	// Only called on a fresh install under its directory lock. Never merge
	// with a pre-existing directory tree or truncate a destination.
	for _, path := range []string{"quadlet", "quadlet/rootless", "quadlet/system"} {
		if root.Mkdir(path, 0700) != nil {
			return storage.ErrWrite
		}
	}
	for _, file := range []struct{ name, text string }{
		{"README.md", strings.Replace(guide, "@START@", startInstructions, 1)},
		{"compose.yaml", strings.Replace(compose, "@IMAGE@", image, 1)},
		{"quadlet/rootless/tangguard.container", unit("UserNS=keep-id:uid=10001,gid=10001\nNetwork=pasta", "default", "")},
		{"quadlet/system/tangguard.container", unit("Network=bridge", "multi-user", "RequiresMountsFor="+host+"\n")},
		{"instance.env", storage.PinEnv + "=" + id + "\n" + config.PublicURLEnv + "=" + origin + "\n"},
	} {
		f, err := root.OpenFile(file.name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return storage.ErrWrite
		}
		_, err = f.WriteString(file.text)
		if err != nil || f.Sync() != nil {
			f.Close()
			return storage.ErrWrite
		}
		if f.Close() != nil {
			return storage.ErrWrite
		}
	}
	for _, path := range []string{"quadlet/rootless", "quadlet/system", "quadlet", "."} {
		d, err := root.Open(path)
		if err != nil {
			return storage.ErrUncertain
		}
		err = d.Sync()
		if d.Close() != nil || err != nil {
			return storage.ErrUncertain
		}
	}
	return nil
}

func initHint(err error, hint string) string {
	if hint != "" {
		return hint
	}
	switch err {
	case storage.ErrUnsafe:
		return "Check data/ ownership and permissions: private directories 0700, files 0600, owned by the service user. Check for links and incorrect UID mapping."
	case storage.ErrMissing:
		return "Check the installation mount. Create a dedicated directory (mode 0700) for a new installation only. Restore missing state from backup."
	case storage.ErrConfig:
		return "Check that config.yaml is a regular file, not group- or world-writable. Run tangguardctl config validate --file config.yaml."
	case storage.ErrLocked:
		return "Stop the running service or wait for the other administrator to finish. Do not remove lock files."
	case storage.ErrPin:
		return "Verify the mounted installation against the separately saved TANGGUARD_INSTANCE_ID. Set no pin for a new installation."
	case storage.ErrWrite:
		return "Check free space, a writable mount and SELinux labeling (:Z). Use --userns=keep-id:uid=10001,gid=10001 for rootless Podman or grant UID 10001 access for rootful containers."
	default:
		return "Inspect the installation offline with a compatible version before retrying. Do not replace existing data."
	}
}

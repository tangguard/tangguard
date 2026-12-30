//go:build linux

package main

import (
	_ "embed"
	"io"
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

// Both generated deployments name the container tangguard. Keep the host
// wrapper independent of the installation path and the current directory.
const hostWrapper = `#!/bin/sh
interactive=yes
if [ "$1" = backend ] && [ "$2" = pair ]; then
    for arg do
        case "$arg" in
            -h|--help) exec @ENGINE@ exec tangguard tangguardctl backend pair --help ;;
            --yes|--dry-run) interactive=no ;;
        esac
    done
    invalid() { echo 'TangGuard: invalid_pairing_transfer' >&2; exit 1; }
    # Rotate the original arguments once. Read with host authority, never
    # mount the input or pass a host path. Inspect bytes before shell string
    # conversion so NULs and extra final newlines cannot disappear.
    file=no
    for arg do
        shift
        if [ "$file" = yes ]; then
            case "$arg" in ''|--*) exit 2 ;; esac
            [ -f "$arg" ] && [ ! -L "$arg" ] || invalid
            bytes=$(LC_ALL=C od -An -v -tu1 -N11003 2>/dev/null < "$arg") || invalid
            text=$(printf '%s\n' "$bytes" | LC_ALL=C awk '
                { for (i=1; i<=NF; i++) {
                    n=$i+0
                    if (end || (cr && n!=10)) exit 1
                    if (n==13) {cr=1; continue}
                    if (n==10) {end=1; continue}
                    if (n<33 || n>126 || ++size>11000) exit 1
                    printf "%c", n
                }}
                END {if (!size || (cr && !end)) exit 1}
            ') || invalid
            case "$text" in tgcsr1_*) ;; *) invalid ;; esac
            set -- "$@" --request "$text"
            file=no
        elif [ "$arg" = --request-file ]; then
            file=yes
        else
            set -- "$@" "$arg"
        fi
    done
    [ "$file" = no ] || exit 2
fi
if [ "$interactive" = yes ] && [ -t 0 ] && [ -t 1 ]; then
    exec @ENGINE@ exec -it tangguard tangguardctl "$@"
fi
exec @ENGINE@ exec tangguard tangguardctl "$@"
`

type deploymentFile struct {
	name, text string
	mode       os.FileMode
}

func shellFiles() ([]deploymentFile, error) {
	files := []deploymentFile{
		{"shell/tangguardctl-podman", strings.ReplaceAll(hostWrapper, "@ENGINE@", "podman"), 0700},
		{"shell/tangguardctl-docker", strings.ReplaceAll(hostWrapper, "@ENGINE@", "docker"), 0700},
	}
	cmd := newRoot()
	for _, script := range []struct {
		ext   string
		write func(io.Writer) error
	}{
		{"bash", func(w io.Writer) error { return cmd.GenBashCompletionV2(w, true) }},
		{"zsh", cmd.GenZshCompletion},
		{"fish", func(w io.Writer) error { return cmd.GenFishCompletion(w, true) }},
		{"ps1", cmd.GenPowerShellCompletionWithDesc},
	} {
		var text strings.Builder
		if err := script.write(&text); err != nil {
			return nil, storage.ErrWrite
		}
		files = append(files, deploymentFile{"shell/tangguardctl." + script.ext, text.String(), 0600})
	}
	return files, nil
}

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
	files, err := shellFiles()
	if err != nil {
		return err
	}
	for _, path := range []string{"shell", "quadlet", "quadlet/rootless", "quadlet/system"} {
		if root.Mkdir(path, 0700) != nil {
			return storage.ErrWrite
		}
	}
	files = append(files, []deploymentFile{
		{"README.md", strings.Replace(guide, "@START@", startInstructions, 1), 0600},
		{"compose.yaml", strings.Replace(compose, "@IMAGE@", image, 1), 0600},
		{"quadlet/rootless/tangguard.container", unit("UserNS=keep-id:uid=10001,gid=10001\nNetwork=pasta", "default", ""), 0600},
		{"quadlet/system/tangguard.container", unit("Network=bridge", "multi-user", "RequiresMountsFor="+host+"\n"), 0600},
		{"instance.env", storage.PinEnv + "=" + id + "\n" + config.PublicURLEnv + "=" + origin + "\n", 0600},
	}...)
	for _, file := range files {
		f, err := root.OpenFile(file.name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, file.mode)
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
	for _, path := range []string{"shell", "quadlet/rootless", "quadlet/system", "quadlet", "."} {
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

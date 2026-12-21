//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/tangguard/tangguard/internal/admin"
	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/sqlite"
	"github.com/tangguard/tangguard/internal/storage"
)

// A bare init inside the service container must not mistake its working
// directory for an installation. Only an absent socket permits offline init.
func checkInitSocket(socket, pin string) (string, error) {
	if _, err := os.Lstat(socket); os.IsNotExist(err) {
		return "", nil
	}
	reply, err := admin.Query(socket, admin.Status)
	if err != nil {
		if err == admin.ErrHealth {
			return "TangGuard is running but reports unhealthy storage. Check the service logs before proceeding.", err
		}
		return "Cannot verify the local admin socket. Check tangguardctl status and the service logs before initializing.", err
	}
	if pin != "" && reply.Storage.InstanceID != pin {
		return "The running server does not match TANGGUARD_INSTANCE_ID. Check the container and saved instance ID.", storage.ErrPin
	}
	return "TangGuard is already running. Nothing was initialized.\nRun `tangguardctl status` to check the server or `tangguardctl device list` to see registered devices.", storage.ErrLocked
}

func storageCommand(args []string, out, diag io.Writer) int {
	action := args[0]
	var root, socket, host, origin string
	var jsonOutput, offline, minimal bool
	for i := 1; i < len(args); i++ {
		arg := args[i]
		switch {
		case action == "init" && arg == "--host-directory" && host == "" && !minimal && i+1 < len(args) && filepath.IsAbs(args[i+1]):
			i++
			host = args[i]
		case action == "init" && arg == "--public-url" && origin == "" && !minimal && i+1 < len(args) && args[i+1] != "" && args[i+1][0] != '-':
			i++
			origin = args[i]
		case action == "init" && arg == "--no-deployment" && !minimal && host == "" && origin == "":
			minimal = true
		case arg == "--json" && !jsonOutput:
			jsonOutput = true
		case arg == "--offline" && !offline && socket == "" && (action == "inspect" || action == "check"):
			offline = true
		case arg == "--socket" && !offline && socket == "" && action != "init" && i+1 < len(args) && filepath.IsAbs(args[i+1]):
			i++
			socket = args[i]
		case (action == "init" || offline) && root == "" && arg != "" && arg[0] != '-':
			root = arg
		default:
			fmt.Fprintln(diag, usage)
			return 2
		}
	}
	pin := os.Getenv(storage.PinEnv)
	pinned := pin != ""
	engine := sqlite.Version()
	var recoveryReady bool
	var info storage.Info
	var changed bool
	var err error
	var setup storage.InitOptions
	if action == "init" {
		if !minimal {
			if host != "" && !validHost(host) {
				fmt.Fprintln(diag, "Use --host-directory with a clean absolute host path (letters, digits, /, _, - and .), or --no-deployment.")
				return 2
			}
			setup.Validate = func(dir string, f config.File) error {
				if host == "" {
					host = dir
				}
				if !validHost(host) {
					setup.Hint = "Use a simple absolute --host-directory for Quadlet paths or --no-deployment."
					return storage.ErrUnsafe
				}
				if origin == "" {
					origin = f.Recovery.PublicURL
				}
				if origin == "" {
					origin = "http://127.0.0.1:9090"
				}
				if err := f.Recovery.CheckPublicURL(origin); err != nil {
					setup.Hint = "Invalid --public-url. Use an HTTP origin without a path or trailing slash. HTTPS requires trusted_proxies in config.yaml."
					return storage.ErrConfig
				}
				return nil
			}
			setup.Complete = func(dir, id string) error {
				return generateDeployment(dir, host, id, origin)
			}
		}
		if root == "" {
			setup.Hint, err = checkInitSocket(config.Defaults().Admin.Socket, pin)
			root = "."
		}
		if err == nil {
			info, changed, err = setup.Run(root, pin)
		}
	} else if offline {
		data := storage.DefaultDir
		if root != "" {
			data = filepath.Join(root, "data")
		}
		info, err = storage.Inspect(data, pin)
	} else {
		if socket == "" {
			socket = config.Defaults().Admin.Socket
		}
		endpoint := map[string]string{"inspect": admin.Inspect, "check": admin.Check, "status": admin.Status, "config-check": admin.ConfigCheck}[action]
		var reply admin.Response
		reply, err = admin.Query(socket, endpoint)
		if err == nil && pin != "" && pin != reply.Storage.InstanceID {
			err = storage.ErrPin
		}
		info, engine, recoveryReady, pinned = reply.Storage, reply.SQLite, reply.RecoveryReady, true
	}
	if err != nil {
		if jsonOutput {
			if json.NewEncoder(out).Encode(struct {
				Schema int    `json:"schema_version"`
				Error  string `json:"error"`
			}{1, err.Error()}) != nil {
				fmt.Fprintln(diag, "cannot write output")
			}
		} else {
			if action == "init" {
				fmt.Fprintf(diag, "%s (%s)\n", initHint(err, setup.Hint), err)
				if info.InstanceID != "" {
					fmt.Fprintf(diag, "Storage was initialized. Save instance ID %s separately. Deployment files may be incomplete; inspect before starting. Repeating init will not replace files.\n", info.InstanceID)
				}
			} else {
				fmt.Fprintln(diag, "TangGuard:", err)
			}
		}
		return 1
	}
	if action == "status" || action == "config-check" {
		if jsonOutput {
			err = json.NewEncoder(out).Encode(struct {
				Schema        int    `json:"schema_version"`
				InstanceID    string `json:"instance_id"`
				AdminReady    bool   `json:"admin_ready"`
				RecoveryReady bool   `json:"recovery_ready"`
				ConfigChecked bool   `json:"config_checked"`
			}{1, info.InstanceID, true, recoveryReady, action == "config-check"})
		} else {
			_, err = fmt.Fprintf(out, "Instance ID: %s\nAdministration ready: true\nRecovery ready: %t\nConfiguration checked: %t\n", info.InstanceID, recoveryReady, action == "config-check")
		}
	} else if jsonOutput {
		err = json.NewEncoder(out).Encode(struct {
			Schema int `json:"schema_version"`
			storage.Info
			Changed bool   `json:"changed"`
			SQLite  string `json:"sqlite_version"`
			Pinned  bool   `json:"identity_pinned"`
		}{1, info, changed, engine, pinned})
	} else if action == "init" {
		message := "Existing installation unchanged."
		if changed {
			message = "TangGuard initialized successfully."
		}
		_, err = fmt.Fprintf(out, "%s\n\nInstance ID: %s\nSave this ID separately. Review config.yaml before registering devices.\n", message, info.InstanceID)
		if err == nil && changed && !minimal {
			_, err = fmt.Fprint(out, startInstructions)
		} else if err == nil {
			_, err = fmt.Fprintf(out, "Set %s=%s in your service definition.\n", storage.PinEnv, info.InstanceID)
		}
	} else {
		_, err = fmt.Fprintf(out, "Instance ID: %s\nInitialized: %s\nDatabase schema: %d\nRevision: %d\nSQLite: %s\nChanged: %t\nIdentity pin checked: %t\n", info.InstanceID, info.CreatedAt, info.Schema, info.Revision, engine, changed, pinned)
	}
	if err != nil {
		fmt.Fprintln(diag, "cannot write output")
		return 1
	}
	return 0
}

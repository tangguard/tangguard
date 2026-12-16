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

func storageCommand(args []string, out, diag io.Writer) int {
	action := args[0]
	var root, socket string
	var jsonOutput, offline bool
	for i := 1; i < len(args); i++ {
		arg := args[i]
		switch {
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
	if action == "init" {
		if root == "" {
			root = "."
		}
		info, changed, err = storage.Init(root, pin)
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
			fmt.Fprintln(diag, "TangGuard:", err)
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
	} else {
		_, err = fmt.Fprintf(out, "Instance ID: %s\nInitialized: %s\nDatabase schema: %d\nRevision: %d\nSQLite: %s\nChanged: %t\nIdentity pin checked: %t\n", info.InstanceID, info.CreatedAt, info.Schema, info.Revision, engine, changed, pinned)
		if err == nil && action == "init" {
			_, err = fmt.Fprintf(out, "Review config.yaml and set %s=%s in the service definition.\n", storage.PinEnv, info.InstanceID)
		}
	}
	if err != nil {
		fmt.Fprintln(diag, "cannot write output")
		return 1
	}
	return 0
}

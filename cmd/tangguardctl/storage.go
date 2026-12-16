//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/tangguard/tangguard/internal/sqlite"
	"github.com/tangguard/tangguard/internal/storage"
)

func storageCommand(args []string, out, diag io.Writer) int {
	action := args[0]
	if action != "init" && action != "inspect" && action != "check" {
		fmt.Fprintln(diag, usage)
		return 2
	}
	var root string
	var jsonOutput bool
	for _, arg := range args[1:] {
		switch {
		case arg == "--json" && !jsonOutput:
			jsonOutput = true
		case root == "" && arg != "" && arg[0] != '-':
			root = arg
		default:
			fmt.Fprintln(diag, usage)
			return 2
		}
	}
	pin := os.Getenv(storage.PinEnv)
	var info storage.Info
	var changed bool
	var err error
	if action == "init" {
		if root == "" {
			root = "."
		}
		info, changed, err = storage.Init(root, pin)
	} else {
		data := storage.DefaultDir
		if root != "" {
			data = filepath.Join(root, "data")
		}
		info, err = storage.Inspect(data, pin)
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
			fmt.Fprintln(diag, "Storage:", err)
		}
		return 1
	}
	if jsonOutput {
		err = json.NewEncoder(out).Encode(struct {
			Schema int `json:"schema_version"`
			storage.Info
			Changed bool   `json:"changed"`
			SQLite  string `json:"sqlite_version"`
			Pinned  bool   `json:"identity_pinned"`
		}{1, info, changed, sqlite.Version(), pin != ""})
	} else {
		_, err = fmt.Fprintf(out, "Storage verified\nInstance ID: %s\nInitialized: %s\nDatabase schema: %d\nRevision: %d\nSQLite: %s\nChanged: %t\nIdentity pin checked: %t\n", info.InstanceID, info.CreatedAt, info.Schema, info.Revision, sqlite.Version(), changed, pin != "")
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

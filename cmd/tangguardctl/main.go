//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/version"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

const usage = `Usage: tangguardctl --help | --version | version [--json]
       tangguardctl init [DIRECTORY] [--host-directory PATH] [--public-url ORIGIN] [--json]
       tangguardctl init [DIRECTORY] --no-deployment [--json]
       tangguardctl config validate [--file PATH] [--json]
       tangguardctl status [--socket PATH] [--json]
       tangguardctl config check [--socket PATH] [--json]
       tangguardctl storage inspect|check [--socket PATH | --offline [DIRECTORY]] [--json]
       tangguardctl device create NAME (--disabled | --policy POLICY --allow-source CIDR ...) [--if-not-exists]
       tangguardctl device disable NAME
       tangguardctl device requests list [NAME]
       tangguardctl device requests approve|deny NAME ID [--reason TEXT]
       tangguardctl device denials list NAME
       tangguardctl device denials clear NAME (--source IP | --all)
       tangguardctl device purge NAME [--dry-run | --confirm-device-id ID --acknowledge-key-loss]
         [--acknowledge-missing-keys] [--reason TEXT] [--socket PATH] [--json]
       tangguardctl device enable NAME [--policy POLICY] [--allow-source CIDR ...]
       tangguardctl device source add|remove NAME CIDR
       tangguardctl device source set NAME --allow-source CIDR ...
       tangguardctl device policy set NAME --policy POLICY
       tangguardctl device keys list NAME
       tangguardctl device list | inspect NAME | rename NAME NEW_NAME | binding NAME
       Device options: [--socket PATH] [--json]
       Device mutations: [--reason TEXT] (persistent audit comment)
       Create, enable and binding: [--luks-device /dev/PATH] [--luks-slot 0..31]`

func run(args []string, stdout, stderr io.Writer) int {
	var err error
	switch {
	case len(args) == 1 && (args[0] == "--help" || args[0] == "-h"):
		_, err = fmt.Fprintln(stdout, usage)
	case len(args) == 1 && (args[0] == "version" || args[0] == "--version"):
		err = version.Current().Write(stdout, false)
	case len(args) == 2 && args[0] == "version" && args[1] == "--json":
		err = version.Current().Write(stdout, true)
	case len(args) >= 2 && args[0] == "config" && args[1] == "validate":
		return validate(args[2:], stdout, stderr)
	case len(args) >= 2 && args[0] == "device":
		return deviceCommand(args[1:], stdout, stderr)
	case len(args) >= 1 && (args[0] == "init" || args[0] == "status"):
		return storageCommand(args, stdout, stderr)
	case len(args) >= 2 && args[0] == "config" && args[1] == "check":
		return storageCommand(append([]string{"config-check"}, args[2:]...), stdout, stderr)
	case len(args) >= 2 && args[0] == "storage" && (args[1] == "inspect" || args[1] == "check"):
		return storageCommand(args[1:], stdout, stderr)
	default:
		fmt.Fprintln(stderr, usage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "cannot write output")
		return 1
	}
	return 0
}

func validate(args []string, stdout, stderr io.Writer) int {
	path := config.DefaultPath
	var jsonOutput, hasPath bool
	for len(args) > 0 {
		switch {
		case args[0] == "--json" && !jsonOutput:
			jsonOutput = true
			args = args[1:]
		case args[0] == "--file" && !hasPath && len(args) > 1 && args[1] != "" && args[1][0] != '-':
			path, hasPath = args[1], true
			args = args[2:]
		default:
			fmt.Fprintln(stderr, usage)
			return 2
		}
	}
	_, err := config.ReadFile(path)
	var writeErr error
	if jsonOutput {
		result := struct {
			SchemaVersion        int                     `json:"schema_version"`
			FileValid            bool                    `json:"file_valid"`
			RegistrationsChecked bool                    `json:"registrations_checked"`
			Error                *config.ValidationError `json:"error,omitempty"`
		}{SchemaVersion: 1, FileValid: err == nil}
		if err != nil && !errors.As(err, &result.Error) {
			result.Error = &config.ValidationError{Path: "file", Reason: "validation failed"}
		}
		writeErr = json.NewEncoder(stdout).Encode(result)
	} else if err != nil {
		fmt.Fprintln(stderr, err)
	} else {
		_, writeErr = fmt.Fprintln(stdout, "Configuration file valid; registrations not checked.")
	}
	if writeErr != nil {
		fmt.Fprintln(stderr, "cannot write output")
		return 1
	}
	if err != nil {
		return 1
	}
	return 0
}

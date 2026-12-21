//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/tangguard/tangguard/internal/config"
)

func main() {
	// Cobra can append completion errors to a shell-selected file. Never
	// open that path under the CLI's privileges (including inside a container).
	_ = os.Unsetenv("BASH_COMP_DEBUG_FILE")
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func validate(path string, jsonOutput bool, stdout, stderr io.Writer) int {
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

//go:build linux

package main

import (
	"fmt"
	"io"
	"os"

	"github.com/tangguard/tangguard/internal/version"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

const usage = "Usage: tangguardctl --help | --version | version [--json]"

func run(args []string, stdout, stderr io.Writer) int {
	var err error
	switch {
	case len(args) == 1 && (args[0] == "--help" || args[0] == "-h"):
		_, err = fmt.Fprintln(stdout, usage)
	case len(args) == 1 && (args[0] == "version" || args[0] == "--version"):
		err = version.Current().Write(stdout, false)
	case len(args) == 2 && args[0] == "version" && args[1] == "--json":
		err = version.Current().Write(stdout, true)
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

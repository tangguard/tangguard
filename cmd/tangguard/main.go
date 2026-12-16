//go:build linux

package main

import (
	"fmt"
	"io"
	"log/slog"
	"os"

	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/version"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

const usage = "Usage: tangguard [--help | --version | --config PATH]"

func run(args []string, stdout, stderr io.Writer) int {
	var err error
	switch {
	case len(args) == 0:
		return startup(config.DefaultPath, stderr)
	case len(args) == 2 && args[0] == "--config" && args[1] != "" && args[1][0] != '-':
		return startup(args[1], stderr)
	case len(args) == 1 && (args[0] == "--help" || args[0] == "-h"):
		_, err = fmt.Fprintln(stdout, usage)
	case len(args) == 1 && args[0] == "--version":
		err = version.Current().Write(stdout, false)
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

func startup(path string, stderr io.Writer) int {
	f, err := config.ReadFile(path)
	if err != nil {
		slog.New(slog.NewJSONHandler(stderr, nil)).Error("configuration rejected", "reason", err.Error())
		return 1
	}
	var level slog.Level
	if err := level.UnmarshalText([]byte(f.Logging.Level)); err != nil {
		return 1
	}
	opts := slog.HandlerOptions{Level: level}
	var handler slog.Handler = slog.NewJSONHandler(stderr, &opts)
	if f.Logging.Format == "text" {
		handler = slog.NewTextHandler(stderr, &opts)
	}
	slog.New(handler).Error("service startup is not implemented; registrations not checked")
	return 1
}

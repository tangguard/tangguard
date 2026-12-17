//go:build linux

package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/tangguard/tangguard/internal/admin"
	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/storage"
	"github.com/tangguard/tangguard/internal/version"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

const usage = `Usage: tangguard [--help | --version] [--config PATH] [--data-dir PATH]
Environment: TANGGUARD_CONFIG, TANGGUARD_DATA_DIR, TANGGUARD_INSTANCE_ID`

func run(args []string, stdout, stderr io.Writer) int {
	var err error
	switch {
	case len(args) == 1 && (args[0] == "--help" || args[0] == "-h"):
		_, err = fmt.Fprintln(stdout, usage)
	case len(args) == 1 && args[0] == "--version":
		err = version.Current().Write(stdout, false)
	default:
		var path, data string
		for len(args) > 0 {
			switch {
			case len(args) < 2 || args[1] == "" || args[1][0] == '-':
				fmt.Fprintln(stderr, usage)
				return 2
			case args[0] == "--config" && path == "":
				path = args[1]
			case args[0] == "--data-dir" && data == "":
				data = args[1]
			default:
				fmt.Fprintln(stderr, usage)
				return 2
			}
			args = args[2:]
		}
		path = bootstrapPath(path, "TANGGUARD_CONFIG", config.DefaultPath)
		data = bootstrapPath(data, "TANGGUARD_DATA_DIR", storage.DefaultDir)
		if path == "" || data == "" {
			slog.New(slog.NewJSONHandler(stderr, nil)).Error("TANGGUARD_CONFIG and TANGGUARD_DATA_DIR must not be empty when set")
			return 2
		}
		return startup(path, data, stderr)
	}
	if err != nil {
		fmt.Fprintln(stderr, "cannot write output")
		return 1
	}
	return 0
}

func startup(path, data string, stderr io.Writer) int {
	pin, pinned := os.LookupEnv(storage.PinEnv)
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		if !pinned && emptyData(data) {
			fmt.Fprintln(stderr, guidance("/usr/share/tangguard/getting-started.txt"))
		} else {
			slog.New(slog.NewJSONHandler(stderr, nil)).Error("configuration missing; check configuration and storage paths or restore the existing installation")
		}
		return 1
	}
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
	log := slog.New(handler)
	store, err := storage.Open(data, pin)
	if err != nil {
		hint := "check storage ownership, permissions and integrity"
		switch err {
		case storage.ErrPin:
			hint = "check TANGGUARD_INSTANCE_ID against the separately recorded installation ID"
		case storage.ErrMissing:
			hint = "check the data directory or restore missing state from a coordinated backup"
		}
		log.Error("storage rejected; registrations not checked", "reason", err.Error(), "hint", hint)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err = admin.Serve(ctx, f, path, store, log)
	closeErr := store.Close()
	if err != nil || closeErr != nil {
		log.Error("administration or storage unavailable")
		return 1
	}
	log.Info("administration stopped")
	return 0
}

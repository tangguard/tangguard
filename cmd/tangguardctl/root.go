//go:build linux

package main

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/version"
)

var errUsage = errors.New("invalid arguments")

func run(args []string, out, diag io.Writer) int {
	root := newRoot()
	// Cobra captures the script writer when it constructs these commands.
	root.SetOut(out)
	root.InitDefaultCompletionCmd()
	// Make the group runnable so Cobra checks NoArgs for unknown shells
	// instead of reporting success and printing help.
	completion, _, _ := root.Find([]string{"completion"})
	completion.RunE = showHelp
	completion.Long += `
For containers, link the wrapper and completion script from shell/ on a
rootless host. For rootful use, install reviewed, root-owned copies instead.
See "Shell integration" in the installation README.md. Tab queries the
running container for current command and flag names, not device data.`
	strictFlags(root)
	return execute(root, args, out, diag)
}

// Keep automation output separate from Cobra's diagnostics, which can
// include untrusted arguments. Only print paths from the command tree.
func execute(root *cobra.Command, args []string, out, diag io.Writer) int {
	root.SetOut(out)
	root.SetErr(diag)
	if len(args) == 1 && args[0] == "--version" {
		args = []string{"version"}
	}
	if len(args) == 0 {
		root.SetOut(diag)
		_ = root.Help()
		return 2
	}
	if strings.HasPrefix(args[0], "-") && !(len(args) == 1 && (args[0] == "-h" || args[0] == "--help")) {
		return usageError(root, diag)
	}
	// The completion protocol passes partial words, including "" and "--".
	if args[0] != cobra.ShellCompRequestCmd && args[0] != cobra.ShellCompNoDescRequestCmd {
		for _, arg := range args {
			// In particular, --help=false must never execute a mutation.
			if arg == "" || arg == "--" || (strings.HasPrefix(arg, "-") && strings.Contains(arg, "=")) {
				return usageError(root, diag)
			}
		}
	}
	root.SetArgs(args)
	cmd, err := root.ExecuteC()
	if err == nil {
		return 0
	}
	if errors.Is(err, errOperation) {
		return 1
	}
	return usageError(cmd, diag)
}

func usageError(cmd *cobra.Command, diag io.Writer) int {
	fmt.Fprintf(diag, "Invalid command or arguments. Run `%s --help` for usage and examples.\n", cmd.CommandPath())
	return 2
}

var errOperation = errors.New("operation failed")

func result(code int) error {
	switch code {
	case 0:
		return nil
	case 2:
		return errUsage
	default:
		return errOperation
	}
}

// Keep pflag's typed parsing, but reject last-value-wins and missing values
// such as --reason --help. StringArray is reserved for repeatable CIDRs.
type strictValue struct {
	pflag.Value
	flag *pflag.Flag
}

func (v strictValue) Set(s string) error {
	if v.flag.Changed && v.flag.Name != "allow-source" {
		return errUsage
	}
	if s == "" || s == "-h" || strings.HasPrefix(s, "--") && v.flag.Name != "confirm-device-id" && v.flag.Name != "confirm-backend-id" && v.flag.Name != "device-id" {
		return errUsage
	}
	if s == "--help" || v.flag.Name == "socket" && !filepath.IsAbs(s) {
		return errUsage
	}
	return v.Value.Set(s)
}

func strictFlags(cmd *cobra.Command) {
	cmd.InitDefaultHelpFlag()
	cmd.Flags().VisitAll(func(f *pflag.Flag) {
		f.Value = strictValue{f.Value, f}
	})
	for _, child := range cmd.Commands() {
		strictFlags(child)
	}
}

func jsonFlag(cmd *cobra.Command, value *bool) {
	cmd.Flags().BoolVar(value, "json", false, "Write machine-readable JSON")
}

func socketFlag(cmd *cobra.Command, value *string) {
	cmd.Flags().StringVar(value, "socket", config.Defaults().Admin.Socket, "Use this absolute administration socket `PATH`")
}

func showHelp(c *cobra.Command, _ []string) error { return c.Help() }

func group(name, short string) *cobra.Command {
	return &cobra.Command{Use: name, Short: short,
		Args: func(c *cobra.Command, args []string) error {
			if len(args) == 0 {
				return nil
			}
			// Only suggest known command names, never echo the input.
			if len(args[0]) <= 32 {
				if names := c.SuggestionsFor(args[0]); len(names) == 1 {
					fmt.Fprintf(c.ErrOrStderr(), "Did you mean `%s %s`?\n", c.CommandPath(), names[0])
				}
			}
			return errUsage
		},
		RunE: showHelp}
}

func addGroup(parent *cobra.Command, id, title string, children ...*cobra.Command) {
	parent.AddGroup(&cobra.Group{ID: id, Title: title})
	for _, child := range children {
		child.GroupID = id
	}
	parent.AddCommand(children...)
}

func newRoot() *cobra.Command {
	root := group("tangguardctl", "Administer TangGuard network-bound disk recovery")
	root.SilenceUsage, root.SilenceErrors = true, true
	root.CompletionOptions.SetDefaultShellCompDirective(cobra.ShellCompDirectiveNoFileComp)
	root.Example = `  tangguardctl init
  tangguardctl status
  tangguardctl device list
  tangguardctl device create --help`
	root.SetHelpCommand(&cobra.Command{
		Use: "help [command]", Short: "Show help for a command",
		RunE: func(_ *cobra.Command, args []string) error {
			target, rest, err := root.Find(args)
			if err != nil || len(rest) != 0 || target.Hidden {
				return errUsage
			}
			return target.Help()
		},
	})
	var versionJSON, validateJSON bool
	var path string
	v := &cobra.Command{Use: "version", Short: "Show version and build information (also --version)", Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if err := version.Current().Write(c.OutOrStdout(), versionJSON); err != nil {
				fmt.Fprintln(c.ErrOrStderr(), "cannot write output")
				return errOperation
			}
			return nil
		}}
	jsonFlag(v, &versionJSON)
	cfg := group("config", "Validate configuration and check registered devices")
	validateCmd := &cobra.Command{
		Use: "validate", Short: "Validate a YAML file offline without checking registrations",
		Example: "  tangguardctl config validate --file config.yaml", Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if strings.HasPrefix(path, "-") {
				return errUsage
			}
			return result(validate(path, validateJSON, c.OutOrStdout(), c.ErrOrStderr()))
		}}
	jsonFlag(validateCmd, &validateJSON)
	validateCmd.Flags().StringVar(&path, "file", config.DefaultPath, "Read YAML from `PATH`")
	cfg.AddCommand(validateCmd, newStorageCommand("config-check", "check", "Check configuration against the running server's registrations"))
	store := group("storage", "Inspect persistent state or check its health")
	store.AddCommand(newStorageCommand("inspect", "inspect", "Show installation identity and schema"),
		newStorageCommand("check", "check", "Check storage integrity"))
	addGroup(root, "start", "Getting started:",
		newStorageCommand("status", "status", "Show server readiness and operational history usage"),
		newStorageCommand("init", "init", "Initialize an installation and generate deployment files"))
	addGroup(root, "admin", "Administration:", cfg, store, newDeviceCommand(deviceCommand, purgeCommand), newBackendCommand(), newHistoryCommand())
	addGroup(root, "info", "Additional commands:", v)
	root.SetHelpCommandGroupID("info")
	root.SetCompletionCommandGroupID("info")
	return root
}

func newStorageCommand(action, name, short string) *cobra.Command {
	var o storageOptions
	cmd := &cobra.Command{Use: name, Short: short, Args: cobra.NoArgs}
	jsonFlag(cmd, &o.json)
	f := cmd.Flags()
	if action == "init" {
		cmd.Use += " [DIRECTORY]"
		cmd.Args = cobra.MaximumNArgs(1)
		cmd.Long = `Initialize an empty directory or one containing only config.yaml.
The default is the current directory after checking for a running server.
Save the instance ID separately. Existing installations are not rewritten.
Generated Compose and Quadlet files publish only on localhost.
See README.md for optional host wrappers and shell completion scripts.`
		cmd.Example = `  tangguardctl init
  tangguardctl init /install --host-directory /srv/tangguard
  tangguardctl init /srv/tangguard --public-url http://tang.example.com:9090
  tangguardctl init /srv/tangguard --no-deployment`
		f.StringVar(&o.host, "host-directory", "", "Absolute host `PATH` for Quadlets when initializing inside a container")
		f.StringVar(&o.origin, "public-url", "", "Advertised HTTP(S) `ORIGIN` for Clevis (default http://127.0.0.1:9090; HTTPS requires trusted proxies)")
		f.BoolVar(&o.minimal, "no-deployment", false, "Skip deployment files; incompatible with --host-directory and --public-url")
		cmd.MarkFlagsMutuallyExclusive("no-deployment", "host-directory")
		cmd.MarkFlagsMutuallyExclusive("no-deployment", "public-url")
	} else {
		socketFlag(cmd, &o.socket)
		if action == "inspect" || action == "check" {
			cmd.Use += " [DIRECTORY]"
			cmd.Args = cobra.MaximumNArgs(1)
			f.BoolVar(&o.offline, "offline", false, "Read stopped storage directly (DIRECTORY/data or /var/lib/tangguard); excludes --socket")
			cmd.MarkFlagsMutuallyExclusive("offline", "socket")
			cmd.Example = "  tangguardctl storage " + name + "\n  tangguardctl storage " + name + " --offline /srv/tangguard"
		}
	}
	cmd.RunE = func(c *cobra.Command, args []string) error {
		if len(args) > 0 {
			if action != "init" && !o.offline || strings.HasPrefix(args[0], "-") {
				return errUsage
			}
			o.root = args[0]
		}
		if strings.HasPrefix(o.origin, "-") {
			return errUsage
		}
		return result(storageCommand(action, o, c.OutOrStdout(), c.ErrOrStderr()))
	}
	return cmd
}

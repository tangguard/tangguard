//go:build linux

package main

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"

	"github.com/spf13/cobra"

	"github.com/tangguard/tangguard/internal/storage"
)

type deviceRunner func(storage.Request, options, io.Writer, io.Writer) int
type purgeRunner func(storage.Request, purgeOptions, io.Writer, io.Writer) int

var diskPath = regexp.MustCompile(`^/dev/[a-zA-Z0-9_+./:-]+$`)

const sourceHelp = `Use /32 for one IPv4 host or /128 for one IPv6 host. For a subnet, use
its network address (192.168.0.0/24). Do not overlap ranges. Unattended
recovery cannot allow every address in an IP family.`

func newDeviceCommand(runDevice deviceRunner, runPurge purgeRunner) *cobra.Command {
	device := group("device", "Manage registered devices, recovery policies and approvals")
	device.Example = `  tangguardctl device list
  tangguardctl device inspect laptop
  tangguardctl device requests list`
	requests := group("requests", "Review and decide protected recovery requests")
	denials := group("denials", "Review or clear persistent source denials")
	sources := group("source", "Manage permitted recovery networks")
	sources.Long = sources.Short + ".\n\n" + sourceHelp
	keys := group("keys", "Inspect Tang keys and rotation recommendations")
	addGroup(device, "devices", "Device management:", newPurgeCommand(runPurge))
	addGroup(device, "recovery", "Recovery:", requests, denials)
	addGroup(device, "config", "Configuration:", sources, keys)

	// Each leaf owns its flags and request. The daemon shares the final
	// request validator; client-only binding options never enter the request.
	add := func(parent *cobra.Command, use, short, example string, count int) *cobra.Command {
		cmd := &cobra.Command{Use: use, Short: short, Args: cobra.ExactArgs(count)}
		parent.AddCommand(cmd)
		action := cmd.Name()
		if parent != device {
			action = parent.Name() + "." + action
		} else if action == "binding" {
			cmd.GroupID = "recovery"
		} else {
			cmd.GroupID = "devices"
		}
		cmd.Example = "  " + cmd.CommandPath() + example
		r := storage.Request{Action: action}
		var o options
		var reason, slot, enabled, volumes string
		jsonFlag(cmd, &o.json)
		socketFlag(cmd, &o.socket)
		f := cmd.Flags()
		switch action {
		case "list", "inspect", "binding", "keys.list", "requests.list", "denials.list":
		default:
			f.StringVar(&reason, "reason", "", "Record `TEXT` in the audit history (do not include secrets)")
		}
		if action == "create" || action == "set" || action == "binding" {
			f.StringVar(&o.disk, "luks-device", "", "Client device `PATH` for printed binding instructions only")
			f.StringVar(&slot, "luks-slot", "", "Client keyslot `NUMBER` from 0 to 31 for binding instructions")
		}
		if action == "create" || action == "set" {
			f.StringVar(&volumes, "volumes", "", "Expected encrypted volumes (`1–255`); one recovery permit per volume per approval")
			f.StringVar(&r.Policy, "policy", "", "Use policy `NAME` from config.yaml")
			f.StringArrayVar(&r.Sources, "allow-source", nil, "Allow source `CIDR` (repeat for up to 32 networks)")
		}
		switch action {
		case "list":
			f.BoolVar(&o.wide, "wide", false, "Include allowed sources, device IDs and disable reasons in text output")
		case "set":
			f.StringVar(&r.NewName, "name", "", "Rename to `NAME` without changing the URL or keys")
			f.StringVar(&enabled, "enabled", "", "Set recovery and advertisement availability (`true|false`)")
		case "create":
			f.BoolVar(&r.Disabled, "disabled", false, "Provision keys without a policy, sources or binding instructions")
			f.BoolVar(&r.IfAbsent, "if-not-exists", false, "Accept an existing registration with identical settings")
		case "requests.list":
			cmd.Args = cobra.MaximumNArgs(1)
		case "denials.clear":
			f.StringVar(&r.Source, "source", "", "Clear the denial for one exact `IP` address")
			f.BoolVar(&r.All, "all", false, "Clear all denials for this device")
		}
		cmd.RunE = func(c *cobra.Command, args []string) error {
			r.Pin = os.Getenv(storage.PinEnv)
			if volumes != "" {
				n, err := strconv.Atoi(volumes)
				if err != nil || n < 1 || n > 255 || strconv.Itoa(n) != volumes {
					return errUsage
				}
				r.Volumes = n
			}
			if len(args) > 0 {
				r.Name = args[0]
			}
			switch action {
			case "requests.approve", "requests.deny":
				r.RequestID = args[1]
			case "set":
				if f.Changed("name") && r.NewName == "" || f.Changed("policy") && r.Policy == "" {
					return errUsage
				}
				if f.Changed("enabled") {
					if enabled != "true" && enabled != "false" {
						return errUsage
					}
					value := enabled == "true"
					r.Enabled = &value
				}
				if enabled != "true" && (o.disk != "" || slot != "") {
					return errUsage
				}
			case "source.add", "source.remove":
				r.Sources = []string{args[1]}
			}
			if reason != "" {
				r.Reason = &reason
			}
			if !r.Valid() || r.Disabled && (o.disk != "" || slot != "") {
				return errUsage
			}
			if o.disk != "" && (!diskPath.MatchString(o.disk) || filepath.Clean(o.disk) != o.disk || o.disk == "/dev/DEVICE") {
				return errUsage
			}
			if slot != "" {
				n, err := strconv.Atoi(slot)
				if err != nil || n < 0 || n > 31 || strconv.Itoa(n) != slot {
					return errUsage
				}
				o.slot = &n
			}
			return result(runDevice(r, o, c.OutOrStdout(), c.ErrOrStderr()))
		}
		return cmd
	}

	create := add(device, "create NAME", "Register a device with independent Tang keys", "", 1)
	create.Long = `Register a device with independent signing and exchange keys.
Always supply --volumes. Also supply --policy and at least one --allow-source,
or use --disabled to stage the registration.
The examples use the starter policies. Set TANGGUARD_PUBLIC_URL on the
server to generate Clevis instructions.

` + sourceHelp
	create.Example = `  # Require approval for a single host
  tangguardctl device create laptop --volumes 1 --policy manual --allow-source 192.168.0.2/32

  # Allow unattended recovery from a trusted subnet
  tangguardctl device create nas --volumes 1 --policy unattended --allow-source 192.168.0.0/24

  # Allow two networks
  tangguardctl device create desktop --volumes 1 --policy manual \
    --allow-source 192.168.0.0/24 --allow-source 10.0.0.0/24

  # Prepare keys without enabling recovery
  tangguardctl device create spare --volumes 1 --disabled`
	list := add(device, "list", "List devices, health and recovery state", " --wide", 0)
	list.Long = list.Short + ". DENIED counts blocked sources. Use --wide to see allowed networks."
	add(device, "inspect NAME", "Show device details and recovery state", " laptop", 1)
	set := add(device, "set NAME", "Update device properties atomically", "", 1)
	set.Long = `Update one or more properties together. Omitted properties are preserved.
Changing --volumes cancels pending requests and revokes unused permits.
Supplying --allow-source replaces the entire list. Disabling cancels recovery,
revokes permits and clears denials. Binding options require --enabled true.

` + sourceHelp
	set.Example = `  tangguardctl device set laptop --name notebook
  tangguardctl device set notebook --enabled false --reason "Retired"
  tangguardctl device set nas --enabled true --policy manual --allow-source 192.168.0.2/32`
	binding := add(device, "binding NAME", "Show Clevis binding instructions for an enabled device", " laptop --luks-device /dev/example", 1)
	binding.Long = `Print instructions without touching a disk. Verify the advertised URL
and signing thumbprint before binding. Keep a tested manual recovery method.`
	add(keys, "list NAME", "Show key inventory and rotation recommendations", " laptop", 1)
	add(sources, "add NAME CIDR", "Allow another source network", " laptop 192.168.0.2/32", 2)
	add(sources, "remove NAME CIDR", "Remove an exact source network", " laptop 192.168.0.2/32", 2)
	add(denials, "list NAME", "List denied IP addresses", " laptop", 1)
	add(denials, "clear NAME", "Remove persistent denials using --source or --all", " laptop --source 192.168.0.2", 1)
	add(requests, "list [NAME]", "Show requests and current decision IDs for one or all devices", "", 0)
	for _, decision := range []struct{ name, short string }{
		{"approve", "Grant a matching recovery retry for the selected source and key"},
		{"deny", "Persistently deny the selected source address"},
	} {
		cmd := add(requests, decision.name+" NAME ID", decision.short, " laptop A7K2M9W4RQ", 2)
		cmd.Long = decision.short + ".\nUse the current ten-character ID from tangguardctl device requests list."
	}
	return device
}

func newPurgeCommand(runPurge purgeRunner) *cobra.Command {
	cmd := &cobra.Command{
		Use: "purge NAME", Short: "Permanently delete a disabled device and its keys",
		Long: `Permanently delete a disabled registration and its recovery keys.
Verify independent recovery for every affected volume. Start with --dry-run.
Confirm interactively at a terminal or supply both --confirm-device-id and
--acknowledge-key-loss. JSON mode requires explicit confirmation or --dry-run.`,
		Example: "  tangguardctl device purge laptop --dry-run", Args: cobra.ExactArgs(1),
	}
	var o purgeOptions
	var reason string
	jsonFlag(cmd, &o.json)
	socketFlag(cmd, &o.socket)
	f := cmd.Flags()
	f.BoolVar(&o.dry, "dry-run", false, "Preview the deletion without making changes")
	f.BoolVar(&o.loss, "acknowledge-key-loss", false, "Accept permanent loss of recovery keys")
	f.BoolVar(&o.missing, "acknowledge-missing-keys", false, "Acknowledge missing keys identified by the preview")
	f.StringVar(&o.id, "confirm-device-id", "", "Confirm the exact device `ID` from the preview")
	f.StringVar(&reason, "reason", "", "Record `TEXT` in the audit history")
	cmd.RunE = func(c *cobra.Command, args []string) error {
		r := storage.Request{Action: "purge.preview", Name: args[0], Pin: os.Getenv(storage.PinEnv)}
		if reason != "" {
			o.reason = &reason
		}
		if !o.valid() || !r.Valid() {
			return errUsage
		}
		return result(runPurge(r, o, c.OutOrStdout(), c.ErrOrStderr()))
	}
	return cmd
}

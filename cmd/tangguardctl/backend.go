//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/tangguard/tangguard/internal/admin"
	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/storage"
)

func newBackendCommand() *cobra.Command {
	g := group("backend", "Manage backend registrations, credentials and access")
	g.AddCommand(newPairCommand())
	addLifecycleCommands(g)
	for _, spec := range []struct{ use, short, detail, example string }{
		{"init", "Initialize managed PKI for the configured backend listener", "Enable backend in config.yaml and restart first. A healthy installation is unchanged. Missing or damaged credentials require reconciliation.", "init"},
		{"list", "List registered backends, connections and credential expiry", "Only enrolled aliases appear here. A ready connection has completed the handshake. Use backend access to preview an unenrolled alias.", "list --json"},
		{"show NAME", "Inspect a registered backend and its certificate", "Show the immutable ID, suspension, certificate fingerprint and UTC validity period.", "show homeassistant"},
		{"access NAME", "Review configured and effective device permissions", "Use the active policies, including policies without devices. No enrollment or certificate request is required. Effective permissions do not imply a live session.", "access homeassistant --json"},
	} {
		var o options
		c := &cobra.Command{Use: spec.use, Short: spec.short, Long: spec.short + ".\n" + spec.detail,
			Example: "  tangguardctl backend " + spec.example, Args: cobra.NoArgs,
			RunE: func(c *cobra.Command, args []string) error {
				r := storage.BackendRequest{Action: c.Name(), Pin: os.Getenv(storage.PinEnv)}
				if len(args) == 1 {
					r.Alias = args[0]
				}
				if !r.Valid() {
					return errUsage
				}
				out, diag := c.OutOrStdout(), c.ErrOrStderr()
				res, err := admin.BackendQuery(o.socket, r)
				if err != nil {
					if !o.json && r.Action == "init" {
						switch err {
						case storage.ErrConfig:
							fmt.Fprintln(diag, "Check the backend listener configuration and restart to apply changes.")
						case storage.ErrKeys:
							fmt.Fprintln(diag, "Check the configured hostname and reconcile PKI storage. Do not delete existing keys.")
						}
					}
					return result(deviceError(out, diag, o.json, err))
				}
				if err := writeBackend(out, res, r.Action, o.json); err != nil {
					fmt.Fprintln(diag, "cannot write output")
					return errOperation
				}
				return nil
			}}
		if c.Name() == "show" || c.Name() == "access" {
			c.Args = cobra.ExactArgs(1)
		}
		socketFlag(c, &o.socket)
		jsonFlag(c, &o.json)
		g.AddCommand(c)
	}
	return g
}

func writeBackend(out io.Writer, res admin.Response, action string, machine bool) error {
	b := res.Backend
	if machine {
		return json.NewEncoder(out).Encode(struct {
			Schema   int    `json:"schema_version"`
			Instance string `json:"instance_id"`
			Revision int64  `json:"revision"`
			Changed  bool   `json:"changed"`
			*storage.BackendReport
		}{1, res.Storage.InstanceID, res.Storage.Revision, res.Changed, b})
	}
	var buf bytes.Buffer
	if action == "init" {
		if res.Changed {
			fmt.Fprintln(&buf, "Initialized managed backend credentials. Include data/pki in coordinated backups.")
		} else {
			fmt.Fprintln(&buf, "Backend credentials already initialized. No changes.")
		}
	}
	origin := b.Origin
	if !b.ListenerConfigured {
		origin = "disabled"
	}
	sessions := "unavailable"
	if b.SessionsAvailable {
		sessions = "listening (no application capabilities)"
	}
	fmt.Fprintf(&buf, "Listener configuration: %s\nPKI: %s (generation %d)\nRemote sessions: %s\n", origin, b.PKI, b.Generation, sessions)
	if b.PKI == "invalid" {
		fmt.Fprintln(&buf, "Check the configured hostname and reconcile private PKI storage before use.")
	}
	if action == "list" && len(b.Registrations) == 0 {
		fmt.Fprintln(&buf, "No registered backends.")
	}
	w := tabwriter.NewWriter(&buf, 0, 4, 2, ' ', 0)
	if len(b.Registrations) > 0 {
		fmt.Fprintln(w, "NAME\tSTATE\tCONNECTION\tSUSPENDED\tBACKEND ID\tEXPIRES (UTC)")
		for _, row := range b.Registrations {
			fmt.Fprintf(w, "%s\t%s\t%s\t%t\t%s\t%s\n", row.Alias, row.State, row.Connection, row.Suspended, row.ID, row.ValidUntil)
		}
		w.Flush()
		if action == "show" {
			r := b.Registrations[0]
			fmt.Fprintf(&buf, "Credential revision: %d\n", r.CredentialRevision)
			if r.Pin != "" {
				fmt.Fprintf(&buf, "Issuer generation: %d\nValid from: %s\nCertificate SHA-256: %s\n", r.Generation, r.ValidFrom, r.Pin)
			}
		}
	}
	if a := b.Access; a != nil {
		if !a.Enrolled {
			fmt.Fprintf(&buf, "%s: not enrolled\n", a.Alias)
		}
		fmt.Fprintf(&buf, "Configured devices: %d. Effective devices: %d.\n", a.Configured, a.Effective)
		if len(a.Policies) == 0 {
			fmt.Fprintln(&buf, "No matching policies.")
		}
		for _, p := range a.Policies {
			fmt.Fprintf(&buf, "\nPolicy %s\n  Configured: %s\n", p.Name, roles(p.Configured))
			if len(p.Devices) == 0 {
				fmt.Fprintln(&buf, "  No assigned devices.")
			}
			for _, d := range p.Devices {
				fmt.Fprintf(&buf, "  %s (%s, enabled=%t)\n    Effective: %s\n", d.Name, d.ID, d.Enabled, roles(d.Effective))
			}
		}
	}
	_, err := buf.WriteTo(out)
	return err
}

func roles(p config.Permissions) string {
	return fmt.Sprintf("observe=%t respond=%t override=%t", p.Observe, p.Respond, p.AllowOverride)
}

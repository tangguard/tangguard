//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/tangguard/tangguard/internal/admin"
	"github.com/tangguard/tangguard/internal/storage"
)

type lifecycleOptions struct {
	socket, id string
	dry, json  bool
}

func addLifecycleCommands(group *cobra.Command) {
	for _, spec := range []struct{ name, short, detail string }{
		{"suspend", "Immediately block backend access", "Preserve the registration and credentials. Expiry continues."},
		{"resume", "Immediately lift a backend suspension", "Restore configured permissions only if the credential has not been revoked."},
		{"revoke", "Invalidate backend credentials", "Keep the backend ID and any suspension. Recovery requires a fresh request and pair --replace --reactivate."},
		{"remove", "Permanently end a backend registration", "Invalidate credentials and retire the ID. YAML permissions remain and apply to a new enrollment."},
	} {
		var o lifecycleOptions
		r := storage.BackendRequest{Action: spec.name}
		c := &cobra.Command{Use: spec.name + " NAME", Short: spec.short, Long: spec.short + ".\n" + spec.detail,
			Example: "  tangguardctl backend " + spec.name + " homeassistant", Args: cobra.ExactArgs(1)}
		socketFlag(c, &o.socket)
		jsonFlag(c, &o.json)
		if r.Destructive() {
			c.Long += "\nReview with --dry-run. Confirm interactively or supply --confirm-backend-id.\nJSON requires an explicit ID or --dry-run."
			c.Example += " --dry-run"
			c.Flags().BoolVar(&o.dry, "dry-run", false, "Preview the affected registration without changing it")
			c.Flags().StringVar(&o.id, "confirm-backend-id", "", "Authorize this exact backend `ID` instead of prompting")
		}
		c.RunE = func(c *cobra.Command, args []string) error {
			r.Alias, r.Pin = args[0], os.Getenv(storage.PinEnv)
			if !r.Valid() || o.id != "" && (o.dry || !storage.ValidBackendID(o.id)) || r.Destructive() && o.json && !o.dry && o.id == "" {
				return errUsage
			}
			out, diag := c.OutOrStdout(), c.ErrOrStderr()
			res, err := o.run(r, diag, admin.BackendQuery, confirmBackend)
			if err != nil {
				return result(deviceError(out, diag, o.json, err))
			}
			if err := o.write(out, res); err != nil {
				fmt.Fprintln(diag, "cannot write output")
				return errOperation
			}
			return nil
		}
		group.AddCommand(c)
	}
}

func lifecycleReview(info storage.Info, l *storage.BackendLifecycle) string {
	warning := "Revoke credentials. The backend ID and any suspension will be preserved."
	if l.Action == "remove" {
		warning = "Permanently remove this registration and invalidate its credentials.\nYAML permissions remain. Re-enrollment creates a new backend ID."
	}
	return fmt.Sprintf("%s\nInstallation: %s\nBackend: %s\nBackend ID: %s\nState: %s (suspended=%t)\nConfigured devices: %d\n",
		warning, info.InstanceID, l.Alias, l.ID, l.State, l.Suspended, l.Configured)
}

func (o lifecycleOptions) run(r storage.BackendRequest, diag io.Writer, query func(string, storage.BackendRequest) (admin.Response, error), confirm func(string, io.Writer, string) bool) (admin.Response, error) {
	res, err := query(o.socket, r)
	if err != nil || !r.Destructive() || o.dry {
		return res, err
	}
	l := res.Backend.Lifecycle
	if o.id != "" {
		if o.id != l.ID {
			return admin.Response{}, storage.ErrStale
		}
	} else {
		prompt := lifecycleReview(res.Storage, l)
		phrase := ""
		if r.Action == "remove" {
			phrase = "remove " + r.Alias
			prompt += fmt.Sprintf("Type %q to confirm: ", phrase)
		} else {
			prompt += "Revoke credentials? [y/N]: "
		}
		if !confirm(prompt, diag, phrase) {
			return admin.Response{}, errors.New("backend_cancelled")
		}
	}
	r.Pin = res.Storage.InstanceID
	r.Confirm = &storage.BackendConfirmation{ID: l.ID, Digest: l.Digest}
	return query(o.socket, r)
}

func (o lifecycleOptions) write(out io.Writer, res admin.Response) error {
	l := *res.Backend.Lifecycle
	if o.json {
		l.Digest = ""
		return json.NewEncoder(out).Encode(struct {
			Schema   int    `json:"schema_version"`
			Instance string `json:"instance_id"`
			Revision int64  `json:"revision"`
			Dry      bool   `json:"dry_run"`
			Changed  bool   `json:"changed"`
			storage.BackendLifecycle
		}{1, res.Storage.InstanceID, res.Storage.Revision, o.dry, res.Changed, l})
	}
	if o.dry {
		_, err := fmt.Fprint(out, "Dry run: no changes.\n", lifecycleReview(res.Storage, &l))
		return err
	}
	_, err := fmt.Fprintf(out, "Backend %s (%s): %s (suspended=%t)\n", l.Alias, l.ID, l.State, l.Suspended)
	return err
}

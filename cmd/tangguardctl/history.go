//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/tangguard/tangguard/internal/admin"
	"github.com/tangguard/tangguard/internal/storage"
)

func newHistoryCommand() *cobra.Command {
	var req storage.HistoryRequest
	var o options
	var limit string
	cmd := &cobra.Command{
		Use: "history [DEVICE]", Short: "Show recent approval and recovery events",
		Long: `Show retained operational events, newest first in UTC.
DEVICE selects a current name. Use --device-id instead for a specific
registration, including a deleted device. A successful Tang response
does not prove a disk unlocked. History is best effort, not an audit log.`,
		Example: `  tangguardctl history
  tangguardctl history desktop --limit 50 --wide
  tangguardctl history --device-id DEVICE_ID --json`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			if len(args) == 1 {
				req.Name = args[0]
			}
			n, err := strconv.ParseUint(limit, 10, 16)
			req.Limit = int(n)
			if err != nil || !req.Valid() {
				return errUsage
			}
			out, diag := c.OutOrStdout(), c.ErrOrStderr()
			res, err := admin.HistoryQuery(o.socket, req)
			if pin := os.Getenv(storage.PinEnv); err == nil && pin != "" && pin != res.Storage.InstanceID {
				err = storage.ErrPin
			}
			if err != nil {
				return result(deviceError(out, diag, o.json, err))
			}
			if err := writeHistory(out, res, o); err != nil {
				fmt.Fprintln(diag, "cannot write output")
				return errOperation
			}
			return nil
		},
	}
	socketFlag(cmd, &o.socket)
	jsonFlag(cmd, &o.json)
	cmd.Flags().StringVar(&req.DeviceID, "device-id", "", "Select an immutable registration `ID` instead of DEVICE")
	cmd.Flags().StringVar(&limit, "limit", "20", "Return at most `N` events (1–1000)")
	cmd.Flags().BoolVar(&o.wide, "wide", false, "Include IDs, approval mode, decision origin and permits in text output")
	return cmd
}

func writeHistory(out io.Writer, res admin.Response, o options) error {
	if o.json {
		return json.NewEncoder(out).Encode(struct {
			Schema     int    `json:"schema_version"`
			InstanceID string `json:"instance_id"`
			*storage.LocalHistory
		}{1, res.Storage.InstanceID, res.History})
	}
	if len(res.History.Events) == 0 {
		_, err := fmt.Fprintln(out, "No retained events.")
		return err
	}
	var text strings.Builder
	w := tabwriter.NewWriter(&text, 0, 0, 2, ' ', 0)
	fmt.Fprint(w, "TIME (UTC)\tDEVICE\tEVENT\tSOURCE")
	if o.wide {
		fmt.Fprint(w, "\tEVENT ID\tDEVICE ID\tMODE\tORIGIN\tPERMITS")
	}
	fmt.Fprintln(w)
	for _, e := range res.History.Events {
		name := e.DeviceName
		if e.CurrentName != nil && *e.CurrentName != name {
			name += " → " + *e.CurrentName
		}
		if e.Status != "enabled" {
			name += " (" + e.Status + ")"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s", e.OccurredAt.UTC().Format("2006-01-02 15:04:05"), name, e.Kind, e.Source)
		if o.wide {
			permits := "-"
			if e.Permits != 0 {
				permits = strconv.Itoa(int(e.Permits))
			}
			mode, origin := e.Mode, e.Origin
			if mode == "" {
				mode = "-"
			}
			if origin == "" {
				origin = "-"
			}
			fmt.Fprintf(w, "\t%d\t%s\t%s\t%s\t%s", e.ID, e.DeviceID, mode, origin, permits)
		}
		fmt.Fprintln(w)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	_, err := io.WriteString(out, text.String())
	return err
}

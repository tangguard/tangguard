//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/tangguard/tangguard/internal/admin"
	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/storage"
)

type options struct {
	socket, disk string
	slot         *int
	json         bool
}

var diskPath = regexp.MustCompile(`^/dev/[a-zA-Z0-9_+./:-]+$`)

func parseDevice(args []string) (storage.Request, options, bool) {
	r := storage.Request{Action: args[0], Pin: os.Getenv(storage.PinEnv)}
	o := options{socket: config.Defaults().Admin.Socket}
	args = args[1:]
	if strings.Contains(r.Action, ".") {
		return r, o, false
	}
	if r.Action == "source" || r.Action == "policy" || r.Action == "keys" || r.Action == "denials" || r.Action == "requests" {
		if len(args) == 0 {
			return r, o, false
		}
		r.Action += "." + args[0]
		args = args[1:]
	}
	if r.Action != "list" && len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		r.Name, args = args[0], args[1:]
	}
	if (r.Action == "requests.approve" || r.Action == "requests.deny") && len(args) > 0 {
		r.RequestID, args = args[0], args[1:]
	}
	if r.Action == "rename" && len(args) > 0 {
		r.NewName, args = args[0], args[1:]
	}
	if r.Action == "source.add" || r.Action == "source.remove" {
		if len(args) == 0 || strings.HasPrefix(args[0], "-") {
			return r, o, false
		}
		r.Sources = []string{args[0]}
		args = args[1:]
	}
	seen := map[string]bool{}
	for len(args) > 0 {
		opt := args[0]
		args = args[1:]
		if seen[opt] && opt != "--allow-source" {
			return r, o, false
		}
		seen[opt] = true
		switch opt {
		case "--all":
			r.All = true
		case "--json":
			o.json = true
		case "--disabled", "--if-not-exists":
			if r.Action != "create" {
				return r, o, false
			}
			if opt == "--disabled" {
				r.Disabled = true
			} else {
				r.IfAbsent = true
			}
		default:
			if len(args) == 0 || args[0] == "" || strings.HasPrefix(args[0], "--") {
				return r, o, false
			}
			v := args[0]
			args = args[1:]
			switch opt {
			case "--source":
				r.Source = v
			case "--reason":
				r.Reason = &v
			case "--socket":
				if !filepath.IsAbs(v) {
					return r, o, false
				}
				o.socket = v
			case "--policy":
				r.Policy = v
			case "--allow-source":
				r.Sources = append(r.Sources, v)
			case "--luks-device":
				if !diskPath.MatchString(v) || filepath.Clean(v) != v || v == "/dev/DEVICE" {
					return r, o, false
				}
				o.disk = v
			case "--luks-slot":
				n, err := strconv.Atoi(v)
				if err != nil || n < 0 || n > 31 || strconv.Itoa(n) != v {
					return r, o, false
				}
				o.slot = &n
			default:
				return r, o, false
			}
		}
	}
	if (o.disk != "" || o.slot != nil) && (r.Disabled || (r.Action != "binding" && r.Action != "create" && r.Action != "enable")) {
		return r, o, false
	}
	return r, o, r.Valid()
}

type tangConfig struct {
	URL   string `json:"url"`
	Thumb string `json:"thp"`
}
type binding struct {
	Pin     string     `json:"pin"`
	Device  *string    `json:"device"`
	Slot    *int       `json:"slot"`
	Config  tangConfig `json:"config"`
	Command *string    `json:"command"`
	Argv    []string   `json:"argv"`
}

// Neither the client device nor the slot is sent to the server.
func makeBinding(d storage.Device, o options) (*binding, string) {
	if !d.Enabled || !d.Healthy || d.Signing == "" || d.URL == "" {
		return nil, ""
	}
	b := &binding{Pin: "tang", Slot: o.slot, Config: tangConfig{d.URL, d.Signing}}
	raw, _ := json.Marshal(b.Config)
	disk := o.disk
	if disk == "" {
		disk = "/dev/DEVICE"
	}
	args := []string{"clevis", "luks", "bind", "-d", disk}
	if o.slot != nil {
		args = append(args, "-s", strconv.Itoa(*o.slot))
	}
	args = append(args, b.Pin)
	// All preceding arguments are fixed tokens, decimal or a restricted path.
	command := strings.Join(args, " ") + " '" + strings.ReplaceAll(string(raw), "'", "'\\''") + "'"
	if o.disk != "" {
		b.Device = &disk
		b.Command = &command
		b.Argv = append(args, string(raw))
	}
	return b, command
}

func deviceCommand(args []string, out, diag io.Writer) int {
	if args[0] == "purge" {
		return purgeCommand(args[1:], out, diag)
	}
	r, o, ok := parseDevice(args)
	if !ok {
		fmt.Fprintln(diag, usage)
		return 2
	}
	res, err := admin.DeviceQuery(o.socket, r)
	if err != nil {
		if !o.json && (err == storage.ErrConfig || err == storage.ErrRequest) {
			if hint := sourceHint(r); hint != "" {
				fmt.Fprintf(diag, "TangGuard: %s (%s)\n", hint, err)
				return 1
			}
		}
		return deviceError(out, diag, o.json, err)
	}
	if err = writeDevices(out, r.Action, res, o); err != nil {
		fmt.Fprintln(diag, "cannot write output")
		return 1
	}
	return 0
}

// Explain rejected input without guessing the policy mode from its name,
// echoing arbitrary arguments, or normalizing a host into a wider network.
func sourceHint(r storage.Request) string {
	if len(r.Sources) == 0 {
		return ""
	}
	for _, raw := range r.Sources {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			if a, e := netip.ParseAddr(raw); e == nil && a.Zone() == "" && !a.Is4In6() {
				return fmt.Sprintf("Missing CIDR prefix length. For this host alone, use %s/%d.", a, a.BitLen())
			}
			return "Use an IPv4 or IPv6 CIDR such as 192.0.2.10/32 or 2001:db8::1/128, without a zone or mapped IPv4 address."
		}
		if p.Addr().Is4In6() {
			return "IPv4-mapped IPv6 sources are not supported. Use a native IPv4 CIDR instead."
		}
		if p != p.Masked() {
			return fmt.Sprintf("%s has host bits set. Use %s/%d for just this host, or %s for the entire network.", p, p.Addr(), p.Addr().BitLen(), p.Masked())
		}
	}
	all, err := config.SourceCoverage(r.Sources)
	if err != nil {
		return "Source networks overlap. Remove duplicate CIDRs and ranges already covered by another source."
	}
	if all != 0 && r.Action != "source.remove" {
		family := "IPv4 and IPv6"
		switch all {
		case config.IPv4:
			family = "IPv4"
		case config.IPv6:
			family = "IPv6"
		}
		return fmt.Sprintf("The source list covers all %s addresses. Unattended recovery requires a narrower source. Specify a trusted host or subnet, or check that the policy exists and requires approval.", family)
	}
	if r.Action == "source.add" {
		return fmt.Sprintf("Check existing sources with `tangguardctl device inspect %s`. Avoid overlaps, more than 32 CIDRs, and unrestricted unattended recovery.", r.Name)
	}
	return ""
}

func deviceError(out, diag io.Writer, machine bool, err error) int {
	if machine {
		_ = json.NewEncoder(out).Encode(struct {
			Schema int    `json:"schema_version"`
			Error  string `json:"error"`
		}{1, err.Error()})
	} else {
		fmt.Fprintln(diag, "TangGuard:", err)
	}
	return 1
}

func writeDevices(out io.Writer, action string, res admin.Response, o options) error {
	if strings.HasPrefix(action, "requests.") {
		return writeRequests(out, res.Devices, o.json, action)
	}
	var text strings.Builder
	if action == "list" {
		if res.Devices == nil {
			res.Devices = []storage.Device{}
		}
		if o.json {
			return json.NewEncoder(out).Encode(struct {
				Schema  int              `json:"schema_version"`
				Devices []storage.Device `json:"devices"`
			}{1, res.Devices})
		}
		fmt.Fprintln(&text, "NAME\tENABLED\tPOLICY\tVERIFIED\tAUTHORIZATION\tPENDING\tDENIED IPS\tDEVICE ID\tDISABLE REASON")
		for _, d := range res.Devices {
			reason := "—"
			if d.Reason != nil {
				reason = *d.Reason
			}
			pending, denied := "—", "—"
			if a := d.Authorization; a != nil {
				pending, denied = strconv.Itoa(a.PendingCount), strconv.Itoa(a.DeniedSources)
				if a.DeviceWide {
					denied = "ALL (legacy)"
				}
			}
			fmt.Fprintf(&text, "%s\t%t\t%s\t%t\t%s\t%s\t%s\t%s\t%s\n", d.Name, d.Enabled, d.Policy, d.Healthy, authorizationLabel(d.Authorization), pending, denied, d.ID, reason)
		}
		for _, d := range res.Devices {
			if d.Pending {
				fmt.Fprintf(&text, "%s: permanent purge pending; name reserved\n", d.Name)
				continue
			}
			maintenanceText(&text, d, false)
		}
	} else {
		d := res.Devices[0]
		if action == "denials.list" {
			return writeDenials(out, d, o.json)
		}
		var b *binding
		var command string
		var recoveryPath string
		if d.Healthy && d.URL == "" {
			recoveryPath = "/d/" + d.ID
		}
		if action == "create" || action == "binding" || action == "enable" {
			b, command = makeBinding(d, o)
		}
		if o.json {
			return json.NewEncoder(out).Encode(struct {
				Schema  int  `json:"schema_version"`
				Changed bool `json:"changed"`
				Ready   bool `json:"recovery_ready"`
				storage.Device
				Binding      *binding `json:"binding"`
				RecoveryPath string   `json:"recovery_path,omitempty"`
			}{1, res.Changed, res.RecoveryReady, d, b, recoveryPath})
		}
		fmt.Fprintf(&text, "Name: %s\nDevice ID: %s\nEnabled: %t\nPolicy: %s\nAllowed sources: %s\nCreated: %s\nGeneration: %s\nInventory verified: %t\nChanged: %t\n", d.Name, d.ID, d.Enabled, d.Policy, strings.Join(d.Sources, ", "), d.Created, d.Generation, d.Healthy, res.Changed)
		if d.DisabledAt != nil {
			fmt.Fprintln(&text, "Disabled since:", *d.DisabledAt)
		}
		if d.Reason != nil {
			fmt.Fprintln(&text, "Disable reason:", *d.Reason)
		}
		if d.Authorization != nil {
			authorizationText(&text, d.Authorization)
		}
		if c := d.AuthorizationChange; c != nil {
			fmt.Fprintf(&text, "Previous authorization: %s\nDenial cleared: %t\nUnused permits revoked: %d\n", c.Previous, c.Cleared, c.Revoked)
		}
		if action == "denials.clear" {
			if res.Changed {
				if d.AuthorizationChange != nil {
					fmt.Fprintln(&text, "Denials cleared:", d.AuthorizationChange.Count)
				}
				fmt.Fprintln(&text, "No grant issued. The next recovery request follows current policy.")
			} else {
				fmt.Fprintln(&text, "No matching denial to clear.")
			}
		}
		if d.Pending {
			fmt.Fprintln(&text, "Permanent purge pending since:", d.RequestedAt, "\nPurge error:", d.PurgeError, "\nName reserved. Inspect storage and retry purge.")
		}
		maintenanceText(&text, d, true)
		if d.Healthy {
			if recoveryPath != "" {
				fmt.Fprintln(&text, "Recovery path:", recoveryPath)
				if d.Enabled && (action == "create" || action == "enable" || action == "binding") {
					fmt.Fprintf(&text, "To generate Clevis instructions, set %s in instance.env, restart the service with the new environment, then run:\n  tangguardctl device binding %s\n", config.PublicURLEnv, d.Name)
				}
			} else {
				fmt.Fprintln(&text, "Tang URL:", d.URL)
			}
			fmt.Fprintf(&text, "Signing thumbprint (SHA-256): %s\nExchange thumbprint (SHA-256): %s\n", d.Signing, d.Exchange)
		}
		if b != nil {
			if !res.RecoveryReady {
				fmt.Fprintln(&text, "\nRecovery unavailable. Do not bind a disk.")
			}
			if o.disk == "" {
				fmt.Fprintln(&text, "Replace /dev/DEVICE with the client LUKS device.")
			}
			fmt.Fprintln(&text, "Experimental, non-production use only. Key rotation is not available.")
			fmt.Fprintln(&text, "Verify independent passphrase recovery, current backups and console access before binding.")
			fmt.Fprintf(&text, "Clevis binding command (on the client):\n  sudo %s\n", command)
		}
		if res.Changed {
			fmt.Fprintln(&text, "Back up TangGuard after this change.")
		}
	}
	_, err := io.WriteString(out, text.String())
	return err
}

func writeRequests(out io.Writer, devices []storage.Device, machine bool, action string) error {
	type entry struct {
		Device string `json:"device"`
		storage.RecoveryRequest
	}
	rows := []entry{}
	for _, d := range devices {
		for _, x := range d.Requests {
			rows = append(rows, entry{d.Name, x})
		}
	}
	if machine {
		return json.NewEncoder(out).Encode(struct {
			Schema   int     `json:"schema_version"`
			Requests []entry `json:"requests"`
		}{1, rows})
	}
	if len(rows) == 0 {
		_, err := fmt.Fprintln(out, "No outstanding recovery requests.")
		return err
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	if action == "requests.deny" {
		fmt.Fprintln(w, "Denied locally. This source remains blocked until cleared, reversed or the device is disabled.")
	} else if action == "requests.approve" {
		fmt.Fprintln(w, "Approved locally for a matching retry.")
	}
	fmt.Fprintln(w, "DEVICE\tID\tSOURCE\tSTATUS\tEXPIRES (UTC)\tFORWARDS LEFT")
	for _, r := range rows {
		end := r.Expires
		if end == "" {
			end = "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\n", r.Device, r.ID, r.Source, r.Status, end, r.Remaining)
	}
	return w.Flush()
}

func writeDenials(out io.Writer, d storage.Device, machine bool) error {
	if machine {
		if d.Denials == nil {
			d.Denials = []storage.Denial{}
		}
		return json.NewEncoder(out).Encode(struct {
			Schema  int              `json:"schema_version"`
			ID      string           `json:"device_id"`
			Name    string           `json:"name"`
			Denials []storage.Denial `json:"denials"`
		}{1, d.ID, d.Name, d.Denials})
	}
	var text strings.Builder
	denialTable(&text, d.Denials)
	_, err := io.WriteString(out, text.String())
	return err
}

func denialTable(out io.Writer, denials []storage.Denial) {
	fmt.Fprintln(out, "SOURCE\tDENIED AT\tBACKEND\tACTOR\tRECENT DEMAND\tCONSUMED")
	for _, entry := range denials {
		source := entry.Source
		if entry.Scope == "device" {
			source = "ALL (legacy device denial)"
		}
		fmt.Fprintf(out, "%s\t%s\t%q\t%q\t%t\t%d\n", source, entry.DecisionAt, entry.Backend, entry.Actor, entry.Recent, entry.Spent)
	}
	if len(denials) == 0 {
		fmt.Fprintln(out, "No active denials.")
	}
}

func authorizationLabel(a *storage.AuthorizationStatus) string {
	if a == nil {
		return "unknown"
	}
	if a.Suspended {
		return a.State + " (suspended)"
	}
	return a.State
}

func authorizationText(out io.Writer, a *storage.AuthorizationStatus) {
	fmt.Fprintln(out, "Authorization:", authorizationLabel(a))
	if a.AuthorizationDetails != nil {
		fmt.Fprintf(out, "Pending candidates: %d / %d\n", a.PendingCount, a.CandidateLimit)
		if !a.DeviceWide {
			fmt.Fprintf(out, "Denied sources: %d / %d\n", a.DeniedSources, a.DenialLimit)
		}
		if a.Backend != "" && a.State != "denied" {
			fmt.Fprintf(out, "Backend: %q\nBackend readiness: %s\n", a.Backend, a.BackendReadiness)
		}
		if n := a.Notification; n != nil {
			state := "not sent"
			switch {
			case n.Acknowledged:
				state = "acknowledged"
			case n.Attempts >= n.Maximum:
				state = "attempt limit reached"
			case n.Attempts > 0:
				state = "awaiting acknowledgement"
			}
			fmt.Fprintf(out, "Notification: %s\nDelivery attempts: %d / %d\n", state, n.Attempts, n.Maximum)
			if n.RetryAt != "" {
				fmt.Fprintln(out, "Retry not before:", n.RetryAt)
			}
		}
		for i, c := range a.Candidates {
			fmt.Fprintf(out, "\nPending candidate %d\n", i+1)
			targetText(out, c)
		}
		if g := a.Grant; g != nil {
			if a.Suspended {
				fmt.Fprintln(out, "\nSuspended grant")
			} else {
				fmt.Fprintln(out, "\nActive grant")
			}
			targetText(out, g.TargetStatus)
			fmt.Fprintf(out, "Approved by: %q at %s\nPermit budget: %d\nPermits consumed: %d\nPermits remaining: %d\n", g.Actor, g.DecisionAt, g.Issued, g.Spent, g.Remaining)
		}
		if len(a.Denials) > 0 {
			fmt.Fprintln(out, "\nDenials (no expiry)")
			denialTable(out, a.Denials)
		}
	}
	if a.DeviceWide {
		fmt.Fprintln(out, "Legacy device-wide denial; clear only with --all.")
	}
	if last := a.Latest; last != nil {
		fmt.Fprintf(out, "\nLatest outcome: %s at %s\nBackend: %q\nPermits consumed: %d\n", last.Outcome, last.EndedAt, last.Backend, last.Spent)
		if last.Actor != "" {
			fmt.Fprintf(out, "Decision by: %q at %s\n", last.Actor, last.DecisionAt)
		}
	}
	if a.Spent > 0 || a.Latest != nil && a.Latest.Spent > 0 {
		fmt.Fprintln(out, "Permit consumption does not confirm disk unlock.")
	}
}

func targetText(out io.Writer, t storage.TargetStatus) {
	fmt.Fprintf(out, "Source: %s\nExchange key (%s): %s\nRequested: %s\nLast request: %s\nExpires: %s\n", t.Source, t.KeyStatus, t.Exchange, t.RequestedAt, t.LastAt, t.Until)
}

func maintenanceText(out io.Writer, d storage.Device, detail bool) {
	if d.Maintenance == nil {
		return
	}
	key := d.Maintenance.Signing
	if key.Due == nil && key.State != "disabled" {
		key.State = "unknown"
	}
	if detail {
		fmt.Fprintf(out, "Signing (ES512) and exchange (ECMR): %s\nRetained exchange keys: %d\n", key.State, d.Maintenance.Retained)
	}
	switch key.State {
	case "unknown":
		fmt.Fprintf(out, "%s: signing and exchange key age unknown; verify generation history.\n", d.Name)
	case "upcoming", "due":
		fmt.Fprintf(out, "%s: signing and exchange rotation %s (%s UTC); verify binding migration before retirement.\n", d.Name, key.State, key.Due.UTC().Format("2006-01-02"))
	case "current":
		if detail {
			fmt.Fprintf(out, "Recommended rotation: %s UTC\n", key.Due.UTC().Format("2006-01-02"))
		}
	}
}

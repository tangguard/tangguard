//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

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
	if r.Action != "list" && len(args) > 0 {
		r.Name, args = args[0], args[1:]
	}
	if r.Action == "rename" && len(args) > 0 {
		r.NewName, args = args[0], args[1:]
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
			if len(args) == 0 || args[0] == "" || strings.HasPrefix(args[0], "-") {
				return r, o, false
			}
			v := args[0]
			args = args[1:]
			switch opt {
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
	if (o.disk != "" || o.slot != nil) && (r.Disabled || (r.Action != "binding" && r.Action != "create")) {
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
	r, o, ok := parseDevice(args)
	if !ok {
		fmt.Fprintln(diag, usage)
		return 2
	}
	res, err := admin.DeviceQuery(o.socket, r)
	if err != nil {
		if o.json {
			_ = json.NewEncoder(out).Encode(struct {
				Schema int    `json:"schema_version"`
				Error  string `json:"error"`
			}{1, err.Error()})
		} else {
			fmt.Fprintln(diag, "TangGuard:", err)
		}
		return 1
	}
	if err = writeDevices(out, r.Action, res, o); err != nil {
		fmt.Fprintln(diag, "cannot write output")
		return 1
	}
	return 0
}

func writeDevices(out io.Writer, action string, res admin.Response, o options) error {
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
		fmt.Fprintln(&text, "NAME\tENABLED\tPOLICY\tVERIFIED\tDEVICE ID")
		for _, d := range res.Devices {
			fmt.Fprintf(&text, "%s\t%t\t%s\t%t\t%s\n", d.Name, d.Enabled, d.Policy, d.Healthy, d.ID)
		}
	} else {
		d := res.Devices[0]
		var b *binding
		var command string
		if action == "create" || action == "binding" {
			b, command = makeBinding(d, o)
		}
		if o.json {
			return json.NewEncoder(out).Encode(struct {
				Schema  int  `json:"schema_version"`
				Changed bool `json:"changed"`
				Ready   bool `json:"recovery_ready"`
				storage.Device
				Binding *binding `json:"binding"`
			}{1, res.Changed, res.RecoveryReady, d, b})
		}
		fmt.Fprintf(&text, "Name: %s\nDevice ID: %s\nEnabled: %t\nPolicy: %s\nAllowed sources: %s\nCreated: %s\nGeneration: %s\nInventory verified: %t\nChanged: %t\n", d.Name, d.ID, d.Enabled, d.Policy, strings.Join(d.Sources, ", "), d.Created, d.Generation, d.Healthy, res.Changed)
		if d.Healthy {
			fmt.Fprintf(&text, "Tang URL: %s\nSigning thumbprint (SHA-256): %s\nExchange thumbprint (SHA-256): %s\n", d.URL, d.Signing, d.Exchange)
		}
		if b != nil {
			if !res.RecoveryReady {
				fmt.Fprintln(&text, "\nRecovery unavailable: this development server cannot accept bindings yet.")
			}
			if o.disk == "" {
				fmt.Fprintln(&text, "Replace /dev/DEVICE with the client LUKS device.")
			}
			fmt.Fprintf(&text, "Clevis binding command (on the client):\n  sudo %s\nRetain a tested manual recovery passphrase.\n", command)
		}
		if res.Changed {
			fmt.Fprintln(&text, "Back up TangGuard after this change.")
		}
	}
	_, err := io.WriteString(out, text.String())
	return err
}

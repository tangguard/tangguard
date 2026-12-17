//go:build linux

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"os"
	"path/filepath"
	"strings"

	"github.com/tangguard/tangguard/internal/admin"
	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/storage"
)

type purgeOptions struct {
	socket, id               string
	reason                   *string
	dry, json, loss, missing bool
}

func parsePurge(args []string) (purgeOptions, bool) {
	o := purgeOptions{socket: config.Defaults().Admin.Socket}
	seen := map[string]bool{}
	for len(args) > 0 {
		opt := args[0]
		args = args[1:]
		if seen[opt] {
			return o, false
		}
		seen[opt] = true
		switch opt {
		case "--dry-run":
			o.dry = true
		case "--json":
			o.json = true
		case "--acknowledge-key-loss":
			o.loss = true
		case "--acknowledge-missing-keys":
			o.missing = true
		case "--reason", "--socket", "--confirm-device-id":
			if len(args) == 0 || args[0] == "" {
				return o, false
			}
			v := args[0]
			args = args[1:]
			switch opt {
			case "--socket":
				if !filepath.IsAbs(v) {
					return o, false
				}
				o.socket = v
			case "--reason":
				if strings.HasPrefix(v, "--") {
					return o, false
				}
				o.reason = &v
			case "--confirm-device-id":
				o.id = v
			}
		default:
			return o, false
		}
	}
	if o.dry {
		return o, !o.loss && !o.missing && o.id == "" && o.reason == nil
	}
	return o, o.loss == (o.id != "") && (!o.json || o.loss)
}

func confirmTerminal(summary, name string) bool {
	// Refuse pipelines and redirected files. Read the actual confirmation
	// only from the controlling terminal, never from stdin.
	if fi, err := os.Stdin.Stat(); err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return false
	}
	defer tty.Close()
	phrase := "purge " + name
	if _, err := fmt.Fprintf(tty, `WARNING: Permanent deletion of recovery keys
%s
This permanently removes the registration and all managed keys from this installation.
Every dependent volume will lose automatic recovery through these keys.
Verify another working recovery method for EACH volume: an independent Tang
server, a local LUKS passphrase or a separately stored recovery key.
TangGuard cannot undo this. Existing backups may still contain the keys.

Type %q to confirm: `, summary, phrase); err != nil {
		return false
	}
	line, err := bufio.NewReader(io.LimitReader(tty, 128)).ReadString('\n')
	return err == nil && line == phrase+"\n"
}

func purgeCommand(args []string, out, diag io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(diag, usage)
		return 2
	}
	r := storage.Request{Action: "purge.preview", Name: args[0], Pin: os.Getenv(storage.PinEnv)}
	o, ok := parsePurge(args[1:])
	if !ok || !r.Valid() {
		fmt.Fprintln(diag, usage)
		return 2
	}
	fail := func(err error) int { return deviceError(out, diag, o.json, err) }
	res, err := admin.DeviceQuery(o.socket, r)
	if err != nil {
		return fail(err)
	}
	d := res.Devices[0]
	p := d.Purge
	if p == nil || p.Present < 0 || p.Present > 3 || d.Name != r.Name || d.Enabled || d.DisabledAt == nil {
		return fail(admin.ErrProtocol)
	}
	n := bits.OnesCount(uint(p.Present))
	reason := "—"
	if d.Reason != nil {
		reason = *d.Reason
	}
	summary := fmt.Sprintf("Device: %s\nDevice ID: %s\nCreated: %s\nDisabled since: %s\nDisable reason: %s\nPurge pending: %t\nGeneration: %s\nSigning keys: %d\nExchange keys: %d\nHistorical keys: 0\nMissing keys: %d\n", d.Name, d.ID, d.Created, *d.DisabledAt, reason, d.Pending, d.Generation, p.Present&1, p.Present>>1, 2-n)
	needsAck := n < 2 && !d.Pending
	if o.dry {
		if o.json {
			err = json.NewEncoder(out).Encode(map[string]any{
				"schema_version": 1, "dry_run": true, "changed": false, "eligible": true,
				"device_id": d.ID, "name": d.Name, "disabled_reason": d.Reason, "disabled_at": d.DisabledAt,
				"purge_pending": d.Pending, "key_generations": 1, "signing_keys": p.Present & 1,
				"exchange_keys": p.Present >> 1, "historical_exchange_keys": 0, "missing_keys": 2 - n,
				"requires_missing_keys_acknowledgement": needsAck,
			})
		} else {
			_, err = fmt.Fprintf(out, "Dry run: no changes made.\n%s", summary)
			if needsAck {
				fmt.Fprintln(out, "Requires --acknowledge-missing-keys.")
			}
		}
	} else {
		if o.loss && o.id != d.ID {
			return fail(storage.ErrConflict)
		}
		if needsAck && !o.missing {
			if !o.json {
				fmt.Fprintln(diag, "Review --dry-run before using --acknowledge-missing-keys.")
			}
			return fail(storage.ErrMissingAck)
		}
		r.Action = "purge.commit"
		r.Reason = o.reason
		r.Pin = res.Storage.InstanceID
		r.Confirmation = &storage.Confirmation{ID: d.ID, Revision: p.Revision, Digest: p.Digest, KeyLoss: true, Missing: o.missing}
		if !r.Valid() || d.Pending && o.reason != nil {
			return fail(storage.ErrRequest)
		}
		if !o.loss && !confirmTerminal(summary, d.Name) {
			return fail(errors.New("purge_not_confirmed"))
		}
		committed, e := admin.DeviceQuery(o.socket, r)
		if e != nil {
			return fail(e)
		}
		if !committed.Changed || committed.Devices[0].ID != d.ID || committed.Devices[0].Pending {
			return fail(admin.ErrProtocol)
		}
		if o.json {
			err = json.NewEncoder(out).Encode(map[string]any{
				"schema_version": 1, "changed": true, "purged": true, "name": d.Name, "device_id": d.ID,
				"deleted_keys": n, "name_released": true, "backup_recommended": true,
			})
		} else {
			_, err = fmt.Fprintf(out, "Permanently purged %s (%s). Deleted keys: %d. Name released.\nCreate a new backup and review previous backups containing these keys.\n", d.Name, d.ID, n)
		}
	}
	if err != nil {
		fmt.Fprintln(diag, "cannot write output")
		return 1
	}
	return 0
}

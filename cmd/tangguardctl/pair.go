//go:build linux

package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/tangguard/tangguard/internal/admin"
	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/pki"
	"github.com/tangguard/tangguard/internal/storage"
)

type pairOptions struct {
	socket, request, file         string
	replace, reactivate, dry, yes bool
}

func newPairCommand() *cobra.Command {
	var o pairOptions
	c := &cobra.Command{
		Use: "pair NAME", Short: "Review permissions and enroll a backend or replace its credentials",
		Long: `Use a signed request from the intended backend over a trusted channel.
Supply exactly one of --request and --request-file. Current generated
wrappers read files on the host; direct container exec reads inside it.
Review permissions on stderr. Confirmation defaults to No. Only the
successful pairing response goes to stdout. Return it to the same backend.
Replacement invalidates the old certificate but preserves the backend ID.
For a revoked registration, explicitly add --reactivate to --replace.
Suspension must be lifted separately before issuing credentials.`,
		Example: `  tangguardctl backend pair homeassistant --request tgcsr1_EXAMPLE.CHECKSUM
  tangguardctl backend pair homeassistant --request-file home.tgcsr --dry-run
  tangguardctl backend pair homeassistant --replace --request tgcsr1_EXAMPLE.CHECKSUM`,
		Args: cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			if !config.ValidBackendAlias(args[0]) || (o.request == "") == (o.file == "") || o.dry && o.yes || o.reactivate && !o.replace {
				return errUsage
			}
			if err := o.run(args[0], c.OutOrStdout(), c.ErrOrStderr(), admin.PairQuery, confirmPair); err != nil {
				fmt.Fprintln(c.ErrOrStderr(), "TangGuard:", err)
				return errOperation
			}
			return nil
		},
	}
	socketFlag(c, &o.socket)
	f := c.Flags()
	f.StringVar(&o.request, "request", "", "Signed pairing `REQUEST` from the backend")
	f.StringVar(&o.file, "request-file", "", "Read one signed request from `PATH`")
	f.BoolVar(&o.replace, "replace", false, "Replace credentials for an existing registration")
	f.BoolVar(&o.reactivate, "reactivate", false, "Restore a revoked registration with fresh credentials (requires --replace)")
	f.BoolVar(&o.dry, "dry-run", false, "Validate and preview only; do not enroll")
	f.BoolVar(&o.yes, "yes", false, "Authorize without prompting (incompatible with --dry-run)")
	return c
}

func requestFile(path string) (string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", pki.ErrTransfer
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > pki.MaxRequest+2 {
		return "", pki.ErrTransfer
	}
	raw, err := io.ReadAll(io.LimitReader(f, pki.MaxRequest+3))
	if err != nil || len(raw) > pki.MaxRequest+2 {
		return "", pki.ErrTransfer
	}
	text := string(raw)
	if strings.HasSuffix(text, "\r\n") {
		return strings.TrimSuffix(text, "\r\n"), nil
	}
	return strings.TrimSuffix(text, "\n"), nil
}

func confirmPair(prompt string, diag io.Writer) bool {
	return confirmBackend(prompt, diag, "")
}

func confirmBackend(prompt string, diag io.Writer, phrase string) bool {
	fi, err := os.Stdin.Stat()
	if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	tty, err := os.Open("/dev/tty")
	if err != nil {
		return false
	}
	defer tty.Close()
	if n, err := io.WriteString(diag, prompt); err != nil || n != len(prompt) {
		return false
	}
	line, err := bufio.NewReader(io.LimitReader(tty, 128)).ReadString('\n')
	if phrase != "" {
		return err == nil && line == phrase+"\n"
	}
	return err == nil && (strings.EqualFold(line, "y\n") || strings.EqualFold(line, "yes\n"))
}

func pairReview(info storage.Info, p *storage.PairPreview, reactivate bool) (string, string) {
	var b strings.Builder
	a := p.Access
	verb := "Enroll backend"
	if reactivate {
		verb = "Reactivate revoked backend"
	} else if a.Enrolled {
		verb = "Replace credentials for backend"
	}
	fmt.Fprintf(&b, "%s: %s\nInstallation: %s\nOrigin: %s\n", verb, a.Alias, info.InstanceID, p.Origin)
	if a.Enrolled {
		fmt.Fprintf(&b, "Backend ID: %s (credential revision %d)\n", p.BackendID, p.CredentialRevision)
		if reactivate {
			fmt.Fprintln(&b, "Fresh credentials restore access for this ID. Revoked credentials remain invalid.")
		} else {
			fmt.Fprintln(&b, "The previous credential will be invalidated. The backend ID is preserved.")
		}
	} else {
		fmt.Fprintln(&b, "Not enrolled.")
	}
	var observe, respond, override bool
	after := 0
	for _, policy := range a.Policies {
		c := policy.Configured
		observe = observe || c.Observe
		respond = respond || c.Respond
		override = override || c.AllowOverride
		fmt.Fprintf(&b, "\nPolicy %s: %s\n", policy.Name, roles(c))
		if len(policy.Devices) == 0 {
			fmt.Fprintln(&b, "  No assigned devices.")
		}
		for _, d := range policy.Devices {
			next := c.ForDevice(d.Enabled)
			if next != (config.Permissions{}) {
				after++
			}
			fmt.Fprintf(&b, "  %s (%s, enabled=%t)\n    After: %s\n", d.Name, d.ID, d.Enabled, roles(next))
		}
	}
	fmt.Fprintf(&b, "\nEffective now: %d devices. After enrollment: %d devices.\n", a.Effective, after)
	if observe {
		fmt.Fprintln(&b, "Observation includes inventory, key advisories and retained and future events.")
	}
	if respond {
		fmt.Fprintln(&b, "Response allows approval, denial and reversal of this backend's decisions.")
	}
	if override {
		fmt.Fprintln(&b, "Override allows eligible reversals of local and other responders' decisions.")
	}
	if len(a.Policies) > 0 {
		fmt.Fprintln(&b, "Permissions also apply to future devices assigned to these policies.")
	} else {
		fmt.Fprintln(&b, "No matching policies. Future policy changes can grant access.")
	}
	return b.String(), fmt.Sprintf("%s '%s'? [y/N]: ", verb, a.Alias)
}

type pairQuery func(string, storage.PairRequest) (admin.Response, error)

func (o pairOptions) run(alias string, out, diag io.Writer, query pairQuery, confirm func(string, io.Writer) bool) error {
	r := storage.PairRequest{Alias: alias, Operation: "pair", Request: o.request, Pin: os.Getenv(storage.PinEnv)}
	if o.reactivate {
		r.Operation = "reactivate"
	} else if o.replace {
		r.Operation = "replace"
	}
	if o.file != "" {
		text, err := requestFile(o.file)
		if err != nil {
			return err
		}
		r.Request = text
	}
	req, err := pki.ReadRequest(strings.NewReader(r.Request), false)
	if err != nil {
		return err
	}
	res, err := query(o.socket, r)
	if err != nil {
		return err
	}
	p := res.Preview
	review, prompt := pairReview(res.Storage, p, o.reactivate)
	if n, err := io.WriteString(diag, review); err != nil || n != len(review) {
		return errors.New("incomplete_pairing_review")
	}
	if o.dry {
		return nil
	}
	if !o.yes && !confirm(prompt, diag) {
		return errors.New("pairing_cancelled")
	}
	r.Pin = res.Storage.InstanceID
	r.Confirm = p.Digest
	issued, err := query(o.socket, r)
	if err != nil {
		return err
	}
	want := pki.Metadata{Installation: r.Pin, Backend: p.BackendID, Alias: alias, Origin: p.Origin, Generation: p.Generation}
	if pki.CheckIssued(issued.Pairing, want, req, time.Now().UTC()) != nil {
		return admin.ErrProtocol
	}
	if n, err := fmt.Fprintln(out, issued.Pairing); err != nil || n != len(issued.Pairing)+1 {
		return errors.New("pairing_committed_output_failed")
	}
	return nil
}

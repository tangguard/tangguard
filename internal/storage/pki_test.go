package storage

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/pki"
)

func testRequest(t *testing.T) pki.Request {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	req, err := pki.ParseCSR(der)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func TestManagedBackendInitAndIssue(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "config.yaml")
	if err := os.WriteFile(path, []byte(starter+`backend: {listen: ":9443", public_url: "wss://server.example:9443"}
`), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := config.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	info, changed, err := Init(root, "")
	if err != nil || !changed || info.Revision != 2 {
		t.Fatal("fresh initialization", info, err)
	}
	if got, changed, err := Init(root, info.InstanceID); err != nil || changed || got != info {
		t.Fatal("replaced existing installation", err)
	}
	s, err := Open(filepath.Join(root, "data"), info.InstanceID)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Prepare(f); err != nil {
		t.Fatal(err)
	}
	req := testRequest(t)
	text, err := s.issueBackend(info, f, "pair", "home", "", req)
	if err != nil {
		t.Fatal(err)
	}
	v, err := s.Backends(f)
	if err != nil {
		t.Fatal(err)
	}
	b := v.ByAlias["home"]
	want := pki.Metadata{Installation: info.InstanceID, Backend: b.ID, Alias: "home", Origin: f.Backend.PublicURL, Generation: 1}
	res, err := pki.ReadResponse(strings.NewReader(text), false, want, req, time.Now().UTC())
	if err != nil || pki.Digest(res.Leaf) != b.Credential.Pin || pki.Digest(res.Anchor) != v.PKI.AnchorPin ||
		b.Credential.KeyDigest != req.KeyDigest() || b.CredentialRevision != 3 {
		t.Fatal("response not committed", err)
	}
	if got, err := s.issueBackend(v.Info, f, "pair", "other", "", req); err != ErrBackendConflict || got != "" {
		t.Fatal("accepted a reused enrollment key", err)
	}
	s = reopenBackendStore(t, s)
	replacement := testRequest(t)
	if got, err := s.issueBackend(info, f, "replace", "home", b.ID, replacement); err != ErrStale || got != "" {
		t.Fatal("stale approval issued a response", err)
	}
	text, err = s.issueBackend(v.Info, f, "replace", "home", b.ID, replacement)
	if err != nil {
		t.Fatal(err)
	}
	newRes, err := pki.ReadResponse(strings.NewReader(text), false, want, replacement, time.Now().UTC())
	if err != nil || pki.Digest(newRes.Leaf) == b.Credential.Pin {
		t.Fatal("repair changed identity or retained old pin", err)
	}
	if _, err := s.conn.ExecContext(t.Context(), `CREATE TEMP TRIGGER fail_issue BEFORE INSERT ON administrative_events
		BEGIN SELECT RAISE(ABORT,'audit unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	if got, err := s.issueBackend(s.Info(), f, "replace", "home", b.ID, testRequest(t)); err != ErrUncertain || got != "" {
		t.Fatal("response escaped failed commit", err)
	}
	s = reopenBackendStore(t, s)
	if after, err := s.Backends(f); err != nil || after.ByAlias["home"].Credential.Pin != pki.Digest(newRes.Leaf) {
		t.Fatal("lost prior credential", err)
	}
}

func TestBackendPKIFailClosed(t *testing.T) {
	for _, fault := range []string{"interrupted", "unpublished", "missing", "corrupt", "permissive", "hardlink", "symlink", "extra", "origin"} {
		t.Run(fault, func(t *testing.T) {
			s, f := setupDevices(t)
			f.Backend = &config.Listener{Listen: ":9443", PublicURL: "wss://server.example"}
			if err := s.Prepare(f); err != nil || s.Info().Revision != 0 {
				t.Fatal("startup initialized backend", err)
			}
			dir := filepath.Join(s.dir, "pki", "1")
			key := filepath.Join(dir, "ca.pk8")
			if fault == "interrupted" {
				begin, _ := backendInit(s)
				if err := s.commitBackend(s.Info(), begin); err != nil {
					t.Fatal(err)
				}
			} else {
				if fault == "unpublished" {
					if _, err := s.conn.ExecContext(t.Context(), `CREATE TEMP TRIGGER fail_publish BEFORE INSERT ON administrative_events
						WHEN NEW.operation='publish' BEGIN SELECT RAISE(ABORT,'fixture'); END`); err != nil {
						t.Fatal(err)
					}
				}
				err := s.InitBackend(s.Info(), f)
				if fault == "unpublished" {
					if err != ErrUncertain {
						t.Fatal("expected interrupted publication", err)
					}
				} else if err != nil {
					t.Fatal(err)
				}
				if err := private(key, 0400); err != nil {
					t.Fatal(err)
				}
			}
			var err error
			switch fault {
			case "missing":
				err = os.Remove(key)
			case "corrupt", "symlink":
				if err := os.Remove(key); err != nil {
					t.Fatal(err)
				}
				if fault == "symlink" {
					err = os.Symlink("server.pk8", key)
				} else {
					err = os.WriteFile(key, []byte("corrupt"), 0400)
				}
			case "permissive":
				err = os.Chmod(key, 0600)
			case "hardlink":
				err = os.Link(key, filepath.Join(s.dir, "duplicate"))
			case "extra":
				err = os.WriteFile(filepath.Join(dir, "extra"), nil, 0400)
			case "origin":
				f.Backend.PublicURL = "wss://wrong.example"
			}
			if err != nil {
				t.Fatal(err)
			}
			s = reopenBackendStore(t, s)
			before := s.Info()
			if err := s.Prepare(f); err != nil {
				t.Fatal("local startup blocked", err)
			}
			if _, err := s.Snapshot(true); err != ErrKeys {
				t.Fatal("inventory accepted", err)
			}
			if out, err := s.issueBackend(before, f, "pair", "home", "", testRequest(t)); err == nil || out != "" {
				t.Fatal("issued with broken PKI")
			}
			if err := s.InitBackend(before, f); err == nil || s.Info() != before {
				t.Fatal("reinitialized damaged or interrupted PKI", err)
			}
		})
	}
}

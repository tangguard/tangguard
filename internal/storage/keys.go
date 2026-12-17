package storage

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const jose = "/usr/bin/jose"
const keyLimit = 2048

var ErrKeys = errors.New("invalid_key_inventory")
var b64 = base64.RawURLEncoding.Strict()

// Match the exact single-key serialization emitted by the admitted JOSE
// binary. No extensions, duplicate members or ambiguous private fields.
type jwk struct {
	Alg   string   `json:"alg"`
	Curve string   `json:"crv"`
	D     string   `json:"d"`
	Ops   []string `json:"key_ops"`
	Type  string   `json:"kty"`
	X     string   `json:"x"`
	Y     string   `json:"y"`
}

func thumb(raw []byte, alg string) (string, error) {
	var k jwk
	if json.Unmarshal(raw, &k) != nil {
		return "", ErrKeys
	}
	canonical, err := json.Marshal(k)
	ops := []string{"sign", "verify"}
	if alg == "ECMR" {
		ops = []string{"deriveKey"}
	}
	if err != nil || !bytes.Equal(raw, canonical) || k.Type != "EC" || k.Curve != "P-521" || k.Alg != alg || !slices.Equal(k.Ops, ops) {
		return "", ErrKeys
	}
	scalar, err := b64.DecodeString(k.D)
	if err != nil || b64.EncodeToString(scalar) != k.D {
		return "", ErrKeys
	}
	key, err := ecdh.P521().NewPrivateKey(scalar)
	if err != nil {
		return "", ErrKeys
	}
	point := key.PublicKey().Bytes()
	if b64.EncodeToString(point[1:67]) != k.X || b64.EncodeToString(point[67:]) != k.Y {
		return "", ErrKeys
	}
	// RFC 7638: required public members only, lexicographic order.
	sum := sha256.Sum256([]byte(`{"crv":"P-521","kty":"EC","x":"` + k.X + `","y":"` + k.Y + `"}`))
	return b64.EncodeToString(sum[:]), nil
}

func runJOSE(ctx context.Context, dir string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, jose, args...)
	cmd.Env = []string{"LC_ALL=C"}
	cmd.Dir = dir
	out, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return nil, ErrWrite
	}
	raw, err := io.ReadAll(io.LimitReader(out, keyLimit+1))
	out.Close()
	if cmd.Wait() != nil || err != nil || len(raw) > keyLimit {
		return nil, ErrWrite
	}
	return raw, nil
}

func joseReady() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := runJOSE(ctx, "/", "alg")
	algs := strings.Fields(string(out))
	return err == nil && slices.Contains(algs, "ES512") && slices.Contains(algs, "ECMR")
}

func generate(ctx context.Context, dir, alg string) (string, error) {
	raw, err := runJOSE(ctx, dir, "jwk", "gen", "-i", `{"alg":"`+alg+`"}`)
	if err != nil {
		return "", err
	}
	id, err := thumb(raw, alg)
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, alg+".jwk")
	if newFile(path, string(raw)) != nil || os.Chmod(path, 0400) != nil || syncPath(path) != nil {
		return "", ErrWrite
	}
	return id, nil
}

func verifyPair(dir string, d Device) bool {
	if private(dir, os.ModeDir|0500) != nil || d.Signing == d.Exchange {
		return false
	}
	f, err := os.Open(dir)
	if err != nil {
		return false
	}
	entries, err := f.ReadDir(3)
	f.Close()
	if err != nil || len(entries) != 2 {
		return false
	}
	for alg, want := range map[string]string{"ES512": d.Signing, "ECMR": d.Exchange} {
		path := filepath.Join(dir, alg+".jwk")
		if private(path, 0400) != nil {
			return false
		}
		file, err := os.Open(path)
		if err != nil {
			return false
		}
		raw, err := io.ReadAll(io.LimitReader(file, keyLimit+1))
		file.Close()
		if err != nil || len(raw) > keyLimit {
			return false
		}
		got, err := thumb(raw, alg)
		if err != nil || got != want {
			return false
		}
	}
	return true
}

// OpenGeneration returns an owned descriptor, never a path for a child to
// resolve. This verifies storage only; it is not admission or a purge lease.
func (s *Store) OpenGeneration(id string) (*os.File, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		return nil, ErrUncertain
	}
	if s.info.Schema != Schema {
		return nil, ErrSchema
	}
	if err := s.checkPath(); err != nil {
		return nil, err
	}
	ds, err := registrations(s.conn, Schema)
	if err != nil {
		return nil, err
	}
	for _, d := range ds {
		if d.ID == id {
			if !d.Enabled || d.Pending {
				return nil, ErrDisabled
			}
			return s.openGeneration(d)
		}
	}
	return nil, ErrNotFound
}

func (s *Store) openGeneration(d Device) (*os.File, error) {
	path := filepath.Join(s.dir, "devices")
	if !encoded(d.ID, 16) || d.Generation != "1" || d.Signing == d.Exchange || private(path, os.ModeDir|0700) != nil {
		return nil, ErrKeys
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, ErrKeys
	}
	dir, err := checkedDir(root, s.devicesDir)
	if err != nil {
		return nil, ErrKeys
	}
	defer dir.close()
	for i, name := range []string{d.ID, "generations", d.Generation} {
		if i > 0 && !dir.only(name) {
			return nil, ErrKeys
		}
		mode := os.FileMode(0700)
		if i == 2 {
			mode = 0500
		}
		dir, err = dir.child(name, mode, false)
		if err != nil || dir == nil {
			return nil, ErrKeys
		}
		defer dir.close()
	}
	if !dir.only("ES512.jwk", "ECMR.jwk") {
		return nil, ErrKeys
	}
	for alg, want := range map[string]string{"ES512": d.Signing, "ECMR": d.Exchange} {
		if fi, err := dir.key(alg, want); err != nil || fi == nil {
			return nil, ErrKeys
		}
	}
	f, err := dir.Open(".")
	if err != nil {
		return nil, ErrKeys
	}
	return f, nil
}

func (s *Store) healthy(d Device) bool {
	f, err := s.openGeneration(d)
	if err != nil {
		return false
	}
	return f.Close() == nil
}

// Reserve an exclusive device directory. Uncommitted trees are quarantined
// by absence from the registry; never reuse, adopt or remove them on retry.
func (s *Store) publish(ctx context.Context, d *Device) error {
	root := filepath.Join(s.dir, "devices")
	device := filepath.Join(root, d.ID)
	parent := filepath.Join(device, "generations")
	stage := filepath.Join(parent, ".staging")
	if private(root, os.ModeDir|0700) != nil {
		return ErrUnsafe
	}
	for _, dir := range []string{device, parent, stage} {
		if os.Mkdir(dir, 0700) != nil {
			return ErrWrite
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	var err error
	if d.Signing, err = generate(ctx, stage, "ES512"); err != nil {
		return err
	}
	if d.Exchange, err = generate(ctx, stage, "ECMR"); err != nil {
		return err
	}
	if os.Chmod(stage, 0500) != nil || !verifyPair(stage, *d) || syncPath(stage) != nil ||
		os.Rename(stage, filepath.Join(parent, d.Generation)) != nil {
		return ErrWrite
	}
	for _, dir := range []string{parent, device, root} {
		if syncPath(dir) != nil {
			return ErrWrite
		}
	}
	if !s.healthy(*d) {
		return ErrKeys
	}
	return nil
}

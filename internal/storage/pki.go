package storage

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/tangguard/tangguard/internal/config"
	"github.com/tangguard/tangguard/internal/pki"
)

func (s *Store) openPKI() (*keyDir, error) {
	path := filepath.Join(s.dir, "pki")
	if private(path, os.ModeDir|0700) != nil {
		return nil, ErrKeys
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, ErrKeys
	}
	dir, err := checkedDir(root, s.pkiDir)
	if err != nil {
		return nil, ErrKeys
	}
	return dir, nil
}

func pkiFiles(m *pki.Material) map[string]*[]byte {
	return map[string]*[]byte{"ca.der": &m.Anchor, "ca.pk8": &m.CAKey, "server.der": &m.Server, "server.pk8": &m.ServerKey}
}

// Keep the journal's publication marker authoritative. A failed operation
// leaves its private tree for reconciliation, never adoption on restart.
func writePKI(root *keyDir, m pki.Material) error {
	const stage = ".staging"
	if root.Mkdir(stage, 0700) != nil || root.file.Sync() != nil {
		return ErrWrite
	}
	dir, err := root.child(stage, 0700, false)
	if err != nil || dir == nil {
		return ErrKeys
	}
	defer dir.close()
	for name, data := range pkiFiles(&m) {
		f, err := dir.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0400)
		if err != nil {
			return ErrWrite
		}
		_, err = f.Write(*data)
		if err == nil {
			err = f.Sync()
		}
		if f.Close() != nil || err != nil {
			return ErrWrite
		}
	}
	if _, err := root.Lstat("1"); !os.IsNotExist(err) || dir.file.Sync() != nil ||
		root.Rename(stage, "1") != nil || root.file.Sync() != nil {
		return ErrWrite
	}
	return nil
}

func (s *Store) loadPKI(ref BackendPKI, origin string, now time.Time) (*pki.Issuer, []byte, error) {
	root, err := s.openPKI()
	if err != nil {
		return nil, nil, err
	}
	defer root.close()
	if !ref.Started || ref.Generation != 1 || !root.only("1") {
		return nil, nil, ErrKeys
	}
	dir, err := root.child("1", 0700, false)
	if err != nil || dir == nil {
		return nil, nil, ErrKeys
	}
	defer dir.close()
	if !dir.only("ca.der", "ca.pk8", "server.der", "server.pk8") {
		return nil, nil, ErrKeys
	}
	var m pki.Material
	for name, data := range pkiFiles(&m) {
		fi, raw, err := dir.readPrivate(name, pki.MaxDER)
		if err != nil || fi == nil {
			return nil, nil, ErrKeys
		}
		*data = raw
	}
	if pki.Digest(m.Anchor) != ref.AnchorPin || pki.Digest(m.Server) != ref.ServerPin {
		return nil, nil, ErrKeys
	}
	issuer, err := pki.Load(m, s.info.InstanceID, origin, now)
	if err != nil {
		return nil, nil, ErrKeys
	}
	return issuer, m.Anchor, nil
}

func (s *Store) checkPKI(origin string) error {
	state, err := readBackends(s.conn)
	if err != nil {
		return err
	}
	return s.checkPKIRef(state.pki, origin)
}

func (s *Store) checkPKIRef(ref BackendPKI, origin string) error {
	if ref.Started {
		_, _, err := s.loadPKI(ref, origin, time.Now().UTC())
		return err
	}
	root, err := s.openPKI()
	if err != nil {
		return err
	}
	defer root.close()
	if !root.only() {
		return ErrKeys
	}
	return nil
}

// InitBackend requires explicit local initialization, never daemon startup.
// No SQL transaction spans filesystem work. The installation writer covers
// both commits, staging, publication and independent read-back.
func (s *Store) InitBackend(expected Info, f config.File) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.initBackendLocked(expected, f)
}

func (s *Store) initBackendLocked(expected Info, f config.File) error {
	if f.Backend == nil || f.Validate() != nil {
		return ErrConfig
	}
	root, err := s.openPKI()
	if err != nil {
		return err
	}
	defer root.close()
	if !root.only() {
		return ErrKeys
	}
	if err := s.commitBackendLocked(expected, backendChange{operation: "begin", id: expected.InstanceID}); err != nil {
		return err
	}
	origin := f.Backend.PublicURL
	m, err := pki.Generate(expected.InstanceID, origin, time.Now().UTC())
	if err != nil {
		return err
	}
	if err := writePKI(root, m); err != nil {
		return err
	}
	ref := BackendPKI{Started: true, Generation: 1, AnchorPin: pki.Digest(m.Anchor), ServerPin: pki.Digest(m.Server)}
	if _, _, err := s.loadPKI(ref, origin, time.Now().UTC()); err != nil {
		return err
	}
	return s.commitBackendLocked(s.info, backendChange{operation: "publish", id: expected.InstanceID, anchorPin: ref.AnchorPin, serverPin: ref.ServerPin})
}

// issueBackend is the post-confirmation issuer for local administration.
// The caller must bind the verified CSR and active policy preview to expected.
// No signed response escapes before its exact pin commits.
func (s *Store) issueBackend(expected Info, f config.File, op, alias, id string, req pki.Request) (string, error) {
	if f.Backend == nil || f.Validate() != nil || !config.ValidBackendAlias(alias) {
		return "", ErrConfig
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		return "", ErrUncertain
	}
	if expected != s.info || expected.Schema != Schema {
		return "", ErrStale
	}
	if err := s.checkPath(); err != nil {
		return "", err
	}
	state, err := readBackends(s.conn)
	if err != nil {
		return "", err
	}
	b, exists := state.byAlias[alias]
	switch op {
	case "pair":
		if exists || id != "" {
			return "", ErrBackendConflict
		}
		id = newBackendID()
	case "replace", "reactivate":
		if !exists || b.ID != id || b.Suspended || (op == "reactivate") != (b.State() == config.Revoked) {
			return "", ErrBackendConflict
		}
	default:
		return "", ErrBackendConflict
	}
	var reused bool
	if s.conn.QueryRowContext(context.Background(), `SELECT EXISTS(SELECT 1 FROM backend_changes WHERE key_digest<>'' AND key_digest=?)`, req.KeyDigest()).Scan(&reused) != nil {
		return "", ErrInvalid
	}
	if reused {
		return "", ErrBackendConflict
	}
	now := time.Now().UTC()
	origin := f.Backend.PublicURL
	issuer, anchor, err := s.loadPKI(state.pki, origin, now)
	if err != nil {
		return "", err
	}
	leaf, err := issuer.Issue(req, id, now)
	if err != nil {
		return "", err
	}
	response := pki.Response{Metadata: pki.Metadata{Installation: expected.InstanceID, Backend: id, Alias: alias, Origin: origin, Generation: state.pki.Generation},
		Leaf: leaf.Raw, Anchor: anchor}
	text, err := response.Encode(req, now)
	if err != nil {
		return "", err
	}
	change := backendChange{operation: op, id: id, alias: alias, credential: BackendCredential{
		Generation: state.pki.Generation, Pin: pki.Digest(leaf.Raw), KeyDigest: req.KeyDigest(),
		ValidFrom: leaf.NotBefore.Unix(), ValidUntil: leaf.NotAfter.Unix(),
	}}
	if err := s.commitBackendLocked(expected, change); err != nil {
		return "", err
	}
	return text, nil
}

package pki

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tangguard/tangguard/internal/config"
)

const (
	requestPrefix  = "tgcsr1_"
	responsePrefix = "tgpair1_"
	maxMetadata    = 1024
	MaxRequest     = 11000
	MaxResponse    = 35000
)

var (
	ErrTransfer  = errors.New("invalid_pairing_transfer")
	installation = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	encoding     = base64.RawURLEncoding.Strict()
)

func decode(s string, limit int) ([]byte, error) {
	if s == "" || len(s) > encoding.EncodedLen(limit) {
		return nil, ErrTransfer
	}
	b, err := encoding.DecodeString(s)
	if err != nil || len(b) > limit || encoding.EncodeToString(b) != s {
		return nil, ErrTransfer
	}
	return b, nil
}

func validID(s string) bool {
	raw, err := decode(s, 16)
	return err == nil && len(raw) == 16
}

func segments(r io.Reader, file bool, prefix string, limit int) ([]string, error) {
	raw, err := io.ReadAll(io.LimitReader(r, int64(limit+3)))
	if err != nil {
		return nil, ErrTransfer
	}
	if file && bytes.HasSuffix(raw, []byte("\n")) {
		raw = bytes.TrimSuffix(raw[:len(raw)-1], []byte("\r"))
	}
	if len(raw) > limit || !bytes.HasPrefix(raw, []byte(prefix)) {
		return nil, ErrTransfer
	}
	dot := bytes.LastIndexByte(raw, '.')
	if dot <= len(prefix) || len(raw)-dot != 65 || Digest(raw[:dot]) != string(raw[dot+1:]) {
		return nil, ErrTransfer
	}
	return strings.SplitN(string(raw[len(prefix):dot]), ".", 5), nil
}

func ReadRequest(r io.Reader, file bool) (Request, error) {
	parts, err := segments(r, file, requestPrefix, MaxRequest)
	if err != nil || len(parts) != 1 {
		return Request{}, ErrTransfer
	}
	der, err := decode(parts[0], MaxDER)
	if err != nil {
		return Request{}, err
	}
	return ParseCSR(der)
}

type Metadata struct {
	Installation string `json:"installation_id"`
	Backend      string `json:"backend_id"`
	Alias        string `json:"alias"`
	Origin       string `json:"origin"`
	Generation   int64  `json:"generation"`
	RetireAt     string `json:"retire_at,omitempty"`
}

// Decode only the exact, flat v1 member set. A struct decode alone would
// accept repeated and case-folded names and silently ignore JSON null.
func metadata(raw []byte) (Metadata, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	first, err := d.Token()
	if err != nil || first != json.Delim('{') || !utf8.Valid(raw) {
		return Metadata{}, ErrTransfer
	}
	var m Metadata
	fields := map[string]any{"installation_id": &m.Installation, "backend_id": &m.Backend, "alias": &m.Alias,
		"origin": &m.Origin, "generation": &m.Generation, "retire_at": &m.RetireAt}
	for d.More() {
		token, err := d.Token()
		k, ok := token.(string)
		if err != nil || !ok || fields[k] == nil || d.Decode(fields[k]) != nil || k == "retire_at" && m.RetireAt == "" {
			return Metadata{}, ErrTransfer
		}
		delete(fields, k)
	}
	if end, err := d.Token(); err != nil || end != json.Delim('}') {
		return Metadata{}, ErrTransfer
	}
	if _, err := d.Token(); err != io.EOF {
		return Metadata{}, ErrTransfer
	}
	return m, nil
}

type Response struct {
	Metadata
	Leaf, Anchor, Successor []byte
}

func (r Response) verify(req Request, now time.Time) error {
	if !installation.MatchString(r.Installation) || !validID(r.Backend) || !config.ValidBackendAlias(r.Alias) ||
		!config.ValidBackendOrigin(r.Origin) || r.Generation < 1 || req.key == nil {
		return ErrTransfer
	}
	ca, err := anchor(r.Anchor, now)
	if err != nil {
		return err
	}
	client, err := leaf(r.Leaf, ca, now, x509.ExtKeyUsageClientAuth)
	if err != nil || !req.key.Equal(client.PublicKey) {
		return ErrCredential
	}
	if len(r.Successor) == 0 && r.RetireAt == "" {
		return nil
	}
	const layout = "2006-01-02T15:04:05Z"
	retire, err := time.Parse(layout, r.RetireAt)
	if err != nil || retire.Format(layout) != r.RetireAt || !now.Before(retire) || retire.After(ca.NotAfter) || r.Generation == math.MaxInt64 {
		return ErrTransfer
	}
	next, err := anchor(r.Successor, now)
	if err != nil || req.key.Equal(next.PublicKey) || bytes.Equal(ca.RawSubjectPublicKeyInfo, next.RawSubjectPublicKeyInfo) {
		return ErrCredential
	}
	return nil
}

func (r Response) Encode(req Request, now time.Time) (string, error) {
	if err := r.verify(req, now); err != nil {
		return "", err
	}
	meta, err := json.Marshal(r.Metadata)
	if err != nil || len(meta) > maxMetadata {
		return "", ErrTransfer
	}
	body := responsePrefix + encoding.EncodeToString(meta) + "." + encoding.EncodeToString(r.Leaf) + "." + encoding.EncodeToString(r.Anchor)
	if len(r.Successor) > 0 {
		body += "." + encoding.EncodeToString(r.Successor)
	}
	if len(body)+65 > MaxResponse {
		return "", ErrTransfer
	}
	return body + "." + Digest([]byte(body)), nil
}

// ReadResponse checks a trusted transfer against the expected flow and key.
// The checksum is not a substitute for an authenticated manual transfer.
func ReadResponse(in io.Reader, file bool, want Metadata, req Request, now time.Time) (Response, error) {
	return readResponse(in, file, want, req, now, false)
}

// CheckIssued permits a new registration ID only for initial enrollment.
func CheckIssued(text string, want Metadata, req Request, now time.Time) error {
	_, err := readResponse(strings.NewReader(text), false, want, req, now, want.Backend == "")
	return err
}

func readResponse(in io.Reader, file bool, want Metadata, req Request, now time.Time, initial bool) (Response, error) {
	parts, err := segments(in, file, responsePrefix, MaxResponse)
	if err != nil || len(parts) != 3 && len(parts) != 4 {
		return Response{}, ErrTransfer
	}
	raw, err := decode(parts[0], maxMetadata)
	if err != nil {
		return Response{}, err
	}
	m, err := metadata(raw)
	if initial {
		want.Backend = m.Backend
	}
	if err != nil || m != want {
		return Response{}, ErrTransfer
	}
	r := Response{Metadata: m}
	fields := []*[]byte{&r.Leaf, &r.Anchor, &r.Successor}
	for i, part := range parts[1:] {
		if *fields[i], err = decode(part, MaxDER); err != nil {
			return Response{}, err
		}
	}
	if err := r.verify(req, now); err != nil {
		return Response{}, err
	}
	return r, nil
}

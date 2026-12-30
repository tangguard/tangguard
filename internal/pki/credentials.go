// Package pki implements the single managed certificate profile of ADR-0048.
package pki

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"time"

	"github.com/tangguard/tangguard/internal/config"
)

const MaxDER = 8192

var ErrCredential = errors.New("invalid_backend_credential")

func Digest(der []byte) string { return fmt.Sprintf("%x", sha256.Sum256(der)) }

func key65(key any) bool {
	k, ok := key.(*mldsa.PublicKey)
	return ok && k.Parameters() == mldsa.MLDSA65()
}

// Request accepts only the v1 empty subject and empty attribute set. Check
// the complete encoding: x509 intentionally ignores some unknown attributes.
type Request struct {
	key    *mldsa.PublicKey
	digest string
}

func (r Request) KeyDigest() string { return r.digest }

func ParseCSR(der []byte) (Request, error) {
	if len(der) > MaxDER {
		return Request{}, ErrCredential
	}
	r, err := x509.ParseCertificateRequest(der)
	if err != nil || !key65(r.PublicKey) || r.SignatureAlgorithm != x509.MLDSA65 || r.CheckSignature() != nil {
		return Request{}, ErrCredential
	}
	spki, err := x509.MarshalPKIXPublicKey(r.PublicKey)
	if err != nil {
		return Request{}, ErrCredential
	}
	type info struct {
		Version    int
		Subject    pkix.RDNSequence
		Key        asn1.RawValue
		Attributes []asn1.RawValue `asn1:"tag:0"`
	}
	canonical, err := asn1.Marshal(struct {
		Info      info
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}{
		info{Key: asn1.RawValue{FullBytes: spki}},
		pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}},
		asn1.BitString{Bytes: r.Signature, BitLength: len(r.Signature) * 8},
	})
	if err != nil || !bytes.Equal(der, canonical) {
		return Request{}, ErrCredential
	}
	return Request{r.PublicKey.(*mldsa.PublicKey), Digest(spki)}, nil
}

func certificate(der []byte, now time.Time) (*x509.Certificate, error) {
	if len(der) > MaxDER || now.IsZero() {
		return nil, ErrCredential
	}
	c, err := x509.ParseCertificate(der)
	if err != nil || c.Version != 3 || c.SerialNumber.Sign() <= 0 ||
		!key65(c.PublicKey) || c.SignatureAlgorithm != x509.MLDSA65 ||
		now.Before(c.NotBefore) || !now.Before(c.NotAfter) ||
		!c.BasicConstraintsValid || len(c.UnknownExtKeyUsage)+len(c.UnhandledCriticalExtensions) != 0 {
		return nil, ErrCredential
	}
	var constraints, usage bool
	for _, e := range c.Extensions {
		switch e.Id.String() {
		case "2.5.29.19":
			constraints = e.Critical
		case "2.5.29.15":
			usage = e.Critical
		}
	}
	if !constraints || !usage {
		return nil, ErrCredential
	}
	return c, nil
}

func anchor(der []byte, now time.Time) (*x509.Certificate, error) {
	c, err := certificate(der, now)
	if err != nil || !c.IsCA || !c.MaxPathLenZero || c.KeyUsage != x509.KeyUsageCertSign ||
		len(c.ExtKeyUsage) != 0 || !bytes.Equal(c.RawIssuer, c.RawSubject) || c.CheckSignatureFrom(c) != nil {
		return nil, ErrCredential
	}
	return c, nil
}

func leaf(der []byte, ca *x509.Certificate, now time.Time, purpose x509.ExtKeyUsage) (*x509.Certificate, error) {
	c, err := certificate(der, now)
	if err != nil || c.IsCA || c.KeyUsage != x509.KeyUsageDigitalSignature ||
		!slices.Equal(c.ExtKeyUsage, []x509.ExtKeyUsage{purpose}) ||
		c.NotAfter.After(ca.NotAfter) || c.NotBefore.Before(ca.NotBefore) ||
		c.SerialNumber.Cmp(ca.SerialNumber) == 0 || bytes.Equal(c.RawSubjectPublicKeyInfo, ca.RawSubjectPublicKeyInfo) {
		return nil, ErrCredential
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := c.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: c.ExtKeyUsage}); err != nil {
		return nil, ErrCredential
	}
	return c, nil
}

// Material is private filesystem input/output only. Never serialize it to
// administration, diagnostic or network messages.
type Material struct {
	Anchor, Server   []byte
	CAKey, ServerKey []byte `json:"-"`
}

func (Material) String() string { return "[private PKI material]" }

type Issuer struct {
	ca, server *x509.Certificate
	signer     *mldsa.PrivateKey
	serverKey  *mldsa.PrivateKey
}

// Leave SerialNumber unset for crypto/x509's random RFC 5280 serials.
// Administrative revisions can repeat after a fenced backup restore.
func template(name string, now time.Time) *x509.Certificate {
	now = now.UTC().Truncate(time.Second)
	return &x509.Certificate{
		Subject:   pkix.Name{CommonName: name},
		NotBefore: now, NotAfter: now.AddDate(1, 0, 0), BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature, SignatureAlgorithm: x509.MLDSA65,
	}
}

func Generate(instance, origin string, now time.Time) (Material, error) {
	if !installation.MatchString(instance) || !config.ValidBackendOrigin(origin) || now.IsZero() {
		return Material{}, ErrCredential
	}
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return Material{}, ErrCredential
	}
	serverKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return Material{}, ErrCredential
	}
	ca := template("TangGuard CA "+instance, now)
	ca.IsCA, ca.MaxPathLenZero, ca.KeyUsage = true, true, x509.KeyUsageCertSign
	ca.NotAfter = ca.NotBefore.AddDate(15, 0, 0)
	var m Material
	m.Anchor, err = x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	if err != nil {
		return Material{}, ErrCredential
	}
	ca, err = anchor(m.Anchor, now)
	if err != nil {
		return Material{}, err
	}
	server := template("TangGuard server", now)
	server.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	u, _ := url.Parse(origin)
	if ip := net.ParseIP(u.Hostname()); ip != nil {
		server.IPAddresses = []net.IP{ip}
	} else {
		server.DNSNames = []string{u.Hostname()}
	}
	m.Server, err = x509.CreateCertificate(rand.Reader, server, ca, serverKey.Public(), caKey)
	if err != nil {
		return Material{}, ErrCredential
	}
	m.CAKey, err = x509.MarshalPKCS8PrivateKey(caKey)
	if err != nil {
		return Material{}, ErrCredential
	}
	m.ServerKey, err = x509.MarshalPKCS8PrivateKey(serverKey)
	if err != nil {
		return Material{}, ErrCredential
	}
	return m, nil
}

func matchingKey(der []byte, c *x509.Certificate) *mldsa.PrivateKey {
	k, err := x509.ParsePKCS8PrivateKey(der)
	key, ok := k.(*mldsa.PrivateKey)
	if err != nil || !ok || !key.PublicKey().Equal(c.PublicKey) {
		return nil
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil || !bytes.Equal(raw, der) {
		return nil
	}
	return key
}

// Load verifies the exact persisted generation. An empty origin is for
// offline inventory checks, where no live listener configuration exists.
func Load(m Material, instance, origin string, now time.Time) (*Issuer, error) {
	ca, err := anchor(m.Anchor, now)
	if err != nil || !installation.MatchString(instance) || ca.Subject.CommonName != "TangGuard CA "+instance {
		return nil, ErrCredential
	}
	server, err := leaf(m.Server, ca, now, x509.ExtKeyUsageServerAuth)
	if err != nil || len(server.DNSNames)+len(server.IPAddresses) != 1 ||
		len(server.EmailAddresses)+len(server.URIs) != 0 {
		return nil, ErrCredential
	}
	if origin != "" {
		if !config.ValidBackendOrigin(origin) {
			return nil, ErrCredential
		}
		u, _ := url.Parse(origin)
		if server.VerifyHostname(u.Hostname()) != nil || len(server.DNSNames) == 1 && server.DNSNames[0] != u.Hostname() {
			return nil, ErrCredential
		}
	}
	key := matchingKey(m.CAKey, ca)
	serverKey := matchingKey(m.ServerKey, server)
	if key == nil || serverKey == nil {
		return nil, ErrCredential
	}
	return &Issuer{ca, server, key, serverKey}, nil
}

func (i *Issuer) Accepts(req Request) bool {
	return req.key != nil && !req.key.Equal(i.server.PublicKey) && !req.key.Equal(i.ca.PublicKey)
}

func (i *Issuer) Issue(req Request, id string, now time.Time) (*x509.Certificate, error) {
	if !i.Accepts(req) || !validID(id) ||
		now.Before(i.ca.NotBefore) || !now.Before(i.ca.NotAfter) || now.Before(i.server.NotBefore) || !now.Before(i.server.NotAfter) {
		return nil, ErrCredential
	}
	t := template("TangGuard backend "+id, now)
	t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	if t.NotAfter.After(i.ca.NotAfter) {
		t.NotAfter = i.ca.NotAfter
	}
	der, err := x509.CreateCertificate(rand.Reader, t, i.ca, req.key, i.signer)
	if err != nil {
		return nil, ErrCredential
	}
	c, err := leaf(der, i.ca, now, x509.ExtKeyUsageClientAuth)
	if err != nil || c.SerialNumber.Cmp(i.server.SerialNumber) == 0 || !req.key.Equal(c.PublicKey) {
		return nil, ErrCredential
	}
	return c, nil
}

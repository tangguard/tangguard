// Verify public cross-language vectors independently of the transcript runner.
package protocol_test

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
	"time"
)

func TestCredentialVectors(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/protocol/v1/public.json")
	if err != nil {
		t.Fatal(err)
	}
	var data map[string]string
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatal(err)
	}
	der := func(name string) []byte {
		text := data[name]
		b, err := base64.RawURLEncoding.Strict().DecodeString(text)
		if err != nil || len(b) == 0 || len(b) > 8192 || base64.RawURLEncoding.EncodeToString(b) != text {
			t.Fatal("bad encoded DER:", name)
		}
		return b
	}
	profile := func(key any) {
		k, ok := key.(*mldsa.PublicKey)
		if !ok || k.Parameters() != mldsa.MLDSA65() {
			t.Fatal("expected ML-DSA-65")
		}
	}
	cert := func(name string) *x509.Certificate {
		c, err := x509.ParseCertificate(der(name))
		if err != nil {
			t.Fatal(name, err)
		}
		profile(c.PublicKey)
		return c
	}
	keys := map[string][]byte{}
	for _, name := range []string{"csr", "renewal_csr"} {
		req, err := x509.ParseCertificateRequest(der(name))
		if err != nil || req.CheckSignature() != nil || len(req.Extensions) != 0 {
			t.Fatal("invalid CSR:", name)
		}
		profile(req.PublicKey)
		keys[name] = req.RawSubjectPublicKeyInfo
		req.Signature[0] ^= 1
		if req.CheckSignature() == nil {
			t.Fatal("accepted corrupt CSR:", name)
		}
	}
	if bytes.Equal(keys["csr"], keys["renewal_csr"]) {
		t.Fatal("renewal reused enrollment key")
	}
	now := time.Date(2030, 1, 2, 0, 0, 0, 0, time.UTC)
	for _, vector := range []struct{ leaf, csr, issuer, other string }{
		{"leaf", "csr", "anchor", "successor"},
		{"replacement", "renewal_csr", "anchor", "successor"},
		{"migrated", "renewal_csr", "successor", "anchor"},
	} {
		leaf, root := cert(vector.leaf), cert(vector.issuer)
		if !root.IsCA || !root.MaxPathLenZero || root.CheckSignatureFrom(root) != nil ||
			root.KeyUsage != x509.KeyUsageCertSign || leaf.IsCA || !leaf.BasicConstraintsValid ||
			leaf.KeyUsage != x509.KeyUsageDigitalSignature || len(leaf.ExtKeyUsage) != 1 ||
			leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(leaf.UnknownExtKeyUsage) != 0 ||
			!bytes.Equal(leaf.RawSubjectPublicKeyInfo, keys[vector.csr]) {
			t.Fatal("wrong profile or key:", vector.leaf)
		}
		pool := x509.NewCertPool()
		pool.AddCert(root)
		opts := x509.VerifyOptions{Roots: pool, CurrentTime: now, KeyUsages: leaf.ExtKeyUsage}
		if _, err := leaf.Verify(opts); err != nil {
			t.Fatal(vector.leaf, err)
		}
		if leaf.CheckSignatureFrom(cert(vector.other)) == nil {
			t.Fatal("accepted unrelated issuer")
		}
		leaf.Signature[0] ^= 1
		if leaf.CheckSignatureFrom(root) == nil {
			t.Fatal("accepted corrupt certificate")
		}
	}
}

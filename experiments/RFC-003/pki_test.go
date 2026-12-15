package lab

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func key() *ecdsa.PrivateKey { return must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)) }
func encode(kind string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
}
func write(path string, data []byte) {
	if err := os.WriteFile(path, data, 0600); err != nil {
		panic(err)
	}
}

var names = []string{"server", "home", "other", "renew", "wrong", "expired", "future", "no-purpose"}

// Run in a child test process, with public requests only. No CA key crosses
// the process boundary. The external variant delegates issuance to OpenSSL.
func TestSigner(t *testing.T) {
	if os.Getenv("RFC003_SIGNER") != must(os.Getwd()) {
		t.Skip("child only")
	}
	now := time.Now()
	caKey := key()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Fixture CA"},
		NotBefore: now.Add(-48 * time.Hour), NotAfter: now.AddDate(10, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der := must(x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey))
	write("root.pem", encode("CERTIFICATE", der))
	private := t.TempDir()
	caPath := filepath.Join(private, "ca.key")
	external := os.Getenv("RFC003_EXTERNAL") == "yes"
	if external {
		write(caPath, encode("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(caKey))))
	}
	for i, n := range names {
		block, _ := pem.Decode(must(os.ReadFile(n + ".csr")))
		req := must(x509.ParseCertificateRequest(block.Bytes))
		if err := req.CheckSignature(); err != nil {
			t.Fatal(err)
		}
		// The signer chooses extensions and identity, never copies requested SANs.
		leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 2)), Subject: pkix.Name{CommonName: "fixture"},
			NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		ext := "keyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n"
		switch n {
		case "no-purpose":
			leaf.ExtKeyUsage = nil
			ext = "keyUsage=critical,digitalSignature\n"
		case "server", "wrong":
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			leaf.DNSNames = []string{"lab.test"}
			leaf.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
			ext = "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:lab.test,IP:127.0.0.1\n"
		case "expired":
			leaf.NotBefore = now.Add(-24 * time.Hour)
			leaf.NotAfter = now.Add(-time.Hour)
		case "future":
			leaf.NotBefore = now.Add(time.Hour)
		}
		if external {
			write("profile", []byte(ext))
			cmd := exec.Command("openssl", "x509", "-req", "-in", n+".csr", "-CA", "root.pem", "-CAkey", caPath,
				"-set_serial", leaf.SerialNumber.String(), "-extfile", "profile", "-days", "365", "-out", n+".pem")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
		} else {
			write(n+".pem", encode("CERTIFICATE", must(x509.CreateCertificate(rand.Reader, leaf, ca, req.PublicKey, caKey))))
		}
	}
	// Child stdout models the separate authenticated administrator channel.
	fmt.Printf("%x\n", sha256.Sum256(der))
}

type material struct {
	dir   string
	root  *x509.Certificate
	certs map[string]tls.Certificate
}

func trusted(data []byte, pin string) bool {
	b, rest := pem.Decode(data)
	return b != nil && b.Type == "CERTIFICATE" && len(rest) == 0 && fmt.Sprintf("%x", sha256.Sum256(b.Bytes)) == pin
}

func enroll(t *testing.T, external bool) material {
	t.Helper()
	dir := t.TempDir()
	path := func(s string) string { return filepath.Join(dir, s) }
	keys := map[string]*ecdsa.PrivateKey{}
	for _, n := range names {
		k := key()
		if n == "renew" {
			k = keys["home"]
		}
		keys[n] = k
		req := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "fixture"}, DNSNames: []string{"ignored.invalid"}}
		write(path(n+".csr"), encode("CERTIFICATE REQUEST", must(x509.CreateCertificateRequest(rand.Reader, req, k))))
	}
	cmd := exec.Command(must(os.Executable()), "-test.run=^TestSigner$")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "RFC003_SIGNER="+dir)
	if external {
		cmd.Env = append(cmd.Env, "RFC003_EXTERNAL=yes")
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("signer: %v: %s", err, out)
	}
	pin := string(bytes.Fields(out)[0])
	data := must(os.ReadFile(path("root.pem")))
	if !trusted(data, pin) || trusted(data, "wrong") || trusted(bytes.Repeat(data, 2), pin) {
		t.Fatal("anchor mismatch")
	}
	b, _ := pem.Decode(data)
	m := material{dir, must(x509.ParseCertificate(b.Bytes)), map[string]tls.Certificate{}}
	for _, n := range names {
		k := encode("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(keys[n])))
		pair := must(tls.X509KeyPair(must(os.ReadFile(path(n+".pem"))), k))
		if pair.Leaf.VerifyHostname("ignored.invalid") == nil {
			t.Fatal("unapproved SAN")
		}
		m.certs[n] = pair
		if n == "home" || n == "other" {
			write(path(n+".key"), k)
		}
	}
	return m
}

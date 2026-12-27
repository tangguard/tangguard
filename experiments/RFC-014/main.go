//go:build go1.27

// Disposable loopback interop probe. Run only from client.py's scratch directory.
package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"time"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func key() *mldsa.PrivateKey {
	k, err := mldsa.GenerateKey(mldsa.MLDSA65())
	check(err)
	return k
}

type issuer struct {
	cert *x509.Certificate
	key  *mldsa.PrivateKey
}

func (ca issuer) issue(name string, serial int64, public any, purpose x509.ExtKeyUsage) *x509.Certificate {
	t := &x509.Certificate{
		Subject: pkix.Name{CommonName: name}, SerialNumber: big.NewInt(serial),
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if ca.cert == nil {
		t.IsCA, t.MaxPathLenZero = true, true
		t.KeyUsage = x509.KeyUsageCertSign
		ca.cert = t
	} else {
		t.ExtKeyUsage = []x509.ExtKeyUsage{purpose}
		if purpose == x509.ExtKeyUsageServerAuth {
			t.DNSNames = []string{"localhost"}
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, t, ca.cert, public, ca.key)
	check(err)
	check(os.WriteFile(name+".pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	cert, err := x509.ParseCertificate(der)
	check(err)
	return cert
}

func (ca issuer) enroll(name string, serial int64) *x509.Certificate {
	der, err := os.ReadFile(name + ".csr")
	check(err)
	req, err := x509.ParseCertificateRequest(der)
	check(err)
	check(req.CheckSignature())
	pub, ok := req.PublicKey.(*mldsa.PublicKey)
	if !ok || pub.Parameters() != mldsa.MLDSA65() {
		panic("wrong CSR profile")
	}
	return ca.issue(name, serial, pub, x509.ExtKeyUsageClientAuth)
}

func (ca issuer) config(name string) *tls.Config {
	k := key()
	leaf := ca.issue(name, 2, k.Public(), x509.ExtKeyUsageServerAuth)
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	return &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		ClientAuth:       tls.RequireAndVerifyClientCert, ClientCAs: pool,
		SessionTicketsDisabled: true,
		Certificates:           []tls.Certificate{{Certificate: [][]byte{leaf.Raw}, PrivateKey: k}},
	}
}

func exchange(l *net.TCPListener, c *tls.Config, accept bool) {
	deadline := time.Now().Add(5 * time.Second)
	check(l.SetDeadline(deadline))
	raw, err := l.Accept()
	check(err)
	conn := tls.Server(raw, c)
	defer conn.Close()
	check(conn.SetDeadline(deadline))
	err = conn.Handshake()
	if !accept {
		if err == nil {
			panic("unexpected handshake success")
		}
		fmt.Fprintln(os.Stderr, "expected rejection:", err)
		return
	}
	check(err)
	state := conn.ConnectionState()
	if state.DidResume || state.CurveID != c.CurvePreferences[0] {
		panic("wrong negotiated group or resumed")
	}
	_, err = conn.Write([]byte("ok"))
	check(err)
}

func main() {
	old, next := issuer{key: key()}, issuer{key: key()}
	old.cert = old.issue("root1", 1, old.key.Public(), 0)
	next.cert = next.issue("root2", 1, next.key.Public(), 0)
	first, renewed, migrated := old.enroll("first", 3), old.enroll("renewed", 4), next.enroll("migrated", 3)
	a, b := old.config("server1"), next.config("server2")
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	check(err)
	defer l.Close()
	run := func(label string, base *tls.Config, pin *x509.Certificate, accept bool, count int) {
		c := base.Clone()
		c.VerifyConnection = func(s tls.ConnectionState) error {
			if !bytes.Equal(s.PeerCertificates[0].Raw, pin.Raw) {
				return errors.New("retired pin")
			}
			return nil
		}
		fmt.Println(label, l.Addr().(*net.TCPAddr).Port, count)
		for range count {
			exchange(l, c, accept)
		}
	}
	run("initial", a, first, true, 100)
	run("classical-client", a, first, false, 1)
	run("wrong-host", a, first, false, 1)
	run("renewal", a, renewed, true, 1)
	run("retired", a, renewed, false, 1)
	run("missing-anchor", b, migrated, false, 1)
	run("cutover", b, migrated, true, 1)
	run("retirement", b, migrated, true, 1)
	// Isolate client enforcement against an otherwise valid classical-only server.
	control := b.Clone()
	control.CurvePreferences = []tls.CurveID{tls.CurveP256}
	run("classical-server", control, migrated, os.Args[1] == "default", 1)
}

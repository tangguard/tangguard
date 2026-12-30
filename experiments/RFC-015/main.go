//go:build go1.27

// Disposable loopback experiment. No production listener or enrollment API.
package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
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

func issue(name string, id int64, ca *x509.Certificate, signer *mldsa.PrivateKey, pub any, purpose x509.ExtKeyUsage) *x509.Certificate {
	t := &x509.Certificate{
		Subject: pkix.Name{CommonName: name}, SerialNumber: big.NewInt(id),
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if ca == nil {
		t.IsCA, t.MaxPathLenZero, t.KeyUsage = true, true, x509.KeyUsageCertSign
		ca = t
	} else {
		t.ExtKeyUsage = []x509.ExtKeyUsage{purpose}
		if purpose == x509.ExtKeyUsageServerAuth {
			t.DNSNames = []string{"localhost"}
		}
		t.NotAfter = ca.NotAfter
	}
	der, err := x509.CreateCertificate(rand.Reader, t, ca, pub, signer)
	check(err)
	cert, err := x509.ParseCertificate(der)
	check(err)
	return cert
}

func fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func main() {
	der, err := os.ReadFile("client.csr")
	check(err)
	req, err := x509.ParseCertificateRequest(der)
	check(err)
	check(req.CheckSignature())
	pub, ok := req.PublicKey.(*mldsa.PublicKey)
	if !ok || pub.Parameters() != mldsa.MLDSA65() {
		panic("unexpected CSR")
	}
	a, b := key(), key()
	root := issue("root", 1, nil, a, a.Public(), 0)
	next := issue("next", 1, nil, b, b.Public(), 0)
	client := issue("client", 2, root, a, pub, x509.ExtKeyUsageClientAuth)
	pool := x509.NewCertPool()
	pool.AddCert(root)
	config := func(ca *x509.Certificate, signer *mldsa.PrivateKey) *tls.Config {
		k := key()
		server := issue("server", 3, ca, signer, k.Public(), x509.ExtKeyUsageServerAuth)
		return &tls.Config{
			MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, SessionTicketsDisabled: true,
			Certificates: []tls.Certificate{{Certificate: [][]byte{server.Raw, ca.Raw}, PrivateKey: k}},
			ClientAuth:   tls.RequireAndVerifyClientCert, ClientCAs: pool,
			VerifyConnection: func(s tls.ConnectionState) error {
				if !bytes.Equal(s.PeerCertificates[0].Raw, client.Raw) {
					return errors.New("wrong leaf")
				}
				return nil
			},
		}
	}
	old, cutover := config(root, a), config(next, b)
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	check(err)
	defer l.Close()
	// Stand-in for the trusted manual transfer. Never output the private keys.
	check(json.NewEncoder(os.Stdout).Encode([]any{l.Addr().(*net.TCPAddr).Port,
		fingerprint(client), fingerprint(root), fingerprint(next)}))
	trial := func(label string, base *tls.Config, pickup, active, success bool) {
		cfg := base.Clone()
		data := []byte("ok")
		if label == "missing-root" {
			cfg.Certificates = append([]tls.Certificate(nil), cfg.Certificates...)
			cfg.Certificates[0].Certificate = cfg.Certificates[0].Certificate[:1]
		}
		if label == "retired-normal" {
			cfg.VerifyConnection = func(tls.ConnectionState) error { return errors.New("retired") }
		}
		if pickup {
			cfg.NextProtos = []string{"tg-pickup-lab"}
			cfg.ClientAuth, cfg.ClientCAs = tls.RequireAnyClientCert, nil
			// TLS verifies CertificateVerify. The only trusted client key is
			// the exact SPKI from the locally approved, still active CSR.
			cfg.VerifyConnection = func(s tls.ConnectionState) error {
				if s.NegotiatedProtocol != "tg-pickup-lab" || len(s.PeerCertificates) != 1 ||
					!bytes.Equal(s.PeerCertificates[0].RawSubjectPublicKeyInfo, req.RawSubjectPublicKeyInfo) || !active {
					return errors.New("unavailable")
				}
				return nil
			}
			bundle := [][]byte{client.Raw, root.Raw}
			if label == "overlap" {
				bundle = append(bundle, next.Raw)
			}
			data, err = json.Marshal(bundle)
			check(err)
		}
		fmt.Println(label)
		deadline := time.Now().Add(10 * time.Second)
		check(l.SetDeadline(deadline))
		raw, err := l.Accept()
		check(err)
		conn := tls.Server(raw, cfg)
		defer conn.Close()
		check(conn.SetDeadline(deadline))
		err = conn.Handshake()
		if !success {
			if err == nil {
				panic("unexpected acceptance: " + label)
			}
			fmt.Fprintln(os.Stderr, label, err)
			return
		}
		check(err)
		s := conn.ConnectionState()
		if s.CurveID != tls.X25519MLKEM768 || s.DidResume {
			panic("unexpected group or resumption")
		}
		_, err = conn.Write(data)
		check(err)
	}
	trial("missing-root", old, false, false, false)
	trial("untrusted-root", cutover, false, false, false)
	trial("discover", old, false, false, false)
	trial("strict-proof", old, false, false, false)
	trial("wrong-host", old, true, true, false)
	trial("wrong-key", old, true, true, false)
	trial("no-alpn", old, true, true, false)
	trial("pickup", old, true, true, true)
	trial("retry", old, true, true, true)
	trial("normal", old, false, false, true)
	trial("discover-next", cutover, false, false, false)
	trial("overlap", cutover, true, true, true)
	trial("normal-next", cutover, false, false, true)
	trial("retired", cutover, true, false, false)
	trial("retired-normal", cutover, false, false, false)
}

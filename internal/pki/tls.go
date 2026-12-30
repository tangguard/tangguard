package pki

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"time"
)

// ServerTLS retains the server signing key and public anchor only. Neither
// the configuration nor its callbacks should keep the CA signer alive.
func (i *Issuer) ServerTLS() (*tls.Config, *x509.Certificate) {
	ca, server := i.ca, i.server
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	cert := tls.Certificate{Certificate: [][]byte{server.Raw}, Leaf: server, PrivateKey: i.serverKey,
		SupportedSignatureAlgorithms: []tls.SignatureScheme{tls.MLDSA65}}
	return &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		NextProtos:             []string{"http/1.1"},
		SessionTicketsDisabled: true,
		ClientAuth:             tls.RequireAndVerifyClientCert, ClientCAs: roots,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			now := time.Now()
			if now.Before(server.NotBefore) || !now.Before(server.NotAfter) {
				return nil, ErrCredential
			}
			return &cert, nil
		},
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.Version != tls.VersionTLS13 || cs.CurveID != tls.X25519MLKEM768 || cs.DidResume ||
				len(cs.VerifiedChains) != 1 || len(cs.VerifiedChains[0]) != 2 ||
				!bytes.Equal(cs.VerifiedChains[0][1].Raw, ca.Raw) || len(cs.PeerCertificates) < 1 || len(cs.PeerCertificates) > 2 ||
				len(cs.PeerCertificates) == 2 && !bytes.Equal(cs.PeerCertificates[1].Raw, ca.Raw) {
				return ErrCredential
			}
			// crypto/tls enforces CertificateVerify for each ML-DSA-65 key.
			// The profile requires exactly clientAuth, not just a compatible EKU.
			_, err := leaf(cs.PeerCertificates[0].Raw, ca, time.Now(), x509.ExtKeyUsageClientAuth)
			return err
		},
	}, server
}

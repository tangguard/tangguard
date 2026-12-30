package pki

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

const (
	instance = "550e8400-e29b-41d4-a716-446655440000"
	backend  = "AAAAAAAAAAAAAAAAAAAAAA"
)

func TestTransferCorpus(t *testing.T) {
	read := func(name string, v any) {
		t.Helper()
		raw, err := os.ReadFile("../../testdata/protocol/v1/" + name + ".json")
		if err != nil || json.Unmarshal(raw, v) != nil {
			t.Fatal(name, err)
		}
	}
	var public map[string]string
	var corpus struct {
		Now       time.Time
		Transfers map[string]struct {
			Prefix, Suffix, Expect string
			Checksum               *string
			Parts                  []string
			File                   bool
		}
	}
	read("public", &public)
	read("credentials", &corpus)
	der, err := decode(public["csr"], MaxDER)
	if err != nil {
		t.Fatal(err)
	}
	req, err := ParseCSR(der)
	if err != nil || len(corpus.Transfers) != 36 {
		t.Fatal(err, len(corpus.Transfers))
	}
	for name, v := range corpus.Transfers {
		t.Run(name, func(t *testing.T) {
			for j, p := range v.Parts {
				if value, ok := public[p]; ok {
					v.Parts[j] = value
				}
			}
			body := v.Prefix + strings.Join(v.Parts, ".")
			sum := Digest([]byte(body))
			if v.Checksum != nil {
				sum = *v.Checksum
			}
			input := strings.NewReader(body + "." + sum + v.Suffix)
			var accepted bool
			if v.Prefix == requestPrefix {
				r, err := ReadRequest(input, v.File)
				// The corpus also binds the command to the expected flow key.
				accepted = err == nil && r.KeyDigest() == req.KeyDigest()
			} else {
				want := Metadata{Installation: instance, Backend: backend, Alias: "homeassistant", Origin: "wss://server.example:8443", Generation: 1}
				if name == "v6" {
					want.Origin = "wss://[2001:db8::1]:65535"
				}
				if name == "two-anchors" {
					want.RetireAt = "2032-01-01T00:00:00Z"
				}
				r, err := ReadResponse(input, v.File, want, req, corpus.Now)
				accepted = err == nil
				if accepted {
					if got, err := r.Encode(req, corpus.Now); err != nil || got != body+"."+sum {
						t.Fatal("response changed during round trip", err)
					}
				}
			}
			if accepted != (v.Expect == "ok") {
				t.Fatal("expected", v.Expect)
			}
		})
	}
}

func TestRequestProfile(t *testing.T) {
	k, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	for _, template := range []*x509.CertificateRequest{
		{Subject: pkix.Name{CommonName: "home"}},
		{DNSNames: []string{"test.example"}},
		{ExtraExtensions: []pkix.Extension{{Id: []int{2, 5, 29, 19}, Critical: true, Value: []byte{48, 0}}}},
	} {
		der, err := x509.CreateCertificateRequest(rand.Reader, template, k)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseCSR(der); err == nil {
			t.Fatal("accepted requested privileges or identity")
		}
	}
	other, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []*mldsa.PrivateKey{k, other} {
		raw, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseCSR(raw); (err == nil) != (key == k) {
			t.Fatal("unexpected algorithm acceptance", err)
		}
		if _, err := ParseCSR(append(bytes.Clone(raw), 0)); err == nil {
			t.Fatal("accepted trailing data")
		}
		raw[len(raw)-1] ^= 1
		if _, err := ParseCSR(raw); err == nil {
			t.Fatal("accepted broken signature")
		}
	}
}

func TestManagedProfile(t *testing.T) {
	now := time.Date(2030, 1, 2, 0, 0, 0, 0, time.UTC)
	for _, origin := range []string{"wss://server.example:8443", "wss://192.0.2.1", "wss://[2001:db8::1]:9443"} {
		m, err := Generate(instance, origin, now)
		if err != nil {
			t.Fatal(err)
		}
		i, err := Load(m, instance, origin, now)
		if err != nil {
			t.Fatal(err)
		}
		if !i.ca.NotAfter.Equal(now.AddDate(15, 0, 0)) || !i.server.NotAfter.Equal(now.AddDate(1, 0, 0)) {
			t.Fatal("credential lifetime")
		}
		if _, err := Load(m, instance, "wss://another.example", now); err == nil {
			t.Fatal("wrong server SAN")
		}
		if _, err := Load(m, "550e8400-e29b-41d4-a716-446655440001", origin, now); err == nil {
			t.Fatal("wrong installation")
		}
		for _, bad := range []time.Time{now.Add(-time.Second), i.server.NotAfter, i.ca.NotAfter} {
			if _, err := Load(m, instance, origin, bad); err == nil {
				t.Fatal("accepted outside validity", bad)
			}
		}
		if _, err := leaf(m.Server, i.ca, now, x509.ExtKeyUsageClientAuth); err == nil {
			t.Fatal("accepted server for client")
		}
		m.CAKey = m.ServerKey
		if _, err := Load(m, instance, origin, now); err == nil {
			t.Fatal("accepted swapped key")
		}
	}
}

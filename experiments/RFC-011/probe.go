// RFC-011: synthetic source checks only. Run inside the isolated lab.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"sync"
	"time"
)

const sourceHeader = "X-Lab-Source"
const origin = "127.0.0.1:19091"
const proxyCert = "/tmp/lab-proxy.crt"

var hosts = []string{"192.0.2.1", "2001:db8:11::1"}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func peer(r *http.Request) netip.Addr {
	return netip.MustParseAddrPort(r.RemoteAddr).Addr().Unmap()
}

func source(r *http.Request, proxy bool) netip.Addr {
	if !proxy {
		return peer(r)
	}
	if peer(r) != netip.MustParseAddr("127.0.0.1") || len(r.Header.Values(sourceHeader)) != 1 {
		return netip.Addr{}
	}
	a, err := netip.ParseAddr(r.Header.Get(sourceHeader))
	if err != nil || a.Zone() != "" || a.Is4In6() {
		return netip.Addr{}
	}
	return a
}

func handler(proxy bool) http.HandlerFunc {
	// A fixed allowlist and one synthetic grant per family. The grant path
	// deliberately has no allowlist: exercise the two decisions separately.
	var mu sync.Mutex
	used := map[netip.Addr]bool{}
	return func(w http.ResponseWriter, r *http.Request) {
		a := source(r, proxy)
		w.Header().Set("X-Lab-Peer", peer(r).String())
		w.Header().Set("X-Lab-Observed", a.String())
		allowed := a == netip.MustParseAddr("192.0.2.2") || a == netip.MustParseAddr("2001:db8:11::2")
		if !a.IsValid() {
			w.WriteHeader(403)
			return
		}
		switch r.URL.Path {
		case "/observe":
			w.WriteHeader(200)
			return
		case "/allow":
			if allowed {
				w.WriteHeader(200)
				return
			}
		case "/grant", "/shared-grant":
			if r.URL.Path == "/shared-grant" {
				allowed = a == netip.MustParseAddr("192.0.2.4") || a == netip.MustParseAddr("2001:db8:11::4")
			}
			mu.Lock()
			defer mu.Unlock()
			if allowed && !used[a] {
				used[a] = true
				w.WriteHeader(200)
				return
			}
		}
		w.WriteHeader(403)
	}
}

func certificate() tls.Certificate {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	c := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP(hosts[0]), net.ParseIP(hosts[1])},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, c, c, pub, priv)
	check(err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func serveProxy() {
	u, err := url.Parse("http://" + origin)
	check(err)
	p := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		r.SetURL(u)
		r.Out.Header.Set(sourceHeader, peer(r.In).String())
	}}
	// Generate a short-lived lab identity with both synthetic IP SANs.
	cert := certificate()
	check(os.WriteFile(proxyCert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0644))
	s := &http.Server{Addr: ":19092", Handler: p, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}
	edge, err := net.Listen("tcp", s.Addr)
	check(err)
	l, err := net.Listen("tcp4", origin)
	check(err)
	go func() { check(http.Serve(l, handler(true))) }()
	check(s.ServeTLS(edge, "", ""))
}

func client(ip string, roots *x509.CertPool) *http.Client {
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}}
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: d.DialContext, DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: roots},
	}}
}

func query(c *http.Client, target string, want int, values ...string) http.Header {
	r, err := http.NewRequest("GET", target, nil)
	check(err)
	r.Header.Set("Forwarded", "for=192.0.2.2")
	r.Header.Set("X-Forwarded-For", "192.0.2.2")
	for _, s := range values {
		r.Header.Add(sourceHeader, s)
	}
	resp, err := c.Do(r)
	check(err)
	defer resp.Body.Close()
	if resp.StatusCode != want {
		panic(fmt.Sprintf("%s returned %d, want %d", target, resp.StatusCode, want))
	}
	return resp.Header
}

func checkOrigin() {
	c := client("127.0.0.1", nil)
	for _, values := range [][]string{nil, {"192.0.2.2", "192.0.2.3"}, {"192.0.2.2, 192.0.2.3"}, {"bad"}, {"fe80::1%lo"}, {"::ffff:192.0.2.2"}} {
		query(c, "http://"+origin+"/observe", 403, values...)
	}
	query(client("127.0.0.2", nil), "http://"+origin+"/observe", 403, "192.0.2.2")
	fmt.Println("origin: invalid metadata and untrusted peer denied")
}

func exercise(mode string) {
	scheme, port := "http", "19090"
	roots := x509.NewCertPool()
	if mode == "proxy" {
		scheme, port = "https", "19092"
		b, err := os.ReadFile(proxyCert)
		check(err)
		if !roots.AppendCertsFromPEM(b) {
			panic("missing test certificate")
		}
	}
	for _, host := range hosts {
		a := netip.MustParseAddr(host).Next()
		b := a.Next()
		ca, cb := client(a.String(), roots), client(b.String(), roots)
		target := scheme + "://" + net.JoinHostPort(host, port)
		ha := query(ca, target+"/observe", 200, b.String())
		hb := query(cb, target+"/observe", 200, a.String(), a.String())
		fmt.Printf("%s host=%s peers=%s,%s effective=%s,%s\n", mode, host, ha.Get("X-Lab-Peer"), hb.Get("X-Lab-Peer"), ha.Get("X-Lab-Observed"), hb.Get("X-Lab-Observed"))
		if mode == "nat" {
			shared := b.Next().String()
			if ha.Get("X-Lab-Observed") != shared || hb.Get("X-Lab-Observed") != shared {
				panic("expected shared SNAT")
			}
			query(ca, target+"/allow", 403, a.String())
			query(cb, target+"/allow", 403, a.String())
			// A grant scoped to the shared address cannot tell these callers apart.
			query(cb, target+"/shared-grant", 200)
			query(ca, target+"/shared-grant", 403)
			continue
		}
		if ha.Get("X-Lab-Observed") != a.String() || hb.Get("X-Lab-Observed") != b.String() {
			panic("source lost")
		}
		query(cb, target+"/allow", 403, a.String())
		query(ca, target+"/allow", 200, b.String())
		query(cb, target+"/grant", 403, a.String())
		query(ca, target+"/grant", 200, b.String())
		query(ca, target+"/grant", 403)
		if mode == "proxy" {
			conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, "19091"), time.Second)
			if err == nil {
				conn.Close()
				panic("exposed origin")
			}
		}
	}
}

func main() {
	switch os.Args[1] {
	case "serve":
		l, err := net.Listen("tcp", ":19090")
		check(err)
		fmt.Println("listener ready")
		check(http.Serve(l, handler(false)))
	case "proxy":
		serveProxy()
	case "origin":
		checkOrigin()
	case "wait":
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		for {
			c, err := (&net.Dialer{}).DialContext(ctx, "tcp", os.Args[2])
			if err == nil {
				c.Close()
				return
			}
			check(ctx.Err())
			time.Sleep(50 * time.Millisecond)
		}
	case "exercise":
		exercise(os.Args[2])
	default:
		panic("unknown command")
	}
}

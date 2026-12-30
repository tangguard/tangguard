package config

import (
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

func validPort(s string) bool {
	if s == "" || s[0] == '0' {
		return false
	}
	_, err := strconv.ParseUint(s, 10, 16)
	return err == nil
}

func literal(host string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(host)
	return addr, err == nil && addr.Zone() == "" && !addr.Is4In6()
}

func bind(s string) (netip.AddrPort, bool) {
	host, port, err := net.SplitHostPort(s)
	if err != nil || !validPort(port) || net.JoinHostPort(host, port) != s {
		return netip.AddrPort{}, false
	}
	if host == "" {
		host = "0.0.0.0"
	}
	ip, ok := literal(host)
	n, _ := strconv.ParseUint(port, 10, 16)
	return netip.AddrPortFrom(ip, uint16(n)), ok
}

var (
	label       = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	numericHost = regexp.MustCompile(`^[0-9.]+$`)
)

// Only an origin is allowed. Split the raw authority without URL decoding
// or normalizing away a path, credentials, empty query or fragment.
func validOrigin(raw, scheme string) bool {
	host, ok := strings.CutPrefix(raw, scheme+"://")
	if !ok || host == "" || strings.ContainsAny(host, "/@%?#") {
		return false
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		ip, valid := literal(host[1 : len(host)-1])
		return valid && ip.Is6()
	}
	if strings.Contains(host, ":") {
		h, port, err := net.SplitHostPort(host)
		if err != nil || !validPort(port) || net.JoinHostPort(h, port) != host {
			return false
		}
		host = h
	}
	if _, ok := literal(host); ok {
		return true
	}
	if len(host) > 253 || numericHost.MatchString(host) {
		return false
	}
	for part := range strings.SplitSeq(host, ".") {
		if !label.MatchString(part) {
			return false
		}
	}
	return true
}

const PublicURLEnv = "TANGGUARD_PUBLIC_URL"

func ValidBackendOrigin(origin string) bool {
	return len(origin) <= 265 && validOrigin(origin, "wss")
}

// CheckPublicURL validates an advertised origin, independently of the bind
// address. HTTPS is only supported behind an explicitly trusted proxy.
func (r Recovery) CheckPublicURL(origin string) error {
	if !validOrigin(origin, "http") && !(len(r.TrustedProxies) > 0 && validOrigin(origin, "https")) {
		return invalid(PublicURLEnv, "expected an HTTP origin or HTTPS with trusted proxies; omit the path and trailing slash")
	}
	return nil
}

func (f File) validateListeners() error {
	r := f.Recovery
	recovery, ok := bind(r.Listen)
	if !ok {
		return invalid("recovery.listen", "expected a numeric bind address and port")
	}
	if r.TrustedProxies != nil {
		_, all, err := sources("recovery.trusted_proxies", r.TrustedProxies)
		if err != nil {
			return err
		}
		if all != 0 {
			return invalid("recovery.trusted_proxies", "cannot trust an entire address family")
		}
	}
	if r.PublicURL != "" {
		if err := r.CheckPublicURL(r.PublicURL); err != nil {
			return err
		}
	}
	if f.Backend == nil {
		return nil
	}
	backend, ok := bind(f.Backend.Listen)
	if !ok {
		return invalid("backend.listen", "expected a numeric bind address and port")
	}
	if backend == recovery || (backend.Port() == recovery.Port() &&
		(backend.Addr().IsUnspecified() || recovery.Addr().IsUnspecified())) {
		return invalid("backend.listen", "overlaps recovery listener")
	}
	if !ValidBackendOrigin(f.Backend.PublicURL) {
		return invalid("backend.public_url", "expected a WSS origin")
	}
	return nil
}

type Families uint8

const (
	IPv4 Families = 1 << iota
	IPv6
)

// SourceCoverage reports the address families fully covered by a valid
// source set. It does not determine whether a policy permits that coverage.
func SourceCoverage(values []string) (Families, error) {
	_, all, err := sources("sources", values)
	return all, err
}

// Sorting lets us reject overlaps and detect contiguous coverage from zero
// through the last address in each family, without enumerating addresses.
func sources(field string, values []string) ([]netip.Prefix, Families, error) {
	if len(values) == 0 {
		return nil, 0, invalid(field, "expected at least one source")
	}
	prefixes := make([]netip.Prefix, len(values))
	for i, value := range values {
		p, err := netip.ParsePrefix(value)
		if err != nil || p.Addr().Is4In6() || p != p.Masked() {
			return nil, 0, invalid(field, "expected IPv4 or IPv6 CIDRs without host bits, zones or mapped addresses")
		}
		prefixes[i] = p
	}
	slices.SortFunc(prefixes, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	var all Families
	var last netip.Addr
	var contiguous bool
	for _, p := range prefixes {
		addr := p.Addr()
		if last.BitLen() != addr.BitLen() {
			contiguous = addr.IsUnspecified()
		} else {
			if !last.Less(addr) {
				return nil, 0, invalid(field, "duplicate or overlapping networks")
			}
			contiguous = contiguous && last.Next() == addr
		}
		last = lastAddress(p)
		if contiguous && !last.Next().IsValid() {
			if addr.Is4() {
				all |= IPv4
			} else {
				all |= IPv6
			}
		}
	}
	return prefixes, all, nil
}

func lastAddress(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	last, _ := netip.AddrFromSlice(b)
	return last
}

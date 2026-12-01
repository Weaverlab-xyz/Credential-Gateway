package proxy

import (
	"errors"
	"net"
	"syscall"
	"time"
)

// errInternalUpstream is returned when a connector's destination resolves to an address the
// gateway will not connect to by default.
var errInternalUpstream = errors.New("upstream address is internal and the connector does not allow_internal_upstream")

// Addresses that are never a legitimate API destination for a credential-injecting gateway, and
// that are the usual targets of server-side request forgery: the gateway's own loopback services
// (console, ops port), link-local addresses (including the cloud metadata service on
// 169.254.169.254, which hands out instance credentials), and a few providers' metadata addresses.
// Ordinary private ranges (10/8, 172.16/12, 192.168/16, fc00::/7) stay allowed because internal
// APIs are exactly what many connectors front.
var alwaysInternal = mustCIDRs(
	"fd00:ec2::254/128",  // AWS instance metadata, IPv6
	"100.100.100.200/32", // Alibaba Cloud metadata
	"192.0.0.192/32",     // Oracle Cloud metadata
	"168.63.129.16/32",   // Azure platform address (wire server / DNS)
)

func mustCIDRs(cidrs ...string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic(err)
		}
		out = append(out, n)
	}
	return out
}

// internalAddr reports whether ip is one the gateway refuses to call unless the connector opts in.
func internalAddr(ip net.IP) bool {
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() {
		return true
	}
	for _, n := range alwaysInternal {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// dialer returns a dialer that checks the address it is actually about to connect to (after DNS),
// so a name that resolves, or is re-pointed (DNS rebinding), to an internal address is refused
// even though the connector's host looked harmless.
func dialer(allowInternal bool) *net.Dialer {
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	if allowInternal {
		return d
	}
	d.Control = func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return errInternalUpstream
		}
		ip := net.ParseIP(host)
		if ip == nil || internalAddr(ip) {
			return errInternalUpstream
		}
		return nil
	}
	return d
}

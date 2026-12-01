package main

import (
	"net"
	"time"

	proxyproto "github.com/pires/go-proxyproto"
)

// proxyProtocolListener makes the connection's remote address the real client when a trusted load
// balancer sends a PROXY protocol (v1/v2) header. From any other peer a PROXY header is refused
// outright (a client must not be able to claim an address), and a connection without one is served
// as normal. A trusted peer may omit the header, which keeps the balancer's own health checks working.
func proxyProtocolListener(ln net.Listener, trusted []*net.IPNet) net.Listener {
	return &proxyproto.Listener{
		Listener:          ln,
		ReadHeaderTimeout: 5 * time.Second,
		ConnPolicy: func(o proxyproto.ConnPolicyOptions) (proxyproto.Policy, error) {
			if ip := peerIP(o.Upstream); ip != nil {
				for _, n := range trusted {
					if n.Contains(ip) {
						return proxyproto.USE, nil
					}
				}
			}
			return proxyproto.REJECT, nil
		},
	}
}

func peerIP(a net.Addr) net.IP {
	if t, ok := a.(*net.TCPAddr); ok {
		return t.IP
	}
	if a == nil {
		return nil
	}
	h, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return nil
	}
	return net.ParseIP(h)
}

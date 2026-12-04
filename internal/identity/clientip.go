package identity

import (
	"net"
	"net/http"
	"strings"
)

func parseHostIP(addr string) net.IP {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	return net.ParseIP(strings.Trim(host, "[]"))
}

// ClientIP is the address to authorize. It is the TCP peer, except when the peer is a trusted
// proxy and sent X-Forwarded-For: then it is the right-most address in that header that is not
// itself a trusted proxy. (Walking from the right is what makes it safe: a client can put anything
// at the left of the header, but cannot make a trusted proxy append a different address.) A
// malformed header yields nil, so no network rule matches: the request fails closed.
//
// With PROXY protocol the listener has already replaced the connection's RemoteAddr, so the peer
// here is the real client and no header is consulted.
func (m *Matcher) ClientIP(r *http.Request) net.IP { return ClientIPFor(m.trusted, r) }

// ClientIPFor is ClientIP for a given set of trusted proxy networks (Config.TrustedNets).
func ClientIPFor(trusted []*net.IPNet, r *http.Request) net.IP {
	peer := parseHostIP(r.RemoteAddr)
	if peer == nil || len(trusted) == 0 || !isTrusted(trusted, peer) {
		return peer
	}
	var hops []string
	for _, v := range r.Header.Values("X-Forwarded-For") {
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				hops = append(hops, p)
			}
		}
	}
	if len(hops) == 0 {
		return peer
	}
	for i := len(hops) - 1; i >= 0; i-- {
		ip := parseHostIP(hops[i])
		if ip == nil {
			return nil
		}
		if !isTrusted(trusted, ip) {
			return ip
		}
	}
	return parseHostIP(hops[0]) // every hop was a trusted proxy: the original client is the first
}

func isTrusted(nets []*net.IPNet, ip net.IP) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

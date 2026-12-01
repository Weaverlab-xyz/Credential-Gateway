package proxy

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestInternalAddressesAreIdentified(t *testing.T) {
	for ip, want := range map[string]bool{
		"127.0.0.1": true, "::1": true, "0.0.0.0": true, "::": true,
		"169.254.169.254": true, // cloud metadata
		"169.254.1.1":     true, "fe80::1": true,
		"fd00:ec2::254": true, "100.100.100.200": true, "168.63.129.16": true,
		"224.0.0.1": true, "::ffff:127.0.0.1": true, // IPv4-mapped loopback must not slip through
		"10.1.2.3": false, "172.16.0.9": false, "192.168.1.1": false, "fc00::1": false, // internal APIs are normal
		"8.8.8.8": false, "2606:4700::1111": false,
	} {
		if got := internalAddr(net.ParseIP(ip)); got != want {
			t.Fatalf("%s: internal=%v, want %v", ip, got, want)
		}
	}
}

func TestDialerRefusesInternalUnlessAllowed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://") // 127.0.0.1:port

	_, err := dialer(false).Dial("tcp", addr)
	if !errors.Is(err, errInternalUpstream) {
		t.Fatalf("a loopback destination must be refused by default, got %v", err)
	}
	c, err := dialer(true).Dial("tcp", addr)
	if err != nil {
		t.Fatalf("allow_internal_upstream must allow it: %v", err)
	}
	c.Close()
}

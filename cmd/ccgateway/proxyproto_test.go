package main

import (
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

// A trusted peer's PROXY header sets the client address; an untrusted peer's is refused.
func TestProxyProtocolOnlyFromTrustedPeers(t *testing.T) {
	serve := func(trusted string) net.Listener {
		raw, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		_, n, _ := net.ParseCIDR(trusted)
		ln := proxyProtocolListener(raw, []*net.IPNet{n})
		t.Cleanup(func() { ln.Close() })
		return ln
	}
	remote := func(ln net.Listener, send string) (string, error) {
		got := make(chan string, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				got <- "accept error: " + err.Error()
				return
			}
			defer c.Close()
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 1)
			_, rerr := io.ReadFull(c, buf) // reading triggers header parsing
			if rerr != nil {
				got <- "read error: " + rerr.Error()
				return
			}
			got <- c.RemoteAddr().String()
		}()
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			return "", err
		}
		defer c.Close()
		fmt.Fprint(c, send)
		select {
		case s := <-got:
			return s, nil
		case <-time.After(3 * time.Second):
			return "", fmt.Errorf("timeout")
		}
	}

	trusted := serve("127.0.0.0/8")
	if got, err := remote(trusted, "PROXY TCP4 198.51.100.9 10.0.0.1 40000 8443\r\nG"); err != nil || got != "198.51.100.9:40000" {
		t.Fatalf("trusted peer: got %q err %v", got, err)
	}
	if got, err := remote(trusted, "G"); err != nil || got == "" || got[:9] != "127.0.0.1" {
		t.Fatalf("a trusted peer without a header keeps its own address: got %q err %v", got, err)
	}

	untrusted := serve("192.0.2.0/24") // 127.0.0.1 is not in it
	got, _ := remote(untrusted, "PROXY TCP4 10.1.1.1 10.0.0.1 40000 8443\r\nG")
	if got == "10.1.1.1:40000" {
		t.Fatal("an untrusted peer must not be able to claim an address with a PROXY header")
	}
}

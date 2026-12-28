package proxy

import (
	"net"
	"sync"
	"time"
)

// defaultTunnelMaxLife bounds how long one CONNECT tunnel may stay open. The caller is identified once,
// when the tunnel opens, so a tunnel must not outlive the decision that opened it for long.
const defaultTunnelMaxLife = 5 * time.Minute

// tunnels tracks the open CONNECT tunnels by caller, so disabling, revoking or expiring a caller can end
// them at once. It is shared by every Handler: a configuration reload builds a new Handler, but the
// tunnels opened under the old one are still open.
var tunnels = struct {
	mu sync.Mutex
	by map[string]map[net.Conn]struct{}
}{by: map[string]map[net.Conn]struct{}{}}

func trackTunnel(caller string, c net.Conn) (untrack func()) {
	tunnels.mu.Lock()
	if tunnels.by[caller] == nil {
		tunnels.by[caller] = map[net.Conn]struct{}{}
	}
	tunnels.by[caller][c] = struct{}{}
	tunnels.mu.Unlock()
	return func() {
		tunnels.mu.Lock()
		delete(tunnels.by[caller], c)
		if len(tunnels.by[caller]) == 0 {
			delete(tunnels.by, caller)
		}
		tunnels.mu.Unlock()
	}
}

// CloseTunnels ends every open CONNECT tunnel and reverse-proxy request that was opened as caller, and
// returns how many.
func CloseTunnels(caller string) int {
	tunnels.mu.Lock()
	conns := make([]net.Conn, 0, len(tunnels.by[caller]))
	for c := range tunnels.by[caller] {
		conns = append(conns, c)
	}
	tunnels.mu.Unlock()
	for _, c := range conns {
		c.Close()
	}
	return len(conns) + closeStreams(caller)
}

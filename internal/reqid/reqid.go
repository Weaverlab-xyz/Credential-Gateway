// Package reqid gives every request an ID the caller, the gateway's audit log and the destination
// can share, and carries W3C trace context (traceparent) through the gateway so a request can be
// followed across systems. The gateway does not run a tracer or export spans: it keeps the trace
// ID, gives its own hop a fresh span ID, and passes the context on.
package reqid

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"regexp"
	"strings"
)

// Header is the request ID header, read from the caller and sent back and on to the destination.
const Header = "X-Request-Id"

var validID = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("no randomness available: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// ID returns the caller's X-Request-Id when it is a sane token (so one ID can follow a request
// from the application through the gateway to the destination), otherwise a new one.
func ID(r *http.Request) string {
	if v := strings.TrimSpace(r.Header.Get(Header)); validID.MatchString(v) {
		return v
	}
	return randHex(16)
}

var traceparent = regexp.MustCompile(`^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$`)

const zeroTrace = "00000000000000000000000000000000"

// Trace returns the traceparent to send to the destination and its trace ID. A valid incoming
// traceparent keeps its trace ID and flags and gets a new span ID for the gateway's hop; with none
// (or an invalid one) a new trace starts, marked not sampled because the gateway records nothing
// itself. tracestate, if any, is passed through by the caller untouched.
func Trace(incoming string) (header, traceID string) {
	if m := traceparent.FindStringSubmatch(strings.TrimSpace(incoming)); m != nil && m[1] != zeroTrace && m[2] != "0000000000000000" {
		return "00-" + m[1] + "-" + randHex(8) + "-" + m[3], m[1]
	}
	id := randHex(16)
	return "00-" + id + "-" + randHex(8) + "-00", id
}

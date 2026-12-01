package reqid

import (
	"net/http"
	"regexp"
	"testing"
)

func TestIDKeepsASaneCallerIDAndReplacesTheRest(t *testing.T) {
	r, _ := http.NewRequest("GET", "http://x/", nil)
	if id := ID(r); len(id) != 32 {
		t.Fatalf("no header: expected a new 32-hex ID, got %q", id)
	}
	r.Header.Set(Header, "order-7f3a.1")
	if id := ID(r); id != "order-7f3a.1" {
		t.Fatalf("a sane caller ID is kept so one ID follows the request end to end: %q", id)
	}
	for _, bad := range []string{"has space", "new\nline", "<script>", string(make([]byte, 200)), ""} {
		r.Header.Set(Header, bad)
		if id := ID(r); id == bad || len(id) != 32 {
			t.Fatalf("%q must be replaced, got %q", bad, id)
		}
	}
}

func TestTraceKeepsTheTraceAndStartsANewSpan(t *testing.T) {
	in := "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	h, id := Trace(in)
	if id != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("trace id must be kept: %q", id)
	}
	if h == in || !regexp.MustCompile(`^00-4bf92f3577b34da6a3ce929d0e0e4736-[0-9a-f]{16}-01$`).MatchString(h) {
		t.Fatalf("the gateway's hop needs a new span id and the same flags: %q", h)
	}
}

func TestTraceStartsAnUnsampledTraceWhenThereIsNone(t *testing.T) {
	for _, in := range []string{"", "garbage", "00-00000000000000000000000000000000-00f067aa0ba902b7-01", "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01", "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"} {
		h, id := Trace(in)
		if !regexp.MustCompile(`^00-[0-9a-f]{32}-[0-9a-f]{16}-00$`).MatchString(h) || len(id) != 32 {
			t.Fatalf("%q: %q %q", in, h, id)
		}
	}
}

// mocksafe is a test double for a BeyondTrust Safe, used by the Kubernetes end-to-end tests. It
// speaks just enough of the Workload Credentials API for the gateway (a static secret, its
// metadata version, the session check), counts what it receives, can be told to throttle, and
// doubles as an upstream that echoes the headers it was called with, so a test can see exactly
// which credential the gateway injected.
//
// Control endpoints (not part of any real API):
//
//	POST /__bump                 the secret changes: its version and value advance
//	POST /__throttle?seconds=N   answer 429 + Retry-After to Safe calls for N seconds
//	GET  /__stats                counters as JSON
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type server struct {
	expectToken string
	version     atomic.Int64
	valueReads  atomic.Int64
	metaReads   atomic.Int64
	throttled   atomic.Int64

	mu            sync.Mutex
	throttleUntil time.Time
}

func newServer(expectToken string) *server {
	s := &server{expectToken: expectToken}
	s.version.Store(1)
	return s
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /__bump", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, "%d\n", s.version.Add(1))
	})
	mux.HandleFunc("POST /__throttle", func(w http.ResponseWriter, r *http.Request) {
		secs, _ := strconv.Atoi(r.URL.Query().Get("seconds"))
		s.mu.Lock()
		s.throttleUntil = time.Now().Add(time.Duration(secs) * time.Second)
		s.mu.Unlock()
		fmt.Fprintf(w, "throttling for %ds\n", secs)
	})
	mux.HandleFunc("GET /__stats", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]int64{
			"value_reads": s.valueReads.Load(), "metadata_reads": s.metaReads.Load(),
			"throttled": s.throttled.Load(), "version": s.version.Load(),
		})
	})
	// Safe API: /site/<site>/wlc/...
	mux.HandleFunc("/site/", s.safe)
	// Everything else is an upstream: echo what arrived.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		h := map[string]string{}
		for k, v := range r.Header {
			h[strings.ToLower(k)] = strings.Join(v, ",")
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"path": r.URL.Path, "host": r.Host, "headers": h})
	})
	return mux
}

func (s *server) safe(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	wait := time.Until(s.throttleUntil)
	s.mu.Unlock()
	if wait > 0 {
		s.throttled.Add(1)
		w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
		http.Error(w, `{"code":"rate_limited","message":"slow down"}`, http.StatusTooManyRequests)
		return
	}
	if s.expectToken != "" && r.Header.Get("Authorization") != "Bearer "+s.expectToken {
		http.Error(w, `{"code":"unauthorized","message":"bad token"}`, http.StatusUnauthorized)
		return
	}
	v := s.version.Load()
	w.Header().Set("Content-Type", "application/json")
	switch {
	case strings.HasSuffix(r.URL.Path, "/wlc/session"):
		fmt.Fprint(w, `{"valid":true}`)
	case strings.HasSuffix(r.URL.Path, "/metadata"):
		s.metaReads.Add(1)
		fmt.Fprintf(w, `{"id":"mock","version":%d}`, v)
	case strings.Contains(r.URL.Path, "/wlc/static/"):
		s.valueReads.Add(1)
		fmt.Fprintf(w, `{"secret":{"password":"pw-v%d"},"metadata":{"version":%d}}`, v, v)
	default:
		http.Error(w, `{"code":"route_not_found","message":"no such route"}`, http.StatusNotFound)
	}
}

func main() {
	addr := ":8080"
	if p := os.Getenv("PORT"); p != "" {
		addr = ":" + p
	}
	srv := &http.Server{Addr: addr, Handler: newServer(os.Getenv("EXPECT_TOKEN")).handler(), ReadHeaderTimeout: 5 * time.Second}
	log.Println("mocksafe listening") // the address is deliberately not logged: it comes from the environment
	log.Fatal(srv.ListenAndServe())
}

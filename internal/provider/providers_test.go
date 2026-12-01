package provider_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
	_ "github.com/Weaverlab-xyz/Credential-Gateway/internal/provider/passwordsafe"
	_ "github.com/Weaverlab-xyz/Credential-Gateway/internal/provider/secretssafe"
	_ "github.com/Weaverlab-xyz/Credential-Gateway/internal/provider/workloadcreds"
)

func TestWorkloadCreds(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" || r.Header.Get("bt-wlc-api-version") != "2026-04-28" {
			w.WriteHeader(401)
			return
		}
		if r.URL.Path != "/site/s1/wlc/static/db" || r.URL.Query().Get("folder") != "prod" {
			w.WriteHeader(404)
			json.NewEncoder(w).Encode(map[string]string{"code": "secret_not_found", "message": "nope"})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"secret":   map[string]any{"username": "svc", "password": "pw", "port": 5432},
			"metadata": map[string]any{"version": 3},
		})
	}))
	defer srv.Close()
	p, err := provider.New("workloadcreds", "wlc", map[string]any{"site_id": "s1", "api_url": srv.URL + "/site", "token": "tok"})
	if err != nil {
		t.Fatal(err)
	}
	s, err := p.Get(context.Background(), provider.Ref{"path": "prod/db"})
	if err != nil {
		t.Fatal(err)
	}
	if s.Fields["password"] != "pw" || s.Fields["port"] != "5432" || s.ChangeMarker != "3" {
		t.Fatalf("bad secret %+v", s)
	}
	if _, err := p.Get(context.Background(), provider.Ref{"path": "prod/missing"}); !errors.Is(err, provider.ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func psServer(checkins *int32, failCred bool) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := "/BeyondTrust/api/public/v3"
		switch {
		case r.URL.Path == base+"/Auth/SignAppin":
			if r.Header.Get("Authorization") != "PS-Auth key=k; runas=svc;" {
				w.WriteHeader(401)
				return
			}
			w.Write([]byte(`{}`))
		case r.URL.Path == base+"/ManagedAccounts":
			json.NewEncoder(w).Encode(map[string]any{"SystemId": 1, "AccountId": 7, "AccountName": "root", "SystemName": "host1"})
		case r.URL.Path == base+"/Requests" && r.Method == "POST":
			w.Write([]byte(`"42"`))
		case r.URL.Path == base+"/Credentials/42":
			if failCred {
				w.WriteHeader(500)
				return
			}
			w.Write([]byte(`"s3cret"`))
		case r.URL.Path == base+"/Requests/42/Checkin":
			atomic.AddInt32(checkins, 1)
			w.WriteHeader(204)
		case r.URL.Path == base+"/Secrets-Safe/Secrets":
			json.NewEncoder(w).Encode([]map[string]any{{"Id": "abc", "Title": "api-key", "FolderPath": "Apps/Billing"}})
		case r.URL.Path == base+"/Secrets-Safe/Secrets/abc":
			json.NewEncoder(w).Encode(map[string]any{"Id": "abc", "Title": "api-key", "Username": "u", "Password": "p"})
		default:
			w.WriteHeader(404)
		}
	}))
}

func TestPasswordSafe(t *testing.T) {
	var ci int32
	srv := psServer(&ci, false)
	defer srv.Close()
	p, err := provider.New("passwordsafe", "ps", map[string]any{"base_url": srv.URL, "api_key": "k", "runas": "svc"})
	if err != nil {
		t.Fatal(err)
	}
	s, err := p.Get(context.Background(), provider.Ref{"system": "host1", "account": "root"})
	if err != nil {
		t.Fatal(err)
	}
	if s.Fields["password"] != "s3cret" || s.Fields["username"] != "root" {
		t.Fatalf("bad %+v", s.Fields)
	}
	if err := s.Release(context.Background()); err != nil || atomic.LoadInt32(&ci) != 1 {
		t.Fatalf("release err=%v checkins=%d", err, atomic.LoadInt32(&ci))
	}
	_ = s.Release(context.Background()) // idempotent
	if atomic.LoadInt32(&ci) != 1 {
		t.Fatalf("double checkin")
	}
}

func TestPasswordSafeChecksInOnFailure(t *testing.T) {
	var ci int32
	srv := psServer(&ci, true)
	defer srv.Close()
	p, _ := provider.New("passwordsafe", "ps", map[string]any{"base_url": srv.URL, "api_key": "k", "runas": "svc"})
	if _, err := p.Get(context.Background(), provider.Ref{"system": "host1", "account": "root"}); err == nil {
		t.Fatal("expected error")
	}
	if atomic.LoadInt32(&ci) != 1 {
		t.Fatalf("request not checked in after failure: %d", atomic.LoadInt32(&ci))
	}
}

func TestSecretsSafe(t *testing.T) {
	var ci int32
	srv := psServer(&ci, false)
	defer srv.Close()
	p, err := provider.New("secretssafe", "ss", map[string]any{"base_url": srv.URL, "api_key": "k", "runas": "svc"})
	if err != nil {
		t.Fatal(err)
	}
	s, err := p.Get(context.Background(), provider.Ref{"title": "api-key", "path": "Apps/Billing"})
	if err != nil || s.Fields["password"] != "p" {
		t.Fatalf("err=%v s=%+v", err, s)
	}
	if _, err := p.Get(context.Background(), provider.Ref{"title": "api-key", "path": "Other"}); !errors.Is(err, provider.ErrNotFound) {
		t.Fatalf("want not found, got %v", err)
	}
}

// Workload identity: the platform rewrites a short-lived JWT file; the provider
// must pick up each new token with no restart and no provisioned secret.
func TestWorkloadIdentityTokenFileRotation(t *testing.T) {
	var (
		mu   sync.Mutex
		seen []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Get("Authorization"))
		mu.Unlock()
		w.Write([]byte(`{"secret":{"password":"x"},"metadata":{"version":1}}`))
	}))
	defer srv.Close()
	f := filepath.Join(t.TempDir(), "token")
	os.WriteFile(f, []byte("jwt-1\n"), 0o600)
	p, err := provider.New("workloadcreds", "wlc", map[string]any{"site_id": "s", "api_url": srv.URL + "/site", "token_file": f})
	if err != nil {
		t.Fatal(err)
	}
	p.Get(context.Background(), provider.Ref{"path": "a/b"})
	os.WriteFile(f, []byte("jwt-2\n"), 0o600) // kubelet-style rotation
	p.Get(context.Background(), provider.Ref{"path": "a/b"})
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 || seen[0] != "Bearer jwt-1" || seen[1] != "Bearer jwt-2" {
		t.Fatalf("tokens sent: %v", seen)
	}
}

func TestWorkloadCredsDynamicGenerateAndRevoke(t *testing.T) {
	var gens, revokes int32
	exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "POST" && r.URL.Path == "/site/s/wlc/dynamic/aws-role/generate" && r.URL.Query().Get("folder") == "prod":
			atomic.AddInt32(&gens, 1)
			w.WriteHeader(201)
			fmt.Fprintf(w, `{"secret":{"accessKeyId":"AKIA1","secretAccessKey":"sek","leaseId":"L-1","expiration":%q}}`, exp)
		case r.Method == "DELETE" && r.URL.Path == "/site/s/wlc/leases/id/L-1":
			atomic.AddInt32(&revokes, 1)
			w.WriteHeader(204)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	p, err := provider.New("workloadcreds", "wlc", map[string]any{"site_id": "s", "api_url": srv.URL + "/site", "token": "t"})
	if err != nil {
		t.Fatal(err)
	}
	s, err := p.Get(context.Background(), provider.Ref{"kind": "dynamic", "path": "prod/aws-role"})
	if err != nil {
		t.Fatal(err)
	}
	if s.Fields["accessKeyId"] != "AKIA1" || s.CacheUntil.IsZero() || s.CacheUntil.After(time.Now().Add(time.Hour)) {
		t.Fatalf("bad dynamic secret: %+v until=%v", s.Fields, s.CacheUntil)
	}
	if err := s.Revoke(context.Background()); err != nil || atomic.LoadInt32(&revokes) != 1 {
		t.Fatalf("revoke err=%v n=%d", err, atomic.LoadInt32(&revokes))
	}
}

func TestDynamicPermissionDeniedMapsToForbidden(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		w.Write([]byte(`{"code":"aws_permission_denied","message":"no"}`))
	}))
	defer srv.Close()
	p, _ := provider.New("workloadcreds", "wlc", map[string]any{"site_id": "s", "api_url": srv.URL + "/site", "token": "t"})
	if _, err := p.Get(context.Background(), provider.Ref{"kind": "dynamic", "name": "x"}); !errors.Is(err, provider.ErrForbidden) {
		t.Fatalf("want ErrForbidden, got %v", err)
	}
}

func TestNotRevocableLeaseIsNotAnError(t *testing.T) {
	exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "DELETE" {
			w.WriteHeader(400)
			w.Write([]byte(`{"code":"lease_not_revocable","message":"AWS STS"}`))
			return
		}
		w.WriteHeader(201)
		fmt.Fprintf(w, `{"secret":{"leaseId":"L","expiration":%q,"accessKeyId":"A"}}`, exp)
	}))
	defer srv.Close()
	p, _ := provider.New("workloadcreds", "wlc", map[string]any{"site_id": "s", "api_url": srv.URL + "/site", "token": "t"})
	s, err := p.Get(context.Background(), provider.Ref{"kind": "dynamic", "name": "x"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Revoke(context.Background()); err != nil {
		t.Fatalf("STS lease revoke should be ignored, got %v", err)
	}
}

func writeFile(dir, name, content string) error {
	return os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600)
}

package provider_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
)

func revalidator(t *testing.T, p provider.Provider) provider.Revalidator {
	t.Helper()
	r, ok := p.(provider.Revalidator)
	if !ok {
		t.Fatalf("%T must implement provider.Revalidator", p)
	}
	return r
}

// ---------- Workload Credentials ----------

func TestWorkloadCredsRevalidateUsesMetadataOnly(t *testing.T) {
	var valueReads, metaReads atomic.Int32
	version := atomic.Int32{}
	version.Store(3)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/site/s/wlc/static/tok":
			valueReads.Add(1)
			_, _ = w.Write([]byte(`{"secret":{"password":"pw"},"metadata":{"version":` + itoa(version.Load()) + `}}`))
		case "/site/s/wlc/static/tok/metadata":
			metaReads.Add(1)
			if r.URL.Query().Get("folder") != "prod" || r.Header.Get("Authorization") != "Bearer t" {
				w.WriteHeader(400)
				return
			}
			_, _ = w.Write([]byte(`{"id":"x","version":` + itoa(version.Load()) + `}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	p, err := provider.New("workloadcreds", "w", map[string]any{"site_id": "s", "api_url": srv.URL + "/site", "token": "t"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	s, err := p.Get(ctx, provider.Ref{"path": "prod/tok"})
	if err != nil || s.ChangeMarker != "3" {
		t.Fatalf("marker = %q err=%v", s.ChangeMarker, err)
	}
	rv := revalidator(t, p)

	if ok, err := rv.Revalidate(ctx, provider.Ref{"path": "prod/tok"}, "3"); err != nil || !ok {
		t.Fatalf("an unchanged version must report unchanged: %v %v", ok, err)
	}
	if valueReads.Load() != 1 {
		t.Fatalf("revalidation must not read the secret value (value reads = %d)", valueReads.Load())
	}
	version.Store(4)
	if ok, _ := rv.Revalidate(ctx, provider.Ref{"path": "prod/tok"}, "3"); ok {
		t.Fatal("a newer version must report changed")
	}
	if ok, err := rv.Revalidate(ctx, provider.Ref{"path": "prod/tok"}, ""); ok || err != nil {
		t.Fatal("with no marker nothing can be confirmed")
	}
	if ok, _ := rv.Revalidate(ctx, provider.Ref{"kind": "dynamic", "path": "prod/tok"}, "3"); ok {
		t.Fatal("dynamic secrets are never unchanged")
	}
	if _, err := rv.Revalidate(ctx, provider.Ref{"path": "prod/missing"}, "3"); err == nil {
		t.Fatal("a metadata error must be reported so the broker falls back to a full fetch")
	}
	if metaReads.Load() < 2 {
		t.Fatalf("metadata endpoint was not used: %d", metaReads.Load())
	}
}

func itoa(n int32) string { b, _ := json.Marshal(n); return string(b) }

// ---------- Secrets Safe ----------

func TestSecretsSafeRevalidateNeverDecryptsOrReadsTheValue(t *testing.T) {
	var byID, decrypt, lists atomic.Int32
	modified := atomic.Value{}
	modified.Store("2026-01-01T00:00:00Z")
	const base = "/BeyondTrust/api/public/v3"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case base + "/Auth/SignAppin":
			_, _ = w.Write([]byte("{}"))
		case base + "/Secrets-Safe/Secrets":
			lists.Add(1)
			if strings.EqualFold(r.URL.Query().Get("decrypt"), "true") {
				decrypt.Add(1)
			}
			_ = json.NewEncoder(w).Encode([]map[string]any{{"Id": "c1", "Title": "svc", "FolderPath": "Apps", "SecretType": "Credential",
				"SecretValueModifiedOn": modified.Load().(string)}})
		case base + "/Secrets-Safe/Secrets/c1":
			byID.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"Id": "c1", "Username": "u", "Password": "pw", "SecretValueModifiedOn": modified.Load().(string)})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	p, err := provider.New("secretssafe", "ss", map[string]any{"base_url": srv.URL, "api_key": "k", "runas": "svc"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, ref := context.Background(), provider.Ref{"title": "svc", "path": "Apps"}
	s, err := p.Get(ctx, ref)
	if err != nil || s.ChangeMarker != "2026-01-01T00:00:00Z" {
		t.Fatalf("marker = %q err=%v", s.ChangeMarker, err)
	}
	rv := revalidator(t, p)
	if ok, err := rv.Revalidate(ctx, ref, s.ChangeMarker); err != nil || !ok {
		t.Fatalf("unchanged: %v %v", ok, err)
	}
	if byID.Load() != 1 || decrypt.Load() != 0 {
		t.Fatalf("revalidation must not read the value or ask for decryption: byID=%d decrypt=%d", byID.Load(), decrypt.Load())
	}
	modified.Store("2026-02-02T00:00:00Z")
	if ok, _ := rv.Revalidate(ctx, ref, s.ChangeMarker); ok {
		t.Fatal("a newer SecretValueModifiedOn must report changed")
	}
	if ok, _ := rv.Revalidate(ctx, ref, ""); ok {
		t.Fatal("with no marker nothing can be confirmed")
	}
	if _, err := rv.Revalidate(ctx, provider.Ref{"title": "gone", "path": "Apps"}, "x"); err == nil {
		t.Fatal("a missing secret must be reported")
	}
}

// ---------- Password Safe ----------

func TestPasswordSafeRevalidateDoesNoCheckout(t *testing.T) {
	var requests, checkins, lookups atomic.Int32
	changed := atomic.Value{}
	changed.Store("2026-03-01T10:00:00")
	const base = "/BeyondTrust/api/public/v3"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == base+"/Auth/SignAppin":
			_, _ = w.Write([]byte("{}"))
		case r.URL.Path == base+"/ManagedAccounts":
			lookups.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"SystemId": 1, "AccountId": 7, "AccountName": "root", "SystemName": "host1",
				"LastChangeDate": changed.Load().(string)})
		case r.URL.Path == base+"/Requests" && r.Method == "POST":
			requests.Add(1)
			_, _ = w.Write([]byte(`"42"`))
		case r.URL.Path == base+"/Credentials/42":
			_, _ = w.Write([]byte(`"pw"`))
		case r.URL.Path == base+"/Requests/42/Checkin":
			checkins.Add(1)
			w.WriteHeader(204)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	p, err := provider.New("passwordsafe", "ps", map[string]any{"base_url": srv.URL, "api_key": "k", "runas": "svc"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, ref := context.Background(), provider.Ref{"system": "host1", "account": "root"}
	s, err := p.Get(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Release(ctx)
	if s.ChangeMarker != "7:2026-03-01T10:00:00" {
		t.Fatalf("the marker must be the account's LastChangeDate, got %q", s.ChangeMarker)
	}
	rv := revalidator(t, p)
	before := requests.Load()
	if ok, err := rv.Revalidate(ctx, ref, s.ChangeMarker); err != nil || !ok {
		t.Fatalf("unchanged: %v %v", ok, err)
	}
	if requests.Load() != before {
		t.Fatal("revalidating must not create a Password Safe request (no check-out)")
	}
	changed.Store("2026-03-02T09:00:00") // the password was rotated
	if ok, _ := rv.Revalidate(ctx, ref, s.ChangeMarker); ok {
		t.Fatal("a rotated password (new LastChangeDate) must report changed")
	}
	if ok, _ := rv.Revalidate(ctx, ref, ""); ok {
		t.Fatal("with no marker nothing can be confirmed")
	}
	if _, err := rv.Revalidate(ctx, provider.Ref{"system": "nope", "account": "nope"}, "7:x"); err != nil {
		t.Fatalf("an account that is gone yields changed (a full fetch reports the real error), got err %v", err)
	}
}

func TestPasswordSafeWithoutLastChangeDateNeverRevalidates(t *testing.T) {
	const base = "/BeyondTrust/api/public/v3"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == base+"/Auth/SignAppin":
			_, _ = w.Write([]byte("{}"))
		case r.URL.Path == base+"/ManagedAccounts":
			_ = json.NewEncoder(w).Encode(map[string]any{"SystemId": 1, "AccountId": 7, "AccountName": "root", "SystemName": "h"})
		case r.URL.Path == base+"/Requests" && r.Method == "POST":
			_, _ = w.Write([]byte(`"42"`))
		case r.URL.Path == base+"/Credentials/42":
			_, _ = w.Write([]byte(`"pw"`))
		case r.URL.Path == base+"/Requests/42/Checkin":
			w.WriteHeader(204)
		}
	}))
	defer srv.Close()
	p, _ := provider.New("passwordsafe", "ps", map[string]any{"base_url": srv.URL, "api_key": "k", "runas": "svc"})
	s, err := p.Get(context.Background(), provider.Ref{"system": "h", "account": "root"})
	if err != nil {
		t.Fatal(err)
	}
	if s.ChangeMarker != "" {
		t.Fatalf("with no LastChangeDate there is no safe marker, got %q", s.ChangeMarker)
	}
}

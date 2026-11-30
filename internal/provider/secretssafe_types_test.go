package provider_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/connector"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
)

// ssServer mimics the documented Secrets Safe behaviour: list returns
// SecretType, and Password/Text only appear when decrypt=true.
func ssServer(decrypts *int32) *httptest.Server {
	const base = "/BeyondTrust/api/public/v3"
	items := []map[string]any{
		{"Id": "t1", "Title": "motd", "FolderPath": "Apps", "SecretType": "Text", "Text": "hello-text", "SecretValueModifiedOn": "2026-01-01T00:00:00Z"},
		{"Id": "t2", "Title": "motd-other", "FolderPath": "Apps", "SecretType": "Text", "Text": "OTHER-SECRET"}, // looser match must never leak
		{"Id": "f1", "Title": "tls-key", "FolderPath": "Apps", "SecretType": "File", "FileName": "key.pem", "FileHash": "abc"},
		{"Id": "c1", "Title": "svc", "FolderPath": "Apps", "SecretType": "Credential", "Username": "u", "Password": "pw"},
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case base + "/Auth/SignAppin":
			w.Write([]byte("{}"))
		case base + "/Secrets-Safe/Secrets":
			dec := strings.EqualFold(r.URL.Query().Get("decrypt"), "true")
			if dec {
				atomic.AddInt32(decrypts, 1)
			}
			var out []map[string]any
			for _, it := range items {
				if !strings.HasPrefix(it["Title"].(string), r.URL.Query().Get("title")) {
					continue
				}
				c := map[string]any{}
				for k, v := range it {
					if (k == "Password" || k == "Text") && !dec {
						continue
					}
					c[k] = v
				}
				out = append(out, c)
			}
			json.NewEncoder(w).Encode(out)
		case base + "/Secrets-Safe/Secrets/c1":
			json.NewEncoder(w).Encode(map[string]any{"Id": "c1", "Username": "u", "Password": "pw", "SecretType": "Credential"})
		case base + "/Secrets-Safe/Secrets/f1/file/download":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Write([]byte("-----BEGIN KEY-----\nabc\n-----END KEY-----\n"))
		default:
			w.WriteHeader(404)
		}
	}))
}

func ssProvider(t *testing.T, srv *httptest.Server) provider.Provider {
	p, err := provider.New("secretssafe", "ss", map[string]any{"base_url": srv.URL, "api_key": "k", "runas": "svc"})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSecretsSafeTextFileCredential(t *testing.T) {
	var decrypts int32
	srv := ssServer(&decrypts)
	defer srv.Close()
	p := ssProvider(t, srv)
	ctx := context.Background()

	s, err := p.Get(ctx, provider.Ref{"title": "motd", "path": "Apps"})
	if err != nil || s.Fields["text"] != "hello-text" {
		t.Fatalf("text: err=%v fields=%v", err, s)
	}
	for _, v := range s.Fields {
		if strings.Contains(v, "OTHER-SECRET") {
			t.Fatal("a different secret's decrypted value leaked into the result")
		}
	}
	if atomic.LoadInt32(&decrypts) != 1 {
		t.Fatalf("decrypt should be requested exactly once, got %d", atomic.LoadInt32(&decrypts))
	}

	f, err := p.Get(ctx, provider.Ref{"title": "tls-key", "path": "Apps"})
	if err != nil || !strings.HasPrefix(f.Fields["content"], "-----BEGIN KEY-----") || f.Fields["filename"] != "key.pem" || f.Fields["filehash"] != "abc" {
		t.Fatalf("file: err=%v fields=%v", err, f)
	}
	if atomic.LoadInt32(&decrypts) != 1 {
		t.Fatal("file lookup must not ask the safe to decrypt")
	}

	c, err := p.Get(ctx, provider.Ref{"title": "svc", "path": "Apps"})
	if err != nil || c.Fields["password"] != "pw" || c.Fields["username"] != "u" {
		t.Fatalf("credential regression: err=%v fields=%v", err, c)
	}
	if atomic.LoadInt32(&decrypts) != 1 {
		t.Fatal("credential lookup must not ask the safe to decrypt")
	}
}

func TestInjectingTextAndFileSecretsWithoutNamingAField(t *testing.T) {
	var decrypts int32
	srv := ssServer(&decrypts)
	defer srv.Close()
	p := ssProvider(t, srv)
	txt, _ := p.Get(context.Background(), provider.Ref{"title": "motd", "path": "Apps"})

	dir := t.TempDir()
	write := func(n, s string) {
		if err := writeFile(dir, n, s); err != nil {
			t.Fatal(err)
		}
	}
	write("a.yaml", "name: a\nmatch: {host: x.test}\nprovider: ss\ninject: {type: bearer}\n")
	set, err := connector.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("GET", "http://x.test/", nil)
	if err := set.All()[0].Apply(req, txt.Fields); err != nil {
		t.Fatal(err)
	}
	if got := req.Header.Get("Authorization"); got != "Bearer hello-text" {
		t.Fatalf("text not injected via fallback: %q", got)
	}
}

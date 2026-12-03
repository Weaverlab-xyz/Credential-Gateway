package ccp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/broker"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/ccp"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
)

type fakeSafe struct{ err error }

func (fakeSafe) Name() string { return "fake" }
func (fakeSafe) Type() string { return "fake" }
func (f fakeSafe) Get(context.Context, provider.Ref) (*provider.Secret, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &provider.Secret{Fields: map[string]string{"password": "s3cret", "username": "svc-db", "address": "db01"}, Release: provider.NopRelease}, nil
}

func server(t *testing.T, prov fakeSafe) *httptest.Server {
	t.Helper()
	cfg := &config.Config{
		Callers:  []config.Caller{{Name: "app", AppID: "billing", CIDRs: []string{"127.0.0.0/8"}}},
		Accounts: []config.CCPAccount{{Safe: "Prod", Object: "db-reader", Provider: "fake", Callers: []string{"app"}}},
	}
	cfg.Providers = []config.ProviderConfig{{Name: "fake", Type: "fake"}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	br := broker.New()
	br.Add(prov, broker.Policy{})
	al, _ := audit.Open("")
	srv := httptest.NewServer((&ccp.Handler{Cfg: cfg, Broker: br, Audit: al}).Routes())
	t.Cleanup(srv.Close)
	return srv
}

func get(t *testing.T, srv *httptest.Server, rawQuery string) (int, map[string]any) {
	t.Helper()
	resp, err := http.Get(srv.URL + "/AIMWebService/api/Accounts?" + rawQuery)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

func TestSeparateParametersAndQueryFormAreEquivalent(t *testing.T) {
	srv := server(t, fakeSafe{})
	forms := map[string]string{
		"separate":              "AppID=billing&Safe=Prod&Object=db-reader",
		"separate with folder":  "AppID=billing&Safe=Prod&Folder=Root&Object=db-reader",
		"query":                 "AppID=billing&Query=" + url.QueryEscape("Safe=Prod;Object=db-reader"),
		"query with folder":     "AppID=billing&Query=" + url.QueryEscape("Safe=Prod;Folder=Root;Object=db-reader"),
		"query, odd case/space": "AppID=billing&Query=" + url.QueryEscape(" safe = Prod ; OBJECT=db-reader ;"),
		"explicit Exact":        "AppID=billing&QueryFormat=Exact&Query=" + url.QueryEscape("Safe=Prod;Object=db-reader"),
		"mixed, agreeing":       "AppID=billing&Safe=Prod&Query=" + url.QueryEscape("Object=db-reader"),
	}
	for name, qs := range forms {
		t.Run(name, func(t *testing.T) {
			code, m := get(t, srv, qs)
			if code != 200 || m["Content"] != "s3cret" || m["UserName"] != "svc-db" || m["Address"] != "db01" {
				t.Fatalf("%d %v", code, m)
			}
			if m["Safe"] != "Prod" || m["Name"] != "db-reader" || m["Folder"] != "Root" {
				t.Fatalf("response identity fields wrong: %v", m)
			}
		})
	}
}

func TestFolderIsEchoedNotUsedToMatch(t *testing.T) {
	srv := server(t, fakeSafe{})
	code, m := get(t, srv, "AppID=billing&Safe=Prod&Folder=Apps&Object=db-reader")
	if code != 200 || m["Folder"] != "Apps" {
		t.Fatalf("%d %v", code, m)
	}
}

func TestUnsupportedQueriesAreRefusedNotIgnored(t *testing.T) {
	srv := server(t, fakeSafe{})
	cases := map[string]string{
		"unsupported field UserName": "AppID=billing&Query=" + url.QueryEscape("Safe=Prod;Object=db-reader;UserName=admin"),
		"unsupported field Address":  "AppID=billing&Query=" + url.QueryEscape("Safe=Prod;Object=db-reader;Address=x"),
		"unknown query format":       "AppID=billing&QueryFormat=Fuzzy&Query=" + url.QueryEscape("Safe=Prod;Object=db-reader"),
		"bad regular expression":     "AppID=billing&QueryFormat=Regexp&Query=" + url.QueryEscape("Safe=Prod;Object=db-("),
		"conflicting safe":           "AppID=billing&Safe=Dev&Query=" + url.QueryEscape("Safe=Prod;Object=db-reader"),
		"not key=value":              "AppID=billing&Query=" + url.QueryEscape("Safe=Prod;db-reader"),
	}
	for name, qs := range cases {
		t.Run(name, func(t *testing.T) {
			code, m := get(t, srv, qs)
			if code != 400 || m["ErrorCode"] != ccp.CodeBadRequest {
				t.Fatalf("want 400 %s, got %d %v", ccp.CodeBadRequest, code, m)
			}
			if raw, _ := json.Marshal(m); strings.Contains(string(raw), "s3cret") {
				t.Fatal("secret leaked into an error")
			}
		})
	}
}

func TestDeniedLooksTheSameWhetherUnknownOrForbidden(t *testing.T) {
	srv := server(t, fakeSafe{})
	cases := map[string]string{
		"unknown object": "AppID=billing&Safe=Prod&Object=nope",
		"wrong AppID":    "AppID=other&Safe=Prod&Object=db-reader",
		"no lookup":      "AppID=billing",
		"safe only":      "AppID=billing&Safe=Prod",
	}
	var first map[string]any
	for name, qs := range cases {
		code, m := get(t, srv, qs)
		if code != 403 || m["ErrorCode"] != ccp.CodeDenied {
			t.Fatalf("%s: want 403 %s, got %d %v", name, ccp.CodeDenied, code, m)
		}
		if first == nil {
			first = m
		} else if m["ErrorMsg"] != first["ErrorMsg"] {
			t.Fatalf("%s: response differs from the others, which would let callers enumerate accounts: %v vs %v", name, m, first)
		}
	}
}

func TestSafeErrorsMapToStatusAndGatewayCode(t *testing.T) {
	for name, tc := range map[string]struct {
		err    error
		status int
	}{
		"not found":    {provider.ErrNotFound, 404},
		"rate limited": {provider.ErrRateLimited, 503},
		"forbidden":    {provider.ErrForbidden, 502},
		"unauthorized": {provider.ErrUnauthorized, 502},
	} {
		t.Run(name, func(t *testing.T) {
			srv := server(t, fakeSafe{err: tc.err})
			code, m := get(t, srv, "AppID=billing&Safe=Prod&Object=db-reader")
			if code != tc.status || m["ErrorCode"] != ccp.CodeUnavailable {
				t.Fatalf("want %d %s, got %d %v", tc.status, ccp.CodeUnavailable, code, m)
			}
		})
	}
}

func TestOnlyGETAndCacheHeaders(t *testing.T) {
	srv := server(t, fakeSafe{})
	resp, err := http.Post(srv.URL+"/AIMWebService/api/Accounts?AppID=billing&Safe=Prod&Object=db-reader", "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 405 {
		t.Fatalf("POST got %d", resp.StatusCode)
	}
	resp, _ = http.Get(srv.URL + "/AIMWebService/api/Accounts?AppID=billing&Safe=Prod&Object=db-reader")
	resp.Body.Close()
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("credential responses must not be cached: %q", resp.Header.Get("Cache-Control"))
	}
}

func serverWith(t *testing.T, acct config.CCPAccount) *httptest.Server {
	t.Helper()
	acct.Safe, acct.Object, acct.Provider, acct.Callers = "Prod", "db-reader", "fake", []string{"app"}
	cfg := &config.Config{
		Callers:   []config.Caller{{Name: "app", AppID: "billing", CIDRs: []string{"127.0.0.0/8"}}},
		Accounts:  []config.CCPAccount{acct},
		Providers: []config.ProviderConfig{{Name: "fake", Type: "fake"}},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	br := broker.New()
	br.Add(fakeSafe{}, broker.Policy{})
	al, _ := audit.Open("")
	srv := httptest.NewServer((&ccp.Handler{Cfg: cfg, Broker: br, Audit: al}).Routes())
	t.Cleanup(srv.Close)
	return srv
}

func TestDeclaredAttributesAreFilterableAndReturned(t *testing.T) {
	srv := serverWith(t, config.CCPAccount{Database: "orders", PolicyID: "Linux-90d", UserName: "SVC-DB", Address: "db01"})
	base := "AppID=billing&Safe=Prod&Object=db-reader"
	for name, qs := range map[string]string{
		"as parameters":       base + "&UserName=svc-db&Address=DB01&Database=orders&PolicyID=Linux-90d",
		"inside Query":        "AppID=billing&Query=" + url.QueryEscape("Safe=Prod;Object=db-reader;UserName=svc-db;Database=orders"),
		"no filters at all":   base,
		"harmless parameters": base + "&Reason=nightly&ConnectionTimeout=30&FailRequestOnPasswordChange=false",
	} {
		code, m := get(t, srv, qs)
		if code != 200 || m["Content"] != "s3cret" {
			t.Fatalf("%s: %d %v", name, code, m)
		}
		if m["Database"] != "orders" || m["PolicyID"] != "Linux-90d" || m["UserName"] != "svc-db" || m["Address"] != "db01" {
			t.Fatalf("%s: the response should carry the account's attributes (the secret's own fields win): %v", name, m)
		}
	}
}

func TestAFilterThatDoesNotMatchIsNotFoundAndOneTheAccountLacksIsRefused(t *testing.T) {
	srv := serverWith(t, config.CCPAccount{Database: "orders"})
	base := "AppID=billing&Safe=Prod&Object=db-reader"
	code, mismatch := get(t, srv, base+"&Database=other")
	if code != 403 || mismatch["ErrorCode"] != ccp.CodeDenied {
		t.Fatalf("a different value is 'not found': %d %v", code, mismatch)
	}
	_, unknown := get(t, srv, "AppID=billing&Safe=Prod&Object=nope")
	if mismatch["ErrorMsg"] != unknown["ErrorMsg"] {
		t.Fatalf("a mismatch must look exactly like an unknown account: %v vs %v", mismatch, unknown)
	}
	code, m := get(t, srv, base+"&UserName=admin")
	if code != 400 || m["ErrorCode"] != ccp.CodeBadRequest || !strings.Contains(m["ErrorMsg"].(string), "UserName") {
		t.Fatalf("a filter the account does not declare must be refused, not ignored: %d %v", code, m)
	}
	// a caller that is not allowed learns nothing from filters: same 403 as any stranger
	code, m = get(t, srv, "AppID=someone-else&Safe=Prod&Object=db-reader&UserName=admin")
	if code != 403 || m["ErrorCode"] != ccp.CodeDenied {
		t.Fatalf("a stranger must get the usual 403 whatever filters it sends: %d %v", code, m)
	}
}

// fieldsSafe returns whatever fields it was built with.
type fieldsSafe map[string]string

func (fieldsSafe) Name() string { return "fake" }
func (fieldsSafe) Type() string { return "fake" }
func (f fieldsSafe) Get(context.Context, provider.Ref) (*provider.Secret, error) {
	cp := map[string]string{}
	for k, v := range f {
		cp[k] = v
	}
	return &provider.Secret{Fields: cp, Release: provider.NopRelease}, nil
}

func serverWithFields(t *testing.T, acct config.CCPAccount, fields map[string]string) *httptest.Server {
	t.Helper()
	acct.Safe, acct.Object, acct.Provider, acct.Callers = "Prod", "db-reader", "fake", []string{"app"}
	cfg := &config.Config{
		Callers:   []config.Caller{{Name: "app", AppID: "billing", CIDRs: []string{"127.0.0.0/8"}}},
		Accounts:  []config.CCPAccount{acct},
		Providers: []config.ProviderConfig{{Name: "fake", Type: "fake"}},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	br := broker.New()
	br.Add(fieldsSafe(fields), broker.Policy{})
	al, _ := audit.Open("")
	srv := httptest.NewServer((&ccp.Handler{Cfg: cfg, Broker: br, Audit: al}).Routes())
	t.Cleanup(srv.Close)
	return srv
}

func TestContentFieldReturnsASecretWhoseFieldIsNotCalledPassword(t *testing.T) {
	srv := serverWithFields(t, config.CCPAccount{ContentField: "test"}, map[string]string{"test": "the-value"})
	code, m := get(t, srv, "AppID=billing&Safe=Prod&Object=db-reader")
	if code != 200 || m["Content"] != "the-value" {
		t.Fatalf("content_field should name the field to return: %d %v", code, m)
	}
}

func TestASecretWithNoUsableFieldIsAnErrorNotAnEmptyPassword(t *testing.T) {
	// the field is called "test" and the account does not say so: answering 200 with an empty
	// Content would look like success and fail later, somewhere else
	srv := serverWithFields(t, config.CCPAccount{}, map[string]string{"test": "the-value"})
	code, m := get(t, srv, "AppID=billing&Safe=Prod&Object=db-reader")
	msg, _ := m["ErrorMsg"].(string)
	if code != 502 || m["ErrorCode"] != ccp.CodeUnavailable || !strings.Contains(msg, "test") || !strings.Contains(msg, "content_field") {
		t.Fatalf("expected 502 naming the field and the setting: %d %v", code, m)
	}
	if strings.Contains(msg, "the-value") {
		t.Fatalf("a field NAME may be reported, never its value: %q", msg)
	}
	// a named field the secret does not have is also an error
	srv2 := serverWithFields(t, config.CCPAccount{ContentField: "nope"}, map[string]string{"test": "the-value"})
	if code, m := get(t, srv2, "AppID=billing&Safe=Prod&Object=db-reader"); code != 502 || strings.Contains(m["ErrorMsg"].(string), "the-value") {
		t.Fatalf("a missing content_field: %d %v", code, m)
	}
}

func TestTheDefaultFieldOrderIsUnchanged(t *testing.T) {
	for name, tc := range map[string]struct {
		fields map[string]string
		want   string
	}{
		"password wins": {map[string]string{"password": "p", "text": "t", "content": "c"}, "p"},
		"then text":     {map[string]string{"text": "t", "content": "c"}, "t"},
		"then content":  {map[string]string{"content": "c"}, "c"},
	} {
		srv := serverWithFields(t, config.CCPAccount{}, tc.fields)
		if code, m := get(t, srv, "AppID=billing&Safe=Prod&Object=db-reader"); code != 200 || m["Content"] != tc.want {
			t.Fatalf("%s: %d %v", name, code, m)
		}
	}
}

// searchServer has three accounts: two the caller may use, one it may not.
func searchServer(t *testing.T) *httptest.Server {
	t.Helper()
	cfg := &config.Config{
		Callers: []config.Caller{{Name: "app", AppID: "billing", CIDRs: []string{"127.0.0.0/8"}}, {Name: "other", AppID: "other", CIDRs: []string{"127.0.0.0/8"}}},
		Accounts: []config.CCPAccount{
			{Safe: "Prod", Object: "db-reader", Provider: "fake", Callers: []string{"app"}, UserName: "reader", Address: "db01"},
			{Safe: "Prod", Object: "db-writer", Provider: "fake", Callers: []string{"app"}, UserName: "writer", Address: "db01"},
			{Safe: "Prod", Object: "db-admin", Provider: "fake", Callers: []string{"other"}, UserName: "admin", Address: "db01"},
		},
		Providers: []config.ProviderConfig{{Name: "fake", Type: "fake"}},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	br := broker.New()
	br.Add(fakeSafe{}, broker.Policy{})
	al, _ := audit.Open("")
	srv := httptest.NewServer((&ccp.Handler{Cfg: cfg, Broker: br, Audit: al}).Routes())
	t.Cleanup(srv.Close)
	return srv
}

func TestAnAccountCanBeFoundByItsAttributesWhenObjectIsNotGiven(t *testing.T) {
	srv := searchServer(t)
	code, m := get(t, srv, "AppID=billing&Safe=Prod&UserName=WRITER")
	if code != 200 || m["Name"] != "db-writer" || m["Safe"] != "Prod" {
		t.Fatalf("a unique match should be served as that account: %d %v", code, m)
	}
	// Address alone matches three accounts, but this caller may use two: ambiguous.
	code, m = get(t, srv, "AppID=billing&Address=db01")
	if code != 400 || m["ErrorCode"] != ccp.CodeBadRequest {
		t.Fatalf("two permitted matches must be refused as ambiguous: %d %v", code, m)
	}
	// The other caller may use only one of the three, so for it the same query is unambiguous.
	if code, m = get(t, srv, "AppID=other&Address=db01"); code != 200 || m["Name"] != "db-admin" {
		t.Fatalf("matches the caller may not use do not count: %d %v", code, m)
	}
	// A Safe alone never picks an account.
	if code, m = get(t, srv, "AppID=billing&Safe=Prod"); code != 403 || m["ErrorCode"] != ccp.CodeDenied {
		t.Fatalf("a Safe alone must not pick an account: %d %v", code, m)
	}
	// Nothing matching is the same answer as forbidden.
	if code, m = get(t, srv, "AppID=billing&UserName=nobody"); code != 403 || m["ErrorCode"] != ccp.CodeDenied {
		t.Fatalf("no match: %d %v", code, m)
	}
}

func TestRegexpQueryFormatMatchesWholeValuesCaseInsensitively(t *testing.T) {
	srv := searchServer(t)
	q := func(s string) string { return "AppID=billing&QueryFormat=Regexp&Query=" + url.QueryEscape(s) }
	if code, m := get(t, srv, q("Safe=prod;Object=db-w.*")); code != 200 || m["Name"] != "db-writer" {
		t.Fatalf("pattern: %d %v", code, m)
	}
	if code, m := get(t, srv, q("Safe=Prod;Object=db-.*")); code != 400 {
		t.Fatalf("two permitted accounts match: want ambiguous, got %d %v", code, m)
	}
	if code, m := get(t, srv, q("Safe=Prod;Object=db")); code != 403 {
		t.Fatalf("a pattern must match the whole value, not a part: %d %v", code, m)
	}
	if code, m := get(t, srv, "AppID=billing&QueryFormat=Regexp&Query="+url.QueryEscape("Object="+strings.Repeat("a", 300))); code != 400 {
		t.Fatalf("an over-long pattern is refused: %d %v", code, m)
	}
}

func TestTheResponseSaysNoPasswordChangeIsInProgress(t *testing.T) {
	srv := server(t, fakeSafe{})
	code, m := get(t, srv, "AppID=billing&Safe=Prod&Object=db-reader")
	if code != 200 || m["PasswordChangeInProcess"] != false {
		t.Fatalf("%d %v", code, m)
	}
}

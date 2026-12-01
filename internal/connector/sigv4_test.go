package connector

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

var awsNow = time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)

const awsExampleSecret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY" // AWS's documented example key, not a real credential

func sigConn(service string) *Connector {
	return &Connector{Name: "aws", Inject: Inject{Type: InjectAWSSigV4, Region: "us-east-1", Service: service}}
}

var awsFields = map[string]string{"access_key_id": "AKIDEXAMPLE", "secret_access_key": awsExampleSecret}

// Both vectors are AWS's published examples: a mismatch means the signing is wrong.
func TestSigV4MatchesAWSPublishedExamples(t *testing.T) {
	// get-vanilla from the AWS Signature Version 4 test suite
	r, _ := http.NewRequest("GET", "https://example.amazonaws.com/", nil)
	if err := sigConn("service").signAWS(r, awsFields, awsNow); err != nil {
		t.Fatal(err)
	}
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
	if got := r.Header.Get("Authorization"); got != want {
		t.Fatalf("get-vanilla:\n got %s\nwant %s", got, want)
	}

	// the IAM ListUsers example from the AWS signing documentation
	r, _ = http.NewRequest("GET", "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", nil)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	if err := sigConn("iam").signAWS(r, awsFields, awsNow); err != nil {
		t.Fatal(err)
	}
	want = "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
	if got := r.Header.Get("Authorization"); got != want {
		t.Fatalf("iam:\n got %s\nwant %s", got, want)
	}
}

func TestSigV4SignsTheBodyAndStillSendsIt(t *testing.T) {
	r, _ := http.NewRequest("POST", "https://example.amazonaws.com/", strings.NewReader("hello"))
	if err := sigConn("service").signAWS(r, awsFields, awsNow); err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r.Body)
	if string(b) != "hello" || r.ContentLength != 5 {
		t.Fatalf("the body must still go out after it was read to be signed: %q %d", b, r.ContentLength)
	}
	r2, _ := http.NewRequest("POST", "https://example.amazonaws.com/", strings.NewReader("hellp"))
	_ = sigConn("service").signAWS(r2, awsFields, awsNow)
	if r.Header.Get("Authorization") == r2.Header.Get("Authorization") {
		t.Fatal("the signature must depend on the body")
	}
}

func TestSigV4SessionTokenS3AndTheClientsOwnHeaders(t *testing.T) {
	f := map[string]string{"username": "AKIDEXAMPLE", "password": awsExampleSecret, "session_token": "SESSION"}
	r, _ := http.NewRequest("GET", "https://bucket.s3.amazonaws.com/a%20b", nil)
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 forged")
	r.Header.Set("X-Amz-Date", "19700101T000000Z")
	if err := sigConn("s3").signAWS(r, f, awsNow); err != nil {
		t.Fatal(err)
	}
	if r.Header.Get("X-Amz-Date") != "20150830T123600Z" || strings.Contains(r.Header.Get("Authorization"), "forged") {
		t.Fatalf("headers the client sent must not survive: %v", r.Header)
	}
	if r.Header.Get("X-Amz-Security-Token") != "SESSION" || r.Header.Get("X-Amz-Content-Sha256") != emptySHA256 {
		t.Fatalf("session token and (for S3) the payload hash header are expected: %v", r.Header)
	}
	if !strings.Contains(r.Header.Get("Authorization"), "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token") {
		t.Fatalf("signed headers: %s", r.Header.Get("Authorization"))
	}
}

func TestSigV4RefusesAnOversizedBodyAndMissingKeys(t *testing.T) {
	c := sigConn("service")
	c.Limits.MaxRequestBytes = 4
	r, _ := http.NewRequest("POST", "https://example.amazonaws.com/", strings.NewReader("too long"))
	if err := c.signAWS(r, awsFields, awsNow); err == nil || !strings.Contains(err.Error(), "too large to sign") {
		t.Fatalf("an oversized body must not be buffered: %v", err)
	}
	r, _ = http.NewRequest("GET", "https://example.amazonaws.com/", nil)
	if err := sigConn("service").signAWS(r, map[string]string{"access_key_id": "x"}, awsNow); err == nil {
		t.Fatal("a secret without a secret key must fail")
	}
}

func TestSigV4AndOAuth2ConfigurationIsValidated(t *testing.T) {
	for name, tc := range map[string]struct{ yaml, want string }{
		"sigv4 ok":              {"inject: {type: aws_sigv4, region: eu-west-1, service: execute-api}\n", ""},
		"sigv4 no region":       {"inject: {type: aws_sigv4, service: s3}\n", "region and service"},
		"unsigned over http":    {"upstream_scheme: http\nallow_plaintext: true\ninject: {type: aws_sigv4, region: r, service: s3, unsigned_payload: true}\n", "only allowed over https"},
		"oauth ok":              {"inject: {type: oauth2_client_credentials, token_url: https://login.example.com/oauth/token}\n", ""},
		"oauth no url":          {"inject: {type: oauth2_client_credentials}\n", "needs token_url"},
		"oauth plain http url":  {"inject: {type: oauth2_client_credentials, token_url: http://login.example.com/t}\n", "must be https"},
		"oauth credentials url": {"inject: {type: oauth2_client_credentials, token_url: \"https://u:p@login.example.com/t\"}\n", "must not carry credentials"},
		"oauth bad style":       {"inject: {type: oauth2_client_credentials, token_url: https://l.example.com/t, auth_style: header}\n", "auth_style"},
	} {
		_, err := load(t, map[string]string{"c.yaml": "name: c\nmatch: {host: h}\nprovider: p\nref: {path: a}\ncallers: [app]\n" + tc.yaml})
		switch {
		case tc.want == "" && err != nil:
			t.Fatalf("%s: unexpected %v", name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Fatalf("%s: error %v should mention %q", name, err, tc.want)
		}
	}
}

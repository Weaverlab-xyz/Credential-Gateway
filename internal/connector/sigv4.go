package connector

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

// maxSignedBody is the largest request body the gateway will hold in memory to sign it, when the
// connector sets no max_request_bytes. SigV4 signs a hash of the body, so the body has to be read
// first (S3 over HTTPS can sign UNSIGNED_PAYLOAD instead; see inject.unsigned_payload).
const maxSignedBody = 16 << 20

const (
	awsAlgorithm = "AWS4-HMAC-SHA256"
	timeFormat   = "20060102T150405Z"
	dateFormat   = "20060102"
	emptySHA256  = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

// signAWS signs r with AWS Signature Version 4 using the secret's access key, secret key and
// optional session token. The signed headers are host, x-amz-date, every other x-amz-* header,
// content-type and content-md5 when present.
func (c *Connector) signAWS(r *http.Request, fields map[string]string, now time.Time) error {
	in := &c.Inject
	get := func(explicit string, defaults ...string) string {
		names := defaults
		if explicit != "" {
			names = []string{explicit}
		}
		for _, n := range names {
			if v := fields[n]; v != "" {
				return v
			}
		}
		return ""
	}
	accessKey := get(in.AccessKeyField, "access_key_id", "accessKeyId", "AccessKeyId", "username")
	secretKey := get(in.SecretKeyField, "secret_access_key", "secretAccessKey", "SecretAccessKey", "password")
	session := get(in.SessionTokenField, "session_token", "sessionToken", "SessionToken")
	if accessKey == "" || secretKey == "" {
		return fmt.Errorf("secret has no access key id / secret access key fields")
	}

	service := in.Service
	payloadHash := emptySHA256
	switch {
	case in.UnsignedPayload:
		payloadHash = "UNSIGNED-PAYLOAD"
	case r.Body != nil && r.Body != http.NoBody:
		limit := int64(maxSignedBody)
		if c.Limits.MaxRequestBytes > 0 {
			limit = c.Limits.MaxRequestBytes
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
		_ = r.Body.Close()
		if err != nil {
			return fmt.Errorf("read the request body to sign it: %w", err)
		}
		if int64(len(body)) > limit {
			return fmt.Errorf("request body is larger than %d bytes, too large to sign", limit)
		}
		sum := sha256.Sum256(body)
		payloadHash = hex.EncodeToString(sum[:])
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	}

	// Anything the client sent that we are about to set ourselves must not leak into the signature.
	for _, h := range []string{"Authorization", "X-Amz-Date", "X-Amz-Security-Token", "X-Amz-Content-Sha256"} {
		r.Header.Del(h)
	}
	t := now.UTC()
	amzDate := t.Format(timeFormat)
	r.Header.Set("X-Amz-Date", amzDate)
	if session != "" {
		r.Header.Set("X-Amz-Security-Token", session)
	}
	if in.UnsignedPayload || service == "s3" {
		r.Header.Set("X-Amz-Content-Sha256", payloadHash)
	}

	host := r.Host
	if host == "" {
		host = r.URL.Host
	}
	canonHeaders, signedHeaders := canonicalHeaders(r, host)
	canonReq := strings.Join([]string{
		r.Method,
		canonicalURI(r, service),
		canonicalQuery(r),
		canonHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	scope := t.Format(dateFormat) + "/" + in.Region + "/" + service + "/aws4_request"
	reqHash := sha256.Sum256([]byte(canonReq))
	toSign := strings.Join([]string{awsAlgorithm, amzDate, scope, hex.EncodeToString(reqHash[:])}, "\n")

	k := hmacSHA256([]byte("AWS4"+secretKey), t.Format(dateFormat))
	k = hmacSHA256(k, in.Region)
	k = hmacSHA256(k, service)
	k = hmacSHA256(k, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(k, toSign))

	r.Header.Set("Authorization", fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s", awsAlgorithm, accessKey, scope, signedHeaders, sig))
	return nil
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

// canonicalHeaders returns the canonical header block (with its trailing newline) and the
// semicolon-joined list of signed header names.
func canonicalHeaders(r *http.Request, host string) (block, signed string) {
	vals := map[string]string{"host": strings.TrimSpace(host)}
	for name, vs := range r.Header {
		l := strings.ToLower(name)
		if l == "content-type" || l == "content-md5" || strings.HasPrefix(l, "x-amz-") {
			cleaned := make([]string, len(vs))
			for i, v := range vs {
				cleaned[i] = strings.Join(strings.Fields(v), " ")
			}
			vals[l] = strings.Join(cleaned, ",")
		}
	}
	names := make([]string, 0, len(vals))
	for n := range vals {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		b.WriteString(n + ":" + vals[n] + "\n")
	}
	return b.String(), strings.Join(names, ";")
}

// canonicalURI is the request path as AWS expects it: every segment encoded again (except for
// S3, whose path is used as sent), an empty path being "/".
func canonicalURI(r *http.Request, service string) string {
	p := r.URL.EscapedPath()
	if p == "" {
		return "/"
	}
	if service == "s3" {
		return p
	}
	return awsEscape(p, false)
}

// canonicalQuery sorts the query by name then value and encodes it the AWS way.
func canonicalQuery(r *http.Request) string {
	q := r.URL.Query()
	type kv struct{ k, v string }
	var pairs []kv
	for k, vs := range q {
		for _, v := range vs {
			pairs = append(pairs, kv{awsEscape(k, true), awsEscape(v, true)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = p.k + "=" + p.v
	}
	return strings.Join(parts, "&")
}

// awsEscape percent-encodes everything except unreserved characters (A-Z a-z 0-9 - _ . ~), and
// also "/" when encodeSlash is false.
func awsEscape(s string, encodeSlash bool) string {
	const hexdigits = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch >= 'A' && ch <= 'Z', ch >= 'a' && ch <= 'z', ch >= '0' && ch <= '9', ch == '-', ch == '_', ch == '.', ch == '~':
			b.WriteByte(ch)
		case ch == '/' && !encodeSlash:
			b.WriteByte(ch)
		default:
			b.WriteByte('%')
			b.WriteByte(hexdigits[ch>>4])
			b.WriteByte(hexdigits[ch&15])
		}
	}
	return b.String()
}

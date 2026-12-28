package auditsink

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/tlsutil"
)

type webhook struct {
	*runner
	cfg config.AuditSink
	hc  *http.Client
}

func newWebhook(name string, cfg config.AuditSink, logf func(string, ...any)) (Sink, error) {
	tc := tlsutil.Apply(&tls.Config{MinVersion: tls.VersionTLS12})
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile) //nolint:gosec // operator-supplied path
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("ca_file %s has no certificates", cfg.CAFile)
		}
		tc.RootCAs = pool
	}
	w := &webhook{cfg: cfg, hc: &http.Client{
		Timeout:       15 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: tc, Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, // the token must not follow a redirect
	}}
	w.runner = newRunner(name, cfg, w.post, logf)
	return w, nil
}

// token reads the collector's token fresh for every delivery, so rotating it needs no restart.
func (w *webhook) token() string {
	switch {
	case w.cfg.TokenEnv != "":
		return strings.TrimSpace(os.Getenv(w.cfg.TokenEnv))
	case w.cfg.TokenFile != "":
		b, err := os.ReadFile(w.cfg.TokenFile) //nolint:gosec // operator-supplied path
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	return ""
}

func (w *webhook) post(lines [][]byte) error {
	var body []byte
	ctype := "application/x-ndjson"
	if w.cfg.Format == "json_array" {
		ctype = "application/json"
		body = append(body, '[')
		for i, l := range lines {
			if i > 0 {
				body = append(body, ',')
			}
			body = append(body, l...)
		}
		body = append(body, ']')
	} else {
		for _, l := range lines {
			body = append(body, l...)
			body = append(body, '\n')
		}
	}
	req, err := http.NewRequest(http.MethodPost, w.cfg.URL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("%w: %w", errPermanent, err)
	}
	req.Header.Set("Content-Type", ctype)
	req.Header.Set("User-Agent", "ccgateway-audit")
	if w.cfg.TokenEnv != "" || w.cfg.TokenFile != "" {
		tok := w.token()
		if tok == "" {
			return fmt.Errorf("the token is empty or unreadable (token_env / token_file)")
		}
		h := w.cfg.Header
		if h == "" {
			h = "Authorization"
		}
		req.Header.Set(h, w.cfg.Prefix+tok)
	}
	resp, err := w.hc.Do(req)
	if err != nil {
		var msg string
		if i := strings.LastIndex(err.Error(), ": "); i >= 0 { // keep the cause, not the URL
			msg = err.Error()[i+2:]
		} else {
			msg = err.Error()
		}
		return fmt.Errorf("collector unreachable: %s", msg)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return nil
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 || resp.StatusCode == http.StatusRequestTimeout:
		return fmt.Errorf("collector answered HTTP %d", resp.StatusCode)
	default:
		return fmt.Errorf("%w: collector refused the records with HTTP %d (check the url, token and format)", errPermanent, resp.StatusCode)
	}
}

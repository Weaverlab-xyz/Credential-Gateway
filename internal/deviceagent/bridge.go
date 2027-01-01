package deviceagent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"
)

const maxMessage = 16 << 20 // one JSON-RPC message

// Tokens supplies the person's access token.
type Tokens interface {
	Token(ctx context.Context) (string, error)
	Rejected(tok string) (retry bool)
}

// Bridge relays MCP between a client on stdio (one JSON-RPC message per line) and a streamable HTTP server.
type Bridge struct {
	URL    string
	Device http.RoundTripper
	Tokens Tokens
	Logf   func(string, ...any)

	outMu sync.Mutex
	out   io.Writer

	mu      sync.Mutex
	session string
	version string
}

type envelope struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Result json.RawMessage `json:"result"`
}

func (e envelope) isRequest() bool { return e.Method != "" && len(e.ID) > 0 }

// Run relays until in ends or ctx is cancelled. Nothing but MCP messages is written to out.
func (b *Bridge) Run(ctx context.Context, in io.Reader, out io.Writer) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	b.out = out
	var wg sync.WaitGroup
	var listening bool
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64<<10), maxMessage)
	for sc.Scan() && ctx.Err() == nil {
		msg := bytes.Clone(bytes.TrimSpace(sc.Bytes()))
		if len(msg) == 0 {
			continue
		}
		var e envelope
		if err := json.Unmarshal(msg, &e); err != nil {
			b.fail(json.RawMessage("null"), -32700, "not a JSON-RPC message")
			continue
		}
		if e.isRequest() && e.Method != "initialize" {
			wg.Add(1)
			go func() { defer wg.Done(); b.post(ctx, e, msg) }()
			continue
		}
		b.post(ctx, e, msg) // in order: what follows needs the session, and notifications must not overtake each other
		if e.Method == "notifications/initialized" && !listening {
			listening = true
			go b.listen(ctx)
		}
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select { // the client has gone; let short calls finish
	case <-done:
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
	}
	b.end(ctx)
	return sc.Err()
}

// send makes one HTTP request with both proofs, once more if the gateway wants a fresh token.
func (b *Bridge) send(ctx context.Context, method string, body []byte, hdr map[string]string) (*http.Response, error) {
	client := &http.Client{Transport: b.Device, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse // the token goes to the configured gateway and nowhere else
	}}
	for try := 0; ; try++ {
		tok, err := b.Tokens.Token(ctx)
		if err != nil {
			return nil, err
		}
		r, err := http.NewRequestWithContext(ctx, method, b.URL, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		b.mu.Lock()
		if b.session != "" {
			r.Header.Set("Mcp-Session-Id", b.session)
		}
		if b.version != "" {
			r.Header.Set("Mcp-Protocol-Version", b.version)
		}
		b.mu.Unlock()
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		r.Header.Set("Authorization", "Bearer "+tok)
		resp, err := client.Do(r)
		if err != nil {
			return nil, fmt.Errorf("the gateway could not be reached: %w", err)
		}
		if resp.StatusCode == http.StatusUnauthorized && try == 0 && b.Tokens.Rejected(tok) {
			_ = resp.Body.Close()
			continue
		}
		return resp, nil
	}
}

func (b *Bridge) post(ctx context.Context, e envelope, msg []byte) {
	if err := b.relay(ctx, e, msg); err != nil && ctx.Err() == nil {
		b.Logf("%s: %v", e.Method, err)
		if e.isRequest() {
			b.fail(e.ID, -32000, err.Error())
		}
	}
}

func (b *Bridge) relay(ctx context.Context, e envelope, msg []byte) error {
	resp, err := b.send(ctx, http.MethodPost, msg, map[string]string{"Content-Type": "application/json", "Accept": "application/json, text/event-stream"})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return refusal(resp)
	}
	if e.Method == "initialize" {
		b.mu.Lock()
		b.session = resp.Header.Get("Mcp-Session-Id")
		b.mu.Unlock()
	}
	if !e.isRequest() {
		return nil // accepted: there is nothing to answer
	}
	answered := false
	deliver := func(raw []byte) {
		var got envelope
		if json.Unmarshal(raw, &got) == nil && got.Method == "" && bytes.Equal(got.ID, e.ID) {
			answered = true
			if e.Method == "initialize" {
				var r struct {
					ProtocolVersion string `json:"protocolVersion"`
				}
				_ = json.Unmarshal(got.Result, &r)
				b.mu.Lock()
				b.version = r.ProtocolVersion
				b.mu.Unlock()
			}
		}
		b.write(raw)
	}
	switch mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mt {
	case "application/json":
		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxMessage))
		if err != nil {
			return err
		}
		deliver(raw)
	case "text/event-stream":
		if _, err := events(resp.Body, deliver); err != nil && !answered {
			return err
		}
	default:
		return fmt.Errorf("the server answered with %q, which is not MCP", mt)
	}
	if !answered {
		return errors.New("the server closed the connection without answering")
	}
	return nil
}

// listen keeps the server's own message stream open. Servers that have none answer 405.
func (b *Bridge) listen(ctx context.Context) {
	last := ""
	for ctx.Err() == nil {
		hdr := map[string]string{"Accept": "text/event-stream"}
		if last != "" {
			hdr["Last-Event-Id"] = last
		}
		resp, err := b.send(ctx, http.MethodGet, nil, hdr)
		if err == nil {
			if resp.StatusCode != http.StatusOK {
				_ = resp.Body.Close()
				if resp.StatusCode/100 == 4 {
					return // not offered, or no longer allowed: requests report their own errors
				}
			} else {
				id, _ := events(resp.Body, b.write)
				_ = resp.Body.Close()
				if id != "" {
					last = id
				}
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(3 * time.Second):
		}
	}
}

// end closes the MCP session, as well as it can.
func (b *Bridge) end(ctx context.Context) {
	b.mu.Lock()
	open := b.session != ""
	b.mu.Unlock()
	if !open {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if resp, err := b.send(ctx, http.MethodDelete, nil, nil); err == nil {
		_ = resp.Body.Close()
	}
}

func refusal(resp *http.Response) error {
	why := "unexpected answer " + resp.Status
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		why = "the gateway did not accept your sign-in"
	case http.StatusForbidden:
		why = "the gateway refused the call: this device is not recognised, or you are not allowed to use this server"
	case http.StatusNotFound:
		why = "the session is no longer known to the server: reconnect"
	}
	if id := resp.Header.Get("X-Request-Id"); id != "" {
		why += " (request " + id + ")"
	}
	return errors.New(why)
}

func (b *Bridge) write(raw []byte) {
	var line bytes.Buffer
	if json.Compact(&line, raw) != nil {
		b.Logf("dropped a message that is not JSON")
		return
	}
	line.WriteByte('\n')
	b.outMu.Lock()
	defer b.outMu.Unlock()
	_, _ = b.out.Write(line.Bytes())
}

func (b *Bridge) fail(id json.RawMessage, code int, msg string) {
	raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": msg}})
	b.write(raw)
}

// events reads server-sent events, passing on each one's data, and returns the last event ID.
func events(r io.Reader, each func([]byte)) (lastID string, err error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), maxMessage)
	var data []string
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			if d := strings.Join(data, "\n"); d != "" {
				each([]byte(d))
			}
			data = nil
			continue
		}
		field, val, _ := strings.Cut(line, ":")
		val = strings.TrimPrefix(val, " ")
		switch field {
		case "data":
			data = append(data, val)
		case "id":
			lastID = val
		}
	}
	return lastID, sc.Err()
}

// Check tries both proofs against the gateway with one MCP initialize and returns nil when they are accepted.
func (b *Bridge) Check(ctx context.Context) error {
	b.out = io.Discard
	msg := []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"ccgateway-agent-check","version":"1"}}}`)
	defer b.end(ctx)
	return b.relay(ctx, envelope{ID: json.RawMessage("1"), Method: "initialize"}, msg)
}

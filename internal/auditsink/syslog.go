package auditsink

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/tlsutil"
)

type syslogSink struct {
	*runner
	cfg      config.AuditSink
	network  string
	host     string
	app      string
	facility int
	tlsCfg   *tls.Config

	mu   sync.Mutex
	conn net.Conn
}

func newSyslog(name string, cfg config.AuditSink, logf func(string, ...any)) (Sink, error) {
	s := &syslogSink{cfg: cfg, network: cfg.Network, app: cfg.AppName, facility: cfg.FacilityCode()}
	if s.network == "" {
		s.network = "tcp+tls"
	}
	if s.app == "" {
		s.app = "ccgateway"
	}
	s.host, _ = os.Hostname()
	if s.host == "" {
		s.host = "-"
	}
	if s.network == "tcp+tls" {
		host, _, err := net.SplitHostPort(cfg.Address)
		if err != nil {
			return nil, fmt.Errorf("address must be host:port: %w", err)
		}
		s.tlsCfg = tlsutil.Apply(&tls.Config{MinVersion: tls.VersionTLS12, ServerName: host})
		if cfg.CAFile != "" {
			pem, err := os.ReadFile(cfg.CAFile) //nolint:gosec // operator-supplied path
			if err != nil {
				return nil, err
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("ca_file %s has no certificates", cfg.CAFile)
			}
			s.tlsCfg.RootCAs = pool
		}
	}
	s.runner = newRunner(name, cfg, s.write, logf)
	return s, nil
}

// severity maps an audit outcome to a syslog severity: refusals and errors are warnings.
func severity(outcome string) int {
	switch outcome {
	case "ok", "approved":
		return 6 // informational
	case "error":
		return 3 // error
	}
	return 4 // warning: denied, limited, throttled, approval_required, ...
}

// format renders one audit line as an RFC 5424 message whose MSG is the JSON line itself.
func (s *syslogSink) format(line []byte, now time.Time) []byte {
	var head struct {
		Kind    string `json:"kind"`
		Outcome string `json:"outcome"`
		Time    string `json:"ts"`
	}
	_ = json.Unmarshal(line, &head)
	ts := now.UTC()
	if t, err := time.Parse(time.RFC3339Nano, head.Time); err == nil {
		ts = t
	}
	msgid := head.Kind
	if msgid == "" {
		msgid = "-"
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "<%d>1 %s %s %s - %s - ", s.facility*8+severity(head.Outcome), ts.Format("2006-01-02T15:04:05.000000Z07:00"), s.host, s.app, msgid)
	b.Write(line)
	return b.Bytes()
}

func (s *syslogSink) dial() (net.Conn, error) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	switch s.network {
	case "udp":
		return d.Dial("udp", s.cfg.Address)
	case "tcp":
		return d.Dial("tcp", s.cfg.Address)
	}
	return tls.DialWithDialer(d, "tcp", s.cfg.Address, s.tlsCfg)
}

func (s *syslogSink) write(lines [][]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		c, err := s.dial()
		if err != nil {
			return fmt.Errorf("collector unreachable: %w", err)
		}
		s.conn = c
	}
	now := time.Now()
	for _, l := range lines {
		msg := s.format(l, now)
		var out []byte
		if s.network == "udp" {
			out = msg // one datagram per message
		} else {
			out = append([]byte(strconv.Itoa(len(msg))+" "), msg...) // RFC 6587 octet counting: no ambiguity if a record has a newline
		}
		_ = s.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := s.conn.Write(out); err != nil {
			_ = s.conn.Close()
			s.conn = nil
			return fmt.Errorf("write to collector: %w", err) // the batch is retried from its start
		}
	}
	return nil
}

func (s *syslogSink) Close() {
	s.runner.Close()
	s.mu.Lock()
	if s.conn != nil {
		_ = s.conn.Close()
		s.conn = nil
	}
	s.mu.Unlock()
}

package config

import (
	"fmt"
	"net/url"
	"strings"
	"time"
)

// AuditSink forwards every audit entry to a log collector as it is written. The audit file (or
// stdout) stays the record that carries the hash chain; a sink is a best-effort copy: if the
// collector is down the gateway keeps serving, the entries wait in a bounded queue, and the ones
// that cannot be delivered are counted (ccgateway_audit_sink_events_total) and then dropped.
type AuditSink struct {
	Type string `yaml:"type"` // syslog | webhook

	// syslog (RFC 5424)
	Address  string `yaml:"address,omitempty"`  // host:port
	Network  string `yaml:"network,omitempty"`  // tcp+tls (default) | tcp | udp
	Facility string `yaml:"facility,omitempty"` // default local0
	AppName  string `yaml:"app_name,omitempty"` // default ccgateway

	// webhook: an HTTPS POST of the entries as newline-delimited JSON (or a JSON array)
	URL    string `yaml:"url,omitempty"`
	Header string `yaml:"header,omitempty"` // header that carries the token, default Authorization
	Prefix string `yaml:"prefix,omitempty"` // text before the token, for example "Bearer " or "Splunk "
	Format string `yaml:"format,omitempty"` // jsonl (default) | json_array
	// The token is referenced, never stored: the NAME of an environment variable, or a file.
	TokenEnv  string `yaml:"token_env,omitempty"`
	TokenFile string `yaml:"token_file,omitempty"`

	CAFile        string `yaml:"ca_file,omitempty"`        // CA that signed the collector's certificate
	Queue         int    `yaml:"queue,omitempty"`          // entries held while the collector is slow or down (default 10000)
	BatchSize     int    `yaml:"batch_size,omitempty"`     // entries per delivery (default 100)
	FlushInterval string `yaml:"flush_interval,omitempty"` // longest an entry waits for a batch to fill (default 5s)
}

var syslogFacilities = map[string]int{
	"kern": 0, "user": 1, "mail": 2, "daemon": 3, "auth": 4, "syslog": 5, "lpr": 6, "news": 7, "uucp": 8, "cron": 9,
	"authpriv": 10, "ftp": 11, "local0": 16, "local1": 17, "local2": 18, "local3": 19, "local4": 20, "local5": 21, "local6": 22, "local7": 23,
}

// FacilityCode returns the syslog facility number (default local0).
func (a AuditSink) FacilityCode() int {
	if a.Facility == "" {
		return syslogFacilities["local0"]
	}
	return syslogFacilities[strings.ToLower(a.Facility)]
}

// Interval is the flush interval with its default applied.
func (a AuditSink) Interval() time.Duration {
	d, set, _ := ParseCacheDuration(a.FlushInterval)
	if !set || d <= 0 {
		return 5 * time.Second
	}
	return d
}

func (a AuditSink) validate(i int) error {
	where := fmt.Sprintf("audit_sinks[%d]", i)
	switch a.Type {
	case "syslog":
		if a.Address == "" {
			return fmt.Errorf("%s: syslog needs address (host:port)", where)
		}
		switch a.Network {
		case "", "tcp+tls", "tcp", "udp":
		default:
			return fmt.Errorf("%s: network must be tcp+tls, tcp or udp", where)
		}
		if a.Facility != "" {
			if _, ok := syslogFacilities[strings.ToLower(a.Facility)]; !ok {
				return fmt.Errorf("%s: unknown syslog facility %q", where, a.Facility)
			}
		}
		if a.URL != "" || a.TokenEnv != "" || a.TokenFile != "" || a.Header != "" || a.Format != "" {
			return fmt.Errorf("%s: url, header, prefix, format and token settings belong to a webhook sink, not syslog", where)
		}
		if a.CAFile != "" && a.Network != "" && a.Network != "tcp+tls" {
			return fmt.Errorf("%s: ca_file only applies to tcp+tls", where)
		}
	case "webhook":
		u, err := url.Parse(a.URL)
		if err != nil || u.Host == "" || !httpsOrLoopback(u) {
			return fmt.Errorf("%s: webhook url must be https (http only for localhost): the audit log is sensitive", where)
		}
		if u.User != nil {
			return fmt.Errorf("%s: webhook url must not carry credentials: use token_env or token_file", where)
		}
		switch a.Format {
		case "", "jsonl", "json_array":
		default:
			return fmt.Errorf("%s: format must be jsonl or json_array", where)
		}
		if a.TokenEnv != "" && a.TokenFile != "" {
			return fmt.Errorf("%s: use token_env or token_file, not both", where)
		}
		if a.TokenEnv != "" && !envName.MatchString(a.TokenEnv) {
			return fmt.Errorf("%s: token_env must be the NAME of an environment variable, never the token itself", where)
		}
		if a.Header != "" && !validHeaderName.MatchString(a.Header) {
			return fmt.Errorf("%s: %q is not a valid header name", where, a.Header)
		}
		if (a.Header != "" || a.Prefix != "") && a.TokenEnv == "" && a.TokenFile == "" {
			return fmt.Errorf("%s: header and prefix need token_env or token_file", where)
		}
		if a.Address != "" || a.Network != "" || a.Facility != "" || a.AppName != "" {
			return fmt.Errorf("%s: address, network, facility and app_name belong to a syslog sink, not a webhook", where)
		}
	default:
		return fmt.Errorf("%s: type must be syslog or webhook", where)
	}
	if a.Queue < 0 || (a.Queue > 0 && (a.Queue < 100 || a.Queue > 200000)) {
		return fmt.Errorf("%s: queue must be between 100 and 200000", where)
	}
	if a.BatchSize < 0 || a.BatchSize > 1000 {
		return fmt.Errorf("%s: batch_size must be between 1 and 1000", where)
	}
	if d, set, err := ParseCacheDuration(a.FlushInterval); err != nil {
		return fmt.Errorf("%s: flush_interval: %w", where, err)
	} else if set && (d < 100*time.Millisecond || d > time.Minute) {
		return fmt.Errorf("%s: flush_interval must be between 100ms and 1m", where)
	}
	return nil
}

package config

import (
	"strings"
	"testing"
)

func TestReverseListenerSettingsAreValidated(t *testing.T) {
	cases := map[string]struct {
		r    ReverseConfig
		want string
	}{
		"settings without listen": {ReverseConfig{AllowedOrigins: []string{"https://a.example"}}, "no listen address"},
		"no tls":                  {ReverseConfig{Listen: ":8443"}, "tls_cert and tls_key"},
		"origin with a path":      {ReverseConfig{Listen: ":8443", Insecure: true, AllowedOrigins: []string{"https://a.example/x"}}, "allowed_origins"},
		"origin not a url":        {ReverseConfig{Listen: ":8443", Insecure: true, AllowedOrigins: []string{"a.example"}}, "allowed_origins"},
		"bad life":                {ReverseConfig{Listen: ":8443", Insecure: true, MaxStreamLife: "soon"}, "max_stream_life"},
		"life too short":          {ReverseConfig{Listen: ":8443", Insecure: true, MaxStreamLife: "10s"}, "between 1m and 24h"},
		"life too long":           {ReverseConfig{Listen: ":8443", Insecure: true, MaxStreamLife: "48h"}, "between 1m and 24h"},
		"idle too short":          {ReverseConfig{Listen: ":8443", Insecure: true, StreamIdleTimeout: "5s"}, "stream_idle_timeout"},
		"idle too long":           {ReverseConfig{Listen: ":8443", Insecure: true, StreamIdleTimeout: "48h"}, "stream_idle_timeout"},
		"idle not a duration":     {ReverseConfig{Listen: ":8443", Insecure: true, StreamIdleTimeout: "soon"}, "stream_idle_timeout"},
	}
	for name, tc := range cases {
		c := Config{Reverse: tc.r}
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: %v should mention %q", name, err, tc.want)
		}
	}
	ok := Config{Reverse: ReverseConfig{Listen: ":8443", CertFile: "c", KeyFile: "k", AllowedOrigins: []string{"https://app.example.com"}, MaxStreamLife: "2h"}}
	if err := ok.Validate(); err != nil {
		t.Fatalf("%v", err)
	}
	if ok.Reverse.StreamLife().Hours() != 2 || !ok.Reverse.OriginAllowed("HTTPS://APP.example.com") || ok.Reverse.OriginAllowed("https://evil.example") {
		t.Fatal("stream life and origin matching")
	}
	if (ReverseConfig{}).StreamLife().Hours() != 1 {
		t.Fatal("default stream life is an hour")
	}
}

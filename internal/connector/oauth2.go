package connector

import (
	"fmt"
	"net/url"
)

// Inject types that need more than a header.
const (
	InjectOAuth2   = "oauth2_client_credentials"
	InjectAWSSigV4 = "aws_sigv4"
)

// AccessTokenField is the key under which the proxy hands the exchanged access token to Apply.
const AccessTokenField = "__access_token"

func (c *Connector) validateOAuth2() error {
	in := &c.Inject
	if in.TokenURL == "" {
		return fmt.Errorf("connector %s: oauth2_client_credentials inject needs token_url", c.Name)
	}
	u, err := url.Parse(in.TokenURL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("connector %s: token_url is not a valid URL", c.Name)
	}
	loopback := u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1"
	if secure := u.Scheme == "https" || (u.Scheme == "http" && loopback); !secure {
		return fmt.Errorf("connector %s: token_url must be https (the client secret is sent to it)", c.Name)
	}
	if u.User != nil {
		return fmt.Errorf("connector %s: token_url must not carry credentials", c.Name)
	}
	switch in.AuthStyle {
	case "", "basic", "body":
	default:
		return fmt.Errorf("connector %s: auth_style must be basic or body", c.Name)
	}
	return nil
}

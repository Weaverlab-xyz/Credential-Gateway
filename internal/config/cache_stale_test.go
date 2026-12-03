package config

import "testing"

func TestStaleIfErrorIsValidated(t *testing.T) {
	if err := (CachePolicy{TTL: "1m", StaleIfError: "10m"}).Validate("x"); err != nil {
		t.Fatal(err)
	}
	if err := (CachePolicy{StaleIfError: "soon"}).Validate("x"); err == nil {
		t.Fatal("a bad duration must be refused")
	}
	if err := (CachePolicy{StaleIfError: "48h"}).Validate("x"); err == nil {
		t.Fatal("over 24h must be refused")
	}
}

func TestNegativeTTLIsCapped(t *testing.T) {
	if err := (CachePolicy{NegativeTTL: "30s"}).Validate("x"); err != nil {
		t.Fatal(err)
	}
	if err := (CachePolicy{NegativeTTL: "1h"}).Validate("x"); err == nil {
		t.Fatal("over 5m must be refused")
	}
}

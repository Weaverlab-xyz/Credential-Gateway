package ccp_test

import (
	"net/url"
	"testing"
)

// With QueryFormat=Regexp the account is found by pattern, so the attribute filters must be judged as
// patterns too (they used to be compared as literal text afterwards, and always failed).
func TestRegexpAttributeFiltersWork(t *testing.T) {
	srv := searchServer(t)
	q := func(s string) string { return "AppID=billing&QueryFormat=Regexp&Query=" + url.QueryEscape(s) }
	if code, m := get(t, srv, q("Safe=Prod;Object=db-w.*;UserName=wr.*")); code != 200 || m["Name"] != "db-writer" {
		t.Fatalf("a pattern on UserName: %d %v", code, m)
	}
	if code, m := get(t, srv, q("Safe=Prod;UserName=read.*;Address=db0.")); code != 200 || m["Name"] != "db-reader" {
		t.Fatalf("patterns on UserName and Address, no Object: %d %v", code, m)
	}
	if code, _ := get(t, srv, q("Safe=Prod;Object=db-w.*;UserName=reader")); code != 403 {
		t.Fatalf("a UserName pattern that does not match must be refused, got %d", code)
	}
}

// A pattern that is only valid because it closes the wrapper's group could drop the whole-value anchor.
func TestRegexpPatternCannotBreakOutOfItsAnchors(t *testing.T) {
	srv := searchServer(t)
	for _, evil := range []string{"x)|(db-writer", "db-writer)|(x", "(?:db-writer"} {
		code, m := get(t, srv, "AppID=billing&QueryFormat=Regexp&Query="+url.QueryEscape("Safe=Prod;Object="+evil))
		if code != 400 {
			t.Errorf("%q: an unbalanced pattern must be refused as invalid, got %d %v", evil, code, m)
		}
	}
}

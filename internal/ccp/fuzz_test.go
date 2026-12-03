package ccp

import (
	"net/url"
	"testing"
)

// FuzzParseLookup: whatever a client puts in the query string, parsing it (including compiling
// QueryFormat=Regexp patterns) must never panic.
func FuzzParseLookup(f *testing.F) {
	f.Add("Safe=Prod&Object=db&AppID=a")
	f.Add("Query=Safe%3DProd%3BObject%3Ddb-.*&QueryFormat=Regexp")
	f.Add("Query=Safe%3DProd%3Bdb")
	f.Add("QueryFormat=Regexp&Object=(")
	f.Add("QueryFormat=Regexp&Object=%28%3F%3Aa%2B%29%2B%24")
	f.Fuzz(func(t *testing.T, raw string) {
		q, err := url.ParseQuery(raw)
		if err != nil {
			return
		}
		_, _ = parseLookup(q) // an error is fine; a panic is not
	})
}

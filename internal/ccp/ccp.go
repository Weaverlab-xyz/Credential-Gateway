// Package ccp serves a CCP-compatible REST endpoint so applications already built for
// a CCP-style credential API can fetch credentials from any configured safe.
//
//	GET /AIMWebService/api/Accounts?AppID=<id>&Safe=<safe>&Object=<object>[&Folder=<folder>]
//	GET /AIMWebService/api/Accounts?AppID=<id>&Query=Safe=<safe>;Folder=<folder>;Object=<object>
//	-> {"Content","UserName","Address","Name","Safe","Folder"}
//
// Supported lookup fields are Safe, Folder and Object (exact match). Folder is accepted
// for compatibility and defaults to "Root"; accounts are identified by Safe + Object.
//
// UserName, Address, Database and PolicyID are accepted as filters (as parameters or in Query), but
// only against attributes the account declares (username, address, database, policy_id): a
// request that supplies one the account does not declare is refused with 400, and one that
// supplies a different value is treated as not found (403). They are checked only for a caller
// that is allowed the account. Any other Query field, or a QueryFormat other than Exact, is refused
// with 400 rather than silently ignored, because ignoring a filter could hand back the wrong
// credential. Other parameters real clients send (Reason, ConnectionTimeout,
// FailRequestOnPasswordChange) do not change which credential is returned and are accepted;
// Reason is recorded in the audit log as what the client said.
//
// Error bodies are {"ErrorCode","ErrorMsg"} with the gateway's own codes (CCGW...).
package ccp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/approval"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/broker"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/identity"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/limits"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/metrics"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/reqid"
)

// Gateway error codes returned in ErrorCode.
const (
	CodeDenied      = "CCGW001" // unknown account or caller not permitted (indistinguishable on purpose)
	CodeUnavailable = "CCGW002" // the safe could not provide the credential
	CodeBadRequest  = "CCGW003" // malformed or unsupported query
	CodeMethod      = "CCGW004" // not a GET
	CodeRateLimited = "CCGW005" // this caller is asking too fast: retry after Retry-After
	CodeApproval    = "CCGW006" // a person must approve this request first; retry once it is approved
)

type Handler struct {
	Cfg    *config.Config
	Broker *broker.Broker
	Audit  *audit.Logger
	// Policies holds each account's effective cache policy, keyed by AccountKey; missing = the Safe default.
	Policies map[string]broker.Policy
	// Identity decides which callers a request belongs to. nil = built from Cfg.
	Identity *identity.Matcher
	// CallerLimit caps how fast one caller may fetch credentials; nil = no cap.
	CallerLimit *limits.Limiter
	// Approvals holds pending requests and grants for accounts that need approval; nil = approval.Shared.
	Approvals *approval.Store
	// Approvers are the external approvers, by name, for accounts whose approval.approver names one.
	Approvers map[string]approval.Approver

	once sync.Once
	id   *identity.Matcher
}

// asserted is what the client claims about itself (configured headers and the CCP Reason
// parameter). It is logged apart from the verified actor and never used to decide anything.
func (h *Handler) asserted(r *http.Request, reason string) map[string]string {
	m := identity.Asserted(r, h.Cfg.AuditHeaders)
	if reason = strings.TrimSpace(reason); reason != "" {
		if m == nil {
			m = map[string]string{}
		}
		m["Reason"] = identity.Clean(reason, 256)
	}
	return m
}

func actorOf(a identity.Actor) *audit.Actor {
	if a.Subject == "" && a.Issuer == "" && len(a.Via) == 0 && len(a.Claims) == 0 {
		return nil
	}
	return &audit.Actor{Subject: a.Subject, SpiffeID: a.SpiffeID, Issuer: a.Issuer, Via: a.Via, Claims: a.Claims}
}

func (h *Handler) matcher() *identity.Matcher {
	if h.Identity != nil {
		return h.Identity
	}
	h.once.Do(func() { h.id = identity.NewMatcher(h.Cfg, nil) })
	return h.id
}

// AccountKey identifies a CCP account in Policies.
func AccountKey(safe, object string) string { return fmt.Sprintf("%d:%s%s", len(safe), safe, object) }

func (h *Handler) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/AIMWebService/api/Accounts", h.accounts)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	return mux
}

type errBody struct {
	ErrorCode string `json:"ErrorCode"`
	ErrorMsg  string `json:"ErrorMsg"`
}

func fail(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(errBody{code, msg})
}

// lookup is what a request asks for.
type lookup struct {
	safe, folder, object string
	// filters are the optional CCP attributes the client supplied (keys: UserName, Address,
	// Database, PolicyID), whether as parameters or inside Query.
	filters map[string]string
	// re holds the compiled patterns when QueryFormat=Regexp: each value is a regular expression
	// that must match a whole account property, case-insensitively. nil = exact matching.
	re map[string]*regexp.Regexp
}

// maxPattern bounds a client-supplied regular expression. Go's engine runs in linear time, so this
// only keeps requests small.
const maxPattern = 256

// filterNames are the CCP attributes a client may filter by, in canonical spelling.
var filterNames = []string{"UserName", "Address", "Database", "PolicyID"}

func canonicalFilter(k string) (string, bool) {
	for _, n := range filterNames {
		if strings.EqualFold(n, k) {
			return n, true
		}
	}
	return "", false
}

// parseLookup reads the separate Safe/Folder/Object parameters and/or the
// semicolon-separated Query parameter. Values given both ways must agree.
func parseLookup(q url.Values) (lookup, error) {
	l := lookup{safe: q.Get("Safe"), folder: q.Get("Folder"), object: q.Get("Object"), filters: map[string]string{}}
	for _, n := range filterNames {
		if v := q.Get(n); v != "" {
			l.filters[n] = v
		}
	}
	f := q.Get("QueryFormat")
	regex := strings.EqualFold(f, "regexp")
	if f != "" && !regex && !strings.EqualFold(f, "exact") {
		return l, fmt.Errorf("unsupported QueryFormat %q (use Exact or Regexp)", f)
	}
	raw := q.Get("Query")
	if raw == "" {
		return l, compilePatterns(&l, regex)
	}
	set := func(dst *string, key, v string) error {
		if *dst != "" && *dst != v {
			return fmt.Errorf("%s is given twice with different values", key)
		}
		*dst = v
		return nil
	}
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return l, fmt.Errorf("malformed Query entry %q (expected Key=Value)", part)
		}
		var err error
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "safe":
			err = set(&l.safe, "Safe", strings.TrimSpace(v))
		case "folder":
			err = set(&l.folder, "Folder", strings.TrimSpace(v))
		case "object":
			err = set(&l.object, "Object", strings.TrimSpace(v))
		default:
			name, ok := canonicalFilter(strings.TrimSpace(k))
			if !ok {
				err = fmt.Errorf("unsupported Query field %q (use Safe, Folder, Object, UserName, Address, Database or PolicyID)", strings.TrimSpace(k))
				break
			}
			v = strings.TrimSpace(v)
			if old, dup := l.filters[name]; dup && old != v {
				err = fmt.Errorf("%s is given twice with different values", name)
				break
			}
			l.filters[name] = v
		}
		if err != nil {
			return l, err
		}
	}
	return l, compilePatterns(&l, regex)
}

func (h *Handler) accounts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, CodeMethod, "GET only")
		return
	}
	q := r.URL.Query()
	appID := q.Get("AppID")
	start := time.Now()
	rid := reqid.ID(r)
	_, traceID := reqid.Trace(r.Header.Get("Traceparent"))
	w.Header().Set(reqid.Header, rid)
	ev := audit.Event{Kind: "ccp", RequestID: rid, TraceID: traceID, Ref: map[string]string{"app_id": appID}, Asserted: h.asserted(r, q.Get("Reason"))}
	metrics.Default.AddGauge("ccgateway_inflight_requests", 1, "endpoint", "ccp")
	defer func() {
		metrics.Default.AddGauge("ccgateway_inflight_requests", -1, "endpoint", "ccp")
		metrics.Default.Observe("ccgateway_request_duration_seconds", time.Since(start).Seconds(), "endpoint", "ccp")
	}()

	lk, err := parseLookup(q)
	if err != nil {
		ev.Outcome, ev.Detail = "denied", "malformed or unsupported query"
		h.Audit.Log(ev)
		fail(w, http.StatusBadRequest, CodeBadRequest, err.Error())
		return
	}
	ev.Ref["safe"], ev.Ref["object"] = lk.safe, lk.object
	folder := lk.folder
	if folder == "" {
		folder = "Root"
	}

	// Unknown account and unauthorized caller get the same answer so callers
	// cannot enumerate what exists.
	matched := h.matcher().Identify(r, appID, identity.CCP)
	cands := h.find(lk)
	var acct *config.CCPAccount
	var caller string
	var picked identity.Result
	allowed := false
	permitted := 0
	for _, a := range cands {
		if p, ok := identity.Pick(matched, a.Callers); ok {
			permitted++
			acct, picked, allowed, caller = a, p, true, p.Name
		}
	}
	if permitted > 1 {
		// Said only to a caller that may use more than one match, so it reveals nothing it could not already ask for.
		ev.Outcome, ev.Detail = "denied", fmt.Sprintf("query matches %d accounts this caller may use", permitted)
		h.Audit.Log(ev)
		fail(w, http.StatusBadRequest, CodeBadRequest, "The query matches more than one account; give Safe and Object, or more of UserName and Address")
		return
	}
	if permitted == 0 && len(cands) == 1 {
		acct = cands[0] // for the audit detail below
	}
	if allowed {
		lk.safe, lk.object = acct.Safe, acct.Object
		ev.Ref["safe"], ev.Ref["object"] = acct.Safe, acct.Object
	}
	if !allowed {
		ev.Outcome, ev.Detail = "denied", "unknown account or caller not permitted"
		if acct != nil {
			if n, why, ok := identity.Blocked(matched, acct.Callers); ok {
				ev.Detail = "caller " + n + " is " + why // for the audit log only: the client gets the same 403
			}
		}
		h.Audit.Log(ev)
		fail(w, http.StatusForbidden, CodeDenied, "Account not found or access denied")
		return
	}
	ev.Caller, ev.Provider = caller, acct.Provider
	ev.Actor = actorOf(picked.Actor)
	// Optional filters are checked only now, for a caller that is allowed this account, so that
	// nobody else can use them to learn what exists.
	if name, why := checkFilters(acct, lk); why != "" {
		if why == "unsupported" {
			ev.Outcome, ev.Detail = "denied", "unsupported filter "+name
			h.Audit.Log(ev)
			fail(w, http.StatusBadRequest, CodeBadRequest, "This account does not support filtering by "+name+"; remove it from the request")
			return
		}
		ev.Outcome, ev.Detail = "denied", "filter "+name+" does not match"
		h.Audit.Log(ev)
		fail(w, http.StatusForbidden, CodeDenied, "Account not found or access denied")
		return
	}
	if h.CallerLimit != nil {
		release, d := h.CallerLimit.Acquire(caller, picked.Actor.Subject)
		if !d.OK {
			ev.Outcome, ev.Detail = "limited", "caller rate limit"
			h.Audit.Log(ev)
			metrics.Default.Inc("ccgateway_limited_total", "endpoint", "ccp", "reason", d.Reason)
			w.Header().Set("Retry-After", strconv.Itoa(int(d.RetryAfter/time.Second)))
			fail(w, http.StatusTooManyRequests, CodeRateLimited, "Too many requests from this caller; retry after the time in Retry-After")
			return
		}
		defer release()
	}

	if acct.Approval.Required {
		ttl, _ := acct.Approval.TTL()
		dec := approval.Resolve(r.Context(), h.Approvals, h.Approvers, acct.Approval.Approver, approval.Info{Caller: caller, Subject: picked.Actor.Subject,
			Target: "ccp:" + acct.Safe + "/" + acct.Object, Reason: ev.Asserted["Reason"], Policy: approval.Policy{GrantTTL: ttl, Uses: acct.Approval.Uses}})
		switch {
		case dec.Unavailable:
			// Fail closed: a request that could not be checked is refused, never allowed.
			ev.Outcome, ev.Detail = "error", "approver unavailable: "+dec.Detail
			h.Audit.Log(ev)
			w.Header().Set("Retry-After", "30")
			fail(w, http.StatusServiceUnavailable, CodeUnavailable, "The approval system could not be reached, so this request was refused. Retry shortly.")
			return
		case dec.Denied:
			ev.Outcome, ev.Detail = "denied", "approval rejected: "+dec.PendingID
			h.Audit.Log(ev)
			fail(w, http.StatusForbidden, CodeApproval, "The approval request "+dec.PendingID+" was rejected.")
			return
		}
		if !dec.Allowed {
			ev.Outcome = "approval_required"
			ev.Detail = "request " + dec.PendingID
			if dec.Full {
				ev.Detail = "too many requests are waiting for approval"
			}
			h.Audit.Log(ev)
			w.Header().Set("Retry-After", "30")
			fail(w, http.StatusForbidden, CodeApproval, "A person must approve this request first. Request "+dec.PendingID+": retry once it is approved.")
			return
		}
		ev.Ref["approved_by"], ev.Ref["grant"] = dec.Approver, dec.GrantID
	}

	var fields map[string]string
	readCtx, served := broker.WithServed(r.Context())
	if pol, ok := h.Policies[AccountKey(acct.Safe, acct.Object)]; ok {
		fields, err = h.Broker.GetWith(readCtx, acct.Provider, provider.Ref(acct.Ref), pol)
	} else {
		fields, err = h.Broker.GetWith(readCtx, acct.Provider, provider.Ref(acct.Ref), h.Broker.Default(acct.Provider))
	}
	if err != nil {
		ev.Outcome, ev.Detail = "error", errKind(err)
		status := http.StatusBadGateway
		switch {
		case errors.Is(err, provider.ErrNotFound):
			status = http.StatusNotFound
		case errors.Is(err, provider.ErrApprovalPending):
			// Password Safe's own approval flow: the request is with its approvers, not with this gateway.
			ev.Outcome = "approval_required"
			w.Header().Set("Retry-After", "30")
			h.Audit.Log(ev)
			fail(w, http.StatusForbidden, CodeApproval, "The Safe requires a person to approve this release; the request is with its approvers. Retry once it is approved.")
			return
		case errors.Is(err, provider.ErrRateLimited):
			// The Safe (or the configured budget) says wait: tell the client exactly how long.
			status = http.StatusServiceUnavailable
			ev.Outcome = "throttled"
			if d, ok := provider.RetryAfterOf(err); ok {
				w.Header().Set("Retry-After", strconv.Itoa(int((d+time.Second-1)/time.Second)))
			}
		}
		h.Audit.Log(ev)
		fail(w, status, CodeUnavailable, "Credential unavailable: "+errKind(err))
		return
	}
	content, ok := contentOf(acct, fields)
	if !ok {
		// Never answer 200 with an empty password: that looks like success and fails later, somewhere else.
		ev.Outcome, ev.Detail = "error", "the secret has no field to return as Content (fields: "+fieldNames(fields)+")"
		h.Audit.Log(ev)
		fail(w, http.StatusBadGateway, CodeUnavailable, "Credential unavailable: the secret has no usable field. Its fields are "+fieldNames(fields)+"; set content_field on the CCP account to the one to return.")
		return
	}
	ev.Outcome = "ok"
	if served.Stale {
		ev.Detail = "served from the cache past its ttl: the Safe was unavailable"
	}
	h.Audit.Log(ev)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	resp := map[string]any{
		"Content":  content,
		"UserName": firstNonEmpty(fields["username"], acct.UserName),
		"Address":  firstNonEmpty(fields["address"], acct.Address),
		"Name":     lk.object,
		"Safe":     lk.safe,
		"Folder":   folder,
		// The gateway reads Safes; it never changes a password, so a change is never in progress.
		"PasswordChangeInProcess": false,
	}
	if acct.Database != "" {
		resp["Database"] = acct.Database
	}
	if acct.PolicyID != "" {
		resp["PolicyID"] = acct.PolicyID
	}
	_ = json.NewEncoder(w).Encode(resp)
}

// compilePatterns turns the lookup's values into whole-value, case-insensitive patterns when the
// client asked for QueryFormat=Regexp.
func compilePatterns(l *lookup, regex bool) error {
	if !regex {
		return nil
	}
	l.re = map[string]*regexp.Regexp{}
	for key, v := range map[string]string{"Safe": l.safe, "Object": l.object, "UserName": l.filters["UserName"], "Address": l.filters["Address"],
		"Database": l.filters["Database"], "PolicyID": l.filters["PolicyID"]} {
		if v == "" {
			continue
		}
		if len(v) > maxPattern {
			return fmt.Errorf("%s pattern is longer than %d characters", key, maxPattern)
		}
		// The pattern must be valid on its own: wrapped in "^(?:...)$" a value such as `x)|(y` would
		// otherwise close the group early and drop the whole-value anchoring.
		if _, err := regexp.Compile(v); err != nil {
			return fmt.Errorf("%s is not a valid regular expression", key)
		}
		re, err := regexp.Compile("(?i)^(?:" + v + ")$")
		if err != nil {
			return fmt.Errorf("%s is not a valid regular expression", key)
		}
		l.re[key] = re
	}
	return nil
}

// find returns the configured accounts a request may mean. With Safe and Object both given and exact
// matching it is the one account with that pair (the usual case, and what filters are then checked
// against). Otherwise every account whose declared attributes all match: Safe and Object, and the
// UserName, Address, Database and PolicyID the client supplied (an account that does not declare an
// attribute the client asked for does not match). A request with only a Safe (or nothing) matches nothing.
func (h *Handler) find(lk lookup) []*config.CCPAccount {
	var out []*config.CCPAccount
	exact := lk.re == nil && lk.safe != "" && lk.object != ""
	if !exact && lk.object == "" && len(lk.filters) == 0 {
		return nil // a Safe alone is never enough to pick an account
	}
	for i := range h.Cfg.Accounts {
		a := &h.Cfg.Accounts[i]
		if exact {
			if a.Safe == lk.safe && a.Object == lk.object {
				return []*config.CCPAccount{a}
			}
			continue
		}
		if lk.has("Safe", a.Safe, lk.safe) && lk.has("Object", a.Object, lk.object) &&
			lk.has("UserName", a.UserName, lk.filters["UserName"]) && lk.has("Address", a.Address, lk.filters["Address"]) &&
			lk.has("Database", a.Database, lk.filters["Database"]) && lk.has("PolicyID", a.PolicyID, lk.filters["PolicyID"]) {
			out = append(out, a)
		}
	}
	return out
}

// has reports whether an account's value for key satisfies what the client asked for (anything, if it asked for nothing).
func (l lookup) has(key, have, want string) bool {
	switch {
	case want == "":
		return true
	case have == "":
		return false
	case l.re != nil:
		return l.re[key].MatchString(have)
	case key == "UserName" || key == "Address":
		return strings.EqualFold(have, want)
	}
	return have == want
}

// contentOf picks the value returned as Content: the account's content_field if it sets one,
// otherwise password, then text and content (Secrets Safe text and file secrets).
func contentOf(acct *config.CCPAccount, fields map[string]string) (string, bool) {
	if acct.ContentField != "" {
		v := fields[acct.ContentField]
		return v, v != ""
	}
	for _, k := range []string{"password", "text", "content"} {
		if v := fields[k]; v != "" {
			return v, true
		}
	}
	return "", false
}

// fieldNames lists a secret's field names (never values), sorted, for an error message.
func fieldNames(fields map[string]string) string {
	names := make([]string, 0, len(fields))
	for k, v := range fields {
		if v != "" {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// checkFilters compares the filters a client supplied with what the account declares. It returns
// the first filter that fails and why: "unsupported" (the account does not declare that attribute)
// or "mismatch" (it declares a different value).
func checkFilters(acct *config.CCPAccount, lk lookup) (name, why string) {
	// With QueryFormat=Regexp a filter is a pattern, matched here the way find matched it.
	filters := lk.filters
	declared := map[string]string{"UserName": acct.UserName, "Address": acct.Address, "Database": acct.Database, "PolicyID": acct.PolicyID}
	for _, n := range filterNames { // fixed order: the same request always fails the same way
		got, asked := filters[n]
		if !asked {
			continue
		}
		want := declared[n]
		switch {
		case want == "":
			return n, "unsupported"
		case lk.re != nil && lk.re[n] != nil:
			if !lk.re[n].MatchString(want) {
				return n, "mismatch"
			}
		case n == "UserName" || n == "Address":
			if !strings.EqualFold(got, want) {
				return n, "mismatch"
			}
		case got != want:
			return n, "mismatch"
		}
	}
	return "", ""
}

// errKind yields a short, secret-free description of a provider error.
func errKind(err error) string {
	switch {
	case errors.Is(err, provider.ErrApprovalPending):
		return "waiting for approval in the Safe (Password Safe approvers)"
	case errors.Is(err, provider.ErrNotFound):
		return "not found in safe"
	case errors.Is(err, provider.ErrForbidden):
		return "safe denied gateway"
	case errors.Is(err, provider.ErrUnauthorized):
		return "gateway auth to safe failed"
	case errors.Is(err, provider.ErrRateLimited):
		return "safe rate limited"
	}
	return "safe error"
}

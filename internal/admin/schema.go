package admin

// Field describes one provider option so the UI can render a form and the docs
// can be generated from the same source. Kind "secretref" renders an
// environment-variable / file-path pair and never accepts a value.
type Field struct {
	Key      string   `json:"key"`
	Label    string   `json:"label"`
	Kind     string   `json:"kind"` // text | secretref | bool | int | select
	Required bool     `json:"required,omitempty"`
	Help     string   `json:"help,omitempty"`
	Options  []string `json:"options,omitempty"`
	When     string   `json:"when,omitempty"` // show only when auth == value
	Default  string   `json:"default,omitempty"`
}

type TypeSchema struct {
	Type   string  `json:"type"`
	Title  string  `json:"title"`
	Blurb  string  `json:"blurb"`
	Fields []Field `json:"fields"`
	Ref    []Field `json:"ref"` // fields of a secret reference
}

var common = []Field{
	{Key: "ca_file", Label: "CA bundle file", Kind: "text", Help: "Path to a PEM file if the server uses a private CA."},
	{Key: "insecure_skip_verify", Label: "Skip TLS verification", Kind: "bool", Help: "Lab use only."},
	{Key: "cache_ttl", Label: "Cache TTL (default for this Safe)", Kind: "text", Help: "e.g. 5m. Leave empty to never cache. Connectors and CCP accounts can override it. Max 24h. Do not cache accounts whose passwords rotate faster than this."},
	{Key: "rate_limit_rps", Label: "Rate limit: fleet budget (API calls per second)", Kind: "float", Help: "The whole fleet's budget for this Safe, in API calls per second (a Password Safe read is about 4 calls). Each gateway instance gets its share. Leave empty for no budget."},
	{Key: "rate_limit_burst", Label: "Rate limit: burst", Kind: "int", Help: "How many calls can be made at once before pacing starts. Defaults to this instance's per-second share."},
	{Key: "cache_stale_if_error", Label: "Serve stale if the Safe is unavailable", Kind: "text", Help: "e.g. 10m. When the Safe cannot be reached or is rate limiting, keep using a cached value for this long past its TTL. Never covers a missing secret or a denied permission. Empty = off. Max 24h. Not for credentials that rotate faster than this."},
	{Key: "cache_negative_ttl", Label: "Remember \"not found\"", Kind: "text", Help: "e.g. 30s. Remember that a secret was not found for this long so a client that keeps asking does not make the gateway ask the Safe each time. A secret created in the meantime stays hidden that long. Max 5m. Empty = off."},
	{Key: "cache_refresh_ahead", Label: "Refresh ahead", Kind: "text", Help: "e.g. 30s. Refresh in the background when this much of the TTL is left, so callers rarely wait. Must be shorter than the TTL."},
}

func biFields() []Field {
	return []Field{
		{Key: "base_url", Label: "Server URL", Kind: "text", Required: true, Help: "https://passwordsafe.example.com"},
		{Key: "auth", Label: "Authentication", Kind: "select", Options: []string{"apikey", "oauth"}, Default: "apikey",
			Help: "apikey: API Key Policy registration (key + RunAs user, + PAT if the registration requires it). oauth: API Access Policy registration (client credentials; PAT is not available)."},
		{Key: "api_key", Label: "API registration key", Kind: "secretref", When: "apikey", Required: true},
		{Key: "runas", Label: "RunAs user", Kind: "text", When: "apikey", Required: true},
		{Key: "pat", Label: "Personal Access Token", Kind: "secretref", When: "apikey",
			Help: "Only if 'Personal access token required' is ticked on the API Key Policy registration. Create the PAT for the RunAs user in the BeyondInsight console."},
		{Key: "client_id", Label: "OAuth client ID", Kind: "text", When: "oauth", Required: true},
		{Key: "client_secret", Label: "OAuth client secret", Kind: "secretref", When: "oauth", Required: true},
	}
}

var Schema = []TypeSchema{
	{
		Type: "workloadcreds", Title: "Workload Credentials",
		Blurb: "BeyondTrust Workload Credentials. Best fit for non-human credentials.",
		Fields: append([]Field{
			{Key: "site_id", Label: "Site ID", Kind: "text", Required: true, Help: "From your Pathfinder platform site."},
			{Key: "token", Label: "Workload identity token file (or PAT)", Kind: "secretref", Required: true,
				Help: "Recommended: path to the short-lived workload-identity token your platform writes (audience = site ID); re-read on every call, so no secret is provisioned. Fallback: a Personal Access Token."},
			{Key: "api_url", Label: "API URL", Kind: "text", Help: "Default https://api.beyondtrust.io/site"},
			{Key: "api_version", Label: "API version", Kind: "text", Default: "2026-04-28"},
		}, common...),
		Ref: []Field{
			{Key: "kind", Label: "Secret type", Kind: "select", Options: []string{"static", "dynamic"}, Default: "static",
				Help: "static: read a stored secret. dynamic: generate a short-lived credential (lease) on demand; the gateway reuses it until it expires and revokes it on shutdown."},
			{Key: "path", Label: "Secret path", Kind: "text", Help: "e.g. prod/db/password (folder prod/db, secret password). For dynamic: folder/name of the dynamic secret."},
		},
	},
	{
		Type: "passwordsafe", Title: "Password Safe",
		Blurb: "Managed accounts. Each read is a request, credential fetch and check-in.",
		Fields: append(append(biFields(), Field{Key: "duration_minutes", Label: "Request duration (min)", Kind: "int", Default: "5"}),
			common...),
		Ref: []Field{
			{Key: "system", Label: "System name", Kind: "text", Required: true},
			{Key: "account", Label: "Account name", Kind: "text", Required: true},
		},
	},
	{
		Type: "secretssafe", Title: "Secrets Safe",
		Blurb:  "Credential secrets stored in Secrets Safe folders.",
		Fields: append(biFields(), common...),
		Ref: []Field{
			{Key: "path", Label: "Folder path", Kind: "text", Help: "e.g. Apps/Billing"},
			{Key: "title", Label: "Secret title", Kind: "text", Required: true},
		},
	},
}

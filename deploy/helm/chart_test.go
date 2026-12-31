package helm_test

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/connector"
)

// These tests render the chart with the real `helm` binary and check the result, including that
// the config it generates is accepted by the gateway's own loader. They are skipped if helm is
// not installed (CI installs it).

const chart = "credential-gateway"

type obj = map[string]any

func helmBin(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("HELM_BIN"); p != "" {
		return p
	}
	p, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not installed")
	}
	return p
}

// render runs `helm template` with the given values files and --set overrides.
func render(t *testing.T, files []string, sets ...string) (map[string]obj, error) {
	t.Helper()
	args := []string{"template", "rel", chart, "--namespace", "gw"}
	for _, f := range files {
		args = append(args, "-f", f)
	}
	for _, s := range sets {
		args = append(args, "--set", s)
	}
	cmd := exec.Command(helmBin(t), args...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return nil, errors.New(strings.TrimSpace(errb.String()))
	}
	docs := map[string]obj{}
	dec := yaml.NewDecoder(&out)
	for {
		var d obj
		if err := dec.Decode(&d); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			t.Fatalf("rendered YAML is invalid: %v", err)
		}
		if d == nil {
			continue
		}
		meta := d["metadata"].(obj)
		docs[d["kind"].(string)+"/"+meta["name"].(string)] = d
	}
	return docs, nil
}

func mustRender(t *testing.T, files []string, sets ...string) map[string]obj {
	t.Helper()
	d, err := render(t, files, sets...)
	if err != nil {
		t.Fatalf("render failed: %v", err)
	}
	return d
}

func get(t *testing.T, v any, path ...string) any {
	t.Helper()
	cur := v
	for _, p := range path {
		m, ok := cur.(obj)
		if !ok {
			t.Fatalf("at %q: not a map (%T) on path %v", p, cur, path)
		}
		cur = m[p]
	}
	return cur
}

func minimal() []string { return []string{filepath.Join(chart, "ci", "minimal-values.yaml")} }
func full() []string    { return []string{filepath.Join(chart, "ci", "full-values.yaml")} }

func deployment(t *testing.T, docs map[string]obj) obj {
	t.Helper()
	d := docs["Deployment/rel-credential-gateway"]
	if d == nil {
		t.Fatalf("no Deployment among %v", keys(docs))
	}
	return d
}

func keys(m map[string]obj) []string {
	var k []string
	for n := range m {
		k = append(k, n)
	}
	return k
}

// writeRendered saves the rendered config.yaml and connector files like the pod sees them, then
// loads them with the gateway's own code.
func loadRendered(t *testing.T, docs map[string]obj) (*config.Config, map[string]any) {
	t.Helper()
	cm := docs["ConfigMap/rel-credential-gateway-config"]
	raw := get(t, cm, "data", "config.yaml").(string)
	var cfg config.Config
	dec := yaml.NewDecoder(strings.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		t.Fatalf("the rendered config.yaml is not valid for the gateway: %v\n%s", err, raw)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("the gateway rejects the rendered config: %v\n%s", err, raw)
	}
	// the connectors, as files in a directory
	dir := t.TempDir()
	if data, ok := get(t, docs["ConfigMap/rel-credential-gateway-connectors"], "data").(obj); ok {
		for name, content := range data {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content.(string)), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	set, err := connector.Load(dir)
	if err != nil {
		t.Fatalf("the gateway rejects a rendered connector: %v", err)
	}
	safes := map[string]bool{}
	for _, p := range cfg.Providers {
		safes[p.Name] = true
	}
	for _, c := range set.All() {
		if !safes[c.Provider] {
			t.Fatalf("connector %s uses undefined safe %q", c.Name, c.Provider)
		}
		for _, n := range c.Callers {
			if cfg.CallerByName(n) == nil {
				t.Fatalf("connector %s uses undefined caller %q", c.Name, n)
			}
		}
	}
	var top map[string]any
	_ = yaml.Unmarshal([]byte(raw), &top)
	return &cfg, top
}

func TestMinimalValuesRenderAConfigTheGatewayAccepts(t *testing.T) {
	docs := mustRender(t, minimal())
	cfg, top := loadRendered(t, docs)
	if cfg.AuditFile != "stdout" || cfg.LogFormat != "json" || cfg.Ops.Listen != ":8081" || cfg.WatchConfig != "10s" || cfg.ShutdownDelay != "5s" {
		t.Fatalf("operational defaults for a cluster are wrong: %+v", cfg)
	}
	if cfg.FleetSize != 2 {
		t.Fatalf("fleet_size should follow replicaCount (2), got %d", cfg.FleetSize)
	}
	if cfg.CCP.Listen != ":8443" || cfg.CCP.CertFile != "/etc/ccgateway-tls/tls.crt" || cfg.CCP.Insecure {
		t.Fatalf("CCP should be TLS from the mounted Secret: %+v", cfg.CCP)
	}
	if cfg.Proxy.Listen != ":3128" || cfg.Connectors != "/etc/ccgateway-connectors" {
		t.Fatalf("proxy / connectors dir: %+v %s", cfg.Proxy, cfg.Connectors)
	}
	if _, ok := top["admin"]; ok {
		t.Fatal("the console must be off unless enabled")
	}
	if len(cfg.Providers) != 1 || cfg.Providers[0].CacheTTL != "5m" {
		t.Fatalf("safes were not passed through: %+v", cfg.Providers)
	}
}

func TestFullValuesRenderAConfigTheGatewayAccepts(t *testing.T) {
	docs := mustRender(t, full())
	cfg, _ := loadRendered(t, docs)
	if cfg.FleetSize != 9 {
		t.Fatalf("with autoscaling, fleet_size must be the MAXIMUM replica count (9) so the budget holds at full scale, got %d", cfg.FleetSize)
	}
	if !cfg.Admin.ReadOnly || cfg.Admin.TokenFile != "/etc/ccgateway-admin/token" || cfg.Admin.Listen != ":9443" {
		t.Fatalf("the console must always be read-only in Kubernetes: %+v", cfg.Admin)
	}
	if cfg.CCP.ClientCA != "/etc/ccgateway-clientca/ca.crt" {
		t.Fatalf("client CA not wired: %+v", cfg.CCP)
	}
	if !cfg.Proxy.MITM.Enabled() || cfg.Proxy.MITM.CAKey != "/etc/ccgateway-mitm/ca.key" {
		t.Fatalf("mitm not wired: %+v", cfg.Proxy.MITM)
	}
	if len(cfg.AuditSinks) != 2 || cfg.AuditSinks[0].TokenFile != "/var/run/secrets/ps/siem-token" || cfg.AuditSinks[1].Address != "syslog.example.com:6514" {
		t.Fatalf("audit_sinks were not rendered: %+v", cfg.AuditSinks)
	}
	if cfg.Admin.API.Issuer != "https://login.example.com" || cfg.Admin.API.Audience != "ccgateway-api" {
		t.Fatalf("admin.api was not rendered: %+v", cfg.Admin.API)
	}
	if len(cfg.TrustedProxies) != 1 || !cfg.CCP.ProxyProtocol || cfg.Proxy.ProxyProtocol {
		t.Fatalf("trusted proxies / PROXY protocol not wired: %v %+v %+v", cfg.TrustedProxies, cfg.CCP, cfg.Proxy)
	}
	var jwtCaller, tokenCaller bool
	for _, c := range cfg.Callers {
		jwtCaller = jwtCaller || (c.JWT != nil && c.JWT.Audience == "ccgateway" && len(c.JWT.Claims["namespace"]) == 1 && c.JWT.Claims["namespace"][0] == "billing" && len(c.JWT.Claims["groups"]) == 2)
		tokenCaller = tokenCaller || c.TokenFile == "/var/run/secrets/ps/pipeline-token"
	}
	if !jwtCaller || !tokenCaller {
		t.Fatalf("caller identity settings were lost in rendering: %+v", cfg.Callers)
	}
	var spiffeCaller bool
	for _, c := range cfg.Callers {
		spiffeCaller = spiffeCaller || (c.Spiffe != nil && len(c.Spiffe.IDPrefix) == 1)
	}
	if cfg.Spiffe == nil || len(cfg.Spiffe.TrustDomains) != 2 || cfg.Spiffe.TrustDomains[0].StaleAfter() != 12*time.Hour || !spiffeCaller {
		t.Fatalf("the spiffe section or a spiffe caller was lost in rendering: %+v", cfg.Spiffe)
	}
	if cfg.Providers[0].RateLimitRPS != 20 || cfg.Providers[1].RateLimitBurst != 8 || len(cfg.Accounts) != 1 || cfg.Accounts[0].Cache.TTL != "1m" {
		t.Fatalf("rate limits / accounts / cache overrides were lost: %+v %+v", cfg.Providers, cfg.Accounts)
	}
}

func TestConnectorsBecomeOneFileEachWithTheirName(t *testing.T) {
	docs := mustRender(t, minimal(), "connectors.extra.match.host=extra.example.com", "connectors.extra.provider=wlc", "connectors.extra.inject.type=bearer", "connectors.extra.callers[0]=apps")
	data := get(t, docs["ConfigMap/rel-credential-gateway-connectors"], "data").(obj)
	if len(data) != 2 {
		t.Fatalf("expected a file per connector, got %v", data)
	}
	for _, name := range []string{"github", "extra"} {
		var c map[string]any
		if err := yaml.Unmarshal([]byte(data[name+".yaml"].(string)), &c); err != nil || c["name"] != name {
			t.Fatalf("%s.yaml should carry its own name: %v %v", name, err, c)
		}
	}
	loadRendered(t, docs)
}

func TestDeploymentIsHardenedAndResilient(t *testing.T) {
	d := deployment(t, mustRender(t, minimal()))
	spec := get(t, d, "spec").(obj)
	ro := get(t, spec, "strategy", "rollingUpdate").(obj)
	if ro["maxUnavailable"] != 0 {
		t.Fatalf("a rollout must never remove a ready pod before its replacement is ready: %v", ro)
	}
	if spec["replicas"] != 2 {
		t.Fatalf("replicas: %v", spec["replicas"])
	}
	pod := get(t, spec, "template", "spec").(obj)
	if pod["automountServiceAccountToken"] != false {
		t.Fatal("the gateway never talks to the Kubernetes API; do not mount a token")
	}
	psc := pod["securityContext"].(obj)
	if psc["runAsNonRoot"] != true || get(t, psc, "seccompProfile", "type") != "RuntimeDefault" {
		t.Fatalf("pod security context: %v", psc)
	}
	c := pod["containers"].([]any)[0].(obj)
	sc := c["securityContext"].(obj)
	if sc["readOnlyRootFilesystem"] != true || sc["allowPrivilegeEscalation"] != false || get(t, sc, "capabilities", "drop").([]any)[0] != "ALL" {
		t.Fatalf("container security context: %v", sc)
	}
	// probes use the ops listener and the right endpoints
	for probe, path := range map[string]string{"startupProbe": "/healthz", "livenessProbe": "/healthz", "readinessProbe": "/readyz"} {
		if get(t, c, probe, "httpGet", "path") != path || get(t, c, probe, "httpGet", "port") != "ops" {
			t.Fatalf("%s should hit %s on the ops port: %v", probe, path, c[probe])
		}
	}
	if pod["terminationGracePeriodSeconds"].(int) < 20 {
		t.Fatalf("the grace period must cover the shutdown delay plus the drain: %v", pod["terminationGracePeriodSeconds"])
	}
	if len(pod["topologySpreadConstraints"].([]any)) != 2 {
		t.Fatal("pods should be spread across nodes and zones")
	}
	// ConfigMap updates only reach the pod through directory mounts: a subPath mount never updates,
	// which would silently break automatic reload.
	for _, m := range c["volumeMounts"].([]any) {
		if _, has := m.(obj)["subPath"]; has {
			t.Fatalf("subPath mounts do not receive ConfigMap updates, so config could never reload: %v", m)
		}
	}
	for _, m := range c["volumeMounts"].([]any) {
		mm := m.(obj)
		if mm["name"] != "tmp" && mm["readOnly"] != true {
			t.Fatalf("everything except /tmp should be mounted read-only: %v", mm)
		}
	}
}

func TestAutoscalingOwnsTheReplicaCount(t *testing.T) {
	docs := mustRender(t, full())
	if _, has := get(t, deployment(t, docs), "spec").(obj)["replicas"]; has {
		t.Fatal("with an HPA the Deployment must not set replicas, or every upgrade would fight the autoscaler")
	}
	hpa := docs["HorizontalPodAutoscaler/rel-credential-gateway"]
	if hpa == nil {
		t.Fatal("no HPA rendered")
	}
	if get(t, hpa, "spec", "minReplicas") != 3 || get(t, hpa, "spec", "maxReplicas") != 9 {
		t.Fatalf("hpa bounds: %v", get(t, hpa, "spec"))
	}
	if get(t, hpa, "spec", "behavior", "scaleDown", "stabilizationWindowSeconds") != 300 {
		t.Fatal("scale down should be slow: each new pod starts with a cold cache")
	}
	if len(get(t, hpa, "spec", "metrics").([]any)) != 2 {
		t.Fatal("cpu and memory targets were both configured")
	}
}

func TestDisruptionBudgetOnlyWhereItMakesSense(t *testing.T) {
	if _, has := mustRender(t, minimal(), "replicaCount=1")["PodDisruptionBudget/rel-credential-gateway"]; has {
		t.Fatal("a PDB with one replica would block every node drain")
	}
	docs := mustRender(t, minimal(), "replicaCount=3")
	pdb := docs["PodDisruptionBudget/rel-credential-gateway"]
	if pdb == nil || get(t, pdb, "spec", "minAvailable") != 1 {
		t.Fatalf("with several replicas a PDB should keep one available: %v", pdb)
	}
	if _, has := mustRender(t, minimal(), "podDisruptionBudget.enabled=false")["PodDisruptionBudget/rel-credential-gateway"]; has {
		t.Fatal("the PDB must be switchable off")
	}
	if _, has := mustRender(t, minimal(), "replicaCount=1", "autoscaling.enabled=true")["PodDisruptionBudget/rel-credential-gateway"]; !has {
		t.Fatal("with autoscaling there can be several pods, so a PDB is needed")
	}
}

func TestFleetSizeDerivation(t *testing.T) {
	for name, tc := range map[string]struct {
		sets []string
		want int
	}{
		"replicaCount":       {[]string{"replicaCount=4"}, 4},
		"autoscaling max":    {[]string{"autoscaling.enabled=true", "autoscaling.maxReplicas=8"}, 8},
		"explicit wins":      {[]string{"replicaCount=4", "gateway.fleetSize=5"}, 5},
		"explicit beats hpa": {[]string{"autoscaling.enabled=true", "autoscaling.maxReplicas=8", "gateway.fleetSize=3"}, 3},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, _ := loadRendered(t, mustRender(t, minimal(), tc.sets...))
			if cfg.FleetSize != tc.want {
				t.Fatalf("fleet_size = %d, want %d", cfg.FleetSize, tc.want)
			}
		})
	}
}

func checksum(t *testing.T, sets ...string) string {
	t.Helper()
	d := deployment(t, mustRender(t, minimal(), sets...))
	return get(t, d, "spec", "template", "metadata", "annotations").(obj)["checksum/restart-only-settings"].(string)
}

func TestPodsRestartOnlyForSettingsThatCannotReload(t *testing.T) {
	base := checksum(t)
	// these reload from the ConfigMap on their own: pods must NOT restart
	for name, sets := range map[string][]string{
		"a new safe":         {"safes[1].name=more", "safes[1].type=workloadcreds", "safes[1].site_id=x", "safes[1].token_file=/t"},
		"a connector":        {"connectors.extra.match.host=e.example.com", "connectors.extra.provider=wlc", "connectors.extra.inject.type=bearer"},
		"a caller":           {"callers[1].name=more", "callers[1].cidrs[0]=10.9.0.0/16"},
		"the watch interval": {"gateway.watchConfig=30s"},
		"fleet size":         {"gateway.fleetSize=7"},
	} {
		if checksum(t, sets...) != base {
			t.Errorf("%s reloads live, so it must not restart the pods", name)
		}
	}
	// these cannot be reloaded: pods must restart
	for name, sets := range map[string][]string{
		"the proxy port":    {"gateway.listeners.proxy.port=3129"},
		"log format":        {"gateway.logFormat=text"},
		"the TLS secret":    {"gateway.tls.existingSecret=other-tls"},
		"shutdown delay":    {"gateway.shutdownDelay=8s"},
		"a secret mount":    {"secretMounts[0].name=x", "secretMounts[0].secretName=x", "secretMounts[0].mountPath=/x"},
		"the image tag":     {"image.tag=9.9.9"},
		"turning on spiffe": {"spiffe.trust_domains[0].name=example.org", "spiffe.trust_domains[0].bundle_file=/b.json"},
	} {
		if checksum(t, sets...) == base {
			t.Errorf("%s cannot be reloaded, so it must restart the pods", name)
		}
	}
}

func TestNetworkPolicyDefaultsToDenyAndOpensOnlyWhatIsAsked(t *testing.T) {
	// enabled with nobody allowed: the proxy and CCP ports must not be reachable
	np := mustRender(t, minimal(), "networkPolicy.enabled=true")["NetworkPolicy/rel-credential-gateway"]
	if np == nil {
		t.Fatal("no NetworkPolicy")
	}
	if ing := get(t, np, "spec", "ingress"); ing != nil && len(ing.([]any)) != 0 {
		t.Fatalf("with no allowFrom there must be no ingress rule at all: %v", ing)
	}
	// with allowFrom: the caller ports; with allowMetricsFrom: only the ops port
	docs := mustRender(t, full())
	ing := get(t, docs["NetworkPolicy/rel-credential-gateway"], "spec", "ingress").([]any)
	if len(ing) != 2 {
		t.Fatalf("expected a callers rule and a metrics rule: %v", ing)
	}
	callerPorts := ing[0].(obj)["ports"].([]any)
	if len(callerPorts) != 3 {
		t.Fatalf("callers get the proxy, CCP and reverse ports only: %v", callerPorts)
	}
	opsPorts := ing[1].(obj)["ports"].([]any)
	if len(opsPorts) != 1 || opsPorts[0].(obj)["port"] != 8081 {
		t.Fatalf("metrics scrapers get the ops port only: %v", opsPorts)
	}
	eg := get(t, docs["NetworkPolicy/rel-credential-gateway"], "spec", "egress").([]any)
	if len(eg) != 2 {
		t.Fatalf("egress should be DNS plus the configured ports: %v", eg)
	}
}

func TestOpsPortIsNeverOnTheCallerFacingService(t *testing.T) {
	docs := mustRender(t, minimal())
	for _, p := range get(t, docs["Service/rel-credential-gateway"], "spec", "ports").([]any) {
		if p.(obj)["targetPort"] == "ops" || p.(obj)["port"] == 8081 {
			t.Fatalf("the ops port (probes, metrics) must not be exposed to callers: %v", p)
		}
	}
	ops := get(t, docs["Service/rel-credential-gateway-ops"], "spec", "ports").([]any)
	if len(ops) != 1 || ops[0].(obj)["port"] != 8081 {
		t.Fatalf("a separate service should carry the ops port: %v", ops)
	}
}

func TestWorkloadIdentityIsAProjectedTokenWithTheRightAudience(t *testing.T) {
	d := deployment(t, mustRender(t, minimal()))
	var proj obj
	for _, v := range get(t, d, "spec", "template", "spec", "volumes").([]any) {
		if v.(obj)["name"] == "workload-identity" {
			proj = v.(obj)
		}
	}
	if proj == nil {
		t.Fatal("no workload-identity volume")
	}
	src := get(t, proj, "projected", "sources").([]any)[0].(obj)["serviceAccountToken"].(obj)
	if src["audience"] != "00000000-0000-0000-0000-000000000000" || src["path"] != "token" || src["expirationSeconds"] != 3600 {
		t.Fatalf("projected token: %v", src)
	}
}

func TestGuardrailsFailFastWithAClearMessage(t *testing.T) {
	for name, tc := range map[string]struct {
		files []string
		sets  []string
		want  string
	}{
		"CCP without TLS":                {nil, nil, "gateway.tls.existingSecret is required"},
		"console without a token":        {minimal(), []string{"gateway.admin.enabled=true"}, "tokenSecret.name is required"},
		"workload identity w/o aud":      {minimal(), []string{"workloadIdentity.audience="}, "audience is required"},
		"no listener at all":             {minimal(), []string{"gateway.listeners.proxy.enabled=false", "gateway.listeners.ccp.enabled=false"}, "enable at least one"},
		"grace shorter than the drain":   {minimal(), []string{"gateway.shutdownDelay=40s"}, "terminationGracePeriodSeconds"},
		"minutes are understood":         {minimal(), []string{"gateway.shutdownDelay=1m"}, "terminationGracePeriodSeconds"},
		"literal secret in a safe":       {minimal(), []string{"safes[0].token=literal"}, "token"},
		"literal api key in a safe":      {minimal(), []string{"safes[0].api_key=literal"}, "api_key"},
		"bad safe type":                  {minimal(), []string{"safes[0].type=vault"}, "type"},
		"zero replicas":                  {minimal(), []string{"replicaCount=0"}, "replicaCount"},
		"unknown log format":             {minimal(), []string{"gateway.logFormat=xml"}, "logFormat"},
		"PROXY protocol, nobody trusted": {minimal(), []string{"gateway.listeners.ccp.proxyProtocol=true"}, "trustedProxies is required"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := render(t, tc.files, tc.sets...)
			if err == nil {
				t.Fatal("expected the install to be refused")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("the error should mention %q:\n%v", tc.want, err)
			}
		})
	}
	// and the longer grace period makes the same delay acceptable
	if _, err := render(t, minimal(), "gateway.shutdownDelay=1m", "terminationGracePeriodSeconds=90"); err != nil {
		t.Fatalf("a delay that fits the grace period must be accepted: %v", err)
	}
}

func spiffeValues() []string {
	return []string{filepath.Join(chart, "ci", "minimal-values.yaml"), filepath.Join(chart, "ci", "spiffe-values.yaml")}
}

func volumeNamed(t *testing.T, d obj, name string) obj {
	t.Helper()
	for _, v := range get(t, d, "spec", "template", "spec", "volumes").([]any) {
		if v.(obj)["name"] == name {
			return v.(obj)
		}
	}
	return nil
}

func TestSpiffeWorkloadAPIGivesTheListenersTheGatewaysOwnSVID(t *testing.T) {
	docs := mustRender(t, spiffeValues())
	d := deployment(t, docs)
	if v := volumeNamed(t, d, "spiffe-workload-api"); v == nil || get(t, v, "csi", "driver") != "csi.spiffe.io" || get(t, v, "csi", "readOnly") != true {
		t.Fatalf("the agent socket must be mounted read-only through the SPIFFE CSI driver: %v", v)
	}
	if volumeNamed(t, d, "tls") != nil {
		t.Fatal("with tlsSpiffe on every listener there is no TLS Secret to mount")
	}
	if runtime.GOOS != "windows" { // the gateway accepts a unix socket address on Linux and macOS only
		cfg, _ := loadRendered(t, docs)
		if !cfg.CCP.TLSSpiffe || !cfg.Reverse.TLSSpiffe || cfg.CCP.CertFile != "" || cfg.Spiffe.WorkloadAPI != "unix:///spiffe-workload-api/spire-agent.sock" {
			t.Fatalf("tls_spiffe / workload_api were not rendered: %+v %+v %+v", cfg.CCP, cfg.Reverse, cfg.Spiffe)
		}
	}
	// a hostPath mount, and no mount at all (the operator brings their own volume)
	hp := mustRender(t, spiffeValues(), "spiffe.workloadApi.mount.type=hostPath", "spiffe.workloadApi.mount.hostPath=/run/spire/sockets")
	if v := volumeNamed(t, deployment(t, hp), "spiffe-workload-api"); v == nil || get(t, v, "hostPath", "path") != "/run/spire/sockets" {
		t.Fatalf("hostPath mount: %v", v)
	}
	none := mustRender(t, spiffeValues(), "spiffe.workloadApi.mount.type=none")
	if volumeNamed(t, deployment(t, none), "spiffe-workload-api") != nil {
		t.Fatal("mount.type none must not add a volume")
	}
	// a tcp address needs no volume either
	tcp := mustRender(t, spiffeValues(), "spiffe.workloadApi.socket=tcp://127.0.0.1:8081")
	if volumeNamed(t, deployment(t, tcp), "spiffe-workload-api") != nil {
		t.Fatal("a tcp Workload API address needs no volume")
	}
}

func TestSpiffeGuardrails(t *testing.T) {
	for name, tc := range map[string]struct {
		sets []string
		want string
	}{
		"tlsSpiffe without a socket":      {[]string{"gateway.listeners.ccp.tlsSpiffe=true", "spiffe.workloadApi.socket="}, "tlsSpiffe needs spiffe.workloadApi.socket"},
		"tlsSpiffe on a lab HTTP gateway": {[]string{"gateway.insecureHTTP=true"}, "cannot both be set"},
		"socket outside the mount":        {[]string{"spiffe.workloadApi.socket=unix:///run/spire/agent.sock"}, "under spiffe.workloadApi.mount.path"},
		"unknown mount type":              {[]string{"spiffe.workloadApi.mount.type=nfs"}, "must be one of"},
	} {
		t.Run(name, func(t *testing.T) {
			files := spiffeValues()
			if strings.HasPrefix(name, "tlsSpiffe without") {
				files = minimal()
			}
			if _, err := render(t, files, tc.sets...); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want an error mentioning %q, got %v", tc.want, err)
			}
		})
	}
	// the TLS Secret is still required for a listener that does not use tlsSpiffe
	if _, err := render(t, spiffeValues(), "gateway.listeners.ccp.tlsSpiffe=false"); err == nil || !strings.Contains(err.Error(), "gateway.tls.existingSecret is required") {
		t.Fatalf("a listener without tlsSpiffe still needs a certificate: %v", err)
	}
}

func TestChartLintsCleanly(t *testing.T) {
	for _, f := range [][]string{minimal(), full()} {
		cmd := exec.Command(helmBin(t), "lint", chart, "-f", f[0])
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("helm lint %v: %v\n%s", f, err, out)
		}
	}
}

// The kind end-to-end fixture must stay valid for the gateway, or the cluster test fails for a
// reason that has nothing to do with the cluster.
func TestE2EFixtureRendersAConfigTheGatewayAccepts(t *testing.T) {
	docs := mustRender(t, []string{filepath.Join("e2e", "values.yaml")})
	cfg, _ := loadRendered(t, docs)
	if len(cfg.Providers) != 1 || cfg.Providers[0].Name != "mock" {
		t.Fatalf("providers: %+v", cfg.Providers)
	}
}

func helperValues() []string {
	return []string{filepath.Join(chart, "ci", "spiffe-helper-values.yaml")}
}

func containerNamed(t *testing.T, d obj, name string) obj {
	t.Helper()
	for _, c := range get(t, d, "spec", "template", "spec", "containers").([]any) {
		if c.(obj)["name"] == name {
			return c.(obj)
		}
	}
	return nil
}

func mountNamed(c obj, name string) obj {
	for _, m := range c["volumeMounts"].([]any) {
		if m.(obj)["name"] == name {
			return m.(obj)
		}
	}
	return nil
}

func TestSpiffeHelperSidecarSharesAMemoryBackedJWTWithTheGateway(t *testing.T) {
	docs := mustRender(t, helperValues())
	d := deployment(t, docs)
	sc, gw := containerNamed(t, d, "spiffe-helper"), containerNamed(t, d, "gateway")
	if sc == nil || gw == nil {
		t.Fatal("both the gateway and the spiffe-helper container are expected")
	}
	if sc["image"] != "registry.example.com/spiffe/spiffe-helper:0.0.0-example" {
		t.Fatalf("the image is exactly what the values say: %v", sc["image"])
	}
	v := volumeNamed(t, d, "spiffe-jwt")
	if v == nil || get(t, v, "emptyDir", "medium") != "Memory" {
		t.Fatalf("the token must live in a memory-backed emptyDir: %v", v)
	}
	if m := mountNamed(gw, "spiffe-jwt"); m == nil || m["readOnly"] != true || m["mountPath"] != "/var/run/secrets/spiffe-jwt" {
		t.Fatalf("the gateway reads the token, read-only: %v", m)
	}
	if m := mountNamed(sc, "spiffe-jwt"); m == nil || m["readOnly"] == true {
		t.Fatalf("the sidecar writes the token: %v", m)
	}
	if m := mountNamed(sc, "spiffe-workload-api"); m == nil || m["readOnly"] != true || m["mountPath"] != "/spiffe-workload-api" {
		t.Fatalf("the sidecar needs the agent socket, read-only: %v", m)
	}
	if get(t, sc, "securityContext", "readOnlyRootFilesystem") != true || get(t, sc, "securityContext", "allowPrivilegeEscalation") != false {
		t.Fatalf("the sidecar must be hardened: %v", sc["securityContext"])
	}
	cm := docs["ConfigMap/rel-credential-gateway-spiffe-helper"]
	if cm == nil {
		t.Fatalf("no spiffe-helper ConfigMap among %v", keys(docs))
	}
	conf, _ := get(t, cm, "data", "helper.conf").(string)
	for _, want := range []string{
		`agent_address = "/spiffe-workload-api/spire-agent.sock"`,
		`jwt_audience = "00000000-0000-0000-0000-000000000000"`,
		`jwt_svid_file_name = "token"`,
	} {
		if !strings.Contains(conf, want) {
			t.Fatalf("helper.conf lacks %q:\n%s", want, conf)
		}
	}
	// the Safe's token_file must match where the sidecar's file appears
	if runtime.GOOS != "windows" {
		cfg, _ := loadRendered(t, docs)
		if len(cfg.Providers) != 1 || cfg.Providers[0].Options["token_file"] != "/var/run/secrets/spiffe-jwt/token" {
			t.Fatalf("the Safe's token_file was lost in rendering: %+v", cfg.Providers)
		}
	}
	// off by default: no sidecar, no volume, no ConfigMap
	off := mustRender(t, helperValues(), "spiffeHelper.enabled=false")
	if containerNamed(t, deployment(t, off), "spiffe-helper") != nil || volumeNamed(t, deployment(t, off), "spiffe-jwt") != nil || off["ConfigMap/rel-credential-gateway-spiffe-helper"] != nil {
		t.Fatal("spiffeHelper.enabled=false must add nothing")
	}
	// a changed helper config rolls the pods
	a := mustRender(t, helperValues(), "spiffeHelper.audience=aaa")
	b := mustRender(t, helperValues(), "spiffeHelper.audience=bbb")
	if get(t, deployment(t, a), "spec", "template", "metadata", "annotations", "checksum/spiffe-helper") == get(t, deployment(t, b), "spec", "template", "metadata", "annotations", "checksum/spiffe-helper") {
		t.Fatal("changing the helper config must change the pod template")
	}
}

func TestSpiffeHelperGuardrails(t *testing.T) {
	for name, tc := range map[string]struct {
		sets []string
		want string
	}{
		"no image":                {[]string{"spiffeHelper.image.repository="}, "no default image"},
		"no tag":                  {[]string{"spiffeHelper.image.tag="}, "no default image"},
		"no audience":             {[]string{"spiffeHelper.audience="}, "audience is required"},
		"no socket":               {[]string{"spiffe.workloadApi.socket="}, "needs a unix spiffe.workloadApi.socket"},
		"tcp socket":              {[]string{"spiffe.workloadApi.socket=tcp://127.0.0.1:8081"}, "needs a unix spiffe.workloadApi.socket"},
		"socket not mounted":      {[]string{"spiffe.workloadApi.mount.type=none"}, "socket mounted"},
		"clashing mount path":     {[]string{"workloadIdentity.enabled=true", "workloadIdentity.audience=x", "workloadIdentity.mountPath=/var/run/secrets/spiffe-jwt"}, "must differ"},
		"a path in the file name": {[]string{"spiffeHelper.fileName=../x"}, "fileName"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := render(t, helperValues(), tc.sets...); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want an error mentioning %q, got %v", tc.want, err)
			}
		})
	}
	// both sign-in methods can coexist on different paths
	if _, err := render(t, helperValues(), "workloadIdentity.enabled=true", "workloadIdentity.audience=x"); err != nil {
		t.Fatalf("workloadIdentity and spiffeHelper on different paths must be accepted: %v", err)
	}
}

{{/* Names and labels */}}
{{- define "cg.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "cg.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "cg.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "cg.selectorLabels" -}}
app.kubernetes.io/name: {{ include "cg.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "cg.labels" -}}
helm.sh/chart: {{ include "cg.chart" . }}
{{ include "cg.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "cg.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "cg.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "cg.image" -}}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) -}}
{{- end -}}

{{/*
How many instances share each Safe's rate budget. An explicit value wins; with autoscaling it is
the maximum replica count (so the fleet can never exceed the budget at full scale); otherwise replicaCount.
*/}}
{{- define "cg.fleetSize" -}}
{{- if gt (int .Values.gateway.fleetSize) 0 -}}
{{- int .Values.gateway.fleetSize -}}
{{- else if .Values.autoscaling.enabled -}}
{{- int .Values.autoscaling.maxReplicas -}}
{{- else -}}
{{- int .Values.replicaCount -}}
{{- end -}}
{{- end -}}

{{/* Fail early, with a clear message, on settings that cannot work. */}}
{{- define "cg.validate" -}}
{{- range $i, $s := .Values.safes -}}
{{- range $k := list "api_key" "client_secret" "token" "runas_password" "pat" -}}
{{- if hasKey $s $k -}}
{{- fail (printf "safes[%d] (%s): %q must not be a value in the chart. Credentials are never put in values: use %s_file (a path from secretMounts or workloadIdentity) or %s_env instead." $i (default "unnamed" $s.name) $k $k $k) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- $socket := include "cg.spiffeSocket" . -}}
{{- if and .Values.gateway.listeners.ccp.enabled (not .Values.gateway.insecureHTTP) (not .Values.gateway.listeners.ccp.tlsSpiffe) (not .Values.gateway.tls.existingSecret) -}}
{{- fail "gateway.tls.existingSecret is required while the CCP endpoint is enabled (a Secret with tls.crt and tls.key), or set gateway.listeners.ccp.tlsSpiffe=true to present the gateway's SPIFFE SVID. Disable gateway.listeners.ccp, or set gateway.insecureHTTP=true for a lab." -}}
{{- end -}}
{{- if and .Values.gateway.listeners.reverse.enabled (not .Values.gateway.insecureHTTP) (not .Values.gateway.listeners.reverse.tlsSpiffe) (not .Values.gateway.tls.existingSecret) -}}
{{- fail "gateway.tls.existingSecret is required while the reverse proxy is enabled (a Secret with tls.crt and tls.key), or set gateway.listeners.reverse.tlsSpiffe=true to present the gateway's SPIFFE SVID. Disable gateway.listeners.reverse, or set gateway.insecureHTTP=true for a lab." -}}
{{- end -}}
{{- if and (or .Values.gateway.listeners.ccp.tlsSpiffe .Values.gateway.listeners.reverse.tlsSpiffe) (not $socket) -}}
{{- fail "tlsSpiffe needs spiffe.workloadApi.socket: the gateway's SVID comes from the SPIFFE Workload API" -}}
{{- end -}}
{{- if and (or .Values.gateway.listeners.ccp.tlsSpiffe .Values.gateway.listeners.reverse.tlsSpiffe) .Values.gateway.insecureHTTP -}}
{{- fail "tlsSpiffe and gateway.insecureHTTP cannot both be set" -}}
{{- end -}}
{{- if $socket -}}
{{- $m := dig "workloadApi" "mount" dict .Values.spiffe -}}
{{- if not (has (default "csi" $m.type) (list "csi" "hostPath" "none")) -}}
{{- fail "spiffe.workloadApi.mount.type must be csi, hostPath or none" -}}
{{- end -}}
{{- if and (hasPrefix "unix://" $socket) (ne (default "csi" $m.type) "none") (not (hasPrefix (printf "unix://%s/" (default "/spiffe-workload-api" $m.path | trimSuffix "/")) $socket)) -}}
{{- fail (printf "spiffe.workloadApi.socket must be a file under spiffe.workloadApi.mount.path (%s), where the agent's socket directory is mounted" (default "/spiffe-workload-api" $m.path)) -}}
{{- end -}}
{{- end -}}
{{- if .Values.spiffeHelper.enabled -}}
{{- $h := .Values.spiffeHelper -}}
{{- if not (hasPrefix "unix://" $socket) -}}
{{- fail "spiffeHelper needs a unix spiffe.workloadApi.socket (for example unix:///spiffe-workload-api/spire-agent.sock): the sidecar reads the agent's socket" -}}
{{- end -}}
{{- if not (include "cg.spiffeMount" .) -}}
{{- fail "spiffeHelper needs the agent's socket mounted: set spiffe.workloadApi.mount.type to csi or hostPath" -}}
{{- end -}}
{{- if not $h.audience -}}
{{- fail "spiffeHelper.audience is required (your Workload Credentials site ID)" -}}
{{- end -}}
{{- if or (not $h.image.repository) (not $h.image.tag) -}}
{{- fail "spiffeHelper.image.repository and spiffeHelper.image.tag are required: the chart has no default image, so choose and verify one" -}}
{{- end -}}
{{- if and .Values.workloadIdentity.enabled (eq (trimSuffix "/" $h.mountPath) (trimSuffix "/" .Values.workloadIdentity.mountPath)) -}}
{{- fail "spiffeHelper.mountPath and workloadIdentity.mountPath must differ" -}}
{{- end -}}
{{- end -}}
{{- $o := .Values.gateway.listeners.reverse.oauth -}}
{{- if and .Values.gateway.listeners.reverse.enabled $o.authorizationServers (ne (len (compact (list $o.publicURL $o.publicURLEnv (join "" $o.publicHosts)))) 1) -}}
{{- fail "gateway.listeners.reverse.oauth needs exactly one of publicURL, publicURLEnv or publicHosts when authorizationServers is set" -}}
{{- end -}}
{{- if and .Values.gateway.admin.enabled (not .Values.gateway.admin.tokenSecret.name) -}}
{{- fail "gateway.admin.tokenSecret.name is required when the console is enabled" -}}
{{- end -}}
{{- if and .Values.gateway.admin.enabled (not .Values.gateway.insecureHTTP) (not .Values.gateway.tls.existingSecret) -}}
{{- fail "gateway.tls.existingSecret is required when the console is enabled (or set gateway.insecureHTTP=true for a lab)" -}}
{{- end -}}
{{- if and .Values.workloadIdentity.enabled (not .Values.workloadIdentity.audience) -}}
{{- fail "workloadIdentity.audience is required (your Workload Credentials site ID)" -}}
{{- end -}}
{{- if and (or .Values.gateway.listeners.proxy.proxyProtocol .Values.gateway.listeners.ccp.proxyProtocol .Values.gateway.listeners.reverse.proxyProtocol) (not .Values.gateway.trustedProxies) -}}
{{- fail "gateway.trustedProxies is required when proxyProtocol is on: only your load balancer may supply the client address" -}}
{{- end -}}
{{- if and (not .Values.gateway.listeners.proxy.enabled) (not .Values.gateway.listeners.ccp.enabled) -}}
{{- fail "enable at least one of gateway.listeners.proxy and gateway.listeners.ccp" -}}
{{- end -}}
{{- $grace := int .Values.terminationGracePeriodSeconds -}}
{{- $delay := (include "cg.delaySeconds" .) | int -}}
{{- if lt $grace (add $delay 15) -}}
{{- fail (printf "terminationGracePeriodSeconds (%d) must be at least gateway.shutdownDelay (%ds) + 15s, or a stop is cut short" $grace $delay) -}}
{{- end -}}
{{- end -}}

{{/* The SPIFFE Workload API address, or empty. */}}
{{- define "cg.spiffeSocket" -}}
{{- dig "workloadApi" "socket" "" .Values.spiffe -}}
{{- end -}}

{{/* "yes" when the Workload API socket is a file that needs a volume (not tcp, not mounted by the user). */}}
{{- define "cg.spiffeMount" -}}
{{- $s := include "cg.spiffeSocket" . -}}
{{- if and (hasPrefix "unix://" $s) (ne (default "csi" (dig "workloadApi" "mount" "type" "" .Values.spiffe)) "none") -}}yes{{- end -}}
{{- end -}}

{{/* gateway.shutdownDelay ("5s", "1m") in whole seconds. */}}
{{- define "cg.delaySeconds" -}}
{{- $d := .Values.gateway.shutdownDelay | default "0s" | toString -}}
{{- if hasSuffix "ms" $d -}}0
{{- else if hasSuffix "m" $d -}}{{ mul 60 (trimSuffix "m" $d | int) }}
{{- else if hasSuffix "s" $d -}}{{ trimSuffix "s" $d | int }}
{{- else -}}{{ $d | int }}
{{- end -}}
{{- end -}}

{{/* config.yaml, built from structured values so it is always valid and consistent. */}}
{{- define "cg.config" -}}
{{- $v := .Values -}}
{{- $c := dict -}}
{{- $_ := set $c "log_format" $v.gateway.logFormat -}}
{{- $_ := set $c "audit_file" "stdout" -}}
{{- $_ := set $c "shutdown_delay" $v.gateway.shutdownDelay -}}
{{- if $v.gateway.watchConfig -}}{{- $_ := set $c "watch_config" $v.gateway.watchConfig -}}{{- end -}}
{{- $_ := set $c "fleet_size" (include "cg.fleetSize" . | int) -}}
{{- $_ := set $c "connectors_dir" "/etc/ccgateway-connectors" -}}
{{- with $v.gateway.trustedProxies -}}{{- $_ := set $c "trusted_proxies" . -}}{{- end -}}
{{- with $v.gateway.auditHeaders -}}{{- $_ := set $c "audit_headers" . -}}{{- end -}}
{{- with $v.gateway.auditSinks -}}{{- $_ := set $c "audit_sinks" . -}}{{- end -}}
{{- $_ := set $c "ops" (dict "listen" (printf ":%d" (int $v.gateway.listeners.ops.port))) -}}
{{- if $v.gateway.listeners.proxy.enabled -}}
{{- $proxy := dict "listen" (printf ":%d" (int $v.gateway.listeners.proxy.port)) -}}
{{- if $v.gateway.listeners.proxy.proxyProtocol -}}{{- $_ := set $proxy "proxy_protocol" true -}}{{- end -}}
{{- if $v.gateway.mitm.existingSecret -}}
{{- $_ := set $proxy "mitm" (dict "ca_cert" "/etc/ccgateway-mitm/ca.crt" "ca_key" "/etc/ccgateway-mitm/ca.key") -}}
{{- end -}}
{{- $_ := set $c "proxy" $proxy -}}
{{- end -}}
{{- if $v.gateway.listeners.ccp.enabled -}}
{{- $ccp := dict "listen" (printf ":%d" (int $v.gateway.listeners.ccp.port)) -}}
{{- if $v.gateway.listeners.ccp.proxyProtocol -}}{{- $_ := set $ccp "proxy_protocol" true -}}{{- end -}}
{{- if $v.gateway.insecureHTTP -}}
{{- $_ := set $ccp "insecure_http" true -}}
{{- else -}}
{{- if $v.gateway.listeners.ccp.tlsSpiffe -}}
{{- $_ := set $ccp "tls_spiffe" true -}}
{{- else -}}
{{- $_ := set $ccp "tls_cert" "/etc/ccgateway-tls/tls.crt" -}}
{{- $_ := set $ccp "tls_key" "/etc/ccgateway-tls/tls.key" -}}
{{- end -}}
{{- if $v.gateway.tls.clientCA.existingSecret -}}
{{- $_ := set $ccp "client_ca" (printf "/etc/ccgateway-clientca/%s" $v.gateway.tls.clientCA.key) -}}
{{- end -}}
{{- end -}}
{{- $_ := set $c "ccp" $ccp -}}
{{- end -}}
{{- if $v.gateway.listeners.reverse.enabled -}}
{{- $rev := dict "listen" (printf ":%d" (int $v.gateway.listeners.reverse.port)) -}}
{{- if $v.gateway.listeners.reverse.proxyProtocol -}}{{- $_ := set $rev "proxy_protocol" true -}}{{- end -}}
{{- with $v.gateway.listeners.reverse.allowedOrigins -}}{{- $_ := set $rev "allowed_origins" . -}}{{- end -}}
{{- with $v.gateway.listeners.reverse.maxStreamLife -}}{{- $_ := set $rev "max_stream_life" . -}}{{- end -}}
{{- with $v.gateway.listeners.reverse.streamIdleTimeout -}}{{- $_ := set $rev "stream_idle_timeout" . -}}{{- end -}}
{{- with $v.gateway.listeners.reverse.oauth -}}
{{- if .authorizationServers -}}
{{- $oauth := dict "authorization_servers" .authorizationServers -}}
{{- with .publicURL -}}{{- $_ := set $oauth "public_url" . -}}{{- end -}}
{{- with .publicURLEnv -}}{{- $_ := set $oauth "public_url_env" . -}}{{- end -}}
{{- with .publicHosts -}}{{- $_ := set $oauth "public_hosts" . -}}{{- end -}}
{{- with .scopes -}}{{- $_ := set $oauth "scopes" . -}}{{- end -}}
{{- $_ := set $rev "oauth" $oauth -}}
{{- end -}}
{{- end -}}
{{- if $v.gateway.insecureHTTP -}}
{{- $_ := set $rev "insecure_http" true -}}
{{- else -}}
{{- if $v.gateway.listeners.reverse.tlsSpiffe -}}
{{- $_ := set $rev "tls_spiffe" true -}}
{{- else -}}
{{- $_ := set $rev "tls_cert" "/etc/ccgateway-tls/tls.crt" -}}
{{- $_ := set $rev "tls_key" "/etc/ccgateway-tls/tls.key" -}}
{{- end -}}
{{- if $v.gateway.tls.clientCA.existingSecret -}}
{{- $_ := set $rev "client_ca" (printf "/etc/ccgateway-clientca/%s" $v.gateway.tls.clientCA.key) -}}
{{- end -}}
{{- end -}}
{{- $_ := set $c "reverse" $rev -}}
{{- end -}}
{{- if $v.gateway.admin.enabled -}}
{{- $admin := dict "listen" (printf ":%d" (int $v.gateway.admin.port)) "read_only" true "token_file" (printf "/etc/ccgateway-admin/%s" $v.gateway.admin.tokenSecret.key) -}}
{{- if $v.gateway.insecureHTTP -}}
{{- $_ := set $admin "insecure_http" true -}}
{{- else -}}
{{- $_ := set $admin "tls_cert" "/etc/ccgateway-tls/tls.crt" -}}
{{- $_ := set $admin "tls_key" "/etc/ccgateway-tls/tls.key" -}}
{{- end -}}
{{- with $v.gateway.admin.api -}}{{- $_ := set $admin "api" . -}}{{- end -}}
{{- $_ := set $c "admin" $admin -}}
{{- end -}}
{{- with $v.safes -}}{{- $_ := set $c "providers" . -}}{{- end -}}
{{- $sp := omit $v.spiffe "workloadApi" -}}
{{- with include "cg.spiffeSocket" . -}}{{- $_ := set $sp "workload_api" . -}}{{- end -}}
{{- if $sp -}}{{- $_ := set $c "spiffe" $sp -}}{{- end -}}
{{- with $v.callers -}}{{- $_ := set $c "callers" . -}}{{- end -}}
{{- with $v.ccpAccounts -}}{{- $_ := set $c "ccp_accounts" . -}}{{- end -}}
{{- toYaml $c -}}
{{- end -}}

{{/*
Changes that cannot be reloaded live (listeners, TLS, logging, mounts) must restart the pods; the
rest (Safes, connectors, callers, accounts, fleet size, watch interval) reload from the ConfigMap.
*/}}
{{- define "cg.restartChecksum" -}}
{{- toYaml (dict "gateway" (omit .Values.gateway "watchConfig" "fleetSize") "wi" .Values.workloadIdentity "sh" (omit .Values.spiffeHelper "resources") "sp" (not (empty (omit .Values.spiffe "workloadApi"))) "sm" .Values.secretMounts "env" .Values.extraEnv "ev" .Values.extraVolumes "evm" .Values.extraVolumeMounts "image" (include "cg.image" .)) | sha256sum -}}
{{- end -}}

{{/* spiffe-helper's configuration: one JWT-SVID, written to the shared volume. */}}
{{- define "cg.spiffeHelperConfig" -}}
agent_address = {{ trimPrefix "unix://" (include "cg.spiffeSocket" .) | quote }}
cert_dir = "/spiffe-jwt"
daemon_mode = true
jwt_svids = [
  {
    jwt_audience = {{ .Values.spiffeHelper.audience | quote }}
    jwt_svid_file_name = {{ .Values.spiffeHelper.fileName | quote }}
  }
]
{{- end -}}

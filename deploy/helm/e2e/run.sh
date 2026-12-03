#!/usr/bin/env bash
# Kubernetes end-to-end test. Needs a cluster with images "ccgw:e2e" and "ccgw-mocksafe:e2e"
# loaded (kind load docker-image ...), helm and kubectl. Run from the repository root.
set -euo pipefail
NS=ccgw-e2e
REL=gw
CHART=deploy/helm/credential-gateway
VALS=deploy/helm/e2e/values.yaml
SEL="app.kubernetes.io/instance=$REL,app.kubernetes.io/name=credential-gateway"

fail() {
  echo "FAIL: $*" >&2
  kubectl -n $NS get pods -o wide || true
  kubectl -n $NS logs -l "$SEL" --tail=50 || true
  exit 1
}
pass() { echo "ok: $*"; }
c() { kubectl -n $NS exec curl -- "$@"; }

kubectl create ns $NS --dry-run=client -o yaml | kubectl apply -f -
kubectl -n $NS create secret generic mock-token --from-literal=token=e2e-token --dry-run=client -o yaml | kubectl apply -f -

# mock Safe + upstream, and a long-lived curl client
kubectl -n $NS apply -f - <<'YAML'
apiVersion: apps/v1
kind: Deployment
metadata: {name: mocksafe}
spec:
  replicas: 1
  selector: {matchLabels: {app: mocksafe}}
  template:
    metadata: {labels: {app: mocksafe}}
    spec:
      containers:
        - name: mocksafe
          image: ccgw-mocksafe:e2e
          imagePullPolicy: Never
          env: [{name: EXPECT_TOKEN, value: e2e-token}]
          ports: [{containerPort: 8080}]
---
apiVersion: v1
kind: Service
metadata: {name: mocksafe}
spec:
  selector: {app: mocksafe}
  ports: [{port: 8080}]
---
apiVersion: v1
kind: Pod
metadata: {name: curl}
spec:
  containers:
    - name: curl
      image: curlimages/curl:8.11.1
      imagePullPolicy: IfNotPresent
      command: [sleep, "3600"]
YAML
kubectl -n $NS rollout status deploy/mocksafe --timeout=120s
kubectl -n $NS wait --for=condition=Ready pod/curl --timeout=120s

helm upgrade --install $REL $CHART -n $NS -f $VALS --wait --timeout 180s
GW=$(kubectl -n $NS get svc -l "$SEL" -o name | grep -v -- '-ops' | head -1 | cut -d/ -f2)
PROXY="http://$GW:3128"
stat() { c curl -s http://mocksafe:8080/__stats; }

# 1. injection through the proxy: the credential comes from the Safe
# the Service can take a moment to be programmed after the pods turn ready: retry the first call
out=""
for _ in $(seq 1 30); do
  out=$(c curl -s -x "$PROXY" http://mocksafe:8080/echo 2>/dev/null) && break
  sleep 2
done
[ -n "$out" ] || fail "proxy request"
echo "$out" | grep -q '"x-key":"pw-v1"' || fail "credential not injected: $out"
pass "credential injected through the proxy"

# 2. caching keeps the fleet's reads of the Safe low
for _ in $(seq 1 60); do c curl -s -o /dev/null -x "$PROXY" http://mocksafe:8080/echo; done
reads=$(stat | sed -E 's/.*"value_reads":([0-9]+).*/\1/')
[ "$reads" -le 3 ] || fail "60 requests caused $reads Safe reads across 3 replicas (expected <= 3)"
pass "61 requests -> $reads Safe read(s)"

# 3. rolling restart with zero failed requests (load generator runs inside the cluster)
kubectl -n $NS delete pod load --ignore-not-found --wait=true >/dev/null # a leftover from an earlier run would make the next line fail
kubectl -n $NS run load --image=curlimages/curl:8.11.1 --image-pull-policy=IfNotPresent --restart=Never --command -- sh -c \
  "ok=0; bad=0; end=\$((\$(date +%s)+60)); while [ \$(date +%s) -lt \$end ]; do if curl -sf -o /dev/null -x $PROXY http://mocksafe:8080/echo; then ok=\$((ok+1)); else bad=\$((bad+1)); fi; sleep 0.05; done; echo ok=\$ok bad=\$bad"
kubectl -n $NS wait --for=condition=Ready pod/load --timeout=60s
sleep 5
kubectl -n $NS rollout restart deploy -l "$SEL"
kubectl -n $NS rollout status deploy -l "$SEL" --timeout=180s
kubectl -n $NS wait --for=jsonpath='{.status.phase}'=Succeeded pod/load --timeout=120s
res=$(kubectl -n $NS logs load | tail -1)
bad=$(echo "$res" | sed -E 's/.*bad=([0-9]+).*/\1/')
ok=$(echo "$res" | sed -E 's/.*ok=([0-9]+).*/\1/')
[ "$bad" = "0" ] && [ "$ok" -gt 100 ] || fail "rolling restart dropped requests: $res"
pass "rolling restart: $res"

# 4. a connector change in the ConfigMap is picked up without restarting pods
before=$(kubectl -n $NS get pods -l "$SEL" -o jsonpath='{.items[*].metadata.uid}')
helm upgrade $REL $CHART -n $NS -f $VALS --set-string connectors.echo.inject.header=X-Rotated --wait --timeout 180s
out=""
for _ in $(seq 1 30); do
  out=$(c curl -s -x "$PROXY" http://mocksafe:8080/echo || true)
  echo "$out" | grep -q '"x-rotated"' && break
  sleep 2
done
echo "$out" | grep -q '"x-rotated":"pw-v1"' || fail "ConfigMap change not applied: $out"
after=$(kubectl -n $NS get pods -l "$SEL" -o jsonpath='{.items[*].metadata.uid}')
[ "$before" = "$after" ] || fail "pods restarted for a reloadable change"
pass "connector change reloaded live, pods untouched"

# 5. a throttled Safe is absorbed: cached answers keep working
c curl -s -X POST "http://mocksafe:8080/__throttle?seconds=15" >/dev/null
code=$(c curl -s -o /dev/null -w '%{http_code}' -x "$PROXY" http://mocksafe:8080/echo || true)
case "$code" in 200|503) pass "throttled Safe -> $code (cached or shed, never a crash)" ;; *) fail "unexpected $code while the Safe throttles" ;; esac
sleep 16

# 6. scale up; the new replicas serve traffic
kubectl -n $NS scale deploy -l "$SEL" --replicas=4
kubectl -n $NS rollout status deploy -l "$SEL" --timeout=120s
for _ in $(seq 1 20); do c curl -sf -o /dev/null -x "$PROXY" http://mocksafe:8080/echo || fail "request failed after scale-up"; done
pass "scaled to 4 replicas"

# 7. PDB and metrics
# Capture first: with pipefail, `grep -q` closing the pipe early can SIGPIPE kubectl and fail the step at random (exit 141).
pdbs=$(kubectl -n $NS get pdb --no-headers)
case "$pdbs" in *credential-gateway*) ;; *) fail "PodDisruptionBudget missing" ;; esac
# Look at a pod that is not being deleted: after the rolling restart an old pod can still be
# draining, and a draining pod correctly reports "not ready".
ready=0
for _ in $(seq 1 15); do
  ip=$(kubectl -n $NS get pods -l "$SEL" --no-headers -o custom-columns=DEL:.metadata.deletionTimestamp,IP:.status.podIP | awk '$1=="<none>" && $2!="<none>" {print $2; exit}')
  if [ -n "$ip" ] && c curl -s "http://$ip:8081/metrics" | grep -q '^ccgateway_ready 1'; then ready=1; break; fi
  sleep 2
done
[ "$ready" = 1 ] || fail "metrics do not report ready"
pass "PDB present, metrics report ready"

helm test $REL -n $NS --timeout 120s
echo "ALL E2E CHECKS PASSED"

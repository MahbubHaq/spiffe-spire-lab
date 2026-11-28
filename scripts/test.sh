#!/bin/bash
# Copyright (c) 2026 Mohammad Haq. All rights reserved.
# EDUCATIONAL USE ONLY - NOT FOR REDISTRIBUTION. No license granted; not for production use.
# Provided AS IS without warranty. See DISCLAIMER.md and COPYRIGHT.md.
# Validate the SPIFFE/SPIRE deployment. Prints PASS/FAIL per check; exit 1 on any failure.
source "$(dirname "${BASH_SOURCE[0]}")/disclaimer.sh"
set -u   # no pipefail: 'cmd | grep -q' would fail when grep exits early
cd "$(dirname "$0")/.."
source generated/lab.env
kubectl config use-context kind-spire >/dev/null 2>&1

FAILS=0
pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1"; FAILS=$((FAILS+1)); }
check() { if eval "$2"; then pass "$1"; else fail "$1"; fi; }
S="kubectl -n spire exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server"
logs() { kubectl -n demo logs "deploy/$1" -c "${2:-app}" --since=5m 2>/dev/null; }

echo "== Waiting for the cluster to be ready (up to 4 minutes) =="
if [ "$(docker inspect -f '{{.State.Running}}' spire-control-plane 2>/dev/null)" != "true" ]; then
  echo "kind node was stopped (WSL idle shutdown) - starting it"
  docker start spire-control-plane >/dev/null
fi
for i in $(seq 1 30); do kubectl get nodes >/dev/null 2>&1 && break; sleep 3; done
kubectl -n kube-system wait --for=condition=Ready pod -l k8s-app=kube-dns --timeout=120s >/dev/null 2>&1
kubectl -n spire rollout status statefulset/spire-server --timeout=120s >/dev/null 2>&1
kubectl -n spire rollout status daemonset/spire-agent --timeout=120s >/dev/null 2>&1
for i in $(seq 1 24); do  # the client logs a RESULT line every 10 s once it has an SVID
  logs mtls-client | grep -q 'RESULT status=' && logs intruder | grep -q 'RESULT status=' && break
  sleep 10
done

echo "== SPIRE control plane =="
check "SPIRE server healthy"            "$S healthcheck 2>&1 | grep -q 'Server is healthy'"
check "SPIRE agent attested (k8s_psat)" "$S agent list 2>&1 | grep -q 'k8s_psat'"
check "No plain-HTTP health endpoints in SPIRE (exec probes only)" "[ \$(kubectl -n spire get pods -o yaml | grep -c httpGet) -eq 0 ]"
check "Registration entries present (node + 3 workloads)" "[ \$($S entry count 2>/dev/null | grep -oE '[0-9]+' | head -1) -ge 4 ]"

echo "== Workload identity (X.509-SVID) =="
TMP=$(mktemp -d)
kubectl -n demo exec deploy/mtls-client -c app -- cat /certs/svid.0.pem   > "$TMP/svid.pem"   2>/dev/null
kubectl -n demo exec deploy/mtls-client -c app -- cat /certs/bundle.0.pem > "$TMP/bundle.pem" 2>/dev/null
openssl x509 -in "$TMP/svid.pem" -noout >/dev/null 2>&1 && pass "Client received an X.509-SVID" || fail "Client received an X.509-SVID"
check "SVID URI SAN = ${CLIENT_ID}"  "openssl x509 -in $TMP/svid.pem -noout -ext subjectAltName 2>/dev/null | grep -q 'URI:${CLIENT_ID}'"
case "$SVID_KEY_TYPE" in
  ec-p256)  check "SVID key type ec-p256"  "openssl x509 -in $TMP/svid.pem -noout -text | grep -q 'prime256v1\|P-256'";;
  rsa-2048) check "SVID key type rsa-2048" "openssl x509 -in $TMP/svid.pem -noout -text | grep -q '2048 bit'";;
esac
NB=$(date -d "$(openssl x509 -in "$TMP/svid.pem" -noout -startdate | cut -d= -f2)" +%s 2>/dev/null || echo 0)
NA=$(date -d "$(openssl x509 -in "$TMP/svid.pem" -noout -enddate | cut -d= -f2)" +%s 2>/dev/null || echo 0)
LIFE=$((NA-NB))
check "SVID lifetime ~${SVID_TTL_SECONDS}s (got ${LIFE}s)" "[ $LIFE -gt 0 ] && [ $LIFE -le $((SVID_TTL_SECONDS+120)) ]"
FP=$(openssl x509 -in generated/ca/trust-bundle.pem -noout -fingerprint -sha256 | cut -d= -f2)
csplit -s -z -f "$TMP/bcert-" "$TMP/bundle.pem" '/-----BEGIN CERTIFICATE-----/' '{*}' 2>/dev/null
BUNDLE_FPS=$(for f in "$TMP"/bcert-*; do openssl x509 -in "$f" -noout -fingerprint -sha256 | cut -d= -f2; done)
if echo "$BUNDLE_FPS" | grep -qx "$FP"; then pass "Trust bundle contains the external root CA"; else fail "Trust bundle contains the external root CA"; fi
check "SVID chains to the external root (openssl verify)" \
  "kubectl -n demo exec deploy/mtls-client -c app -- sh -c 'cat /certs/svid.0.pem' | awk 'BEGIN{c=0} /BEGIN/{c++} c>1' > $TMP/inter.pem; openssl verify -CAfile generated/ca/trust-bundle.pem -untrusted $TMP/inter.pem $TMP/svid.pem 2>&1 | grep -q ': OK'"

echo "== mTLS authentication and authorization =="
check "Authorized client -> server: HTTPS over mTLS, status 200" "logs mtls-client | grep -q 'RESULT status=200 client=${CLIENT_ID} server=${SERVER_ID}'"
check "Client verified server SPIFFE ID (${SERVER_ID})" "logs mtls-client | grep -q 'server=${SERVER_ID}'"
check "TLS 1.3 negotiated" "logs mtls-client | grep 'status=200' | tail -1 | grep -q 'tls=TLSv1.3'"
check "Intruder has a valid SVID but is DENIED (HTTPS over mTLS, status 403)" "logs intruder | grep -q 'RESULT status=403 client=${INTRUDER_ID}'"
check "Server logged the denial" "logs mtls-server | grep -q 'DENY client=${INTRUDER_ID}'"
check "Rogue workload (no registration) gets NO SVID" "logs rogue | grep -q 'RESULT NO_SVID' && ! logs rogue | grep -q 'status=200'"
check "Rogue sidecar could not fetch an identity" "logs rogue svid-fetcher | grep -q 'NO_SVID'"

rm -rf "$TMP"
echo
if [ "$FAILS" -eq 0 ]; then echo "ALL TESTS PASSED"; else echo "$FAILS TEST(S) FAILED"; exit 1; fi

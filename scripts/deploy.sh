#!/bin/bash
# Copyright (c) 2026 Mohammad Haq. All rights reserved.
# EDUCATIONAL USE ONLY - NOT FOR REDISTRIBUTION. No license granted; not for production use.
# Provided AS IS without warranty. See DISCLAIMER.md and COPYRIGHT.md.
# Create a kind cluster, deploy SPIRE (server + agent) chained to the generated
# upstream root CA, register workloads, and start the mTLS demo services.
# Norton HTTPS scanning must be OFF (image and release downloads).
source "$(dirname "${BASH_SOURCE[0]}")/disclaimer.sh"
set -euo pipefail
cd "$(dirname "$0")/.."
source generated/lab.env

for t in docker kind kubectl; do command -v "$t" >/dev/null || { echo "ERROR: $t not installed - run scripts/setup-tools.sh"; exit 1; }; done
docker info >/dev/null 2>&1 || { echo "ERROR: Docker is not running or your user is not in the docker group"; exit 1; }

echo "== 1. kind cluster =="
if ! kind get clusters | grep -qx spire; then
  kind create cluster --config scripts/kind-config.yaml
fi
kubectl config use-context kind-spire >/dev/null
# WSL stops Docker when Ubuntu goes idle; make the kind node come back with Docker.
docker update --restart=unless-stopped spire-control-plane >/dev/null

echo "== 2. Demo workload image (python + spire-agent CLI ${SPIRE_VERSION}) =="
mkdir -p docker/bin
if [ ! -x docker/bin/spire-agent ] || ! docker/bin/spire-agent --version 2>&1 | grep -q "${SPIRE_VERSION}"; then
  base="https://github.com/spiffe/spire/releases/download/v${SPIRE_VERSION}"
  tarball="spire-${SPIRE_VERSION}-linux-amd64-musl.tar.gz"
  curl -fsSLo "/tmp/${tarball}" "${base}/${tarball}"
  tar -xzf "/tmp/${tarball}" -C /tmp
  cp "/tmp/spire-${SPIRE_VERSION}/bin/spire-agent" docker/bin/spire-agent
fi
rm -rf docker/apps && cp -r apps docker/apps
docker build -q -t spire-lab-tools:local docker
kind load docker-image spire-lab-tools:local --name spire

echo "== 3. SPIRE server + agent (upstream = imported subordinate CA, trust bundle = external root) =="
kubectl apply -f generated/k8s/spire.yaml
kubectl -n spire create secret generic spire-upstream-ca \
  --from-file=ca.crt=generated/ca/ca-chain.pem --from-file=ca.key=generated/ca/sub-ca.key --from-file=bundle.crt=generated/ca/trust-bundle.pem \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl -n spire rollout restart statefulset/spire-server >/dev/null 2>&1 || true
kubectl -n spire rollout status statefulset/spire-server --timeout=240s
kubectl -n spire rollout restart daemonset/spire-agent >/dev/null 2>&1 || true
kubectl -n spire rollout status daemonset/spire-agent --timeout=240s

S="kubectl -n spire exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server"
echo "== 4. Registration entries =="
NODE_ID="spiffe://${TRUST_DOMAIN}/ns/spire/node/${CLUSTER_NAME}"
create_entry() {  # spiffeID, then entry args
  local id="$1"; shift
  local existing
  existing=$($S entry show -spiffeID "$id" 2>/dev/null || true)   # capture first: 'cmd | grep -q' + pipefail is unreliable
  if [[ "$existing" == *"Entry ID"* ]]; then
    echo "exists: $id"
  else
    $S entry create -spiffeID "$id" "$@"
  fi
}
create_entry "$NODE_ID" -node -selector "k8s_psat:cluster:${CLUSTER_NAME}"
create_entry "$SERVER_ID"   -parentID "$NODE_ID" -selector k8s:ns:demo -selector "k8s:sa:${SERVER_SA}"   -x509SVIDTTL "$SVID_TTL_SECONDS"
create_entry "$CLIENT_ID"   -parentID "$NODE_ID" -selector k8s:ns:demo -selector "k8s:sa:${CLIENT_SA}"   -x509SVIDTTL "$SVID_TTL_SECONDS"
create_entry "$INTRUDER_ID" -parentID "$NODE_ID" -selector k8s:ns:demo -selector "k8s:sa:${INTRUDER_SA}" -x509SVIDTTL "$SVID_TTL_SECONDS"
echo "(no entry for the 'rogue' service account on purpose)"

echo "== 5. Demo workloads =="
kubectl apply -f generated/k8s/demo.yaml
kubectl -n demo rollout restart deployment >/dev/null 2>&1 || true
for d in mtls-server mtls-client intruder rogue; do kubectl -n demo rollout status "deployment/$d" --timeout=180s; done

echo
echo "DEPLOY COMPLETE - wait ~40 seconds, then run scripts/test.sh (or click 'Run Tests')."

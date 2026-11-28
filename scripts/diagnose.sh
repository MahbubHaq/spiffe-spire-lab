#!/bin/bash
# Copyright (c) 2026 Mohammad Haq. All rights reserved.
# EDUCATIONAL USE ONLY - NOT FOR REDISTRIBUTION. No license granted; not for production use.
# Provided AS IS without warranty. See DISCLAIMER.md and COPYRIGHT.md.
# Show cluster state and logs for troubleshooting.
cd "$(dirname "$0")/.."
echo "== context =="; kubectl config current-context
echo "== pods =="; kubectl get pods -A -o wide | grep -E "NAMESPACE|spire|demo"
echo "== server healthcheck =="; kubectl -n spire exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server healthcheck 2>&1 | tail -3
echo "== agent list =="; kubectl -n spire exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server agent list 2>&1 | head -8
echo "== entry count =="; kubectl -n spire exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server entry count 2>&1
echo "== agent log (last 15) =="; kubectl -n spire logs ds/spire-agent --tail=15 2>&1
echo "== client fetcher log =="; kubectl -n demo logs deploy/mtls-client -c svid-fetcher --tail=5 2>&1
echo "== client fetch detail =="; kubectl -n demo exec deploy/mtls-client -c svid-fetcher -- cat /tmp/fetch.log 2>&1 | tail -5
echo "== client app log =="; kubectl -n demo logs deploy/mtls-client -c app --tail=5 2>&1
echo "== server app log =="; kubectl -n demo logs deploy/mtls-server -c app --tail=5 2>&1

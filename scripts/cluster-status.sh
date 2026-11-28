#!/bin/bash
# Copyright (c) 2026 Mohammad Haq. All rights reserved.
# EDUCATIONAL USE ONLY - NOT FOR REDISTRIBUTION. No license granted; not for production use.
# Provided AS IS without warranty. See DISCLAIMER.md and COPYRIGHT.md.
# Is the kind node container running, and can kubectl reach the API server?
echo "== uptime =="; uptime
echo "== docker containers =="; docker ps -a --format '{{.Names}}  {{.Status}}  {{.Ports}}'
echo "== kubeconfig server =="; kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}'; echo
echo "== API reachable? =="; kubectl get nodes 2>&1 | tail -2

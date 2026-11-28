#!/bin/bash
# Copyright (c) 2026 Mohammad Haq. All rights reserved.
# EDUCATIONAL USE ONLY - NOT FOR REDISTRIBUTION. No license granted; not for production use.
# Provided AS IS without warranty. See DISCLAIMER.md and COPYRIGHT.md.
# Delete the kind cluster (SPIRE, workloads and all issued identities).
# The generated root CA in generated/ is kept so you can redeploy.
source "$(dirname "${BASH_SOURCE[0]}")/disclaimer.sh"
set -euo pipefail
if kind get clusters 2>/dev/null | grep -qx spire; then
  kind delete cluster --name spire
  echo "Cluster 'spire' deleted."
else
  echo "No cluster named 'spire' - nothing to delete."
fi

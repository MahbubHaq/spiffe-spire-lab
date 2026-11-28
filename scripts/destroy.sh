#!/bin/bash
# Delete the kind cluster (SPIRE, workloads and all issued identities).
# The generated root CA in generated/ is kept so you can redeploy.
set -euo pipefail
if kind get clusters 2>/dev/null | grep -qx spire; then
  kind delete cluster --name spire
  echo "Cluster 'spire' deleted."
else
  echo "No cluster named 'spire' - nothing to delete."
fi

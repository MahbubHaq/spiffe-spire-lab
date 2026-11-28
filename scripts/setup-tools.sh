#!/bin/bash
# Copyright (c) 2026 Mohammad Haq. All rights reserved.
# EDUCATIONAL USE ONLY - NOT FOR REDISTRIBUTION. No license granted; not for production use.
# Provided AS IS without warranty. See DISCLAIMER.md and COPYRIGHT.md.
# One-time setup inside WSL Ubuntu: Docker Engine, kind, kubectl.
# Run in an Ubuntu terminal (it asks for YOUR Linux password for sudo):
#     bash /mnt/c/Spiffe_Spire/scripts/setup-tools.sh
# Norton HTTPS scanning must be OFF while this runs.
source "$(dirname "${BASH_SOURCE[0]}")/disclaimer.sh"
set -euo pipefail

KIND_VERSION="v0.27.0"
KUBECTL_VERSION="v1.32.3"

echo "== Enable systemd in WSL (needed for the Docker service) =="
if ! grep -q "systemd=true" /etc/wsl.conf 2>/dev/null; then
  printf "[boot]\nsystemd=true\n" | sudo tee /etc/wsl.conf >/dev/null
  NEED_RESTART=1
fi

echo "== Docker Engine (official Docker apt repository) =="
sudo apt-get update
sudo apt-get install -y ca-certificates curl openssl
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
  | sudo tee /etc/apt/sources.list.d/docker.list >/dev/null
sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io
sudo usermod -aG docker "$USER"

echo "== kind ${KIND_VERSION} =="
curl -fsSLo /tmp/kind "https://kind.sigs.k8s.io/dl/${KIND_VERSION}/kind-linux-amd64"
sudo install -m 0755 /tmp/kind /usr/local/bin/kind

echo "== kubectl ${KUBECTL_VERSION} (checksum verified) =="
curl -fsSLo /tmp/kubectl "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/amd64/kubectl"
curl -fsSLo /tmp/kubectl.sha256 "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/amd64/kubectl.sha256"
echo "$(cat /tmp/kubectl.sha256)  /tmp/kubectl" | sha256sum --check
sudo install -m 0755 /tmp/kubectl /usr/local/bin/kubectl

echo
echo "SETUP COMPLETE: docker, kind $(kind version | awk '{print $2}'), kubectl ${KUBECTL_VERSION}"
if [ "${NEED_RESTART:-0}" = "1" ]; then
  echo "NEXT: in Windows PowerShell run  wsl --shutdown  then reopen Ubuntu (enables systemd + docker group)."
else
  echo "NEXT: close and reopen Ubuntu so your user picks up the docker group."
fi

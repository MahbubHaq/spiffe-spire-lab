# Copyright (c) 2026 Mohammad Haq. All rights reserved.
# EDUCATIONAL USE ONLY - NOT FOR REDISTRIBUTION. No license granted; not for production use.
# Provided AS IS without warranty. See DISCLAIMER.md and COPYRIGHT.md.
# Small image for the demo workloads: Python (mTLS apps) + the spire-agent CLI
# (used only as a Workload API client: `spire-agent api fetch x509`).
FROM python:3.12-slim
COPY bin/spire-agent /usr/local/bin/spire-agent
COPY apps/ /app/

#!/bin/bash
# Copyright (c) 2026 Mohammad Haq. All rights reserved.
# EDUCATIONAL USE ONLY - NOT FOR REDISTRIBUTION. No license granted; not for production use.
# Provided AS IS without warranty. See DISCLAIMER.md and COPYRIGHT.md.
# Quick check that the lab prerequisites are installed and working.
for t in docker kind kubectl openssl; do
  if command -v "$t" >/dev/null; then echo "PASS  $t: $(command -v "$t")"; else echo "FAIL  $t missing"; fi
done
grep -q "systemd=true" /etc/wsl.conf 2>/dev/null && echo "PASS  systemd enabled in /etc/wsl.conf" || echo "FAIL  systemd not enabled"
id -nG | grep -qw docker && echo "PASS  user in docker group" || echo "FAIL  user not in docker group"
if docker info >/dev/null 2>&1; then echo "PASS  docker daemon reachable"; else echo "FAIL  docker daemon not reachable (needs wsl --shutdown + reopen)"; fi

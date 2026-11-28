#!/bin/bash
# Copyright (c) 2026 Mohammad Haq. All rights reserved.
# EDUCATIONAL USE ONLY - NOT FOR REDISTRIBUTION. No license granted; not for production use.
# Provided AS IS without warranty. See DISCLAIMER.md and COPYRIGHT.md.
# ADCS-Sandbox: isolated offline root CA in WSL Ubuntu, modelled on an AD CS Standalone Root CA.
# Separate from the SPIFFE/SPIRE lab (C:\Spiffe_Spire never generates a root). Authorized by the owner
# as the external "enterprise" signer for the lab's subordinate CA CSR.
#   bash adcs-sandbox-sign.sh <path-to-sub-ca.csr> <export-dir>
set -euo pipefail
CSR="$1"; EXPORT="$2"
CA="$HOME/adcs-sandbox"
umask 077
mkdir -p "$CA"/{private,certs,newcerts} "$EXPORT"
chmod 700 "$CA" "$CA/private"
[ -f "$CA/index.txt" ] || touch "$CA/index.txt"
[ -f "$CA/serial" ] || openssl rand -hex 16 > "$CA/serial"

cat > "$CA/openssl.cnf" <<'EOF'
[ ca ]
default_ca = adcs_sandbox
[ adcs_sandbox ]
dir             = __CA__
database        = $dir/index.txt
new_certs_dir   = $dir/newcerts
certificate     = $dir/certs/adcs-sandbox-root.crt
private_key     = $dir/private/adcs-sandbox-root.key
serial          = $dir/serial
default_md      = sha384
default_days    = 1095
policy          = policy_any
unique_subject  = no
copy_extensions = none
[ policy_any ]
countryName            = supplied
organizationName       = supplied
organizationalUnitName = optional
commonName             = supplied
stateOrProvinceName    = optional
localityName           = optional
[ req ]
distinguished_name = dn
prompt = no
[ dn ]
C  = US
O  = ADCS Sandbox
OU = Offline Root CA (sandbox)
CN = ADCS-Sandbox Root CA
[ v3_root ]
basicConstraints       = critical, CA:true
keyUsage               = critical, keyCertSign, cRLSign, digitalSignature
subjectKeyIdentifier   = hash
[ v3_subordinate ]
basicConstraints       = critical, CA:true, pathlen:1   # 1 = SPIRE's own intermediate CA may sit below
keyUsage               = critical, keyCertSign, cRLSign, digitalSignature
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always
subjectAltName         = __SAN__
EOF
sed -i "s#__CA__#$CA#" "$CA/openssl.cnf"

# Root CA: created once, inside the sandbox only (like an AD CS offline root)
if [ ! -f "$CA/certs/adcs-sandbox-root.crt" ]; then
  openssl ecparam -name secp384r1 -genkey -noout -out "$CA/private/adcs-sandbox-root.key"
  openssl req -config "$CA/openssl.cnf" -new -x509 -sha384 -days 3650 -extensions v3_root \
    -key "$CA/private/adcs-sandbox-root.key" -out "$CA/certs/adcs-sandbox-root.crt"
  echo "ADCS-Sandbox root CA created in $CA (private key stays here)"
fi

# Carry the requested SPIFFE URI SAN from the CSR (if any) into the subordinate certificate
SAN=$(openssl req -in "$CSR" -noout -text | grep -o 'URI:spiffe://[^, ]*' | head -1 || true)
sed -i "s#__SAN__#${SAN:-email:copy}#" "$CA/openssl.cnf"

openssl req -in "$CSR" -noout -verify
openssl ca -batch -config "$CA/openssl.cnf" -extensions v3_subordinate -notext \
  -in "$CSR" -out "$EXPORT/sub-ca-signed.crt"
cp "$CA/certs/adcs-sandbox-root.crt" "$EXPORT/adcs-sandbox-root.crt"
chmod 644 "$EXPORT"/*.crt
openssl verify -CAfile "$EXPORT/adcs-sandbox-root.crt" "$EXPORT/sub-ca-signed.crt"
openssl x509 -in "$EXPORT/sub-ca-signed.crt" -noout -subject -issuer -dates -ext basicConstraints,keyUsage,subjectAltName
echo "EXPORTED: $EXPORT/sub-ca-signed.crt and $EXPORT/adcs-sandbox-root.crt"

#!/bin/bash
# Makes OpenBao's unlock key, CA and node certificate. Private parts go straight into SOPS: never to a screen or a plain file.
# Run on the owner's laptop. It never overwrites, and writes nothing unless every check passed.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
role=ansible/roles/openbao
node=ansible/host_vars/bao_pve/secrets.sops.yml ca=$role/ca-key.sops.yml
for f in "$node" "$ca" "$role/files/ca.crt" "$role/files/tls.crt"; do
  [ ! -e "$f" ] || { echo "$f exists, nothing changed" >&2; exit 1; }
done
new=$(mktemp -d)
trap 'rm -rf "$new"' EXIT

ec() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256; }
block() { printf '%s: |\n' "$1"; printf '%s\n' "$2" | sed 's/^/  /'; }
seal_in() { sops encrypt --filename-override "$1" --input-type yaml --output-type yaml /dev/stdin; }
public() { sops decrypt --extract "[\"$2\"]" "$1" | openssl pkey -pubout; }

# One per line: set -e only sees the last of several assignments.
ca_key=$(ec)
tls_key=$(ec)
seal=$(openssl rand 32 | base64)
ca_crt=$(openssl req -x509 -new -key <(printf '%s\n' "$ca_key") -sha256 -days 3650 -subj "/CN=OpenBao CA" \
  -config <(printf '[req]\ndistinguished_name=dn\nx509_extensions=v3\n[dn]\n[v3]\nbasicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n'))
csr=$(openssl req -new -key <(printf '%s\n' "$tls_key") -subj "/CN=bao-pve" -config <(printf '[req]\ndistinguished_name=dn\n[dn]\n'))
tls_crt=$(openssl x509 -req -in <(printf '%s\n' "$csr") -CA <(printf '%s\n' "$ca_crt") -CAkey <(printf '%s\n' "$ca_key") \
  -set_serial "0x$(openssl rand -hex 16)" -sha256 -days 3650 \
  -extfile <(printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid\nsubjectAltName=IP:192.168.9.164,IP:127.0.0.1\n') 2>/dev/null)

{ printf 'openbao_seal_key_b64: %s\n' "$seal"; block openbao_tls_key "$tls_key"; } | seal_in "$node" > "$new/node.yml"
block openbao_ca_key "$ca_key" | seal_in "$ca" > "$new/ca.yml"
printf '%s\n' "$ca_crt" > "$new/ca.crt"
printf '%s\n' "$tls_crt" > "$new/tls.crt"

for ip in 192.168.9.164 127.0.0.1; do
  openssl verify -purpose sslserver -verify_ip "$ip" -CAfile "$new/ca.crt" "$new/tls.crt" >/dev/null
done
[ "$(sops decrypt --extract '["openbao_seal_key_b64"]' "$new/node.yml" | base64 -d | wc -c | tr -d ' ')" = 32 ]
stored=$(public "$new/node.yml" openbao_tls_key)
[ "$stored" = "$(openssl x509 -in "$new/tls.crt" -noout -pubkey)" ]
stored=$(public "$new/ca.yml" openbao_ca_key)
[ "$stored" = "$(openssl x509 -in "$new/ca.crt" -noout -pubkey)" ]

chmod 644 "$new"/*
mkdir -p "$(dirname "$node")"
mv "$new/node.yml" "$node"
mv "$new/ca.yml" "$ca"
mv "$new/ca.crt" "$new/tls.crt" "$role/files/"
echo "keys made and checked"

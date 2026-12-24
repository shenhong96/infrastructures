#!/bin/bash
# Makes OpenBao's unlock key, CA and node certificate. Private parts go straight into SOPS: never to a screen or a plain file.
# Run on the owner's laptop, from the repo root. It never overwrites: delete the four files first to make new ones.
set -euo pipefail
umask 077
role=ansible/roles/openbao
node=ansible/host_vars/bao_pve/secrets.sops.yml ca=$role/ca-key.sops.yml
for f in "$node" "$ca" "$role/files/ca.crt" "$role/files/tls.crt"; do
  [ ! -e "$f" ] || { echo "$f exists, nothing changed" >&2; exit 1; }
done
mkdir -p "$(dirname "$node")"

ec() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256; }
block() { printf '%s: |\n' "$1"; printf '%s\n' "$2" | sed 's/^/  /'; }
seal_in() { sops encrypt --filename-override "$1" --input-type yaml --output-type yaml /dev/stdin > "$1"; }

ca_key=$(ec) tls_key=$(ec) seal=$(openssl rand 32 | base64)
ca_crt=$(openssl req -x509 -new -key <(printf '%s\n' "$ca_key") -sha256 -days 3650 -subj "/CN=OpenBao CA" \
  -config <(printf '[req]\ndistinguished_name=dn\nx509_extensions=v3\n[dn]\n[v3]\nbasicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n'))
csr=$(openssl req -new -key <(printf '%s\n' "$tls_key") -subj "/CN=bao-pve" -config <(printf '[req]\ndistinguished_name=dn\n[dn]\n'))
tls_crt=$(openssl x509 -req -in <(printf '%s\n' "$csr") -CA <(printf '%s\n' "$ca_crt") -CAkey <(printf '%s\n' "$ca_key") \
  -set_serial "0x$(openssl rand -hex 16)" -sha256 -days 3650 \
  -extfile <(printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:192.168.9.164,IP:127.0.0.1\n') 2>/dev/null)

{ printf 'openbao_seal_key_b64: %s\n' "$seal"; block openbao_tls_key "$tls_key"; } | seal_in "$node"
block openbao_ca_key "$ca_key" | seal_in "$ca"
printf '%s\n' "$ca_crt" > "$role/files/ca.crt"
printf '%s\n' "$tls_crt" > "$role/files/tls.crt"
chmod 644 "$node" "$ca" "$role/files/ca.crt" "$role/files/tls.crt"

openssl verify -CAfile "$role/files/ca.crt" "$role/files/tls.crt"
[ "$(sops decrypt --extract '["openbao_seal_key_b64"]' "$node" | base64 -d | wc -c | tr -d ' ')" = 32 ]
diff <(sops decrypt --extract '["openbao_tls_key"]' "$node" | openssl pkey -pubout) <(openssl x509 -in "$role/files/tls.crt" -noout -pubkey)
echo "keys made and checked"

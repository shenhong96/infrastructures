#!/bin/bash
# Restores an openbao-*.snap.age file.
#   openbao-restore.sh <file>       into a temporary OpenBao on this computer (127.0.0.1:18200), removed when you press Enter
#   openbao-restore.sh <file> node  into the rebuilt, empty CT 124, through: ssh -N -L 8200:192.168.9.164:8200 proxmox
# Needs bao, sops, age, jq and the admin key in SOPS_AGE_KEY_FILE.
set -euo pipefail
umask 077
snap=$1 where=${2:-here}
[ "$where" = here ] || [ "$where" = node ]
role=$(cd "$(dirname "$0")/../ansible/roles/openbao" && pwd)
secrets=$role/../../host_vars/bao_pve/secrets.sops.yml
d=$(mktemp -d) server= initialised=
finish() {
  rc=$?
  [ -z "$server" ] || { kill "$server" 2>/dev/null; wait "$server" 2>/dev/null; } || true
  rm -rf "$d"
  [ "$rc" = 0 ] || echo "restore failed" >&2
  [ "$rc" = 0 ] || [ -z "$initialised" ] || [ "$where" = here ] ||
    echo "CT 124 is now initialised but empty: stop openbao there, empty /var/lib/openbao, start it, then run this again" >&2
}
trap finish EXIT
trap 'exit 130' INT TERM

age -d -i "$SOPS_AGE_KEY_FILE" "$snap" > "$d/plain.snap"
tar -tzf "$d/plain.snap" >/dev/null

export BAO_CACERT=$role/files/ca.crt BAO_ADDR=https://127.0.0.1:8200
unset BAO_TOKEN
if [ "$where" = here ]; then
  mkdir "$d/data" "$d/log"
  sops decrypt --extract '["openbao_seal_key_b64"]' "$secrets" | base64 -d > "$d/seal.key"
  sops decrypt --extract '["openbao_tls_key"]' "$secrets" > "$d/tls.key"
  cp "$role/files/ca.crt" "$role/files/tls.crt" "$d/"
  sed -e 's#127.0.0.1:8200#127.0.0.1:18210#' -e 's#192.168.9.164:82#127.0.0.1:182#' \
    -e "s#/var/lib/openbao#$d/data#" -e "s#/etc/openbao-seal#$d#" -e "s#/etc/openbao#$d#" \
    "$role/files/bao.hcl" > "$d/bao.hcl"
  (cd "$d/log" && exec bao server -config="$d/bao.hcl" > "$d/server.log" 2>&1) &
  server=$!
  export BAO_ADDR=https://127.0.0.1:18200
fi

for _ in $(seq 30); do
  [ -z "$server" ] || kill -0 "$server" 2>/dev/null || { tail -5 "$d/server.log" >&2; exit 1; }
  rc=0; bao operator init -status >/dev/null 2>&1 || rc=$?
  [ "$rc" = 1 ] || break
  sleep 1
done
[ "$rc" != 0 ] || { echo "$BAO_ADDR is already initialised: refusing to touch it" >&2; exit 1; }
[ "$rc" = 2 ] || { echo "$BAO_ADDR does not answer" >&2; exit 1; }

initialised=1
BAO_CLIENT_TIMEOUT=300s bao operator init -recovery-shares=1 -recovery-threshold=1 -format=json > "$d/init.json"
BAO_TOKEN=$(jq -er .root_token "$d/init.json") bao operator raft snapshot restore "$d/plain.snap"
sleep 10
bao status >/dev/null
echo "restored: log in with a login from before the snapshot"
[ "$where" = node ] || {
  echo "export BAO_ADDR=$BAO_ADDR BAO_CACERT=$BAO_CACERT"
  read -rp "Press Enter to stop it and delete everything " _
}

#!/bin/bash
# Safe to rerun. Needs BAO_ADDR, BAO_CACERT and an owner or root token.
set -euo pipefail
cd "$(dirname "$0")"
has() { bao "$1" list -format=json | jq -e --arg p "$2/" 'has($p)' >/dev/null; }

has secrets kv || bao secrets enable -path=kv -version=2 kv
for _ in 1 2 3 4 5; do bao write kv/config max_versions=10 && break; sleep 1; done
has auth approle || bao auth enable approle
has auth userpass || bao auth enable userpass
for f in policies/*.hcl; do bao policy write "$(basename "$f" .hcl)" "$f"; done

role() { # name, address
  bao write "auth/approle/role/$1" token_policies="$1" token_ttl=5m token_max_ttl=5m \
    secret_id_ttl=0 secret_id_num_uses=0 secret_id_bound_cidrs="$2" token_bound_cidrs="$2"
  bao write "auth/approle/role/$1/role-id" role_id="$1"
}
role snapshot 192.168.9.152/32
role stacks-apps 192.168.9.151/32
role stacks-nextcloud 192.168.9.157/32
# The ARM arrives as the router's address.
role oracle-arm 192.168.9.2/32
role semaphore 192.168.9.161/32

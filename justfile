set fallback

tunnel_addr := 'https://127.0.0.1:8200'
forward := '8200:192.168.9.164:8200'
export BAO_ADDR := env('BAO_ADDR', tunnel_addr)
export BAO_CACERT := env('BAO_CACERT', source_directory() / 'ansible/roles/openbao/files/ca.crt')
stale_token := if env('BAO_TOKEN', '') + env('VAULT_TOKEN', '') == '' { '' } else { 'yes' }
unexport BAO_TOKEN
unexport VAULT_TOKEN

_default:
    @just --list

# Log in to OpenBao as owner, or show how long the login still lasts
[group('openbao')]
bao-login: _bao-tunnel
    #!/usr/bin/env bash
    set -euo pipefail
    login() { bao token lookup -format=json 2>/dev/null | jq -er '.data | select(.display_name == "userpass-owner") | "owner, \(.ttl / 60 | floor) minutes left"'; }
    who=$(login) || {
      [ -t 0 ] || exec </dev/tty # a piped value is for the bao command, not for the password prompt
      bao login -field=policies -method=userpass username=owner >&2
      who=$(login)
    }
    echo "OpenBao: $who" >&2
    [ -z '{{ stale_token }}' ] || echo "This shell sets BAO_TOKEN or VAULT_TOKEN, which other tools use instead of this login: unset BAO_TOKEN VAULT_TOKEN" >&2

# Revoke the command line's login and close the tunnel; the web UI has its own sign-out
[group('openbao')]
bao-logout: _bao-tunnel
    #!/usr/bin/env bash
    set -euo pipefail
    bao status >/dev/null
    if bao token lookup >/dev/null 2>&1; then bao token revoke -self >&2; else echo "OpenBao: no valid login to revoke" >&2; fi
    [ "$BAO_ADDR" != '{{ tunnel_addr }}' ] || pkill -f '^ssh .*-L {{ forward }} proxmox' || true

# Open OpenBao's web UI in the browser, which has its own login
[group('openbao')]
bao-ui: _bao-tunnel
    #!/usr/bin/env bash
    set -euo pipefail
    curl -fsS -o /dev/null --cacert "$BAO_CACERT" "$BAO_ADDR/ui/" || { echo "no web UI at $BAO_ADDR: is it turned on?" >&2; exit 1; }
    open "$BAO_ADDR/ui/"

# Run a bao command, logging in first if needed: just bao kv list -mount=kv home
[group('openbao')]
[no-cd]
[positional-arguments]
bao +args: bao-login
    @bao "$@"

_bao-tunnel:
    #!/usr/bin/env bash
    set -euo pipefail
    rc=0; bao status >/dev/null 2>&1 || rc=$?
    if [ "$rc" = 1 ] && [ "$BAO_ADDR" = '{{ tunnel_addr }}' ]; then
      ssh -fN -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -L {{ forward }} proxmox >/dev/null
    fi

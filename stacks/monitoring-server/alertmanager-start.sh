#!/bin/sh
# HERMES_MTLS=on: the receiver `hermes` is the one written as `hermes-mtls`. Without its certificate
# Alertmanager would not start at all, so then it stays plain.
set -eu
config=/etc/alertmanager/alertmanager.yml
if [ "${HERMES_MTLS:-off}" = on ]; then
  if [ -r /etc/pki-identity/tls.crt ] && [ -r /etc/pki-identity/tls.key ] && [ -r /etc/pki-identity/root_ca.crt ]; then
    sed 's/^  - name: hermes$/  - name: hermes-plain/; s/^  - name: hermes-mtls$/  - name: hermes/' "$config" > /tmp/alertmanager.yml
    config=/tmp/alertmanager.yml
  else
    echo "hermes stays plain: no readable certificate" >&2
  fi
fi
exec /bin/alertmanager --config.file="$config" "$@"

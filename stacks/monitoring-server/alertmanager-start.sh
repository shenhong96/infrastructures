#!/bin/sh
# HERMES_MTLS=on: the receiver `hermes` is the one written as `hermes-mtls`. With files it cannot use
# Alertmanager would not start at all, and no heartbeat pages the owner, so then it stays plain.
set -eu
config=/etc/alertmanager/alertmanager.yml
if [ "${HERMES_MTLS:-off}" = on ]; then
  mtls=/tmp/alertmanager.yml
  sed 's/^  - name: hermes$/  - name: hermes-plain/; s/^  - name: hermes-mtls$/  - name: hermes/' "$config" > "$mtls"
  # A trial start: `amtool check-config` accepts a key of another certificate. Nobody can reach it and
  # its storage is empty, so it has no alert to send. Stopped after 3 s it exits 0.
  if timeout 3 /bin/alertmanager --config.file="$mtls" --storage.path=/tmp/trial \
    --web.listen-address=127.0.0.1:0 --cluster.listen-address= > /tmp/trial.log 2>&1; then
    config=$mtls
  else
    echo "hermes stays plain: $(grep level=ERROR /tmp/trial.log | tail -n 1)" >&2
  fi
fi
exec /bin/alertmanager --config.file="$config" "$@"

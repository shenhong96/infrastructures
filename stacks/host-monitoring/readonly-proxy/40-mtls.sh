#!/bin/sh
# Turns each mTLS part on only while nginx can use its certificate files: they must never stop 9091.
# Runs at container start, and as `40-mtls.sh reload` from the host after the files change.
set -eu
src=/etc/nginx/gateway
conf=/etc/nginx/conf.d/mtls.conf
mkdir -p /etc/nginx/upstream

listener() { if [ "$1" = mtls ]; then cp "$src/mtls.conf" "$conf"; else rm -f "$conf"; fi; } # port 9443
coverage() { cp "$src/coverage-$1.conf" /etc/nginx/upstream/coverage.conf; }
prometheus() { cp "$src/prometheus-$1.conf" /etc/nginx/upstream/prometheus.conf; }
# `nginx -t` does not notice a taken port, and nginx started on one exits. 24E3 = 9443, 0A = listening.
taken() { cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | grep -qE ':24E3 [0-9A-F]+:0000 0A'; }

reload=false; [ "${1:-}" != reload ] || reload=true
ours=false; if $reload && [ -e "$conf" ]; then ours=true; fi # nginx itself holds 9443
on= status=0
if [ -e /etc/nginx/pki/tls.crt ]; then
  if ! $ours && taken; then echo "9443 stays off: the port is taken" >&2; status=1; else on=listener; fi
fi
wanted=
[ "${COVERAGE_MTLS:-off}" != on ] || wanted=coverage
[ "${PROMETHEUS_MTLS:-off}" != on ] || wanted="$wanted prometheus"
if [ -e /etc/nginx/pki-client/tls.crt ]; then
  on="$on $wanted"
elif [ -n "$wanted" ]; then
  echo "$wanted stays plain: no certificate" >&2
fi

listener plain
coverage plain
prometheus plain
if $reload; then
  for part in $on; do $part mtls; done
  # Refused: nginx keeps running as it is.
  nginx -t -q || { $ours || listener plain; exit 1; }
  nginx -s reload
  exit "$status"
fi
for part in $on; do
  $part mtls
  nginx -t -q || { echo "$part stays plain: nginx refuses its certificate files" >&2; $part plain; }
done

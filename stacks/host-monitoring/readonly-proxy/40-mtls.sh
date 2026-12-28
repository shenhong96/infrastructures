#!/bin/sh
# Turns each mTLS part on only while nginx can use its certificate files: they must never stop 9091.
# Runs at container start, and as `40-mtls.sh reload` from the host after the files change; that
# fails if a wanted part stays off. `40-mtls.sh check` fails while one is off.
set -eu
exec 9>/run/40-mtls.lock
flock 9
src=/etc/nginx/gateway
conf=/etc/nginx/conf.d/mtls.conf
mkdir -p /etc/nginx/upstream

# By a rename: nginx may still be reading the files for the reload before.
put() { cp "$src/$1" "$2.new"; mv "$2.new" "$2"; }
turn() {
  case $1-$2 in
    listener-plain) rm -f "$conf" ;; # port 9443
    listener-mtls) put mtls.conf "$conf" ;;
    *) put "$1-$2.conf" "/etc/nginx/upstream/$1.conf" ;;
  esac
}
# `nginx -t` does not notice a taken port, and nginx started on one exits. 24E3 = 9443, 0A = listening.
taken() { cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | grep -qE ':24E3 [0-9A-F]+:0000 0A'; }

wanted=
[ ! -e /etc/nginx/pki/tls.crt ] || wanted=listener
[ "${COVERAGE_MTLS:-off}" != on ] || wanted="$wanted coverage"

if [ "${1:-}" = check ]; then
  for part in $wanted; do
    if [ "$part" = listener ]; then [ -e "$conf" ]; else cmp -s "$src/$part-mtls.conf" "/etc/nginx/upstream/$part.conf"; fi || exit 1
  done
  case "$wanted" in listener*) ;; *) exit 0 ;; esac
  # `nginx -s reload` answers before it binds, and nginx may only just be starting.
  for _ in 1 2 3 4 5; do ! taken || exit 0; sleep 1; done
  echo "9443 is configured, but nothing listens on it" >&2
  exit 1
fi

reload=false; [ "${1:-}" != reload ] || reload=true
ours=false; if $reload && [ -e "$conf" ]; then ours=true; fi # nginx itself holds 9443
on= status=0
for part in $wanted; do
  if [ "$part" = listener ]; then
    if ! $ours && taken; then echo "9443 stays off: the port is taken" >&2; status=1; continue; fi
  elif [ ! -e /etc/nginx/pki-client/tls.crt ]; then
    echo "$part stays plain: no certificate" >&2; status=1; continue
  fi
  on="$on $part"
done

for part in listener coverage; do
  case " $on " in *" $part "*) turn "$part" mtls ;; *) turn "$part" plain ;; esac
done
if ! nginx -t -q; then # find the part at fault: the others stay on
  for part in $on; do turn "$part" plain; done
  for part in $on; do
    turn "$part" mtls
    nginx -t -q || { echo "$part stays plain: nginx refuses its certificate files" >&2; turn "$part" plain; status=1; }
  done
fi
if $reload; then
  nginx -s reload
  exit "$status"
fi

#!/bin/sh
# nginx initgroups() drops compose group_add, so nginx must be a member of gid 3121 in /etc/group.
set -eu
line=$(grep '^diag-wake:' /etc/group || true)
if [ -z "$line" ]; then
  if grep -q '^[^:]*:[^:]*:3121:' /etc/group; then echo "gid 3121 taken by another group" >&2; exit 1; fi
  addgroup -g 3121 diag-wake
elif [ "$(echo "$line" | cut -d: -f3)" != 3121 ]; then
  echo "diag-wake exists with the wrong gid" >&2; exit 1
fi
id -nG nginx | tr ' ' '\n' | grep -qx diag-wake || addgroup nginx diag-wake
id -nG nginx | tr ' ' '\n' | grep -qx diag-wake

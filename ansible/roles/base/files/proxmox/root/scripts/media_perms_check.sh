#!/usr/bin/env bash
# Report-only (exit 1 fails the cron healthcheck); 101000 is gid 1000 in the unprivileged app containers.
set -u
log=/var/log/media-perms-check.log
out=$(find /mnt/disk[0-9]*/data/media /mnt/disk[0-9]*/data/downloads ! -type l \
  \( ! -group 101000 -o -perm -0002 -o \( -type d ! -perm -0770 \) -o \( -type f ! -perm -0660 \) \) \
  -printf '%U:%G %m %p\n' 2>/dev/null)
n=$(printf '%s' "$out" | grep -c . || true)
{ echo "$(date -Is) drift=$n"; printf '%s\n' "$out" | head -200; } >> "$log"
echo "drift=$n"
[ "$n" -eq 0 ]

# OpenBao

One OpenBao node in CT 124. It unlocks itself from a static key that the host mounts read-only. Only the owner's laptop applies this role; a merge never does.

These steps are here and not in the wiki, because the wiki is lost together with the machine this runs on.

## What fails, and how it comes back

A snapshot runs every night. Start the job by hand after changing secrets: `ssh proxmox systemctl start openbao-snapshot`.

| Failure | How it comes back | Most changes lost |
|---|---|---|
| OpenBao, the CT or the host restarts | By itself | none |
| A secret deleted or overwritten | Take the older version from KV. If none is left, restore a snapshot on the laptop and copy that one value back | since the snapshot |
| A bad upgrade | Roll the CT's ZFS dataset back. Never start an older binary on newer data | since the upgrade began |
| The data disk lost | Rebuild the CT, restore the newest local snapshot | 24 hours |
| The system disk lost | Reinstall the host and run Ansible. The data is on the other disk | none |
| The whole machine lost | Rebuild the CT, restore the newest off-site copy | 24 hours |
| The unlock key file lost | Ansible writes it again from SOPS | none |
| **Every copy of the unlock key lost** | **It does not, and no snapshot can be read.** While OpenBao still runs, copy every secret out | everything |

## What a recovery needs

| Needed | Where it is |
|---|---|
| The `admin` age key | See `.sops.yaml` |
| Unlock key, TLS key | `ansible/host_vars/bao_pve/secrets.sops.yml`; the unlock key is also beside the `admin` key |
| Binary | OpenBao's GitHub release. `defaults/main.yml` pins the Linux checksum. For a Mac, `openbao_2.7.4_darwin_arm64.tar.gz` has SHA-256 `b6eeaff4e61f884b497ce7eaf5324e9689747b93f5138dac9f53fdc915859791` |
| A snapshot | `/rpool/openbao-backup` on the host, or the off-site copy |
| The owner's login | Password manager and the phone's code. Without the phone, two recovery shares |

A rebuilt host also needs a new SecretID for the snapshot job, and its new copy key must be accepted by the machine that receives the copies.

## Restore a snapshot on any computer

Run it in `bash`, in a clone of this repo, with the `admin` key in `SOPS_AGE_KEY_FILE`, the `bao` binary in the `PATH` and one `openbao-*.snap.age` file in the current folder. It listens on `127.0.0.1` only and never contacts CT 124.

```bash
r=$PWD/ansible/roles/openbao; s=$PWD/ansible/host_vars/bao_pve/secrets.sops.yml
umask 077; d=$(mktemp -d); mkdir "$d/data" "$d/log"
sops decrypt --extract '["openbao_seal_key_b64"]' "$s" | base64 -d > "$d/seal.key"
sops decrypt --extract '["openbao_tls_key"]' "$s" > "$d/tls.key"
cp "$r/files/ca.crt" "$r/files/tls.crt" "$d/"
sed -e 's#127.0.0.1:8200#127.0.0.1:18210#' -e 's#192.168.9.164:82#127.0.0.1:182#' \
  -e "s#/var/lib/openbao#$d/data#" -e "s#/etc/openbao-seal#$d#" -e "s#/etc/openbao#$d#" \
  "$r/files/bao.hcl" > "$d/bao.hcl"
(cd "$d/log" && exec bao server -config="$d/bao.hcl" > "$d/server.log" 2>&1) &
export BAO_ADDR=https://127.0.0.1:18200 BAO_CACERT=$d/ca.crt; sleep 3
BAO_CLIENT_TIMEOUT=300s bao operator init -recovery-shares=1 -recovery-threshold=1 -format=json > "$d/init.json"
age -d -i "$SOPS_AGE_KEY_FILE" openbao-*.snap.age > "$d/plain.snap"
BAO_TOKEN=$(jq -r .root_token "$d/init.json") bao operator raft snapshot restore "$d/plain.snap"
```

After about 10 seconds, log in with a login that existed **before** the snapshot. The temporary root token and recovery key no longer work. When you are done, stop the server and delete `$d`: it holds the unlock key beside the data.

- Never use `-force`. A refusal means a damaged snapshot or the wrong unlock key.
- Keep the `audit` block of `bao.hcl` as it was when the snapshot was made. With another file path, the restored node stays sealed.

To restore into a rebuilt CT 124, open `ssh -N -L 8200:192.168.9.164:8200 proxmox`, set `BAO_ADDR=https://127.0.0.1:8200`, `BAO_CACERT` and a private folder `d`, and run only the last three commands of the block.

## New keys

`tools/openbao-keys.sh` makes the unlock key, the CA and the certificate. Use a new `current_key_id` in `bao.hcl` with a new unlock key. Old snapshots still need the old one.

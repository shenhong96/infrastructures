# OpenBao

One OpenBao node in CT 124. It unlocks itself from a static key that the host mounts read-only. Only the owner's laptop applies this role; a merge never does.

These steps are here and not in the wiki, because the wiki is lost together with the machine this runs on.

## What fails, and how it comes back

A snapshot runs every night once the job is installed; until then there is no copy. Start the job by hand after changing secrets: `ssh proxmox systemctl start openbao-snapshot`.

| Failure | How it comes back | Most changes lost |
|---|---|---|
| OpenBao, the CT or the host restarts | By itself | none |
| A secret deleted or overwritten | Take the older version from KV. If none is left, restore a snapshot on the laptop and copy that one value back | since the snapshot |
| A bad upgrade | Roll the CT's ZFS dataset back. Never start an older binary on newer data | since the upgrade began |
| The data disk lost | "Rebuild the CT" below, with the newest local snapshot | 24 hours |
| The system disk lost | Reinstall the host, then "Keep the surviving disk" below | none |
| The whole machine lost | "Rebuild the CT" below, with the newest off-site copy | 24 hours |
| The unlock key file lost | Ansible writes it again from SOPS | none |
| **Every copy of the unlock key lost** | **It does not, and no snapshot can be read.** While OpenBao still runs, copy every secret out | everything |

## What a recovery needs

| Needed | Where it is |
|---|---|
| The `admin` age key | The owner's password manager or offline copy |
| Unlock key, TLS key | `ansible/host_vars/bao_pve/secrets.sops.yml`; the unlock key is also in the password manager and on the offline copy |
| Binary | OpenBao's GitHub release. `defaults/main.yml` pins the Linux checksum. For a Mac, `openbao_2.7.4_darwin_arm64.tar.gz` has SHA-256 `b6eeaff4e61f884b497ce7eaf5324e9689747b93f5138dac9f53fdc915859791` |
| A snapshot | `/rpool/openbao-backup` on the host, or the off-site copy: `/mnt/data/backups/openbao` on the ARM. Reaching the ARM needs the tailnet login and an SSH key, both in the password manager |
| The owner's login | Password manager and the phone's code. Without the phone, two recovery shares and "Locked out" below |

**The host itself is rebuilt from OpenBao's secrets.** Restore a snapshot on the laptop first (next section) and log in there; with `ANSIBLE_HASHI_VAULT_ADDR=https://127.0.0.1:18200` Ansible reads the disk key and the rest from that copy. The disk key is also in the password manager.

A rebuilt host also needs a new SecretID for the snapshot job, and its new copy key must be accepted by the machine that receives the copies.

A rebuilt `control` needs a new SecretID for its runner. As owner:

```bash
bao write -f -field=secret_id auth/approle/role/semaphore/secret-id |
  ssh proxmox 'pct exec 120 -- sh -c "umask 027; cat > /home/runner/.config/openbao/secret_id; chgrp runner /home/runner/.config/openbao/secret_id"'
```

## Restore a snapshot on any computer

In a clone of this repo, with `bao`, `sops`, `age` and `jq` installed and the `admin` key in `SOPS_AGE_KEY_FILE`:

```bash
tools/openbao-restore.sh openbao-<date>.snap.age
```

It never contacts CT 124. Log in from a second terminal with a login that existed **before** the snapshot. It deletes everything when you press Enter.

- Never restore with `-force`. A refusal means a damaged snapshot or the wrong unlock key.
- Keep the `audit` block of `bao.hcl` as it was when the snapshot was made. With another file path, the restored node stays sealed.

## Rebuild the CT

1. If `/etc/pve/lxc/124.conf` still exists but its disk is gone for good, run `pct destroy 124`. If Proxmox refuses because the volume is missing, delete that file.
2. In `ansible/`: `--tags host_openbao`, then `--tags lxc --limit bao_pve`, then `--tags openbao`.
3. Open `ssh -N -L 8200:192.168.9.164:8200 proxmox`, then run `tools/openbao-restore.sh <file> node`. It refuses a node that already holds data.

## Keep the surviving disk

A new host has no `/etc/pve/lxc/124.conf`, and `--tags lxc` would then make a **new, empty** disk beside the old one. So before that tag:

1. Import the `ZFS-DATA` pool. Check that `/zfs-data/proxmox/images/124/` holds the old `.raw` file.
2. Write `/etc/pve/lxc/124.conf` by hand from `bao_pve` in `ansible/inventory.yml`: every key under `pct` as one `key: value` line, with `rootfs` naming that file.
3. Run `--tags host_openbao`, then `--tags lxc --limit bao_pve`, which must report no difference in `rootfs`.

## Locked out: a new root token without any login

Needs two recovery shares. In the CT (`pct enter 124`), add `disable_unauthed_generate_root_endpoints = false` to the `127.0.0.1` listener in `/etc/openbao/bao.hcl` and restart the service; a reload is not enough. Then, in `bash`, with `BAO_ADDR=https://127.0.0.1:8200` and `BAO_CACERT=/etc/openbao/ca.crt`:

```bash
r=$(bao write -f -format=json sys/generate-root/attempt)
otp=$(jq -r .data.otp <<< "$r"); nonce=$(jq -r .data.nonce <<< "$r")
for i in 1 2; do read -rsp "recovery share $i: " k; echo
  r=$(printf %s "$k" | bao write -format=json sys/generate-root/update nonce="$nonce" key=-); done
export BAO_TOKEN=$(jq -r .data.encoded_token <<< "$r" | python3 -c 'import base64,sys
e = sys.stdin.read().strip()
print(bytes(a ^ b for a, b in zip(base64.b64decode(e + "=" * (-len(e) % 4)), sys.argv[1].encode())).decode())' "$otp")
bao token lookup
```

Repair the login, run `bao token revoke -self`, then `--tags openbao`, which removes the setting.

## New keys

`tools/openbao-keys.sh` makes the unlock key, the CA and the certificate. Ansible refuses to replace an unlock key that is already on the host, because the data opens only with the key that sealed it. Never delete the old key files while anything sealed with them matters.

- **Start over with an empty node:** remove the four files, run the script, and set a new `current_key_id` in `bao.hcl`. Stop the service, empty `/var/lib/openbao`, and run `--tags host_openbao -e proxmox_host_openbao_replace_seal_key=true`. Old snapshots still need the old key.
- **Keep the data:** OpenBao needs both keys during the change (`previous_key` and `previous_key_id` in the `seal` block). This role does not do that yet.

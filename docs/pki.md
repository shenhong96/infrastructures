# Private CA: a YubiKey root and step-ca as the online intermediate

One small LXC (CT 123, `pki`) runs [step-ca](https://smallstep.com/docs/step-ca/) as the **online intermediate CA**. The **root CA key lives on a YubiKey 5C NFC** plugged into the Proxmox host, handed to that container. Its main job is **mutual TLS for the paths Hermes uses**: Hermes on the Oracle ARM and the home services it talks to each get a short certificate, so a service can tell Hermes from any other machine on the LAN or the tunnel ([mTLS client identities](#mtls-client-identities-hermes)). ACME clients (Caddy, cert-manager if a cluster ever appears) can get server certificates from it too.

| Certificate | Validity | Private key | Renewed by |
|---|---|---|---|
| Root CA | 10 years (`87600h`) | YubiKey PIV slot `9c`, EC P-384, generated on the key and not exportable. **PIN and touch on every use.** | You, in about year 9 (a new root means re-distributing trust) |
| Intermediate CA | 2 years (`17520h`; the plan allows 1 to 3) | Encrypted file on CT 123 (EC P-256) | You, by the ceremony below, a month or two before it expires |
| Service certificates | **30 days by default; 24 h minimum, 90 days maximum** (step-ca refuses anything outside that) | Whoever asked | The ACME client, automatically |
| Client certificates (mTLS) | **7 days by default; 1 h minimum, 30 days maximum** | The client (Hermes, Alertmanager...) | `step ca renew --daemon` on the client, with the certificate itself |

The validity of service certificates is a dial: start at 30 days, and once cert-manager renewals have run cleanly for a while, lower `pki_cert_default_duration` toward `24h`. Short certificates mean a leaked key expires on its own; they depend on the renewal automation being reliable, which is why the default is not 24 h on day one.

## What is automated and what is by hand

| | How |
|---|---|
| The container, its USB hand-over, the tools, step-ca's config and unit | Ansible: tags `host`, `lxc`, `pki` (all laptop-only) |
| Creating the root key, signing the root and intermediate certificates | **By hand, once** (the ceremony). It needs your PIN and a touch of the key; Ansible never sees either. |
| step-ca starting | Automatic once the ceremony has put four files in place; until then the unit is skipped, not failed |
| Service certificates | cert-manager (ACME), nothing by hand |

## What you need to decide first

1. **The root cannot be backed up.** A key generated on the YubiKey never leaves it. If the key is lost or broken, the root is gone and every device that trusted it has to be given a new one. At homelab scale that is an afternoon, and the alternative (generating the key off-device and importing it into two keys) trades that for a copy of the key existing outside the hardware. This design takes the first. If you would rather have a second key, say so before the ceremony: it changes step 1 of it.
2. **"Plugged in permanently" is a convenience, not a protection.** The root is only used to sign an intermediate, every year or two. What protects it day to day is the PIN plus the touch policy: anyone who gets root on the Proxmox host still cannot sign anything without pressing the key. Unplugging it between ceremonies is stronger and costs a walk to the server; the design works either way.
3. **The intermediate's key is on CT 123's disk**, encrypted with a password stored next to it (step-ca has to start unattended), so in practice it is readable by anyone who can read the disk. Treat a vzdump of CT 123 as secret as the CA itself, and keep it out of offsite backups. sanoid snapshots `ZFS-DATA/proxmox-dataset/images` recursively, so after you replace an intermediate the old key stays in CT 123's snapshots until they expire: destroy them (`zfs list -t snapshot ZFS-DATA/proxmox-dataset/images/pki`) if the old key was the reason. Losing the container costs one ceremony, not the root. The intermediate cannot live on the YubiKey instead: Smallstep's step-ca release is a static build without PC/SC, so it cannot use the key at all.
4. **Which names the CA may sign.** `pki_permitted_domains` (default `home.arpa`) and `pki_permitted_ip_ranges` (default `192.168.9.0/24`) in `ansible/roles/pki/defaults/main.yml`. They are enforced twice: step-ca refuses any other name, and the ceremony writes them into the intermediate certificate as name constraints, so even a stolen intermediate key cannot sign `github.com` for the devices that trust your root. step-ca's own check allows a domain and **one** label under it (`svc.home.arpa`, not `a.svc.home.arpa`): add a deeper zone such as `lab.home.arpa` to the list as its own entry. **Set the lists before the ceremony.** Widening them later means a new intermediate (one touch of the key). The root itself is left unconstrained, so that a later change of domain costs a new intermediate, not a new root.

## First setup

Before you start, check CT 123 and `192.168.9.163` are free (CT 122 and `.162` were picked first and went to `monitoring` (#131) while this PR was open; on 2026-12-11 nothing in this repo used 123, `.163` or MAC `BC:24:11:C0:4E:23`, but stopped guests and hand-made ones do not show in the repo): `pct list` on the host, and `ping -c1 192.168.9.163` that gets no answer.

1. **Plug the YubiKey into the Proxmox host**, and no other Yubico key: the hand-over matches the model, not the serial (a YubiKey does not show its serial over USB unless reprogrammed). Find its product id:
   ```sh
   lsusb -d 1050:        # "ID 1050:0407 Yubico.com Yubikey 4/5 OTP+U2F+CCID": the product id is 0407
   ```
   An empty product id switches the hand-over off, on purpose, so nothing is handed over by accident.
2. **Create the container and hand it the key** (laptop, in `ansible/`). The first run creates CT 123 and boots it; give it a minute, then run the second:
   ```sh
   ansible-playbook site.yml --tags host,lxc -e proxmox_host_ca_yubikey_product=<product id> --check --diff
   ansible-playbook site.yml --tags host,lxc -e proxmox_host_ca_yubikey_product=<product id>
   ansible-playbook site.yml --tags pki
   ```
   Then commit the product id as `proxmox_host_ca_yubikey_product` in `ansible/host_vars/proxmox/main.yml`, so the next `--tags host` run does not remove the rule.
   The `pki` run ends with "step-ca is installed and enabled but not running": expected until step 4.
3. **Check the key is visible inside the container** (on the host):
   ```sh
   pct exec 123 -- ls -l /dev/bus/usb/*/      # the YubiKey's node is owned by root; the others show nobody, read-only
   pct exec 123 -- ykman list                 # YubiKey 5C NFC and its serial
   ```
   If `ykman list` is empty, `pct exec 123 -- systemctl restart pcscd`; if it still is, restart the container (`pct reboot 123`). pcscd inside a container may not notice a key that was unplugged and replugged, since it gets no udev events there.
4. **The ceremony.** `pct enter 123` on the host, then:
   ```sh
   umask 077; mkdir -p /root/ceremony && cd /root/ceremony

   # PIN and PUK: change both from the factory values (123456 and 12345678).
   ykman piv access change-pin
   ykman piv access change-puk

   # Root key on the key: P-384 in slot 9c, PIN and touch on every use.
   step kms create --kty EC --crv P-384 --pin-policy always --touch-policy always 'yubikey:slot-id=9c'

   # The PIN, in RAM only, for the next two commands.
   read -rsp 'YubiKey PIN: ' P; printf %s "$P" > /dev/shm/yk-pin; unset P
   KMS='yubikey:pin-source=/dev/shm/yk-pin'

   # Root certificate, 10 years. The key blinks: touch it.
   step certificate create "Homelab Root CA" root_ca.crt --profile root-ca \
     --kms "$KMS" --key 'yubikey:slot-id=9c' --not-after 87600h

   # Keep a copy of the certificate on the key too (asks for the management key: Enter for the factory one).
   ykman piv certificates import 9c root_ca.crt

   # The intermediate: its key is made here, its certificate is signed by the root on the key. Touch again.
   # The template (the pki role puts it there) adds the name constraints from "What you need to decide first".
   head -c 36 /dev/urandom | base64 > /etc/step-ca/secrets/intermediate_password
   step certificate create "Homelab Intermediate CA" \
     /etc/step-ca/certs/intermediate_ca.crt /etc/step-ca/secrets/intermediate_ca_key \
     --template /etc/step-ca/templates/intermediate.tpl --ca root_ca.crt --ca-kms "$KMS" --ca-key 'yubikey:slot-id=9c' \
     --kty EC --curve P-256 --not-after 17520h \
     --password-file /etc/step-ca/secrets/intermediate_password
   cp root_ca.crt /etc/step-ca/certs/root_ca.crt

   # What step-ca (user `step`) may read.
   chown root:step /etc/step-ca/certs/*.crt /etc/step-ca/secrets/intermediate_*
   chmod 0644 /etc/step-ca/certs/*.crt; chmod 0440 /etc/step-ca/secrets/intermediate_*

   # The management key was the factory default until now: make it random, protected by the PIN.
   ykman piv access change-management-key --generate --protect

   shred -u /dev/shm/yk-pin
   step certificate inspect /etc/step-ca/certs/intermediate_ca.crt | grep -A3 'Name Constraints'   # your domains
   step certificate fingerprint root_ca.crt     # write this down: it is how clients pin the root
   ```
   Save `root_ca.crt` (public, safe to put anywhere) off the container, for example into the repo in a follow-up PR.
5. **Start step-ca** (laptop): `ansible-playbook site.yml --tags pki`. Then from any machine on the LAN with `root_ca.crt`:
   ```sh
   curl --cacert root_ca.crt https://192.168.9.163:9000/health     # {"status":"ok"}
   ```
   Clients must use the address or the name in `pki_dns_names` (`192.168.9.163`, `pki.home.arpa`); add a `pki.home.arpa` record in AdGuard if you want the name.
6. **Put a reminder in your calendar** for 22 months from now: renew the intermediate (below).

## cert-manager

step-ca's ACME provisioner is `acme`, so cert-manager needs no extra controller, only an ACME issuer that trusts the root. Nothing in this repo deploys Kubernetes, so none of this was applied or tested against a cluster; it is the manifest to use:

```yaml
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: homelab-ca
spec:
  acme:
    server: https://pki.home.arpa:9000/acme/acme/directory   # or the LAN address
    caBundle: <base64 -w0 root_ca.crt>                        # so cert-manager trusts step-ca's own certificate
    privateKeySecretRef:
      name: homelab-ca-account-key
    solvers:
      - http01:
          ingress:
            ingressClassName: <your ingress class>
```

- cert-manager's ACME issuer ignores `Certificate.spec.duration`; the CA decides, which is the 30-day default above. cert-manager renews on its own well before expiry.
- HTTP-01 means step-ca must be able to reach each hostname on port 80, so the names need LAN DNS. Wildcards and names that cannot be reached need DNS-01: step-ca only looks up the TXT record, but cert-manager needs a DNS provider solver to write it, and AdGuard is not one. Not set up here.
- Only names under `pki_permitted_domains` and addresses in `pki_permitted_ip_ranges` are issued; any other order is refused with `dns name "..." not allowed`.
- The cluster's nodes and your devices must trust `root_ca.crt` (the root, not the intermediate).

## mTLS client identities (Hermes)

Server certificates prove a service is who it says; client certificates prove the caller is. The callers that matter are Hermes and the services that call Hermes (Alertmanager, Scrutiny). Each gets one **JWK provisioner** in `pki_client_provisioners`, allowed only its own names under `pki_client_domain` (`client.home.arpa`):

```yaml
pki_client_provisioners:
  - name: hermes
    names: [hermes.client.home.arpa]
    key: {kty: EC, crv: P-256, x: "...", y: "...", kid: "...", use: sig, alg: ES256}   # public half only
```

Why it is fenced like this:

- **ACME cannot issue a client name.** The `acme` provisioner denies `client.home.arpa` and everything under it. Otherwise any LAN machine that passes HTTP-01 for some name could get a certificate from the same CA, and "signed by our CA" would mean nothing. Servers must still check *which* client connected (the certificate's name), not only that the chain verifies: nginx `ssl_verify_client on` plus a `map` on `$ssl_client_s_dn`, HAProxy `verify required` plus an ACL on `ssl_c_s_dn(CN)`.
- **One provisioner per client**, each allowed exactly its names: a leaked Hermes key mints Hermes, not Alertmanager.
- **No `encryptedKey` in `ca.json`.** step-ca publishes every provisioner's `encryptedKey` at `/provisioners` to anyone who can reach port 9000, which would invite an offline guess at its password. The private JWK stays with the client (SOPS on the Oracle side) and mints with `step ca token --key`.
- **`ca.json` belongs to Ansible.** `step ca provisioner add` edits it in place, and the next `--tags pki` run puts the template back: add provisioners here, never with the CLI.

Making one (laptop, with `step` installed). The commands below and the provisioner policies have not yet been run against a real step-ca; try them on a throwaway CA first:

```sh
step crypto jwk create hermes.pub.json hermes.key.json --kty EC --crv P-256 --use sig --no-password --insecure
# hermes.pub.json goes into pki_client_provisioners (key:); hermes.key.json into the client's SOPS file, then delete both
```

On the client, the first certificate and its renewal:

```sh
TOKEN=$(step ca token hermes.client.home.arpa --provisioner hermes --key hermes.key.json \
  --ca-url https://192.168.9.163:9000 --root root_ca.crt)
step ca certificate hermes.client.home.arpa hermes.crt hermes.key --token "$TOKEN" \
  --ca-url https://192.168.9.163:9000 --root root_ca.crt
step ca renew --daemon hermes.crt hermes.key --ca-url https://192.168.9.163:9000 --root root_ca.crt
```

Edge cases:

- **Renewal needs a live certificate.** If the client is off for longer than the certificate's life (7 days), `renew` fails; mint a new one with the JWK key (the step above). A client timer should do that on its own when `step certificate verify` fails.
- **A CA outage longer than the certificate's life breaks every mTLS path.** Renewal starts at two thirds of the life, so 7-day certificates give about 2 days of warning with the CA down. Lower the life only once the CA is watched.
- **Clocks.** Tokens live 5 minutes and certificates are back-dated 1 minute; a client clock that is minutes off fails to mint. Both ends run NTP (the CT uses the host's clock).
- **The Oracle ARM reaches the CA over WireGuard** (`192.168.9.0/24` is routed through `wg0`). It needs port 9000 open to it if CT 123 ever gets a firewall.
- **IP SANs.** Client certificates carry DNS names only. The Oracle tunnel address (`10.0.96.1`) is outside `pki_permitted_ip_ranges` and would be refused anyway.

## Renewing the intermediate (every two years at most)

Repeat the ceremony's intermediate block (a new password and key, a new certificate, signed with PIN and touch), then `systemctl restart step-ca` in the container. The same goes for a change to the permitted names: run `--tags pki` first so the template has them. Nothing that trusts the root changes. If the container's PIN, key or password is ever in doubt, do the same: a new intermediate costs one touch.

## Rollback

- **Stop issuing:** `pct exec 123 -- systemctl disable --now step-ca`. Certificates already issued stay valid until they expire (at most 90 days).
- **Take the key back from the container:** set `proxmox_host_ca_yubikey_product: ""`, run `--tags host`, then unplug and replug the key (the rule's effect on a key already plugged in is not undone by deleting the rule alone).
- **Remove the container:** `pct stop 123`, then `pct destroy 123 --purge` (yours to run: it is irreversible, and the intermediate key goes with it), then revert this PR.
- **If the root itself is compromised or lost:** make a new root on the key (`ykman piv reset` wipes it, after which the ceremony starts over) and replace trust everywhere. There is no shortcut, which is why the key needs both a PIN and a touch.

## If step-ca will not start

The unit's hardening has not been tried inside an unprivileged container. `journalctl -u step-ca` in the container names the restriction; the least necessary ones are `ProtectKernelLogs`, `ProtectClock` and `RestrictNamespaces`. step-ca also refuses to start if its own names (`pki_dns_names`) fall outside the permitted names: `DNS name "..." is not permitted by any constraint`.

## Not done yet

- A Proxmox firewall file for CT 123 limiting port 9000 to the LAN and the Oracle tunnel. The firewall task in `roles/proxmox_host` is written for CT 121 only, so this needs it made general first.
- **Backups.** The agreed backup design (the-homelab, decision `backups-restic-and-vzdump`) dumps **all** guests and excludes by list, so CT 123 and its intermediate key will be in the weekly dump and, once restic is built, off-site. Add 123 to the off-site exclude list when that lands.
- Monitoring: no agent runs in CT 123 (no `base` role), so step-ca's logs stay in its journal. Once step-ca runs, a blackbox probe of `https://192.168.9.163:9000/health` would show the CA down before certificates start to expire. It cannot show the intermediate's expiry: step-ca's own 24-hour server certificate is always the earliest in the chain.
- The mTLS consumers themselves (Hermes' gateway, Alertmanager to the Hermes receiver, the gateway to Prometheus and coverage): proposed in the-homelab, `docs/research/2026-12-11-hermes-mtls-audit.md`.

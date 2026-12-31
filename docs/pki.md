# Private CA: a YubiKey root and step-ca as the online intermediate

One small LXC (CT 123, `pki`) runs [step-ca](https://smallstep.com/docs/step-ca/) as the **online intermediate CA**. The **root CA key lives on a YubiKey 5C Nano** plugged into the Proxmox host, handed to that container. Its main job is **mutual TLS for the paths Hermes uses**: Hermes on the Oracle ARM and the home services it talks to each get a short certificate, so a service can tell Hermes from any other machine on the LAN or the tunnel ([mTLS client identities](#mtls-client-identities-hermes)). ACME clients (Caddy, cert-manager if a cluster ever appears) can get server certificates from it too.

| Certificate | Validity | Private key | Renewed by |
|---|---|---|---|
| Root CA | 10 years (`87600h`) | YubiKey PIV slot `9c`, EC P-384, generated on the key and not exportable. **PIN and touch on every use.** | You, in about year 9 (a new root means re-distributing trust) |
| Intermediate CA | 2 years (`17520h`; the plan allows 1 to 3) | **The same YubiKey, PIV slot `9a`**, EC P-256, generated on the key. PIN once per session, no touch, so step-ca signs unattended | You, by the ceremony below, a month or two before it expires |
| Service certificates | **30 days by default; 24 h minimum, 90 days maximum** (step-ca refuses anything outside that) | Whoever asked | The ACME client, automatically |
| Client certificates (mTLS) | **7 days by default; 1 h minimum, 30 days maximum** | The client (Hermes, Alertmanager...) | An hourly timer on the client, with the certificate itself |

The validity of service certificates is a dial: start at 30 days, and once cert-manager renewals have run cleanly for a while, lower `pki_cert_default_duration` toward `24h`. Short certificates mean a leaked key expires on its own; they depend on the renewal automation being reliable, which is why the default is not 24 h on day one.

## What is automated and what is by hand

| | How |
|---|---|
| The container, its USB hand-over, the tools, step-ca's config and unit | Ansible: tags `host_pki`, `lxc`, `pki` (all laptop-only) |
| Creating the root key, signing the root and intermediate certificates | **By hand, once** (the ceremony). It needs your PIN and a touch of the key; Ansible never sees either. |
| step-ca itself | Built from source in CT 123 by the `pki` tag, with cgo, so it can use the YubiKey: Smallstep's binaries and `.deb` cannot, and Debian ships only the library. Pinned source sha256 and `go.sum`; Go 1.25 from trixie-backports; the toolchain is removed after the build |
| step-ca starting | Automatic once the ceremony has put three files in place; until then the unit is skipped, not failed |
| Service certificates | cert-manager (ACME), nothing by hand |

## What you need to decide first

1. **The root cannot be backed up.** A key generated on the YubiKey never leaves it. If the key is lost or broken, the root is gone and every device that trusted it has to be given a new one. At homelab scale that is an afternoon, and the alternative (generating the key off-device and importing it into two keys) trades that for a copy of the key existing outside the hardware. This design takes the first. If you would rather have a second key, say so before the ceremony: it changes step 1 of it.
2. **The key stays plugged in.** The intermediate's key is on it, so unplugging it stops step-ca, and every mTLS client certificate expires within its life (7 days). step-ca also has to be restarted after a replug: it keeps the card open, and pcscd in a container may not see the key come back.
3. **What the intermediate on the YubiKey buys, and what it costs.** Neither key can be copied: no dump, snapshot, USB drive or off-site copy holds one, and an evicted intruder can sign nothing more. What it does not stop: anyone with root in CT 123 or on the Proxmox host can sign **while they are in**, as with any CA that signs unattended, and what they sign outlives them. They can give themselves a certificate valid for up to 2 years. There is no revocation, and a new intermediate does not invalidate it, because clients trust the root: only a new root does. The cost is the PIN. A YubiKey has one PIV PIN for all slots, and step-ca needs it in a file (`/etc/step-ca/secrets/yubikey_pin`), so host root can read it. From then on the root is behind its touch policy only: it still cannot sign without someone pressing the key.
4. **The management key and the PUK live on paper, never on the key or in the container.** With `--protect`, the PIN would unlock the management key, and host root, holding the PIN, could overwrite any slot and destroy the root. Without it, the PIN signs but cannot change keys. The PUK resets a blocked or changed PIN. You need the management key for every intermediate renewal.
5. **Which names the CA may sign.** `pki_permitted_domains` (`home.arpa` and `lan.ahlooii.com`) and `pki_permitted_ip_ranges` (`192.168.9.0/24`) in `ansible/roles/pki/defaults/main.yml`. They are enforced twice: step-ca refuses any other name, and the ceremony writes them into the intermediate certificate as name constraints, so even a stolen intermediate key cannot sign `github.com` for the devices that trust your root. step-ca's own check allows a domain and **one** label under it (`svc.home.arpa`, not `a.svc.home.arpa`): add a deeper zone such as `lab.home.arpa` as its own entry. **Set the lists before the ceremony.** Widening them later means a new intermediate (one touch of the key). The root is left unconstrained, so a later change of domain costs a new intermediate, not a new root.
6. **CT 123's address.** `192.168.9.163` was the first choice, but on 2026-12-25 a phone held it: dnsmasq on OPNsense hands out `.10` to `.245`. `.246` is outside that range. The address is in `ansible/inventory.yml` and `ansible/roles/proxmox_host/files/123.fw`; a test compares the two.
7. **Oracle's way in.** OPNsense lets the Oracle tunnel reach only chosen ports on the LAN. Hermes needs a rule there: `10.0.96.1` to `192.168.9.246`, TCP `9000`. The router rewrites the source to its own `192.168.9.2`, so CT 123's firewall sees a LAN address and lets it in.

## First setup

Before you start, check that CT 123 and `192.168.9.246` are free: `pct list` and `qm list` on the host, and no lease or neighbour entry for the address. A ping is not enough: phones ignore it.

1. **Plug the YubiKey into the Proxmox host**, and no other Yubico key: the hand-over matches the model, not the serial (a YubiKey does not show its serial over USB unless reprogrammed). Find its product id:
   ```sh
   lsusb -d 1050:        # "ID 1050:0406 Yubico.com Yubikey 4/5 U2F+CCID": the product id is 0406
   ```
   It must match `proxmox_host_ca_yubikey_product` in `ansible/host_vars/proxmox/main.yml`. An empty value switches the hand-over off.
2. **Create the container and hand it the key** (laptop, in `ansible/`). `host_pki` writes the USB rule and the container's firewall, so it comes first: the container must never boot unfiltered. Run each with `--check --diff` before the real run, and give the container a minute to boot before the last one:
   ```sh
   ansible-playbook site.yml --tags host_pki
   ansible-playbook site.yml --tags lxc --limit pki
   ansible-playbook site.yml --tags pki
   ```
   Not the whole `host` tag: it applies everything else that is pending for the host. The `pki` run ends with "step-ca is installed and enabled but not running": expected until step 4.
3. **Check the key is visible inside the container** (on the host):
   ```sh
   pct exec 123 -- ls -l /dev/bus/usb/*/      # the YubiKey's node is owned by root; the others show nobody, read-only
   pct exec 123 -- ykman list                 # YubiKey 5C Nano and its serial
   ```
   If `ykman list` is empty, `pct exec 123 -- systemctl restart pcscd`; if it still is, restart the container (`pct reboot 123`). pcscd inside a container may not notice a key that was unplugged and replugged, since it gets no udev events there.
4. **The ceremony.** `pct enter 123` on the host, then:
   ```sh
   umask 077; mkdir -p /root/ceremony && cd /root/ceremony

   # PIN and PUK: change both from the factory values (123456 and 12345678). Write the PUK on paper.
   ykman piv access change-pin
   ykman piv access change-puk

   # Both keys on the key, while the management key is still the factory one:
   # the root (P-384, slot 9c): PIN and touch on every use;
   # the intermediate (P-256, slot 9a): PIN once per session, no touch, so step-ca signs unattended.
   step kms create --kty EC --crv P-384 --pin-policy always --touch-policy always 'yubikey:slot-id=9c'
   step kms create --kty EC --crv P-256 --pin-policy once --touch-policy never 'yubikey:slot-id=9a'

   # The PIN, where step-ca reads it. The ceremony uses the same file, which proves it is right.
   read -rsp 'YubiKey PIN: ' P; printf %s "$P" > /etc/step-ca/secrets/yubikey_pin; unset P
   chown root:step /etc/step-ca/secrets/yubikey_pin; chmod 0440 /etc/step-ca/secrets/yubikey_pin
   KMS='yubikey:pin-source=/etc/step-ca/secrets/yubikey_pin'

   # Root certificate, 10 years. The key blinks: touch it.
   step certificate create "Homelab Root CA" root_ca.crt --profile root-ca \
     --kms "$KMS" --key 'yubikey:slot-id=9c' --not-after 87600h

   # The intermediate certificate: the slot 9a key, signed by the root. Touch again.
   # The template (the pki role puts it there) adds the name constraints from "What you need to decide first".
   step certificate create "Homelab Intermediate CA" /etc/step-ca/certs/intermediate_ca.crt \
     --template /etc/step-ca/templates/intermediate.tpl \
     --kms "$KMS" --key 'yubikey:slot-id=9a' \
     --ca root_ca.crt --ca-kms "$KMS" --ca-key 'yubikey:slot-id=9c' --not-after 17520h
   cp root_ca.crt /etc/step-ca/certs/root_ca.crt
   chown root:step /etc/step-ca/certs/*.crt; chmod 0644 /etc/step-ca/certs/*.crt

   # Copies of both certificates on the key (Enter for the factory management key).
   ykman piv certificates import 9c root_ca.crt
   ykman piv certificates import 9a /etc/step-ca/certs/intermediate_ca.crt

   # A random management key, NOT protected by the PIN: write it on paper with the PUK, then clear the screen.
   MK=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'); echo "Management key: $MK"
   ykman piv access change-management-key -m 010203040506070801020304050607080102030405060708 -n "$MK"; unset MK

   ykman piv info                               # PIN tries remaining: 3/3 (step-ca refuses to start otherwise)
   step certificate inspect /etc/step-ca/certs/intermediate_ca.crt | grep -A3 'Name Constraints'   # your domains
   step certificate fingerprint root_ca.crt     # write this down: it is how clients pin the root
   ```
   Rehearsed on 2026-12-25 in CT 123 with throwaway keys on this YubiKey (firmware 5.7.4, AES-192 management key), which was then erased with `ykman piv reset`. Every command worked as written. The real ceremony followed on 2026-12-26, touch included. Without a touch, a signature fails after about 15 seconds with `smart card error 6982` and costs no PIN try: run it again.
   `ykman` cannot open the key while step-ca runs: stop step-ca first.
   Save `root_ca.crt` (public, safe to put anywhere) off the container, for example into the repo in a follow-up PR.
5. **Start step-ca** (laptop): `ansible-playbook site.yml --tags pki`. Then from any machine on the LAN with `root_ca.crt`:
   ```sh
   curl --cacert root_ca.crt https://192.168.9.246:9000/health     # {"status":"ok"}
   ```
   Clients must use the address or the name in `pki_dns_names` (`192.168.9.246`, `pki.home.arpa`); add a `pki.home.arpa` record in AdGuard if you want the name.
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
- HTTP-01 means step-ca must be able to reach each hostname on port 80, so the names need LAN DNS. DNS-01 is off, so there are no wildcard certificates.
- Only names under `pki_permitted_domains` and addresses in `pki_permitted_ip_ranges` are issued; any other order is refused with `dns name "..." not allowed`.
- The cluster's nodes and your devices must trust `root_ca.crt` (the root, not the intermediate).

## mTLS client identities (Hermes)

Server certificates prove a service is who it says; client certificates prove the caller is. Every caller and every server on an mTLS path gets its own **JWK provisioner**, in one of two zones:

```yaml
pki_client_provisioners: # callers, under client.home.arpa
  - name: hermes
    names: [hermes.client.home.arpa]
    key: {kty: EC, crv: P-256, x: "...", y: "...", kid: "...", use: sig, alg: ES256}   # public half only
pki_server_provisioners: # the servers they call, under mtls.home.arpa
  - name: gateway
    names: [gateway.mtls.home.arpa]
    key: {...}
```

Why it is fenced like this:

- **ACME cannot issue a name in either zone, or the CA's own name and address.** ACME only proves who holds an address at that moment. A LAN machine that takes over the gateway's address would pass HTTP-01, and one that posed as the CA could spend a client's one-time token on its own key. ACME certificates are also server-only, so none works as a client certificate.
- **The fences are certificate templates** (`acme.tpl`, `identity.tpl`). step-ca reads `allow` and `deny` lists only on the authority. On a provisioner in `ca.json` it ignores them without a word. `tests/pki_lab.py` runs the rendered config in a real step-ca and asks for certificates it must refuse: run it after every change here and before every step-ca upgrade.
- **`oracle-logs` can only write logs.** Alloy on the Oracle ARM presents `oracle-logs.client.home.arpa`; the gateway gives it `POST /loki/api/v1/push` on 9443 and nothing else, and gives that path to no one else. It can still write under any label, so a line's `host` is a claim, not proof. The lines go to a Loki of their own, `loki-oracle`: one small push can make a Loki run out of memory, whatever its limits say, so a broken-in Oracle server must not reach the homelab's.
- **An identity's names and usage are fixed.** Whatever Hermes' key asks for, the certificate says `hermes.client.home.arpa`, client only. A leaked Hermes key mints Hermes, not Alertmanager. Servers get the client usage too, because `step ca renew` presents the certificate itself.
- **Both sides must check the name, not only that the chain verifies.** Servers: nginx `ssl_verify_client on` plus a `map` on `$ssl_client_s_dn`. Clients: `gateway.mtls.home.arpa`, never the IP address, which ACME can issue to whoever holds it.
- **No `encryptedKey` in `ca.json`.** step-ca publishes every provisioner's `encryptedKey` at `/provisioners` to anyone who can reach port 9000. The private JWK stays with its owner (OpenBao) and mints with `step ca token --key`.
- **`ca.json` belongs to Ansible.** `step ca provisioner add` edits it in place, and the next `--tags pki` run puts the template back.

Making one (laptop, with `step` installed). These commands were run against a software step-ca on 2026-12-25, by `tests/pki_lab.py`:

```sh
step crypto jwk create hermes.pub.json hermes.key.json --kty EC --crv P-256 --use sig --no-password --insecure
# hermes.pub.json goes into pki_client_provisioners (key:); hermes.key.json into the client's entry in OpenBao, then delete both
```

On the client, the first certificate and its renewal:

```sh
TOKEN=$(step ca token hermes.client.home.arpa --provisioner hermes --key hermes.key.json \
  --ca-url https://192.168.9.246:9000 --root root_ca.crt)
step ca certificate hermes.client.home.arpa hermes.crt hermes.key --token "$TOKEN" \
  --ca-url https://192.168.9.246:9000 --root root_ca.crt
step ca renew --daemon hermes.crt hermes.key --ca-url https://192.168.9.246:9000 --root root_ca.crt
```

Edge cases:

- **Renewal needs a live certificate.** If the client is off for longer than the certificate's life (7 days), `renew` fails; mint a new one with the JWK key (the step above). A client timer should do that on its own when `step certificate verify` fails.
- **A CA outage longer than the certificate's life breaks every mTLS path.** The clients' timers renew once 34% of the life is used, so a healthy 7-day certificate survives an outage of at least 4.6 days. (`step ca renew --daemon` waits for two thirds, which leaves about 2 days.) Lower the life only once the CA is watched.
- **Clocks.** Tokens live 5 minutes and certificates are back-dated 1 minute; a client clock that is minutes off fails to mint. Both ends run NTP (the CT uses the host's clock).
- **The Oracle ARM reaches the CA over WireGuard** (`192.168.9.0/24` is routed through `wg0`). See "Oracle's way in" above.
- **IP SANs.** Client certificates carry DNS names only. The Oracle tunnel address (`10.0.96.1`) is outside `pki_permitted_ip_ranges` and would be refused anyway.

## Renewing the intermediate (every two years at most)

Rehearsed on 2026-12-25. `systemctl stop step-ca` first: it keeps the card open. `step kms create` never asks for the management key: without one it tries the factory key and fails. Hand it over in memory:

```sh
read -rsp 'Management key: ' MK; (umask 077; printf %s "$MK" > /dev/shm/mk); unset MK
step kms create --kty EC --crv P-256 --pin-policy once --touch-policy never 'yubikey:slot-id=9a;management-key-source=/dev/shm/mk'
rm /dev/shm/mk
```

This replaces the old key, so the old intermediate stops working at once. Then sign the new intermediate (touch). Set `KMS` first: without it `step` tries the factory PIN and spends a PIN try.

```sh
KMS='yubikey:pin-source=/etc/step-ca/secrets/yubikey_pin'
step certificate create "Homelab Intermediate CA" /etc/step-ca/certs/intermediate_ca.crt \
  --template /etc/step-ca/templates/intermediate.tpl --kms "$KMS" --key 'yubikey:slot-id=9a' \
  --ca /etc/step-ca/certs/root_ca.crt --ca-kms "$KMS" --ca-key 'yubikey:slot-id=9c' --not-after 17520h --force
chown root:step /etc/step-ca/certs/*.crt; chmod 0644 /etc/step-ca/certs/*.crt
ykman piv certificates import 9a /etc/step-ca/certs/intermediate_ca.crt   # asks for the management key
```
 Then `systemctl start step-ca`. The CA is down for those minutes; client certificates ride it out. The same goes for a change to the permitted names: run `--tags pki` first so the template has them. Nothing that trusts the root changes. If the PIN is ever in doubt, change it (`ykman piv access change-pin`) and the file. If CT 123 or the host was broken into, change the PIN and make a new intermediate, and a new root if they may have signed anything: a new intermediate alone does not invalidate it.

## Rollback

- **Stop issuing:** `pct exec 123 -- systemctl disable --now step-ca`. Certificates already issued stay valid until they expire (at most 90 days).
- **Take the key back from the container** (this stops the CA: the intermediate key goes with it): set `proxmox_host_ca_yubikey_product: ""`, run `--tags host_pki`, then unplug and replug the key (the rule's effect on a key already plugged in is not undone by deleting the rule alone).
- **Remove the container:** revert this PR first, or `ProxmoxGuestDown` and `ProxmoxGuestMissing` alert. Then `pct stop 123` and `pct destroy 123 --purge` (yours to run: it is irreversible). Both CA keys stay on the YubiKey; `ykman piv reset` erases them.
- **If the root itself is compromised or lost:** make a new root on the key (`ykman piv reset` wipes it, after which the ceremony starts over) and replace trust everywhere. There is no shortcut, which is why the key needs both a PIN and a touch.

## Limits

Anyone on the LAN can open ACME orders without proving anything, and step-ca keeps each one. About 30,000 orders used 256 MB of memory in a test, so the unit gets 1 GB, and a flood can still fill the 8 GB disk. To recover: `systemctl stop step-ca`, `find /etc/step-ca/db -mindepth 1 -delete` (keep the folder: `step` owns it), start it. Certificates already issued keep working.

**HTTP-01 proves only who holds an address at that moment.** ARP spoofing is possible on this LAN, so a machine that takes over the address of Proxmox or the router can get a valid server certificate for it. Do not install the root in browsers before that is fenced. The mTLS identities are not affected.

## If step-ca will not start

- **Fails at start with every condition met:** the `ExecStartPre` check found fewer than all PIN tries left. A wrong PIN in `/etc/step-ca/secrets/yubikey_pin` spends one try per start, and an unreadable file makes the YubiKey KMS try the factory PIN, so the unit refuses to start once a try is gone instead of blocking the PIN. One wrong start costs one try, seen in the rehearsal. Fix the file, then use the right PIN once to reset the counter: `ykman piv access change-pin`, with the same PIN as old and new. If the PIN is blocked, `ykman piv access unblock-pin` with the PUK. Then `systemctl reset-failed step-ca`, since systemd refuses a fourth start within 10 minutes, and start it. A key with firmware older than 5.3 prints no `3/3` total and never passes: drop the check if that is yours.
- **`pcscd` refuses step-ca:** Debian's pcscd asks polkit, which refuses services; the role runs it with `--disable-polkit` (`/etc/default/pcscd`).

The unit's hardening works inside the unprivileged container (rehearsal). step-ca also refuses to start if its own names (`pki_dns_names`) fall outside the permitted names: `DNS name "..." is not permitted by any constraint`.

## Not done yet

- **Backups.** The agreed backup design (the-homelab, decision `backups-restic-and-vzdump`) dumps **all** guests, so CT 123 will be in the weekly dump and, once restic is built, off-site. No key is in it, but the PIN file is; it is useless without the YubiKey. Excluding CT 123 off-site is still tidy: a rebuild is the ceremony's file steps, not a restore.
- **Monitoring of the CA itself.** No agent runs in CT 123, so step-ca's logs stay in its journal and a failed unit there does not alert. `ProxmoxGuestDown` covers the container, and `PrivateCaDown` a step-ca that does not answer `/health` for 10 minutes. The probe cannot show the intermediate's expiry: step-ca's own 24-hour server certificate is always the earliest in the chain.
- **The mTLS consumers.** They are in their own PRs, off by default. The order and the switches are in the-homelab, `wiki/services/private-ca.md`.

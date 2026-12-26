# pki_identity

Gets mTLS certificates for a host from the private CA (`docs/pki.md`) and keeps them renewed. Off while `pki_identity_list` is empty. Laptop only: `ansible-playbook site.yml --tags pki_identity`.

| On the host, for an identity `NAME` | What |
|---|---|
| `/etc/pki-identity/NAME/` | `tls.crt` (with the intermediate), `tls.key`, `root_ca.crt`. The consumer reads or mounts this folder |
| `/etc/pki-identity/NAME.jwk` | The provisioner's private key, root only. It can mint this one name |
| `pki-identity@NAME.timer` | Hourly. Renews once a third of the certificate's life is used, so a dead CA leaves more than 4 of the 7 days. Mints a new one with the JWK if it is missing, expired or not for the key beside it |

The consumer is reloaded only when the certificate changed; a failed reload is tried again on the next run. So is one whose `check` fails, for example because the port was taken when the container started: the unit then fails every hour until the consumer uses its certificate. A failed run leaves a valid certificate alone and fails the unit, which `SystemdUnitFailed` reports.

| Setting | Default |
|---|---|
| `name` | required; also the JWK's name in `pki_identity_jwks` |
| `cn` | required; the certificate's only name |
| `reload` | required; a shell command, run as root |
| `check` | `"true"`; a shell command, run as root when nothing is due. If it fails, the consumer is reloaded |
| `provisioner` | `name` |
| `owner`, `group`, `mode` (quoted) | `root`, `root`, `"0600"`; for `tls.key`. The certificate is always 0644 |

## Switch on: Hermes to the gateway

Needs: the root ceremony done, step-ca running, and the `host-monitoring` stack deployed with port 9443's files.

1. Commit the root certificate as `ansible/roles/pki_identity/files/root_ca.crt`.
2. Make the key pair (`docs/pki.md`, "Making one") for the provisioner `gateway`. The public half goes into `pki_server_provisioners`; run `--tags pki`. The private half goes into OpenBao, then delete the file. `just bao` logs in first if needed. The patch keeps the entry's other names and keys:

   ```sh
   jq '{pki_identity_jwks: {"gateway": tojson}}' gateway.key.json | just bao kv patch -mount=kv home/ansible/owner/proxmox -
   ```

3. Add to `ansible/host_vars/proxmox/main.yml`:

   ```yaml
   pki_identity_list:
     - name: gateway
       cn: gateway.mtls.home.arpa
       reload: docker exec hermes-homelab-gateway /docker-entrypoint.d/40-mtls.sh reload
       check: docker exec hermes-homelab-gateway /docker-entrypoint.d/40-mtls.sh check
   ```

4. Run `--tags pki_identity`. nginx opens 9443 without a restart; 9091 is untouched. The run fails if something else on the host holds 9443.
5. Check: `curl --cacert root_ca.crt --resolve gateway.mtls.home.arpa:9443:192.168.9.152 'https://gateway.mtls.home.arpa:9443/api/v1/labels'` must answer `400 No required SSL certificate was sent`.

The access log's `port` field tells the two ports apart: 9091 can close once nothing uses it. On 9443 only the certificate says who is calling: the router rewrites Hermes' source address.

## Roll back

Point the caller back at 9091 first. Then, on the host:

```sh
systemctl disable --now pki-identity@gateway.timer
systemctl reset-failed pki-identity@gateway.service 2>/dev/null   # a failed run would keep alerting
rm /etc/pki-identity/gateway/tls.* /etc/pki-identity/gateway.*   # keep the folder: the container has it mounted
docker exec hermes-homelab-gateway /docker-entrypoint.d/40-mtls.sh reload   # closes 9443
```

Empty `pki_identity_list` too, or the next run turns it on again.

## Tests

`tests/test_pki_identity.py` runs everywhere. `tests/mtls_gateway_lab.py` runs the script against a real step-ca and the real nginx config in Docker: run it after a change to either, and before a step-cli upgrade.

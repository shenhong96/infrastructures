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
2. Make the key pair (`docs/pki.md`, "Making one") for the provisioner `gateway`. The public half goes into `pki_server_provisioners`; run `--tags pki`. The private half goes, as one line of JSON, into `ansible/host_vars/proxmox/secrets.sops.yml`:

   ```yaml
   pki_identity_jwks:
     gateway: '{"kty":"EC", ...}'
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

## Switch on: the gateway to coverage

Needs the gateway section's steps 1 and 4 done. Coverage keeps answering on 8795; port 8796 is the same API for the certificate `gateway.client.home.arpa` only, from the same allowed addresses.

1. Key pairs for the provisioners `coverage` (in `pki_server_provisioners`, name `coverage.mtls.home.arpa`) and `gateway-client` (in `pki_client_provisioners`, name `gateway.client.home.arpa`). Private halves: `pki_identity_jwks.coverage` in `ansible/host_vars/vpn/secrets.sops.yml`, `pki_identity_jwks.gateway-client` in `ansible/host_vars/proxmox/secrets.sops.yml`.
2. A new file `ansible/host_vars/vpn/main.yml`. Coverage reads its certificate for every connection, so there is nothing to reload:

   ```yaml
   vpn_coverage_mtls_port: 8796
   pki_identity_list:
     - name: coverage
       cn: coverage.mtls.home.arpa
       reload: "true"
   ```

3. Add to the list in `ansible/host_vars/proxmox/main.yml`:

   ```yaml
     - name: gateway-client
       cn: gateway.client.home.arpa
       reload: docker exec hermes-homelab-gateway /docker-entrypoint.d/40-mtls.sh reload
       check: docker exec hermes-homelab-gateway /docker-entrypoint.d/40-mtls.sh check
   ```

4. Run `--tags pki_identity`, then `--tags vpn`.
5. Set `COVERAGE_MTLS: "on"` in `stacks/host-monitoring/compose.yaml` and merge. Check: `docker exec hermes-homelab-gateway cat /etc/nginx/upstream/coverage.conf` names port 8796, and `/coverage/` paths answer.

The gateway falls back to 8795 only when it starts or reloads with no usable certificate of its own. It says so in the container's log at a start, and in `journalctl -u pki-identity@gateway-client` after a reload. That unit then fails, and tries again every hour.

The access log's `upstream_addr` shows which port answered. Before 8795 closes, take this fallback out of `40-mtls.sh`: with nothing behind it, it would only hide the reason. If coverage's certificate is wrong or expired, `/coverage/` answers 502 and nothing else is affected. `journalctl -u episode-coverage-api` names the reason for a refused caller.

Back: `COVERAGE_MTLS: "off"`, merge. Then `vpn_coverage_mtls_port: 0` and `--tags vpn` close 8796.

## Switch on: the gateway to Prometheus

Needs `gateway-client` from the section above. The container `prometheus-mtls` serves port 9443 of `192.168.9.162`: only for the certificate `gateway.client.home.arpa`, only GET, only the query paths the gateway itself allows. Without a certificate it runs with no open port.

**This does not close port 9090.** Prometheus has one web configuration for all its callers, and Alloy on every machine, Grafana and the owner's Mac use 9090 without a certificate. So anyone on the LAN can still read Prometheus there, and write to it. What this adds: the gateway knows it is talking to the real Prometheus, and nobody on the way can read or change its answers.

1. A key pair for the provisioner `prometheus` in `pki_server_provisioners`, name `prometheus.mtls.home.arpa`. Private half: `pki_identity_jwks.prometheus` in `ansible/host_vars/monitoring/secrets.sops.yml`.
2. In `ansible/host_vars/monitoring/main.yml`, in the same list as `alertmanager`, then `--tags pki_identity`:

   ```yaml
   pki_identity_list:
     - name: prometheus
       cn: prometheus.mtls.home.arpa
       reload: docker exec prometheus-mtls /docker-entrypoint.d/40-mtls.sh reload
   ```

3. Set `PROMETHEUS_MTLS: "on"` in `stacks/host-monitoring/compose.yaml` and merge. Check: `docker exec hermes-homelab-gateway cat /etc/nginx/upstream/prometheus.conf` names port 9443, and `/api/v1/labels` answers through the gateway.

A wrong or expired certificate at Prometheus' side gives 502 on `/api/v1/` paths only. Back: `PROMETHEUS_MTLS: "off"`, merge.

## Roll back the Hermes port

Point the caller back at 9091 first. Then, on the host:

```sh
systemctl disable --now pki-identity@gateway.timer
rm /etc/pki-identity/gateway/tls.* /etc/pki-identity/gateway.*   # keep the folder: the container has it mounted
docker exec hermes-homelab-gateway /docker-entrypoint.d/40-mtls.sh reload   # closes 9443
```

Empty `pki_identity_list` too, or the next run turns it on again.

## Tests

`tests/test_pki_identity.py` and `tests/test_coverage_mtls.py` run everywhere. `tests/mtls_gateway_lab.py` runs the script, the real nginx configs and the real coverage API against a real step-ca in Docker: run it after a change to any of them, and before a step-cli upgrade.

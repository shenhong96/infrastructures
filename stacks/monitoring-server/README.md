# Monitoring server

## What lives outside this folder

- Data folders are on the Proxmox host's storage, bind-mounted into the container at the same path.
- The `base` role writes the exporters' credential files from the machine's SOPS secrets.
- `scrutiny.yaml` is read only at start: restart Scrutiny after changing it.
- `komodo_up` stays 0 until `base` has written the Komodo exporter's key.

## Behaviour to expect

- The guest telemetry alert has no static host list on purpose: some guests never sent node metrics and would alert forever.
- While the Komodo exporter can't read Core, it drops its other series, so only the exporter's own alert fires.
- Logs Drilldown patterns are held in memory for 3 hours and start empty after a restart.

## Disk alerts

The `Smart*` rules go to Hermes, batched per disk and repeated daily while the disk stays bad. The Oracle receiver sends the owner one message per alert, so a disk with two problems gives two; it drops a repeat within 3.9 hours. Everything else except the heartbeat stays in the digest.

**Merge order:** the Oracle receiver refuses a whole batch if it holds an alert name it does not know. The oracle change that adds the `Smart*` names must be live before this route is merged. The same goes for any new rule named `Smart...`. The heartbeat has its own batch, so a refused one never silences it.

This replaces Scrutiny's own notifications. Once a disk alert has arrived through Hermes, remove the notify URL from `/opt/scrutiny/config/scrutiny.yaml` and restart Scrutiny; its web page stays. What Scrutiny counts as critical and the rules do not see:

| Attribute | |
|---|---|
| 187 Reported uncorrectable errors | collected as `smart_reported_uncorrect`, but no rule uses it |
| 188 Command timeout | not collected on purpose: vendors pack its raw value |
| 10 Spin retry, 184 End-to-end error, 196 Reallocation events, 201 Soft read errors | not collected |
| NVMe error log entries | not collected |
| NVMe available spare | collected; it alerts only through the drive's own critical warning |

Scrutiny also judges non-critical attributes by failure rates seen in other people's disks. The rules use fixed limits, plus the drive's own verdict (`SmartHealthFailed`).

## Alertmanager to Hermes over mTLS

On since 2026-12-29. Off (`HERMES_MTLS: "off"`): plain HTTP to `10.0.96.1:18864` with the bearer. On: the same to `10.0.96.1:18865`, where Alertmanager shows `alertmanager.client.home.arpa` and accepts only `receiver.mtls.home.arpa`. The receiver keeps its name, so nothing is sent twice.

**The heartbeat takes this path.** If it stops for 15 minutes the owner is paged. So, in this order:

1. The Oracle receiver listens on 18865 with its certificate, and still on 18864. The firewall and OPNsense let `192.168.9.162` reach it.
2. The CA has the provisioner `alertmanager` for `alertmanager.client.home.arpa` (`docs/pki.md`; `pki_client_provisioners`, then `--tags pki`), and OpenBao holds its private half. Without `-method=patch`, a login that may not patch falls back to a write that drops the entry's other names:

   ```sh
   jq '{pki_identity_jwks: {"alertmanager": tojson}}' alertmanager.key.json | just bao kv patch -method=patch -mount=kv home/ansible/shared/monitoring -
   ```

3. A new file `ansible/host_vars/monitoring/main.yml`, then `--tags pki_identity`. Alertmanager reads the files for each connection, so there is nothing to reload:

   ```yaml
   pki_identity_list:
     - name: alertmanager
       cn: alertmanager.client.home.arpa
       owner: "65534"
       group: "65534"
       mode: "0400"
       reload: "true"
   ```

4. Try the path from the monitoring container before anything depends on it. The first command must print nothing: Alertmanager's user can read the key. The second must print `403`, the receiver's answer to a missing bearer:

   ```sh
   docker exec alertmanager sh -c 'cat /etc/pki-identity/tls.key > /dev/null'
   cd /etc/pki-identity/alertmanager && curl -sS -o /dev/null -w '%{http_code}\n' --cacert root_ca.crt --cert tls.crt --key tls.key \
     --connect-to receiver.mtls.home.arpa:18865:10.0.96.1:18865 -X POST https://receiver.mtls.home.arpa:18865/alertmanager
   ```

5. Set `HERMES_MTLS: "on"` and merge. Within 10 minutes check that `docker logs alertmanager` has neither `hermes stays plain` nor `Notify` errors.
6. Close 18864 last, after some days, and only when Scrutiny no longer uses it. Take the plain fallback out of `alertmanager-start.sh` first.

**Back:** `HERMES_MTLS: "off"`, merge. Held alerts go out on the plain path. This works only while 18864 is open.

If Alertmanager cannot use the certificate files when it starts (missing, damaged, or a key that does not match), it stays plain and says why in its log. Start it again once they are repaired: it does not switch by itself. The check takes 3 seconds. If the certificate expires, or the receiver's does, nothing is delivered and the owner is paged after 15 minutes; alerts still firing are delivered once it is repaired.

`tests/mtls_alertmanager_lab.py` runs this against the real Alertmanager. Run it before an Alertmanager upgrade: that a renewed certificate needs no reload is a property of the version.

## The Oracle server's own Loki

`loki-oracle` holds the logs of `oracle-arm` and nothing else. Alloy there pushes through the gateway (`docs/pki.md`); Grafana has it as the data source `loki-oracle`.

It is separate because Loki unpacks a push before it checks any limit. A push of 0.5 MB with 5 million empty entries killed a Loki with 1 GB. A tenant in the homelab's Loki would not have stopped that.

- **Memory:** 1 GB. With 512 MB it restarted again and again after 80,000 fresh lines.
- **Network:** its own. It cannot reach the other containers, the LAN or the internet, only what CT 122 itself listens on. Everything that reads it uses `192.168.9.162:3101`. The LAN firewall lets only the gateway in there (`122.fw`, `--tags host`).
- **Its own log is not in Grafana:** `pct exec 122 -- docker logs --tail 50 loki-oracle`.
- **Same image as `loki`:** change both lines together; a test compares them.

No logs from `oracle-arm`? Look in this order:

1. On `oracle-arm`: `systemctl status alloy`, then the certificate and its renewal timer.
2. The WireGuard link between `oracle-arm` and home.
3. `loki-oracle`: its log, and `up{job="loki-oracle"}`.
4. The gateway's log in Grafana, `{service_name="hermes-homelab-gateway"}`. It logs refused pushes only, and nothing at all when the TLS handshake fails.

Alloy waits and tries again on a 429 or a 5xx. On any other refusal it throws those lines away and goes on. The journal on `oracle-arm` has about a month. Loki refuses lines older than a week.

**Before you revert this,** stop Alloy on `oracle-arm`. Without the push path the gateway answers 403.

## Upgrades

After a Komodo upgrade, check the stage names in `komodo-exporter/exporter.py` (`STAGES`) against Komodo's log stages.

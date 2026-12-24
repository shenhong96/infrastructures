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

## Prometheus over mTLS

`prometheus-mtls` is for the read-only gateway only (`ansible/roles/pki_identity/README.md`). It does **not** close port 9090, which stays open to the LAN without a password, remote write included.

## Upgrades

After a Komodo upgrade, check the stage names in `komodo-exporter/exporter.py` (`STAGES`) against Komodo's log stages.

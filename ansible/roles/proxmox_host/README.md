# Proxmox host

## Backup and batch job alerts

- **Off-site job:** add its `{batch, max_age_seconds}` entry to `proxmox_host_offsite_backup_jobs` in the same change that enables the job. The job reports through `job-prom` with a batch named `offsite-*`, and alerts until its first success.
- **SnapRAID:** the weekly run must be wrapped in `job-prom` in root's crontab, which is in SOPS because it holds a ping URL.
- **Removed guest:** delete its two `vzdump-<vmid>-*.prom` files from the textfile folder by hand.

## Monitoring

- The metrics exporter's Proxmox API token is made once by hand (`pveum user token add`) and kept in the monitoring machine's SOPS secrets. The role never sees it.
- The host's Alloy sends no node metrics; those come from the node-exporter in `stacks/host-monitoring/`.
- The disk health collectors need a laptop run of `--tags host_monitoring`. A merge only deploys the alert rules.

# infrastructures

Config-as-code for the homelab: Ansible for the machines, Komodo for the apps, OpenBao for secrets (SOPS with age for the few that create it).

> **Status:** a merge to `main` deploys (see [Deploys](#deploys-results-and-the-emergency-stop)). Rebuild and restore steps are added as they start working; until then they're marked pending.

## Layout

| Folder | What it owns |
|---|---|
| `ansible/` | The Proxmox host, the containers, the OS inside each one, and the three apps that aren't in Docker (GitLab, Jellyfin, Nextcloud). Runs from your Mac. |
| `komodo/` | Komodo's own settings: servers, the resource sync, the 5-minute deploy job. |
| `opnsense/` | The router's aliases, Unbound host overrides and their aliases, Unbound query forwards and DNS over TLS, WireGuard, Monit, dnsmasq DHCP (ranges, options, general settings), NAT (port forwards, outbound rules) and firewall filter rules, as encrypted state applied through its API. You run it from your Mac on the LAN; a merge applies nothing. See `opnsense/README.md`. |
| `tailscale/` | The tailnet's policy file, DNS and settings, applied through Tailscale's API. You run it from your Mac; a merge applies nothing. See `tailscale/README.md`. |
| `cloudflare/` | The Cloudflare zone: DNS, the geoblock rule, the tunnel and Access. Terraform Cloud plans it after a merge that touches it; you confirm the apply there. |
| `stacks/<project>/` | One folder per Compose project as it runs today: `compose.yaml`, `komodo.toml`, and `secrets.bao` where it has secrets. Flat, not grouped by machine. |

This repo is public. Its secrets are in OpenBao, and the few in the repo are SOPS-encrypted; nothing secret is ever committed in plain text.

## Setup on a fresh clone

Checked with sops 3.12.2, age 1.3.1, gitleaks 8.30.0, ansible-core 2.20.1 and ansible-lint 26.1.1.

```sh
git config core.hooksPath .githooks   # every clone: turns on the secret checks
cd ansible && ansible-galaxy collection install -r requirements.yml -p collections
```

## SSH host keys and new containers

Ansible trusts only the keys pinned in `ansible/known_hosts`; none is learned on first use.

- **After rebuilding a container** (new host key): read the new key over the already trusted channel (`ssh proxmox 'pct exec <vmid> -- cut -d" " -f1,2 /etc/ssh/ssh_host_ed25519_key.pub'`), replace that machine's key in `ansible/known_hosts`, check the diff and commit.
- **The Windows PC's line** doesn't come from Proxmox: regenerate it by hand with `ssh <pc> type C:\ProgramData\ssh\ssh_host_ed25519_key.pub`.
- **A new container** has no key to pin yet, so bootstrap it through the host with `-e container_connection=pct` (needs `paramiko`). Normal runs use each container's own sshd, which is much faster per task.

## Secret checks

`.githooks/pre-commit` refuses a commit when:
- gitleaks finds a possible secret in the staged changes;
- a staged `*.sops.*` file has any plaintext value or no SOPS metadata. It checks the staged copy, so encrypting a file after `git add` doesn't help: stage it again;
- a file that must never be committed is staged (`.env`, `secrets.env`, key files, Terraform state, `cryptkey`), or anything contains ansible-vault data.

After changing the hook, check it by hand with fake values only. Each of these must be refused:
1. a plaintext `x.sops.env` containing `DB_PASS=fake`;
2. a private key: `ssh-keygen -t ed25519 -N '' -f deploy_key`, then stage `deploy_key`;
3. `y.sops.env` staged in plaintext, then encrypted with `sops -e -i` without staging it again.

A valid encrypted `.sops.yaml` and `.sops.env` must still commit cleanly. GitHub push protection is the second line of defence if the hook is ever skipped.

## Secrets

Two age keys, set in `.sops.yaml` (the first matching rule wins):

| Key | Lives in | Opens |
|---|---|---|
| `admin` | your Mac (`~/.config/sops/age/keys.txt`, via `SOPS_AGE_KEY_FILE`), Bitwarden, one offline copy | everything |
| `lab` | stored encrypted as `lab_age_key` in `ansible/group_vars/all/secrets.sops.yml`; Ansible puts it on each Komodo agent machine (pending, Phase 3) | the encrypted files under `stacks/`, except `stacks/komodo/` |

**Editing a secret:** `sops <file>` opens it decrypted in your editor and encrypts it again on save. Create a new secrets file the same way, at its final path, so the right rule picks its keys.

**App secrets are in OpenBao:** a stack names them in `secrets.bao`: the KV path and version on the first line, then one variable name per line. Before a deploy `komodo-fetch-env` writes `secrets.env` from exactly that version. If it can't, the deploy stops and the running service keeps its old values. A new value needs a new version in OpenBao and a PR with its number. A second file `<name>.bao` becomes `<name>.env` and reads the path `<stack>-<name>` (firefly has one). A value can't be empty: put a blank setting in `compose.yaml` as `NAME=`.

**Whole config files in OpenBao:** SmokePing's two are base64 values in the `aio` entry. `stacks/aio/smokeping/cont-init/secret-files` decodes them inside the container. AdGuard's config is only a recovery copy at `home/stacks/apps/adguard`; no deploy reads it.

**Log in to OpenBao:** needs [`just`](https://github.com/casey/just), `bao` and `jq`. Each command opens the tunnel if it is closed; it stays open in the background until `just bao-logout`.

| Command | What it does |
|---|---|
| `just bao-login` | Asks for the owner's password and code, or shows how long the login still lasts (one hour at most). Ansible and the router tools then use it |
| `just bao kv list -mount=kv home` | Runs any `bao` command, and logs in first if needed |
| `just bao-ui` | Opens the web UI in your browser; you log in there, and sign out there |
| `just bao-logout` | Revokes the command line's login and closes the tunnel |

**Machine secrets and Komodo's own are in OpenBao too:** `ansible/host_vars/<host>/bao.yml` names the KV path and the variables, and Ansible reads a value when a task uses it. A new value needs no PR: change it with `bao kv patch`, then run the tag. Merges use the runner's own login, which opens only `home/ansible/shared/`. A laptop run that needs a secret needs, once, `ansible-galaxy collection install -r requirements.yml -p collections` and `hvac` in Ansible's Python, and each time `just bao-login`, and on macOS `export no_proxy='*'` (without it macOS kills Ansible's workers). If OpenBao is down, such a run stops and changes nothing.

**Still in SOPS:** what creates OpenBao, and the `lab` key with some unused names in `group_vars/all`. The router's state is in OpenBao too, see `opnsense/README.md`. No stack uses `komodo-decrypt-env`, `komodo-decrypt-files` or `tools/sops-blob` any more; they stay for now so that a revert works.

**Where the secrets came from:** moved from ansible-vault on 2026-09-29, with values unchanged: 58 keys, the disk key (`cryptkey_b64`, base64), AdGuard's config (encrypted) and `crypttab` (plaintext: device paths and a key-file path only). 33 keys weren't carried over: Oracle-Arm, the workstation, thanos and kubernetes groups, `mysql_db`, and values nothing uses or that belong to guests that no longer exist. App values are provisional until Phase 3 compares them with what's running.

**If a key leaks:**
1. Make a new key and put it in `.sops.yaml`.
2. Run `sops rotate -i --rm-age <leaked key> --add-age <new key> <file>` on every file the leaked key could open. This gives each file a new data key; `sops updatekeys` alone isn't enough, because the leaked key could still recover the old data key from git history.
3. Change the secret values themselves, then commit and push: the old values stay readable in the history.
4. Put the new key where it lives: `admin` in `keys.txt`, Bitwarden and the offline copy; `lab` by re-running Ansible's `base` role (pending).

## GitLab, Jellyfin and Nextcloud: what a rebuild gives back

The `gitlab`, `jellyfin` and `nextcloud` roles put the software and its config files back; they don't restore data. Ansible on a fresh container gives you a working install with empty content.

- **GitLab and Jellyfin:** GitLab's data (`/var/opt/gitlab`) and Jellyfin's library database and settings (`/var/lib/jellyfin`, `/etc/jellyfin`) live only on the container's root disk. Only a CT dump restores them. A fresh install gives empty apps.
- **Nextcloud fallback:** the role installs the stack and, only if `/var/www/nextcloud/occ` is missing, the 30.0.4 code (sha256 checked). It never touches `config.php`, the data folder or `/var/lib/mysql`. Then restore a database dump if there is one; if not, run `occ maintenance:install` and `occ files:scan --all`. Shares, calendars and contacts are lost that way.

## Proxy: what a rebuild gives back

The `proxy` and `base` roles put the files Caddy reads back; Komodo runs the stack (`stacks/proxy/compose.yaml` and `Dockerfile`, from its own clone), so Ansible places neither. A deploy never builds, because the image already exists: rebuilding it is a deliberate `docker compose build`. The `caddy2-filter` plugin is what injects the theme-park CSS.

- **What Ansible delivers:** under `/opt/caddy/` the `conf/Caddyfile` from `stacks/proxy/`, the empty `data/` and `config/` folders, and `.env` (from the `proxy` entry in OpenBao, root-only). The Caddyfile holds no secret: the Cloudflare token and the ACME email come from `.env` as `{env.CF_API_TOKEN}` and `{env.ACME_EMAIL}`.
- **Private sites:** extra sites that don't belong in a public file come from the secret `proxy_private_caddy_b64`, written to `conf/private.caddy`.
- **First start (one-off, ad hoc, before Komodo owns it):** from a clone of the repo, `cd stacks/proxy && docker compose -p proxy up -d --build` (the compose file's `.env` is `/opt/caddy/.env`, an absolute path). It builds the pinned Caddy 2.8.4 with the Cloudflare DNS and caddy2-filter plugins. With an empty `data/` Caddy asks Let's Encrypt for a new `*.ahlooii.com` wildcard by DNS-01, which takes one to three minutes.
- **Changing the Caddyfile:** run `--tags proxy`; the handler reloads Caddy in the running container. A changed `.env` (a new token) needs a Komodo redeploy of `proxy` (or `up -d` from its clone): an env file is read only when the container is created.
- **Secrets:** the two keys in `.env` are `CF_API_TOKEN` and `ACME_EMAIL`. Caddy's certificate and ACME account (`/opt/caddy/data`) are not in the repo; they are re-issued on their own.
- **Container:** Ubuntu 24.04 with Docker 29 needs the raw key `lxc.mount.entry: /dev/null sys/module/apparmor/parameters/enabled none bind 0 0` in the inventory, as on `apps`, or `docker run` fails on the AppArmor check.

## VPN stack: what's in git

The media stack on `vpn` (CT 118: the `vpn` WireGuard container, qBittorrent and the arr apps in its network, and their neighbours) is Komodo's `vpn` stack in files-on-server mode: Komodo deploys `/root/docker-compose.yml` on the machine (project `root`). The `vpn` role puts that file and the tunnel config in place; it never restarts a container.

- **What Ansible delivers:** `/root/docker-compose.yml` from `ansible/roles/vpn/templates/docker-compose.yml.j2` (outside `stacks/` because a files-on-server folder holds only `komodo.toml`), and `/root/wireguard/config/wg_confs/wg0.conf` (the container's `/config/wg_confs/wg0.conf`) from `templates/wg0.conf.j2`. The keys and the tunnel address are `vpn_wg_*` in `host_vars/vpn/secrets.sops.yml`; the routes and the kill-switch in `PostUp`/`PreDown` are plain in the template.
- **Changing them:** edit the file in git, then `ansible-playbook site.yml --tags vpn` from the laptop (a merge doesn't apply it). Then redeploy `vpn` in Komodo for a compose change, or restart the `vpn` container for a tunnel change (that restarts everything in its network too). An edit made on the machine is overwritten by the next `--tags vpn` run.
- **Not in git:** the apps' own config under `/root/<app>`, and the rest of `/root/wireguard/config` (`myannonymous.sh` is one of `base`'s secret files).
- **Outside the repo:** the second torrent client runs outside the tunnel, so its torrent port must be forwarded on the router. Compose still reads `/root/.env` on the machine for interpolation.

## Private CA

CT 123 (`pki`) runs step-ca as the online intermediate CA. Both CA keys, the root and the intermediate, are on one YubiKey plugged into the Proxmox host (step-ca is built from source for that). It issues mTLS client certificates (Hermes) and, over ACME, server certificates. Setup, the by-hand root ceremony, renewal and rollback are in [docs/pki.md](docs/pki.md). Laptop only: `host_pki`, `lxc --limit pki`, then `pki`.

## Monitoring: the telemetry agent

Every machine runs the same Grafana Alloy agent from `stacks/monitoring/`; it sends to Prometheus and Loki on the monitoring container (`stacks/monitoring-server/`), and the Grafana there shows the **Homelab · Machines & containers** dashboard. So far on `vpn`, `apps`, `gitlab`, `nextcloud` and `proxy`.

- **What it collects:** the machine (CPU, memory, disks, network, load, pressure, from the node_exporter built into Alloy: no separate exporter), each Docker container (CPU, memory against its limit, network, uptime, OOM kills), every container's logs, and its own health. Every series and log line carries `host`, `host_kind` and `vmid`.
- **Why it runs with the machine's network, processes, `/proc`, `/sys` and `/`:** so the numbers are the machine's, not the Alloy container's. Inside an LXC the `/proc` bind carries lxcfs, so memory and CPU are the LXC's share. Containers that share a network (host, or another container's) each show that network's total.
- **Why every 60s when the panels draw at 5 minutes:** Prometheus forgets a series 5 minutes after its last sample, so a 5-minute scrape would leave gaps.
- **Adding a machine:** add `stacks/monitoring/hosts/<name>.yaml` and a `[[stack]]` named `monitoring-<name>` in `stacks/monitoring/komodo.toml`; `tests/test_monitoring.py` checks the two match. For a container, also add it to the map in `stacks/host-monitoring/lxc-cpu/metrics.sh`.
- **Adding a signal:** a new file in `stacks/monitoring/modules/` with one `declare` block, one block in `config.alloy`, and its `config_files` entry on every stack.
- **Changing a dashboard:** edit `tools/build_dashboards.py`, run it, commit the JSON. Grafana won't save an edit made in its UI.
- **A new metric:** the relabel rule in `stacks/monitoring/modules/host.alloy` is an allowlist. A panel or alert that needs another metric must add it there.
- **Finding log lines:** in the dashboard's Logs row, **Filters** narrows by any label (compose project or service, container, stdout/stderr, group). Add one from the bar, or from a line's details with the magnifier on a label. **Level** narrows by the level Loki detected, and **Search** by a case-insensitive regex. All three panels follow them. **Open in Logs Drilldown** (the Logs panel's link) takes the same machine and filters to Grafana's Logs Drilldown, which groups lines into patterns. Every line also carries `service_name` (the compose service, else the container), which Drilldown lists lines by.
- **Grouping containers across stacks:** give a container the label `homelab.group=<name>` (say `media` or `infra`) and its lines carry `group`, which Filters offers. Keep to a handful of names: each one adds streams to Loki.
- **Keeping a container's logs out:** give it the label `homelab.logs=false`.
- **Next, roughly in order:** the Proxmox host's own agent; `fileserver` and `media`, once they run the Komodo agent; the Proxmox host with `prometheus-pve-exporter` for every guest; machine logs from the journal; per-container disk I/O; Grafana alerts (an agent stale for 10 minutes, a disk over 90%, an OOM kill). Most need your `gate-change` label.

## Merging

Every PR gets two required checks: `ci` (the tests in four shards, `ansible-lint`, the playbook syntax check, `docker compose config` per stack) and `gate` (the security policy, run from `main`'s code; its comment lists what blocks and what to look at). A PR need not be up to date with `main`: the gate re-checks every open PR when a merge changes `policy/`, and `ci` runs on `main` after each merge. So a batch of independent PRs merges back to back: review each green one and merge it, with no update from `main` and no wait. Only the owner can merge (`main-owner`'s update rule). GitHub's auto-merge never completes under that rule, even when the owner enabled it and approved the PR, so merge directly.

A change to the gate's own files needs the owner's `gate-change` label or `/gate-change` comment after the last push that changed the PR's diff; an update from `main` that leaves the changed files identical carries it over.

## Cloudflare

`cloudflare/` is applied by Terraform Cloud (org `ahlooii`, workspace `cloudflare`), never from a laptop: a merge that touches it starts a plan, and nothing changes until you confirm it there. PRs get no plan, on purpose: a plan runs with the Cloudflare token, so it only runs on merged code.

- The API token and the Access email lists are workspace variables in Terraform Cloud. Proxied-origin IPs, emails and tokens always come from variables, never from code.
- The tunnel token and the Access service token are sensitive outputs: read them from the workspace's latest state in Terraform Cloud.
- The tunnel is the only way in to what it fronts: don't add a direct route around it.
- The `kasm` Access application is deliberately not in Terraform: it lives only in the dashboard.

## Deploys: results and the emergency stop

After a merge, Komodo deploys the changed stacks and Semaphore applies the Ansible tags `base`, `samba`, `gitlab`, `jellyfin`, `nextcloud` and `proxy`, each within 5 minutes. A reporter on `control` (`ansible/roles/semaphore/files/reporter.py`, every minute) posts the result on each commit:

- **`deploy/stacks`** (Komodo) and **`deploy/ansible`** (Semaphore): `pending`, then `success` or `failure`. Merges that land together share one run; the earlier ones say `in a1b2c3d's run: …`. A deployed stack gets 5 minutes to turn healthy.
- **`error` means nothing ran:** a schedule or the runner is off, or a task stopped before or during its run. It isn't a failed change: don't revert it. Tap Run on `apply` in Semaphore, or wait for the next reconcile.
- **Each status links to the run's log** on the LAN: Semaphore at `192.168.9.161:3000`, Komodo at `192.168.9.151:9120`. They open from the phone with Tailscale on. The description is fixed wording; logs never leave the lab.
- **Gotify** (app `deploys`) pushes the same line and link on `failure` or `error`. **Trust only links to those two addresses**: a status or push that links anywhere else isn't from the reporter.
- **Off:** `systemctl disable --now reporter.timer` on `control`, until the next `--tags control` run.
- **What a merge doesn't apply:** roles under the other tags (`host`, `lxc`, `komodo`, `periphery`, `tailscale`, `control`, `github`, `vpn`), `base` on the Proxmox host, and SOPS edits. The gate's comment lists them under "Needs a laptop run"; apply with `ansible-playbook site.yml --tags <tag>` from the laptop.

### Emergency stop

From the phone, over Tailscale. Both switches are in the lab, so they work even if the GitHub account is taken over. Merges still land; nothing applies them.

1. **Komodo:** switch off the `reconcile` procedure's schedule. Nothing switches it back on by itself: the main sync never reads `komodo/procedures.toml`.
2. **Semaphore:** switch off the runner `control` on the Runners page. Switching off the `apply` schedule doesn't stop it (2.19.12). Tasks then fail with "no runners available", and their commits get `error`.

Switching back on applies everything merged in the meantime, so check `main` first, then tap Run on `apply`: a failed task isn't retried by itself. After reverting a bad merge, restart `semaphore-runner` on `control`; that wipes what the bad run left in its tmp.

## Things the code doesn't show

- **Users and keys:** `base` manages no users and no SSH keys beyond Ansible's login keys. One-off fixes run as ad-hoc commands.
- **Proxmox dumps:** `__backup.changelog` lives in the dump folder on purpose, so restic backs it up with the dumps.
- **Samba:** a rebuild doesn't restore the shared data. `samba_smbpasswd` (OpenBao) holds one `pdbedit -L -w` line per user.
- **Tailscale:** the role doesn't manage a node's identity; that comes back only from a CT dump.
- **GitLab runner:** the `gitlab` role doesn't manage the runner container.
- **AdGuard** writes its own config on the machine. That live copy isn't in this repo, so a repo change doesn't reach it.
- **PhotoPrism:** no memory or swap limit is set, on purpose: indexing large files can crash it. Keep its database off USB sticks and network shares.
- **canary-secret:** its fake value must appear nowhere in Komodo's update logs or stored config.

## Not working yet

Rebuilding from scratch, and backups and restores. Each section is added here once it has been shown to work.

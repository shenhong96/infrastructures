# Private Podcast Feed (CT 125, `media-feed`)

One minimal Debian 13 LXC (CT 125, `media-feed`) serves a flat, read-only directory of hardlinked
audio files and one generated feed per book over **Tailscale Funnel**, allowing any standard podcast
client (such as Apple Podcasts "Follow a Show by URL...") to subscribe once without a VPN app on
the listener's device.

Audiobookshelf on CT 111 remains private on the tailnet.

## Security Boundaries

| Layer | Control |
|---|---|
| **No app server** | Tailscale's built-in static file server only (`tailscale funnel --bg --set-path=/<32-hex-token> /srv/feed`). No web app, no runtime, no upload (`POST`) handler. |
| **Read-only subset of storage** | Selected files are hardlinked into `/mnt/storage/podcast-feed/` on the Proxmox host (zero extra disk space, no symlinks, no dotfiles) and bind-mounted `ro=1` at `/srv/feed`. |
| **Minimal unprivileged LXC** | Debian 13 (`trixie`), `unprivileged: 1`, 256 MB RAM, `openssh-server`/`postfix`/`cron` purged, `container_connection: pct`. |
| **Unprivileged userspace Tailscale** | `tailscaled` runs as dedicated non-root user `podfeed` with `--tun=userspace-networking`, `ProtectSystem=strict`, `CapabilityBoundingSet=`, `NoNewPrivileges=yes`, and daily `unattended-upgrades` including `origin=Tailscale,codename=trixie` (`--force-confold` keeps `/etc/default/tailscaled`). |
| **Tailnet ACL isolation** | Node must carry **only** `tag:public-feed` (enforced by Ansible before enabling Funnel), `--accept-routes=false`, `--accept-dns=false`, `--ssh=false`. Tailnet policy denies `tag:public-feed` access to all peers and LAN subnet routes (`192.168.9.0/24`). |
| **Proxmox LXC firewall (`125.fw`)** | `policy_in: DROP`, `policy_out: DROP`, `macfilter: 1`, `ipfilter: 1` (`192.168.9.247`), `dhcp: 0`, `ndp: 0`, `radv: 0`. Drops all non-public IPv4 and all IPv6 (`::/0`) before permitting outbound public UDP and TCP `53,80,443`. Uses public DNS (`1.1.1.1`, `1.0.0.1`). Ansible refuses to enable Funnel unless `pve-firewall` is `enabled/running` and CT 125's options enforce default-drop + `ipfilter`, `net0` has `firewall=1`, and the live `125.fw` matches the repo. |
| **Health monitoring** | Host timer `podcast-feed-health.timer` (every 5 min) runs `/usr/local/bin/podcast_feed_prom.py` to check that at least one book feed is published, `tailscaled` is running and online, and Funnel is configured, without exposing the token. It exports `homelab_podcast_feed_up`; `PodcastFeedDown` fires when that is 0 or missing, or not refreshed for 30 minutes. It stays 0 until the first book is published. |
| **No secrets in git** | The 128-bit Funnel path token lives only in `/etc/podcast-feed/token` (`0600`) inside CT 125 and `/etc/podcast-feed/manifest.toml` (`0600`) on Proxmox. Back up the token and `feed.secret` in OpenBao or a password manager so a rebuild keeps the same URLs. |

> **Note on `lan_guard`:** As with CTs 123 and 124, do **not** enroll CT 125 in `lan_guard.py`—it
> would replace the strict `125.fw` rules.

> **Known limit: ARP.** `cluster.fw` has `ebtables: 0`, so Proxmox filters CT 125's IP traffic but not
> its ARP. `tailscaled` runs without capabilities, but an attacker who becomes root inside CT 125
> could forge ARP on `vmbr0` and disrupt or intercept LAN traffic. Closing this needs `ebtables: 1`,
> which affects every guest, so it is a separate change.

## Step 1: Lock Down the Tailscale Policy & Enable HTTPS First

> **Prerequisites:** Enable **MagicDNS** and **HTTPS Certificates** in your tailnet settings
> (Tailscale admin console → DNS, or via `tailscale/tailnet.py` `settings`). Without HTTPS
> enabled on the tailnet, `tailscale funnel` cannot issue a TLS certificate.

> **Critical:** Tailscale ACL rules are additive. A default `src: ["*"]` rule still matches
> `tag:public-feed` and would let a compromised container reach `192.168.9.0/24` through CT 111's
> advertised subnet route, bypassing `125.fw`.

Edit the live tailnet policy via `tailscale/tailnet.py` (see [tailscale/README.md](../tailscale/README.md)):

1. Export the current policy:
   ```sh
   tailscale/tailnet.py export policy > ~/policy.hujson
   ```
2. Update `~/policy.hujson`:
   - Add `tag:public-feed` to `tagOwners` (owned by `autogroup:admin`).
   - Replace any `"src": ["*"]` access rule with `"src": ["autogroup:member"]` (plus explicit rules for any other tagged nodes that legitimately need access). Do **not** grant `tag:public-feed` any outbound `acls` or `grants`.
   - Restrict Funnel to `tag:public-feed` only under `nodeAttrs` (or `grants`):
     ```jsonc
     "nodeAttrs": [
       {
         "target": ["tag:public-feed"],
         "attr": ["funnel"]
       }
     ]
     ```
   - Add Tailscale policy `tests` proving `tag:public-feed` is denied access to Proxmox, CT 111, and a tailnet peer (replace `100.64.0.1` with a real peer IP in your local file):
     ```jsonc
     "tests": [
       {
         "src": "tag:public-feed",
         "deny": [
           "192.168.9.152:2278",
           "192.168.9.151:9000",
           "100.64.0.1:22"
         ]
       }
     ]
     ```
3. Plan, apply, and save the policy in OpenBao:
   ```sh
   tailscale/tailnet.py plan policy --file ~/policy.hujson
   tailscale/tailnet.py apply policy --file ~/policy.hujson --confirm <plan-id>
   tailscale/tailnet.py export policy > ~/policy.hujson
   tailscale/tailnet.py save policy ~/policy.hujson
   ```

## Step 2: Provision Host Prep, LXC, and Tailscale (Laptop Only)

Before starting, confirm CT 125 and `192.168.9.247` are free (`pct list`, `qm list`, and
`ip neigh show` on Proxmox). Provision CT 125 from your branch **before** merging this PR,
because `stacks/monitoring-server/alerts.yml` updates `ProxmoxGuestMissing` to expect 12 running
containers and will alert after 5 minutes if CT 125 does not exist yet.

Run in this exact order so `125.fw` and `/mnt/storage/podcast-feed/index.html` exist before CT 125 ever boots:

```sh
cd ansible
ansible-playbook site.yml --tags host_podcast_feed
ansible-playbook site.yml --tags lxc --limit podcast_feed
ansible-playbook site.yml --tags podcast_feed
```

The first `--tags podcast_feed` run installs Tailscale and `unattended-upgrades`, creates the `podfeed` user, generates the 128-bit token at `/etc/podcast-feed/token`, and stops at the manual Tailscale join step.

Join CT 125 to the tailnet from the Proxmox host:

```sh
ssh proxmox "pct exec 125 -- tailscale up \
  --advertise-tags=tag:public-feed \
  --hostname=media-feed \
  --accept-dns=false \
  --accept-routes=false \
  --ssh=false"
```

Open the login URL, **disable key expiry** for `media-feed` in the Tailscale admin console, then finish configuration:

```sh
cd ansible
ansible-playbook site.yml --tags podcast_feed
```

Read the generated token once on Proxmox and store a backup in OpenBao / your password manager:

```sh
ssh proxmox "pct exec 125 -- cat /etc/podcast-feed/token"
```

Also run `--tags host_monitoring` (updates `expected.prom` and `apt-evidence.service`'s 60-minute timeout) and `--tags control` (updates Semaphore's `--limit`).

## Step 3: Populate `/etc/podcast-feed/manifest.toml` and Sync

On Proxmox (`chmod 600 /etc/podcast-feed/manifest.toml`):

```toml
[feed]
language = "zh-cn"
base_url = "https://media-feed.example.ts.net/<32-hex-token>"
# Names every feed and audio file; never the same as the token. openssl rand -hex 16
secret = "<32-hex-secret>"
# Optional: text to drop from episode titles, which come from the file names
# remove_from_titles = ["-example"]
# Optional: an author or description holding one of these is not published
# release_tags = ["example-group"]

[[books]]
id = 1
title = "Sample Book One"
source = "audio-book/SampleBookOne"
published = "2026-12-28"

[[books]]
id = 2
title = "Sample Book Two"
source = "audio-book/SampleBookTwo"
published = "2026-12-29"
```

Run a dry run first, then sync:

```sh
ssh proxmox "/usr/local/sbin/podcast-feed-sync --dry-run"
ssh proxmox "/usr/local/sbin/podcast-feed-sync"
```

List each book's private feed URL (these URLs are the only access control, so keep the file outside this repo):

```sh
(umask 077 && ssh proxmox "/usr/local/sbin/podcast-feed-sync --links" > ~/podcast-links.tsv)
```

Notes:
- `.m4b` files are hardlinked as `.m4a` (`audio/mp4`) with stable keyed filenames (`b001-<24-hex>.m4a`) and stable GUIDs (`urn:podcast-feed:b001-<12-hex>`), while UTF-8 titles stay in the feed `<title>` tags. Inserting a chapter does not shift later episodes' filenames or GUIDs.
- `podcast-feed-sync` validates every book and `feed_dir` (rejecting subfolders, dotfiles, and stray files) before creating or pruning any link, walks source folders via `O_NOFOLLOW|O_DIRECTORY` dirfds, checks `(st_dev, st_ino)` before `--fix-perms` `fchmod` and after `os.link(..., follow_symlinks=False)`, and refuses future `published` dates or cross-device copies (`EXDEV`). Hardlink identity matching requires MergerFS `inodecalc` to give hardlinks the same inode (default `hybrid-hash` works; `path-hash` does not).
- Each book is its own `itunes:type = serial` show at `b001-<24-hex>.xml`. Apple Podcasts listed all 3,045 episodes of one book on an iPhone (2026-12-31), so books are not split; longer ones are untested.
- Author, description and cover come from `metadata.json` and `cover.jpg`/`.png` in the book folder. Edit them in Audiobookshelf, then sync again. The sync removes links and image metadata, and skips an author that is a folder name in the book's path and a description under 20 characters. A bad file only prints a warning. The title comes from the manifest. Tags inside the audio files are published unchanged.
- Feed, cover and audio names are an HMAC of `feed.secret`. A listener's URL reveals the shared token but not another book's names. Changing `secret` changes every URL, so listeners must follow again.
- **In Apple Podcasts:** `Library` → `...` → `Follow a Show by URL...` → paste `https://media-feed.example.ts.net/<32-hex-token>/b001-<24-hex>.xml`. Disable the show's **Hide Played Episodes** / **Unplayed** filter so finished chapters stay visible.

## Step 4: Acceptance Checks

Run from **outside the tailnet** (e.g., cellular network or an external host):

```sh
HOST=media-feed.example.ts.net
TOKEN=<32-hex-token>
BASE="https://$HOST/$TOKEN"
FEED=b001-<24-hex>.xml   # from podcast-feed-sync --links
FIRST=$(curl -fsS "$BASE/$FEED" | grep -oE 'b[0-9]{3}-[0-9a-f]{24}\.(mp3|m4a)' | head -n 1)

curl -fsSI "$BASE/$FEED"                                       # 200, application/xml or text/xml
curl -fsSI "$BASE/$FIRST"                                         # 200, audio/mp4 or audio/mpeg
curl -s -r 0-99 -o /dev/null -w '%{http_code}\n' "$BASE/$FIRST"   # 206 (Range support)
curl -s "$BASE/" | wc -c                                          # 0 (empty index.html, no listing)
curl -s -o /dev/null -w '%{http_code}\n' "https://$HOST/"         # 404
curl -s -o /dev/null -w '%{http_code}\n' --path-as-is "$BASE/../etc/passwd" # 404
```

Run from **inside CT 125** (all must fail / be denied; replace `100.64.0.1` with a real tailnet peer IP):

```sh
# Proxmox firewall (125.fw) blocks LAN
ssh proxmox "pct exec 125 -- bash -c 'timeout 3 bash -c \"</dev/tcp/192.168.9.152/2278\" && echo LEAK || echo BLOCKED'"
ssh proxmox "pct exec 125 -- bash -c 'timeout 3 bash -c \"</dev/tcp/192.168.9.151/9000\" && echo LEAK || echo BLOCKED'"
# Tailnet ACLs block peer access (plain `tailscale ping` bypasses ACLs — use --icmp and nc)
ssh proxmox "pct exec 125 -- tailscale ping --icmp -c 1 --timeout=3s 100.64.0.1 && echo LEAK || echo BLOCKED"
ssh proxmox "pct exec 125 -- timeout 3 tailscale nc 100.64.0.1 22 </dev/null && echo LEAK || echo BLOCKED"
```

Finally, **reboot the Proxmox host** once and re-run the off-tailnet `curl` checks to verify MergerFS mounts before CT 125 starts and `/srv/feed` is populated.

## Rotating a Leaked Token

1. Replace `/etc/podcast-feed/token` inside CT 125 with a fresh 32-char lowercase hex token (`openssl rand -hex 16`, mode `0600`), and back up the new value.
2. Re-run `ansible-playbook site.yml --tags podcast_feed` (resets the old Funnel path and publishes only the new `/<token>/`).
3. Update `base_url` in `/etc/podcast-feed/manifest.toml` on Proxmox and run `/usr/local/sbin/podcast-feed-sync`.
4. Re-subscribe the client to the new feed URLs. (`PodcastFeedDown` alerts if `tailscaled` stops or goes offline, or the Funnel config is gone; still verify off-tailnet reachability after rotation.)

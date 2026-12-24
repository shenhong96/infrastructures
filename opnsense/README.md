# OPNsense: the router's config as code

Ansible with the `oxlorg.opnsense` collection, run by you from the Mac on the LAN against the router's API. Nothing here runs on a merge: CI, Komodo and Semaphore never touch it, and it sits outside `ansible/` so Semaphore can't pick it up. Hermes gets no access: no API key, no state, no reports.

## What is managed

One area per run. Each area has its own encrypted desired state, `state/<area>.sops.yaml`.

| Area | What it holds | Collection modules |
|---|---|---|
| `aliases` | Firewall > Aliases | `alias_multi` |
| `unbound_hosts` | Unbound host overrides (A, AAAA, MX) | `unbound_host` |
| `unbound_aliases` | Unbound host override aliases | `unbound_host_alias` |
| `unbound_forwards` | Unbound query forwards and DNS over TLS upstreams | `unbound_forward`, `unbound_dot` |
| `wireguard` | WireGuard peers and instances, keys included | `wireguard_peer`, `wireguard_server` |
| `monit` | Monit tests, services and alert recipients | `monit_test`, `monit_service`, `monit_alert` |
| `dnsmasq` | dnsmasq DHCP ranges, DHCP options and general settings (on/off, DNS port, DHCP interfaces and domain) | `dnsmasq_range`, `dnsmasq_option`, `dnsmasq_general` |

Nothing is ever deleted. An object on the router that the state doesn't list stays as it is: `tools/state.py diff` shows it as "only on the router", and you remove it in the UI.

## What stays in the UI, and why

- **WAN/LAN interface assignment, the admin login, API keys, firmware, the web GUI and anti-lockout settings:** a mistake there locks you out, and the API can't undo it.
- **CrowdSec's aliases (`crowdsec_*`), built-in aliases (`bogons`, `sshlockout`, `__<if>_network`) and plugin internals:** they belong to OPNsense or the plugin. The exporter drops them, and the state refuses them.
- **Aliases that fetch a URL with a login or a token** (a `user:password@` URL, or a query parameter named like a key, token, secret, password or signature): they would need their own secret handling. The exporter skips them and names them, the state refuses such a URL, and the plan stops if the state names an alias the router has but this tool doesn't manage, so an older entry can't overwrite one.
- **Alias content the collection refuses for the alias's type** (a `url` alias holding an address, say; the UI may take it): the module would stop at its own check, check mode included. The exporter and the state refuse it with the alias's name, never the value, and the plan checks names in the content against the router's aliases, as the module does (its built-in ones don't count). Fix the type or the content in the UI, then export again.
- **Monit's general settings** (on/off, the mail server and its SMTP login, the web interface): `oxlorg.opnsense` 26.7.11 has no module for them.
- **WireGuard's global on/off switch:** kept in the UI; only peers and instances are managed. An instance that depends on a CARP VIP is refused.
- **The WireGuard group firewall rules:** firewall rules aren't managed yet.
- **dnsmasq DHCP hosts (static leases), tags, domain overrides and boot options:** the pinned `dnsmasq_host` module finds a host only by its description and refuses a one-label domain such as `lan`, so it can't manage the router's hosts. Tags are only referred to by name (see "dnsmasq DHCP").

## Why one opaque blob per area

The repo is public, and the state is mostly what an attacker would want: addresses, names, ports, peers, keys, scripts. Each area is committed as one encrypted value in the `tools/sops-blob` format (see the repo README, "Opaque config files"), so even the field names and the number of entries are hidden. Per-value SOPS YAML would show every key. The blob is possible here because only `tools/state.py` reads it: `feed` (the playbooks') decrypts the state once, plans against the router with that same read, and writes the plan and the checked document only into the pipe Ansible opens on fd 3 (it refuses a terminal or a file), so an edit or a checkout during the run can't change what is written, and `diff` never prints a secret. The default rule in `.sops.yaml` encrypts it to the `admin` key only. Every read (`feed`, `diff`, `tools/edit-state`) parses the blob's SOPS metadata and refuses it unless it names exactly one age recipient, the `admin` key, and no other key provider (PGP, KMS, Vault); `export` and `tools/edit-state` encrypt in memory, check the new blob the same way, and only then replace the old one, so a failed encryption leaves the old state as it was.

**Where plaintext could still land, and what stops it:** Ansible passes the module arguments, keys included, to the module process. With pipelining on (set in `inventory.yml`) they go over a pipe instead of a temp file. `tasks/preflight.yml` stops a run that has pipelining off, `ANSIBLE_KEEP_REMOTE_FILES` or `ANSIBLE_DEBUG` on, an `ANSIBLE_LOG_PATH` or a fact cache other than memory. Every module task has `no_log`. ansible-core 2.19 and later still print a failed task's message under `no_log`, and the collection's messages can hold the API's answer; so every module task runs with `failed_when: false`, and the assert after it stops the run with a fixed message instead. A looped module task also stops at its first failed item (`loop_control.break_when` on the suppressed failure), so nothing after a failed write is written. The plan never shows a secret, a Monit command, path, process match or test condition, or the contents of a URL alias: it names the field that changed. The collection's `reload` module ignores a reload that answers HTTP 200 with `status: failed`, so each area reloads through `raw` instead, and the assert after it stops the run unless the router answered `status: ok` (WireGuard's controller answers `result: ok` instead).

The decrypted blob is JSON (valid YAML too): `{"area": "<area>", "<section>": [ ... ]}`, with each entry's fields named as the module's arguments. `examples/` has fake ones (documentation addresses only); the real ones come only from an export.

## Setup (once)

```sh
cd opnsense
python3.13 -m venv .venv          # ansible-core 2.20 doesn't run on Python 3.15
.venv/bin/pip install -r requirements.txt
.venv/bin/ansible-galaxy collection install -r requirements.yml -p collections
```

- `collections/` is gitignored: never commit it (its `module_utils` and plugin folders would be gate files). Ansible finds it next to the playbooks by itself, so there is no `ansible.cfg` (a gate file anywhere in the repo).
- **API key:** create one for a dedicated OPNsense user in the UI and keep the downloaded file (`key=...` and `secret=...` lines) outside the repo, `chmod 600`. Point `OPNSENSE_API_KEY_FILE` at it. The playbooks and the exporter refuse anything but a regular file with mode exactly `0600` whose real path is outside the repo. The key never goes in git, the state or a log.
- **TLS:** both verify the router's certificate for the name in `OPNSENSE_HOST` against the system trust store. If Python's store doesn't know the issuer, point `OPNSENSE_CA_FILE` at a CA bundle. `OPNSENSE_HOST` (required, no default: the repo doesn't name the router) is the name on the router's certificate; `OPNSENSE_PORT` defaults to 443. Verification is never off by default; only the exporter has `--insecure`, and it warns.
- `SOPS_AGE_KEY_FILE` must open the `admin` key, as for any secret in this repo.

## The workflow

Every command runs in `opnsense/` with the venv's `ansible-playbook` on your `PATH`.

1. **Export** the area from the router, straight into its encrypted file: `tools/state.py export <area>`. It only reads (GET), refuses a redirect (it would resend the API key), and refuses an answer it doesn't recognise: an entry missing a field it manages (a missing `enabled` would read as off), or an on/off that isn't `0` or `1`, or a number that isn't digits or blank, or a text field (a key or PSK included) that is null or not text, or a WireGuard key or PSK with whitespace around it, or a selection (instances, peers, tests, dependencies) whose options aren't each a value and a `selected` of `0` or `1`, or that selects an option with no name; or two entries the collection can't tell apart (two peers, instances, aliases or Monit tests or services with one name, two alert recipients alike, two host overrides with one hostname, domain and record type, two host aliases with one hostname and domain, two query forwards or two DNS over TLS entries with one domain and target, two DHCP ranges or two DHCP options with one description), since it would change only the first. An empty text is fine: an empty PSK means no PSK. `check.yml` stops on the same answer. It always writes `opnsense/state/<area>.sops.yaml`, and refuses a symlinked `state/`. If a section the state has is empty on the router, it stops; pass `--allow-empty` if that is right. For the Unbound areas only (`unbound_hosts`, `unbound_aliases`, `unbound_forwards`), `--stdout` prints the plaintext instead, for a look: never redirect it into the repo. The other areas refuse it: they hold keys, Monit scripts, URLs that may carry a token, or the DHCP setup. WireGuard needs `--with-keys` (see below).
2. **Check** that the state and the router agree: `ansible-playbook -i inventory.yml check.yml` (every area) or add `-e opnsense_area=<area>`. It runs in check mode whatever you pass, and never writes. Each area first prints its plan (from `feed`, the same read the run then writes: the fields that differ, secrets hidden; list order and `unlink_*` don't count as a difference) and stops on a problem (below). An object whose check needs another object the same run would create first (a new instance's new peer, a new service's new test) can't be checked by the module; the plan lists it as "would create or change, dependent check deferred", and every name it refers to must be in the state or on the router. Right after an export it must report `changed=0`; if it doesn't, the exporter and the module disagree about a field: don't apply, fix the exporter.
3. **Change** the router in the UI and export again: that is the default, and nothing is decrypted to disk. To edit the state itself, use `tools/edit-state state/<area>.sops.yaml` from `opnsense/` (it needs `.venv`, and takes only that exact path). It checks the blob is sealed for the `admin` key only, makes a RAM disk for the run and stops unless the plaintext's folder is on it, opens vim with no vimrc, no swap and no viminfo (`vim -u NONE -i NONE -n`: no backup or undo file stays, and what vim writes lands on the RAM disk), refuses a result that isn't a valid state (the same check `feed` runs; the old state stays), re-encrypts (on a failure it stops and the old state stays), and detaches the RAM disk. Don't use `../tools/sops-blob edit` for these files: it decrypts into the normal temp folder (macOS `mktemp` ignores `TMPDIR`). Then run `check.yml` again and read the plan. `tools/state.py diff <area>` prints the same lines.
4. **Apply one area:** `ansible-playbook -i inventory.yml apply.yml -e opnsense_area=<area>`. Without an area it stops; `wireguard`, `monit` and `dnsmasq` also need `-e confirm_wireguard=yes`. It prints the plan, stops on a problem, writes the changed objects with `reload: false`, then reloads that area's service once, stops unless the router answers `status: ok` (`result: ok` for WireGuard), and lists the names it changed (for aliases: whether any changed; the plan names which).
5. **Verify** the service itself (DNS answers, tunnels are up, Monit's status page), then run `check.yml` again: it must show `changed=0`.
6. Commit the encrypted file and open a PR. A merge deploys nothing.

**If an apply fails halfway:** it stops at the first failed write; the objects written before it are saved on the router but not loaded, and the next run sees them as unchanged, so it wouldn't reload them. Fix the cause, run the same apply again, then load what is saved with `apply.yml -e opnsense_area=<area> -e reload_only=yes` (plus `-e confirm_wireguard=yes` for WireGuard, Monit and dnsmasq): it writes nothing and only reloads. Finish with `check.yml`.

## WireGuard

A wrong key, address or peer list cuts a tunnel, perhaps the one you reach the router over.

- **Keys:** `wireguard_server` refuses to run without the instance's private key, and a peer update without its PSK would wipe the PSK. So the WireGuard state holds both, and only encrypted: `export wireguard` stops unless you pass `--with-keys`, and `--with-keys` refuses `--stdout`. Every module task has `no_log`; the plan at the start of each run shows which fields differ, a secret only as "(secret differs)", and the run ends with the names it changed.
- **Links:** peers and instances each list the other by name, and the state must agree both ways. The pinned `wireguard_peer` module always sends a peer's whole instance list, and the router unlinks a peer from every instance on an empty one, so the link can't be owned by one side alone. Peers are written first, linked only to instances that already exist (with `link_servers: true`, so a peer's empty list is written too and an `unlink_servers` removal of its last link isn't skipped); then the instances write their own lists, which links a new peer to a new instance.
- **Problems stop the run before any write:** a state without an instance's private key or a peer's public key, or with a key or PSK that is only whitespace or has whitespace around it; a link listed on one side only; a peer whose PSK is on the router but not in the state (the write would wipe it); a write that would remove a link the router has, from either side and even to an instance the state doesn't manage. To mean a removal, list the peer in the instance's `unlink_peers`, or the instance in the peer's `unlink_servers`. A peer may list an instance that is only on the router; the plan stops if a name is neither in the state nor on the router.
- **Apply needs a second yes:** `apply.yml -e opnsense_area=wireguard -e confirm_wireguard=yes`. Run it from the LAN, never over a tunnel it changes.
- **Afterwards:** run the post-change checks in the owner's private runbook. If a tunnel doesn't come back, restore the config (below) from the LAN.

## Monit

- A Monit service or test runs commands and can restart services on the router, so every Monit apply needs `-e confirm_wireguard=yes`, run from the LAN. `check.yml` needs nothing.
- **Inline scripts are code:** a Custom service's path (`/bin/sh -c '...'`) and its start command go through the blob byte for byte; right after an export the plan must list no change for them. The module treats `path` as a file path, which expands `$NAME` from your environment and a leading `~`. `tools/state.py` refuses the area if that would change any script, so rename the shell variable, or unset the environment variable, rather than let Ansible rewrite it.
- **Dependencies:** the module looks up a service's `depends` when it writes it, so the playbook writes each service after the services it depends on, whatever their order in the state. A cycle (a service depending on itself, directly or through others) stops the run before any write.
- **Custom tests stay in the UI:** the pinned `monit_test` module warns that the router translates a test of type Custom, so the module can't converge on it. The exporter skips it and names it, the state refuses one, the plan stops if the state names a test the router has as Custom, and a managed service may still list it by name.
- **A service's address must be an IP:** the pinned module refuses a hostname there, though the UI takes one. The exporter and the state refuse it; set an IP in the UI, then export again.
- **Alert recipients** are email addresses: they live only in the blob. Monit's SMTP login isn't managed (no module), so it stays in the UI.

## Unbound host aliases

- **Their own area:** `unbound_aliases` has its own state, so the `unbound_hosts` state stays as it was. Each alias names its host override as `target`, `<hostname>.<domain>`, the name the collection looks it up by; the router keeps the override's UUID.
- **The parent must already be on the router:** the module stops, check mode included, when no host override has that name. So the plan stops if a target isn't on the router: apply `unbound_hosts` first, then this area. There is no deferred check here.
- **One record per name:** an A and an AAAA override share one name, and the collection always picks the first of them in the API's order. The exporter refuses an alias that points to a later one (the module would move it); point it at the first in the UI, then export again. It also refuses an alias that points to no override, to more than one, or to an automatic one. The collection searches automatic overrides and aliases too: the exporter refuses an alias whose name's first override is automatic, or that shares its hostname and domain with an automatic alias, and the plan stops on the same.
- **Automatic aliases** must be whole (hostname, domain, description, host, enabled), as the collection reads them all; an `is_automatic` other than `0`, `1` or blank is refused in every area.
- **Numbers the collection rewrites:** it reads any all-digit text as a number, so an alias hostname, domain or description like `007` would never match or converge. The exporter and the state refuse it.
- **Domains the collection refuses** (its `validate_domain`, so `foo.1` fails): the exporter and the state refuse them, so the run stops before any write; fix the domain in the UI, then export again.
- Both areas reload Unbound. A changed or new alias can change what a name resolves to, as an override can (see "Lockout and rollback").

## Unbound query forwards and DNS over TLS

- **One area, two sections:** OPNsense keeps both in one list (`unbound.dots`) with a type, and the two modules each read only their own type. So `unbound_forwards` holds `forwards` and `dots`, from one read, with one Unbound reload. Each entry is its `domain` (blank: every query) and `target`, the server's IP address (anything else is refused, and a refused value is never printed). An entry whose type isn't exactly one of the two is refused, since the collection would stop on it.
- **How the collection finds an entry:** by domain and target; a DNS over TLS entry with no domain by its target alone. So two entries of one kind with the same domain and target (only the port differs, say) are refused. A DNS over TLS entry with no domain can't share its target with another one that has a domain: the module would change whichever comes first. The exporter, the state and the plan (the router and the state together) refuse it; keep one in the UI. A forward and a DNS over TLS entry alike are two kinds, and fine.
- **Automatic entries** are searched by the modules too: they are never exported, but they must be whole, and the exporter and the plan refuse a managed entry the modules would find an automatic one for (or that clashes with one as above).
- **Checks the collection makes before any write:** a domain must pass its `validate_domain` (a single label such as `lan` and reverse zones such as `2.0.192.in-addr.arpa` pass; `foo.1`, a leading `_`, or more than 63 characters before the last label don't). A verify name must be blank, an IP, or a hostname with a dot and no `_`. A port is 1 to 65535, a forward's description at most 255 characters. The exporter and the state refuse what it would refuse, and a number it would rewrite (a description like `007`), so the run stops before any write.
- **A blank port:** the modules send 53 instead (for DNS over TLS too), so the exporter, the plan (`check.yml`, `apply.yml`) and the state refuse it: set the port in the UI, then export again.
- **What stays in the UI:** a DNS over TLS entry's description and TCP-only flag, and a forward's verify name: the modules don't set them, and a new entry gets the router's defaults.
- A changed forward can change what every name resolves to, the router's own included (see "Lockout and rollback"). A blank verify name means Unbound doesn't check the upstream's certificate; the state keeps it blank.

## dnsmasq DHCP

A wrong interface selection, range or on/off switch stops DHCP for a whole network, and a wrong DNS port stops dnsmasq's DNS.

- **One area, three sections:** the three modules read the same answer (`/api/dnsmasq/settings/get`) and share one reload, so `dnsmasq` holds `ranges`, `options` and `general`. `general` is one settings object, not a list; the diff names it `general: settings`. The playbook writes the ranges, then the options, then the general settings, and reloads once.
- **Apply needs the second yes:** `apply.yml -e opnsense_area=dnsmasq -e confirm_wireguard=yes`, run from the LAN. The plan stops before any write if the state would turn dnsmasq or its automatic DHCP firewall rules off, or would stop handing out addresses on an interface and address family (IPv4, IPv6) where a non-static range does now (the interface left out of the listen interfaces or put on the no-DHCP list, or its last such range moved off it or made static, RA-only or stateless). Automatic ranges count as serving. Do such a change in the UI.
- **The reload** is `dnsmasq/service/reconfigure`, which also reloads the firewall rules (dnsmasq registers its DHCP rules). Afterwards, renew a lease on a client of each network and check that names still resolve.
- **How the collection finds an entry:** a range or an option only by its description, searching automatic entries too, and reading a numeric description as a number. So a blank or whitespace-only description, one like `007`, two entries with one description, and a description an automatic entry has are refused, by the exporter, the plan and the state; give each a unique one in the UI. A changed description is a new entry, and the old one stays on the router ("only on the router").
- **Every field the general module sends is in the state:** it sends all 31 of them on every write, with its own defaults for the ones a run leaves out, so the state holds each one as exported. `strip_subnet` (the module has the argument but never sends it) and fields it doesn't know stay in the UI. The API holds some of them inverted (`no_hosts`, `no_ident`, `no_resolv`, `no_private_reverse`, `dhcp.nosync`); the state uses the module's names and meaning (`resolve_etc_hosts`, `ident`, `resolv_system`, `forward_private_reverse`, `dhcp_hasync`).
- **Option values are never printed:** a DHCP option's value (a provisioning URL may carry a token) shows in the plan only as "(changed; value not shown)".
- **One-choice selections** (an interface, constructor, tag, option code, type, domain type, RA priority, `add_mac`) with more than one option selected are refused (the collection would take the first), and so is one the API sends as an empty list (the collection would never see it match).
- **The plan runs the export's checks on the router's answer too**, so a value the exporter would refuse (an option value `007` the collection reads as `7`) stops `check.yml` and `apply.yml` before any write.
- **Interfaces** are their ids (`lan`, `opt1`), as the router's answer keys them. The listen and no-DHCP lists must name interfaces on the router, with no blank or repeated one (the module would pass an unknown one through unchecked). The collection also accepts an interface's description there, so an id that is another interface's description is refused (the collection would pick that one); so is a range's or option's interface or constructor the collection can't find on the router.
- **Tags** are named by their name. A tag a range or option selects must be on the router, named (not just blanks), the only tag of its name, and not named after another tag's UUID (the collection matches either); an option may not list a tag twice; the exporter and the plan refuse anything else. Tags themselves stay in the UI.
- **One-label domains** such as `lan` are fine here: neither the range nor the general module checks a domain (only `dnsmasq_host` does).
- **What the modules would rewrite or refuse, so the exporter and the state refuse it:** a blank lease time (the module sends 86400), a blank DNS port (53), a prefix length on an IPv4 range (the module blanks it) or a blank one on an IPv6 range (64), router advertisement interval or lifetime set with no RA mode (blanked) or blank with one (60 and 1200), an option with neither a DHCPv4 nor a DHCPv6 code, a Match option without a set tag or with an interface or tags, a reply delay over 60, a general number below 0, and any text the collection would read as a number (`007`). The values themselves are never printed.

## Blanks and defaults

A blank number on the router (a WireGuard port or keepalive) stays blank in the state, and the module keeps it blank. Where the module has its own default (a WireGuard instance's MTU 1420, a Monit service timeout 300, an alert reminder 10, an MX priority 10, a URL table's refresh frequency), it would send that default instead of the blank, so the exporter refuses the area: set the value in the UI, then export again.

## Lockout and rollback

- Anti-lockout stays on, and nothing here touches the web GUI, interfaces or firewall rules, so the LAN keeps the UI. (The `dnsmasq` reload reloads the firewall too, and `dhcp_default_fw_rules` adds or removes dnsmasq's automatic DHCP allow rules.)
- An alias change can still open or close what a rule using it allows; read the diff of every alias that a rule references. An Unbound override can change what the router's own name resolves to: if the API stops answering after an `unbound_hosts`, `unbound_aliases` or `unbound_forwards` apply, put the router in `/etc/hosts` and fix it from the UI. A `dnsmasq` apply can stop DHCP: a client keeps its lease until it expires, so fix it from the UI from a machine with a static address or an unexpired lease.
- **No automatic rollback:** OPNsense 26.7 removed the firewall savepoint API. Before an apply, download a backup from System > Configuration > Backups with **Encrypt this configuration file** ticked and a password from your password manager: `config.xml` holds every key and password on the router, so never keep an unencrypted copy. The daily backup is the fallback. To undo, use System > Configuration > History, or restore the downloaded `config.xml`. Reverting the state in git and applying again restores changed objects, but not ones the bad apply created: delete those in the UI.

## Files

| Path | What it is |
|---|---|
| `check.yml`, `apply.yml` | The two playbooks; `tasks/preflight.yml` checks the key file and Ansible's settings, `tasks/prepare.yml` prints the plan and reads the state, `tasks/areas/<area>.yml` does one area |
| `inventory.yml` | localhost with a local connection; the targets and the area list |
| `requirements.yml`, `requirements.txt` | `oxlorg.opnsense` 26.7.11 and the pinned Python packages, `httpx` included. The collection's author tested that release against OPNsense 26.7.11; this repo has tested it only against a fake API (`tests/test_opnsense_modules.py`) |
| `tools/state.py` | `export` and `diff`, plus `feed` for the playbooks and `sealed`/`reseal` for `tools/edit-state`; stdlib and PyYAML (in the venv) |
| `tools/edit-state` | Edits one state on a RAM disk |
| `examples/` | Fake states, one per area, used by the tests in `tests/test_opnsense.py` with the fake API answers in `tests/fixtures/opnsense-api.json` |
| `tests/test_opnsense_modules.py` | Runs the playbooks and the pinned collection against a fake TLS API (`tests/opnsense_fake_api.py`). It needs `opnsense/.venv`, `opnsense/collections`, sops, age-keygen and openssl, so CI skips it: run `opnsense/.venv/bin/python -m unittest tests.test_opnsense_modules` from the repo root before an apply that changes the playbooks |
| `state/` | The encrypted states; nothing else in it is ever committed |

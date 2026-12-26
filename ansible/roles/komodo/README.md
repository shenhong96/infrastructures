# Komodo Core and agents

## Who owns what

- Ansible owns Core and its database, never Komodo itself: there is no `stacks/komodo/komodo.toml`.
- Ansible doesn't manage the database files, Core's key pair or the dumps.
- The nightly database dump is a systemd timer, not a Komodo procedure, so it runs while Core is down.
- Core's API is called from inside its machine, because the Mac's Python can't open LAN sockets.

## Recovery gate

The real control is structural: the main sync never reads `komodo/procedures.toml`. Keep it that way, and leave the Procedure and Action collections out of a database restore. `tasks/gate.yml` is only the backstop.

## Service user keys

- **`metrics`:** you make its API key by hand in Komodo (Settings, Users). It goes into the monitoring machine's OpenBao entry as a `secret_files_b64` entry for the exporter's `key.json`, readable only by the exporter. Give the user no log, inspect or terminal rights.
- **`reporter`:** its key lives only on `control`, never in SOPS. If it's lost, a run with `--tags komodo,control` replaces it.

## Agents (`periphery` role)

- Try an agent upgrade on the canary first.
- Not managed: the agent's identity key (made on first start, kept by CT dumps) and Komodo's stack clones.

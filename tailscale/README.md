# Tailscale: the tailnet's settings as code

A small Python script, run by you from the Mac against Tailscale's API. Nothing here runs on a merge: CI, Komodo and Semaphore never touch it. The repo holds the tool; the state itself is in OpenBao, because it names people and devices.

| Area | What it holds | OpenBao entry | Write |
|---|---|---|---|
| `policy` | The policy file: access rules, SSH rules, tag owners, tests. Its text is kept as it is, comments included | `kv/home/tailscale/policy` | Replaced whole, with `If-Match` |
| `dns` | Nameservers, split DNS, search paths, MagicDNS | `kv/home/tailscale/dns` | Replaced whole |
| `settings` | Device and user approval, key lifetime, auto-updates, HTTPS and the other tailnet switches | `kv/home/tailscale/settings` | Only the fields that differ. `regionalRoutingOn` is left out: it is read-only and follows `routeSelection` |

## What stays out, and why

- **Devices (approved routes, tags, key expiry, names):** a device gets a new ID each time it joins again, the API has no guard against two writers there, and a wrong route cuts off the way home. Set them in the admin console. What a machine advertises is in the `tailscale` role.
- **Keys, users, invites and shared devices:** they are credentials, or one-time actions by a person.
- **Contacts, webhooks, log streaming, posture integrations, services:** not in use.

## Setup

1. `just bao-login` from the repo.
2. Make an API access token in the admin console (Settings > Keys) with the shortest expiry. The tool asks for it, or reads it from the file that `TAILSCALE_TOKEN_FILE` names (mode 0600, outside the repo). It can change the whole tailnet, so it isn't stored in OpenBao: a new one takes a minute.

## The workflow

```sh
tailscale/tailnet.py plan policy                          # no change, or a diff from live to wanted
tailscale/tailnet.py export policy > ~/policy.hujson   # start from live, then edit the file
tailscale/tailnet.py plan policy --file ~/policy.hujson
tailscale/tailnet.py apply policy --file ~/policy.hujson --confirm <the id from the plan>
tailscale/tailnet.py export policy > ~/policy.hujson   # Tailscale changes the layout when it stores the policy
tailscale/tailnet.py save policy ~/policy.hujson       # the new state, in OpenBao
```

`save` shows what it changes in the stored state; OpenBao keeps the older versions.

Without `--file`, `plan` and `apply` take the wanted state from OpenBao. After a change in the admin console, take it over with `tailscale/tailnet.py export policy > f`, then `save policy f`.

What guards an apply:

- **The id** covers the area, the live state and the wanted state. If any of them changed since the plan, the apply refuses.
- **`If-Match`** makes Tailscale itself refuse a policy write when someone edited the policy in the last moment. DNS and settings have no such check in the API, so a change within the same second or so could be overwritten.
- **Tailscale validates the policy** and runs its `tests` and `sshTests`, in the plan and again in the apply. Put the access you can't lose in `tests` before you change a rule. A user as `src` is tested over IPv4 only; use a device's address for IPv6.
- **The state before the apply** is written to a local file, and the tool reads the tailnet again afterwards. A policy that differs only in layout (spaces, line breaks, trailing commas) counts as applied.

## Rollback

The API and the [admin console](https://login.tailscale.com/admin/acls) are on the internet, not on the tailnet, so both still work if a policy cuts you off. OpenBao may not. Turn off the exit node on the Mac if it has no internet, then either:

- `plan` and `apply` with `--file` and the file that the apply printed, or
- for the policy, paste that file into the policy editor in the console.

If an apply stops with an error after it printed `written`, the change is live. If it stopped before that with a timeout, run `plan` to see.

## Why not an existing tool

- **Tailscale's `gitops-pusher`** covers only the policy, prints no diff and has no confirm step. Its GitHub Action needs the policy in the repo, which is public.
- **The Terraform provider** covers more, but its state would hold the same private data in one more place, and its policy resource doesn't send `If-Match`.

The test is `tests/test_tailnet.py`.

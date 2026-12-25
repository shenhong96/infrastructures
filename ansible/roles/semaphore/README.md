# Semaphore on control

Laptop only: `ansible-playbook site.yml --tags control`. `--check` needs an installed `control`, so the first run is a real one.

## What the role doesn't manage

- Semaphore's settings live in its database and are set through its API, so no PR changes them.
- Task history and your TOTP aren't managed.
- The key store holds no secret: losing `keys.json` costs only a new runner registration and new logins.

## After a fresh install

- Your first password is `semaphore_admin_password` in OpenBao, `home/ansible/owner/control`. Turn on TOTP after logging in.
- Place the runner's OpenBao login (`roles/openbao/README.md`); without it, merges that need a secret fail.
- Add the new ops public keys to the repo by hand: `.sops.yaml` and `ops_ssh_pubkey` in `group_vars/all`.
- Who can start a task is the security boundary. Stay the only admin and the only member who can run tasks; the reporter is a guest.

## Deploy reporter

- GitHub statuses are its only memory, so a missed minute catches up. A push can arrive twice.
- A merge doesn't update it; only a laptop run does.
- Its credentials are files in its home. The Semaphore token comes from this role and the Komodo key from the `komodo` role. The GitHub and Gotify tokens come from the same entry.

# Owner-approved Sonarr manual import

The coverage API can request an import of already-downloaded videos. Only the configured
owner's Telegram approval can submit Sonarr's `ManualImport` command. There is no HTTP
confirmation route. All paths, filenames, suggestions and rejection text are untrusted data.

## One confirmation for a batch

1. GET `/coverage/manual-import/preview?show=<series id>&download_id=<torrent info hash>`
   for each download. A server supporting batches advertises `batch_supported: true`,
   `max_files: 10` and `max_episodes: 10` in the preview. Do not infer deployment from a merge.
2. POST `/coverage/manual-import/request` with exactly `show` and `downloads`. Each member
   of `downloads` has exactly `download_id`, `preview_id` and `files`. For example (replace
   the placeholders with real preview values; episode IDs below are illustrative):

   ```json
   {
     "show": "124",
     "downloads": [
       {
         "download_id": "<first torrent info hash>",
         "preview_id": "<first preview token>",
         "files": [{"index": 0, "episode_ids": [901]}]
       },
       {
         "download_id": "<second torrent info hash>",
         "preview_id": "<second preview token>",
         "files": [{"index": 0, "episode_ids": [902]}]
       }
     ]
   }
   ```

3. Review the fixed filename → episode mappings in Telegram, including Sonarr's own parse.
   Up to **10 distinct episodes and 10 files total**, from one show and at most 10 torrents,
   share **one Approve/Deny pair**. Short reviews fit in one message; longer reviews have
   numbered detail pages, with buttons only on the final page. Filenames and mappings are
   preserved, not truncated to fit. Approval is bound to that final message and the stored
   batch; subsequent requests cannot join an existing approval.
4. On approval, every download is freshly revalidated before **one** `ManualImport` command
   is submitted with `importMode: "Copy"`. A changed file, root, mapping, existing episode or
   unsafe partial-torrent selection aborts the entire submission. Sonarr processes files
   individually: one command is **not an all-or-nothing filesystem transaction**.
5. GET `/coverage/manual-import/requests` to inspect `command_id`, `status`, `note` and
   `results` (one `{episode_id, label, status}` per target episode after verification).
   `queued` means accepted, not imported. The bot observes one queued batch per iteration,
   rotating between batches, and checks episode `hasFile` after the command ends:
   - `completed`: all target episodes now have files in Sonarr.
   - `partial`: some have files, others are still missing.
   - `failed`: no targets have files, or validation/submission was definitely refused.
   - `uncertain`: submission outcome is unknown, or required episode metadata is unavailable.
   - Each result is `imported`, `missing` or `unknown`. This verifies library registration,
     not which operation created the file or whether a hardlink was used.

The original `{show, download_id, preview_id, files}` request format and pre-existing
single-download pending plans remain supported. A successful preview is read-only.

## Writer cutover gate

HTTP writes are disabled unless the private `coverage_config` has an explicitly designated
`writer_token` (32–256 URL-safe ASCII characters) and `writer_transport_verified: true`.
Send it as an Authorization Bearer header; possession is writer authority, not a substitute
for Telegram approval on grab/import. Reads do not require it. Do not set either value on the
current plain-HTTP home/CT hops: WireGuard terminates at the router, not at the API.
The owner must first designate the writer and its custody outside shared sandboxes, install
and verify authentication/encryption on every hop, isolate direct listeners, verify client
inventory, then explicitly approve cutover. This flag records that decision; it does not
implement or prove transport security. To roll back, remove the flag (writes fail closed).
No values are provided in this repository.

## Safeguards and limits

- Batch caps count distinct episodes **and** files; a multi-episode file does not bypass the
  episode cap. Repeated torrents (including case variants), normalized source paths or
  episode IDs are rejected. Overlap protection covers both legacy and batch requests.
- A request expires after 30 minutes, with at most five approvals pending. The existing
  **30 files per rolling 24 hours** budget is unchanged; denied/failed reservations count too.
- If an enabled Sonarr download client has *Remove Completed* on, every previewed file in
  each participating torrent must be selected. A pack that exceeds the batch caps cannot
  be split to evade this check; use Sonarr directly or review the cleanup setting instead.
- Preview tokens bind import inputs, and approval checks them again. Shared metadata is
  cached only within a validation pass, never between request and approval. Validation
  has a 75-second read budget with bounded per-read timeouts, below the proxy timeout
  including subprocess grace. No Sonarr submission occurs if validation times out.
- Repeat/concurrent taps cannot dispatch twice. A crash after claiming approval or an
  ambiguous POST does not trigger a resend. Read failures leave an accepted command queued;
  they are not evidence of a failed import. Automatic result polling covers the first 24
  hours; older or pre-upgrade queued requests require direct Sonarr inspection.
- `Copy` retains the downloaded source during transfer. Sonarr may hardlink, reflink or
  fully copy it according to its configuration and filesystem. Completed-download cleanup
  is separate and still applies. This feature does not enforce hardlink-only imports.
- No proxy method/path, request-body limit, download root, bot identity or daily budget is
  widened by batching. Check the live preview capability flag before sending the batch shape.

## Verification and rollout

Run from the repository root:

```sh
python3 -m unittest discover -s tests -p test_manual_import.py -v
python3 ansible/roles/vpn/files/coverage/coverage.py selftest
python3 -m unittest discover -v tests
```

Tests use a real local HTTP server and temporary SQLite databases; Sonarr and Telegram are
stubbed so tests never import real episodes or send real confirmation messages.

Ansible already copies both Python files and notifies the coverage API and bot handlers.
The additional `import_commands` table is created idempotently; old import plans are not
rewritten, and read-only listing works before the bot creates that table.

Rollback: deny or let pending **batch** requests expire before restoring the previous two
Python files through the normal deployment process; the old bot cannot interpret batch
plans. Keep the database/audit rows. The additive table can remain unused. Neither upgrading
nor rolling back should replay approved/uncertain imports or remove library/source files.

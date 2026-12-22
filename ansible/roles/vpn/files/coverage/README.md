# Owner-approved Sonarr manual import

The coverage API can request an import of any finished torrent into Sonarr: any category, any
folder layout, any number of files. Only the configured owner's Telegram approval can submit
Sonarr's `ManualImport` command. There is no HTTP confirmation route. All paths, file names
and Sonarr texts are untrusted data.

## Flow

1. GET `/coverage/manual-import/preview?show=<series id>&download_id=<hash>[,<hash>...]`
   (up to 100 torrents, one show). The server
   - finds each torrent in either qBittorrent client and takes *its own* file list, so a
     torrent without a root folder never pulls in its neighbours;
   - translates paths through the containers' mounts and lets Sonarr scan those folders for
     quality and language;
   - maps every video file to episodes.

   The scan runs in the background. After 45 s the answer is `status: scanning`; repeat the
   same GET. `status: ready` carries `preview_id`, `mapping` (runs such as
   `S01E01–S01E60 ← 60 files numbered 1–60: ...`) and `skipped` with a reason and index `i`
   per file. `files=all` lists every file. A preview that finds nothing is an error that says why.
2. POST `/coverage/manual-import/request` with `preview_id` and optional `corrections`. Indices
   are the preview's `i`; ranges keep the body under the proxy's 4 KB limit:

   ```json
   {"preview_id": "...", "corrections": [
     {"files": "0-51", "start": "S02E01"},
     {"files": "52", "episodes": ["S00E01", "S00E02"]},
     {"files": "53-60", "skip": true}
   ]}
   ```

   `start` numbers the files consecutively in preview order and crosses into the next season.
3. The owner gets one Telegram review with one Approve/Deny pair. Consecutive files collapse
   into one line only while path, season and numbering advance together; any other file is
   listed by name, and a correction is marked with its path and what Sonarr thought instead. Long reviews are paged, buttons on the last page only.
4. After the tap the bot rechecks series folder, episode numbering, missing state and every
   source file's size and real path (no symlinks), then sends one `ManualImport` command with `importMode: "Copy"`.
5. GET `/coverage/manual-import/requests` shows `status` and per-episode `results`. `queued`
   means accepted, not imported; the bot then checks each episode's `hasFile` and sets
   `completed`, `partial`, `failed` or `uncertain`. What a partial import missed can be
   previewed and requested again at once.

## How a file is mapped

- `SxxEyy` that exists in Sonarr is taken as is. A number beyond season 1, or without any
  season, is absolute; air order and TVDB's absolute number must agree.
- A file without a season borrows it from its folder ("Season 2/03.mkv").
- Skipped, never guessed: no number, samples, extras, unmarked specials, a season Sonarr does
  not have, two files for one episode, an episode that already has a file, and any
  contradiction inside the name or with Sonarr's own reading of it.

## Safeguards and limits

- There is no file or episode cap: the owner's tap is the gate. Requests stay limited to 30
  per 24 h, 5 pending, 30 minutes to answer. One scan runs at a time.
- No `downloadId` is sent. Sonarr does not link the import to the torrent, so *Remove
  Completed* cannot delete a pack that is still seeding. A torrent in Sonarr's own category
  may therefore stay in its Activity queue after a successful import.
- Sources must sit under `manual_import_root` and outside the show's library folder.
- Repeat or concurrent taps cannot dispatch twice, and an ambiguous POST is never resent.
- `Copy` keeps the source. Sonarr hardlinks when it can and otherwise copies in full.
- Previews live in the API process; a restart forgets them and the request asks for a new one.

## Verification and rollout

```sh
python3 -m unittest discover -s tests -p test_manual_import.py -v
python3 ansible/roles/vpn/files/coverage/coverage.py selftest
```

Ansible copies both Python files and restarts the API and the bot. A request still pending from
the previous version cannot run; the bot says so and it can be denied. The previous request
shape (`show`, `files`, `downloads`) is gone, so update the Hermes `homelab-import` skill together
with this service. Rolling back is safe once no request is pending.

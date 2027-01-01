# Gym logbook

A personal gym log as an installable web app. After the first load it opens with no connection; every tap saves on the phone first and syncs when the server is reachable. On a clash, the newer edit of that day wins.

- `web/`: the app (Preact 10.29.8 and htm 3.1.1, copied unchanged from their npm packages into `vendor/`), the service worker and icons.
- `server/server.js`: a dependency-free Node server for `web/` and the sync API, one JSON file per day in the `gymlog-data` volume.
- `web/trend.js`: tells, per exercise, whether you're improving, on a plateau or slipping (robust trend with an uncertainty interval; see the comments there).
- `server/heart.js`: receives heart rate and workouts from Apple Health; `web/heart.js`: matches them to sets.
- `test/selfcheck.js`: checks the merge rule, the trend calls on fixed cases, and the server; `tests/test_gymlog.py` runs it in CI.
- `test/trend-sim.js`: how often the trend calls are right on simulated logs. Run it after changing a threshold in `trend.js`.

## Use it

Open the site in Safari on the iPhone, tap Share, then Add to Home Screen, and use it from that icon. The home-screen app keeps its own storage, which iOS does not clear the way it can for a Safari tab.

## Load or restore days

POST the day files to the API; each is kept only if it is newer than the server's copy:

```sh
jq -s '{docs: .}' path/to/days/*.json | curl -sS -X POST -H "Authorization: Bearer $GYMLOG_TOKEN" -H 'Content-Type: application/json' --data-binary @- https://<site>/api/sessions
```

A written log can also be pasted in the app: History, the ⋯ menu, Import a written log.

## Sync

- `GET /api/sessions?since=<ms>` returns the days changed since then. `POST /api/sessions` with `{"docs": [...]}` stores each day unless the server has a newer edit, and sends that copy back.
- The API needs a sync key: `GYMLOG_TOKEN`, in OpenBao (`secrets.bao`). Enter it once in the app's Settings on each device.
- The phone's clock stamps each edit, so keep phones on automatic time.
- Back up with the `gymlog-data` volume, or copy everything as text from History.

## Heart rate from the Apple Watch

Record a strength workout on the Watch and tap Log as you finish each set. The app then marks every set on the workout's heart rate line, with its peak and how far it fell in the next minute. Sets logged before this existed have no time, so they can't be marked.

A web app can't read Apple Health, so something on the iPhone sends it: `POST /api/heart` with `Authorization: Bearer <key>`. The address and key are in the app's Settings. The key is derived from `GYMLOG_TOKEN`; it can add readings and workouts, not read or change anything, and it changes when `GYMLOG_TOKEN` does. Three formats work, and sending the same data twice is safe:

- **Actually Free Health Data**: a webhook with Workouts and Heart rate turned on.
- **Health Auto Export**: a REST API automation, JSON, Version 2, Workouts, with Include Workout Metrics on.
- **Apple Shortcuts**: a dictionary with `dates` (ISO 8601 with time, one per line) and `values` (same order). It has no workout record, so the set times stand in for it.

Times need a UTC offset or `Z`. A body with nothing usable gets a 422. iOS only lets apps read Health while the phone is unlocked, so data arrives after the workout, not during it.

All readings sent are kept in `heart/` on the `gymlog-data` volume. The phone gets only the last 120 days of workouts and keeps a copy that gives way to the log if storage runs out.

## Changing the app

Edit `web/` or `server/` and merge. Komodo restarts the container, the server hashes `web/` into the service worker's cache name, and phones offer a reload on their next open. A new file in `web/` needs an entry in `komodo.toml`'s `config_files` and in `SHELL` in `web/sw.js`.

Run the checks with `node test/selfcheck.js`, or the app locally with `PORT=8080 DATA_DIR=./data node server/server.js`.

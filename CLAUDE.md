# lanwatch

Passive network anomaly tracking for a home network. Reads FortiGate syslog files (`YYYYMMDD`, rotated to
`YYYYMMDD.gz`), keeps rollups in SQLite, serves a dashboard. See README.md for install and alert definitions.

## Commands
- Tests: `python -m pytest -q tests` (needs flask, waitress, pytest; about 30 s). To halve that, run `-k killed`,
  `-k damaged`, `-k silence` and `-k "not (killed or damaged or silence)"` at the same time
- Synthetic logs: `python tests/make_logs.py /tmp/lw/logs`
- Run locally: set `LOG_DIR_IN`, `DB_PATH`, `WEB_PASSWORD`, then `python -m lanwatch collector` and `python -m lanwatch web`
- Deploy (the user runs it on the server): `git pull && docker compose up -d --build`, plus `web` if only the web side changed

## Layout
- `parser.py` line parsing, IP and MAC classification
- `engine.py` devices, flows, rollups, all detections, daily pruning
- `collector.py` file tailing, checkpoints, log-outage alert, webhook
- `store.py` SQLite schema and upgrades
- `config.py` every setting and its default
- `web.py`, `static/` API, sign-in and dashboard (plain JS and hand-drawn SVG, no libraries, no build step)
- `check.py` preflight, prints counts only

## Data model, where it is easy to get wrong
- `hourly` is per device and mixes internal with internet traffic. For internet-only numbers use `flow_daily` joined
  to `flows` with `scope='external'`.
- `flows.dst` is an address for internal and inbound paths, but a **country** for external ones. High ports are
  collapsed (`HIGH_PORT_INTERNAL`, `HIGH_PORT_EXTERNAL`).
- Interim and session-start records count for novelty, not totals. Blocked broadcast and multicast is never counted.
- So a session's bytes all land in the hour it closes, and a long-lived tunnel can raise a false upload spike.
- "Inbound" means it arrived on a WAN interface, even from a private or link-local sender such as the ISP's DHCP server.
- The summary cards and the lists they link to must use the same filter: `new_devices` with `arrival` in
  `/api/devices`, and `new_paths` with `paths` in `/api/security`.
- Table cells sort by `key` when they have one (`sortable` in `app.js`). Set it on any cell showing a formatted value.
- Paths first seen before `learn_until` have status `learned` and never alerted, so panels should not skip them.

## Rules that must hold
- **Never use real logs, databases or .env contents** in code, tests, commits, issues or prompts. Test data comes
  from `tests/make_logs.py`. To cover a new log format, add an invented line with the same structure.
- **The repo is public.** Keep out the live dashboard's address and anything seen on it. When checking the live
  dashboard, return counts only, and ask before reading names or addresses. Use a script that returns only counts:
  screenshots, page reads and browser navigation all bring names back.
- **Exactly once:** the file offset commits in the same transaction as the rollups it produced. Offsets for `.gz`
  files are uncompressed positions, so a file can rotate mid-read.
- **Log text is attacker-controlled.** Hostnames and app names go to the page through `textContent`, never
  `innerHTML`. Keep the CSP free of inline script and style.
- **Detection never depends on n8n or an AI model.** Those only receive alerts. An AI step gets no tools or actions.
- **The log collector stays unprivileged:** no network, no capabilities, read-only logs, non-root. Packet capture
  belongs in a separate service.
- **Forgetting may repeat an alert, never hide one.** `Engine.prune` keeps the highest id in each table, because a
  reused id would match an old alert's dedupe key. It never removes what a person approved, named or muted, or an
  unreviewed medium or high alert.
- **Schema changes upgrade in place** in `store.init`, which the collector and web both run at startup.
- State-changing requests need the `X-Lanwatch` header (CSRF guard). Everything needs a session cookie except
  `/healthz` and the sign-in page (`PUBLIC` in `web.py`).
- Target is a 2014 Mac Mini shared with other containers: keep memory low and dependencies few.
- A new detection needs a planted incident in `make_logs.py` and a test. `test_expected_events_only` must still
  show no extra alerts. Check that the new test fails on the old code.
- After changing `static/`, load the page in a browser on synthetic data and check the console: the tests don't run it.

## Status
Running on the target server since 2026-12-24. The image builds from the real base, and parsing is confirmed on real
FortiGate logs. The first replay is done. Thresholds are still the defaults: tuning is waiting for clean data.

Known limits:
- Spike alerts repeat every hour, even when a value only just beats the previous high (`Engine.score_hour`).
  Requiring a bigger jump, such as 1.5x, would cut a lot of noise.
- The events API returns 300 alerts at most, so it can't give full counts by type.
- DNS log lines are fully parsed and then discarded, which slows big imports.

## Backlog
1. Tune thresholds once there is clean data
2. CI: tests, image build, dependency and image scanning. Nothing tests the JavaScript yet, not even its syntax
3. More panels from stored data: destination countries, most blocked devices, DNS bypass (ports 53 and 853)
4. FortiGate login failures (admin, VPN) and web or DNS filter blocks. Not collected today: check the logs have them
5. OpenCanary on a macvlan IP, with its JSON log as a second input
6. L2 sensor as its own service (ARP, DHCP, mDNS): new MACs, sweeps, gateway MAC changes, same-VLAN pairs
7. n8n workflow for alerts and a daily digest. Future only: the webhook code exists and is off by default

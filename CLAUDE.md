# lanwatch

Passive network anomaly tracking for a home network. Reads FortiGate syslog files (`YYYYMMDD`, rotated to
`YYYYMMDD.gz`), keeps rollups in SQLite, serves a dashboard. See README.md for install and alert definitions.

## Commands
- Tests: `python -m pytest -q tests` (needs flask, waitress, pytest; takes about 30 s)
- Synthetic logs: `python tests/make_logs.py /tmp/lw/logs`
- Run locally: set `LOG_DIR_IN`, `DB_PATH`, `WEB_PASSWORD`, then `python -m lanwatch collector` and `python -m lanwatch web`

## Layout
- `parser.py` line parsing, IP and MAC classification
- `engine.py` devices, flows, rollups, all detections
- `collector.py` file tailing, checkpoints, webhook
- `web.py`, `static/` API and dashboard (plain JS, no build step)
- `check.py` preflight, prints counts only

## Rules that must hold
- **Never use real logs, databases or .env contents** in code, tests, commits, issues or prompts. Test data comes
  from `tests/make_logs.py`. To cover a new log format, add an invented line with the same structure.
- **Exactly once:** the file offset commits in the same transaction as the rollups it produced. Offsets for `.gz`
  files are uncompressed positions, so a file can rotate mid-read.
- **Log text is attacker-controlled.** Hostnames and app names go to the page through `textContent`, never
  `innerHTML`. Keep the CSP free of inline script and style.
- **Detection never depends on n8n or an AI model.** Those only receive alerts. An AI step gets no tools or actions.
- **The log collector stays unprivileged:** no network, no capabilities, read-only logs, non-root. Packet capture
  belongs in a separate service.
- State-changing requests need the `X-Lanwatch` header (CSRF guard). Everything needs a session cookie except
  `/healthz` and the sign-in page (`PUBLIC` in `web.py`).
- Target is a 2014 Mac Mini shared with other containers: keep memory low and dependencies few.
- A new detection needs a planted incident in `make_logs.py` and a test. `test_expected_events_only` must still
  show no extra alerts.

## Status
Tested on synthetic logs only. Not yet run against real FortiGate output, and the image has not been built from
the real `python:3.13-slim` base.

## Backlog
1. Confirm parsing against real logs with `check`; tune thresholds after the first replay
2. CI: tests, image build, dependency and image scanning
3. OpenCanary on a macvlan IP, with its JSON log as a second input
4. L2 sensor as its own service (ARP, DHCP, mDNS): new MACs, sweeps, gateway MAC changes, same-VLAN pairs
5. n8n workflow for alerts and a daily digest

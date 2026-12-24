# lanwatch

Reads FortiGate syslog files, learns what normal looks like, and shows what is new or out of line.
It only reads files: no packet capture, nothing inline, no outbound network access.

## Install

```bash
cd /opt/lanwatch
cp .env.example .env && chmod 600 .env      # set WEB_PASSWORD and LOG_GID
sudo install -d -o 10001 -g 10001 data
docker compose build
docker compose run --rm collector check     # counts only, no IPs or hostnames
docker compose up -d && docker compose logs -f collector
```

The dashboard is on `http://127.0.0.1:8088`. From another machine:
`ssh -L 8088:127.0.0.1:8088 <user>@<server>`

Sign in as `admin` with the `WEB_PASSWORD` from `.env`. Set `WEB_USER` to change the username.
A sign-in lasts 7 days. Changing the username or password ends every session.

To use another port, set `WEB_PORT` in `.env`. With 9090, for example, the dashboard is on
`http://127.0.0.1:9090` and the tunnel is `ssh -L 8088:127.0.0.1:9090 <user>@<server>`.

## First run

It reads the last `BACKFILL_DAYS` of history. Everything up to `REPLAY_DAYS` ago is learned silently, then
the remaining days are replayed with alerts on. To start over, or after changing either value:
`docker compose down`, delete `data/lanwatch.db*`, `docker compose up -d`.

History can contain something bad. **Baseline review** on the dashboard lists learned paths that deserve a look.

## What the dashboard shows

It updates itself about every 20 seconds while the tab is visible. Besides alerts, devices and traffic over time:

- **Risky outbound connections:** SSH, SMB, RDP, database and similar ports from your devices to the internet. This
  includes what was learned from history, which never alerts. Flag one to turn it into an alert.
- **Reachable from the internet:** every host and port that has accepted a session from outside.
- **Top uploaders:** bytes sent to the internet per device and day. A session counts when it closes.

## What raises an alert

| Alert | Severity | Trigger |
|---|---|---|
| Decoy touched | High | Any logged traffic to an address in `DECOY_IPS` |
| Sweep or port scan | High | 15 internal hosts on one port, 20 ports on one host, or 10 internet hosts on SSH, SMB, RDP and similar, within 10 minutes |
| Internet reached inside | High | First allowed inbound session to a host and port |
| First contact | High on admin ports, otherwise medium | Device talks to an internal host and port it never has |
| Blocked, now allowed | High on admin ports, otherwise medium | First session to get through to an internal host and port that was only ever denied |
| IPS or antivirus hit | Medium or high | FortiGate UTM log involving one of your devices |
| New device | Medium, low if the MAC is randomized | MAC never seen before |
| Denied, session or upload spike | Medium | Above the floor in `.env`, and the highest for that time of day in 14 days |
| New outbound | Low, medium on admin ports | New app, port and country for a device |
| Logs stopped | High | Nothing received for `SILENT_MINUTES` |

A new device's ordinary connections in its first 24 hours don't alert separately.

## Limits

- Traffic between two devices on the same VLAN never crosses the FortiGate, so it isn't here.
- Policies must log all sessions, and implicit deny logging must be on, or those sessions are invisible.
- Without `srcmac` in the logs, a device is tracked by IP and can split when its address changes.
- Blocked broadcast and multicast traffic is ignored: it is constant, and counting it would hide real denials.
- A log line longer than 64 KB is split and skipped.

## Publishing the dashboard

It maps your whole network, so keep it off the Cloudflare Tunnel unless Cloudflare Access is in front.
For nginx in a container, attach `web` to the proxy's Docker network, remove `ports`, and proxy to
`http://web:8088` over TLS. Signing in over plain HTTP exposes the password to the LAN.
The app does not limit password guesses, so rate limit `POST /api/login` in Cloudflare or nginx.

## Future: sending alerts elsewhere

Not part of the current setup. Alerts show on the dashboard only, and the collector has no network access.

The code can already post new alerts as JSON to a webhook, such as an n8n workflow, but no workflow exists yet and
this is off by default. To try it, set `WEBHOOK_URL`, `WEBHOOK_TOKEN` and `N8N_NETWORK` (the receiver's Docker
network), then `docker compose -f compose.yaml -f compose.webhook.yaml up -d`. This gives the collector access to
that network. Only live alerts are sent, never replayed ones, and only high severity unless you change `WEBHOOK_MIN`.
Hostnames in the payload come from devices on the network. Treat them as untrusted, above all in an AI prompt.

## Tuning

Optional `.env` values: `SWEEP_HOSTS`, `SCAN_PORTS`, `OUTBOUND_SCAN_HOSTS`, `FLOOR_DENIES`, `FLOOR_SESSIONS`,
`FLOOR_SENT_MB`, `DORMANT_DAYS`, `SILENT_MINUTES`, `KEEP_DAYS`, `FORGET_DAYS`.

## What it forgets

Once a day it clears out what has gone idle, measured from the last log line:

- After `FORGET_DAYS` (90): devices with a randomized MAC or only an IPv6 address, and paths that were only ever denied.
- After `KEEP_DAYS` (730): traffic history, closed and low alerts, and any other idle device or path.

Whatever you approved, named, muted or haven't reviewed yet stays. If something forgotten comes back, it alerts
as new. The database file stops growing rather than shrinking, because SQLite reuses the freed space.

Tests: `pip install flask waitress pytest && python -m pytest tests`. All test data is synthetic.

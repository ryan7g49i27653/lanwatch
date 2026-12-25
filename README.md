# lanwatch

Reads FortiGate syslog files, learns what normal looks like, and shows what is new or out of line.
It only reads files: no packet capture and nothing inline. The part that reads your logs has no network access.

## Install

You need Docker with Compose, and FortiGate logs saved as one file per day (`YYYYMMDD`, older ones as `YYYYMMDD.gz`).

```bash
sudo install -d -o "$USER" /opt/lanwatch
git clone https://github.com/ryan7g49i27653/lanwatch.git /opt/lanwatch
cd /opt/lanwatch
cp .env.example .env && chmod 600 .env      # set LOG_DIR, LOG_GID, TZ and WEB_PASSWORD
sudo install -d -o 10001 -g 10001 data
docker compose build
docker compose run --rm collector check     # counts only, no IPs or hostnames
docker compose up -d && docker compose logs -f collector
```

`check` should recognize nearly every line and find `srcmac` in most traffic lines. Set `DECOY_IPS` before the first
start if you want decoys to count during the replay. Ctrl+C stops following the log, not the collector.

The dashboard is on `http://127.0.0.1:8088`. From another machine:
`ssh -L 8088:127.0.0.1:8088 <user>@<server>`

Sign in as `admin` with the `WEB_PASSWORD` from `.env`. Set `WEB_USER` to change the username.
A sign-in lasts 7 days. Changing the username or password ends every session.

To use another port, set `WEB_PORT` in `.env`. With 9090, for example, the dashboard is on
`http://127.0.0.1:9090` and the tunnel is `ssh -L 8088:127.0.0.1:9090 <user>@<server>`.

## First run

It reads the last `BACKFILL_DAYS` (120) of history. Everything up to `REPLAY_DAYS` (14) ago is learned silently, then
the remaining days are replayed with alerts on. With fewer days of logs than `REPLAY_DAYS` there is nothing to learn
from, so expect a lot of alerts.

A 2014 Mac Mini reads about 14,000 lines a second, or 70 seconds per million. The log shows one line per finished day,
then `Caught up`. Until then the dashboard says it is still importing, and shorter time ranges can be empty.
Interrupting it is safe: it carries on where it stopped, without losing or double counting anything.

History can contain something bad. **Baseline review** on the dashboard lists learned paths that deserve a look.

To start over, or after changing `BACKFILL_DAYS` or `REPLAY_DAYS`: `docker compose down`, delete `data/lanwatch.db*`,
`docker compose up -d`. This also deletes your approvals, mutes and device names.

## Updating

```bash
git pull
docker compose up -d --build
```

Add `web` to the end of the second command to leave the collector running when only the dashboard changed. The
database upgrades itself. A change to what gets counted applies from then on; past days need a fresh import.

## What the dashboard shows

It updates itself about every 20 seconds while the tab is visible. Click a card at the top to jump to its section, or
a table header to sort by it (again to reverse). Besides alerts and traffic over time:

- **Devices:** new ones come first, marked "new" until you approve their alert, then "new, approved" while they are
  within the time range.
- **Risky outbound connections:** SSH, SMB, RDP, database and similar ports from your devices to the internet. This
  includes what was learned from history, which never alerts. Flag one to turn it into an alert.
- **Reachable from the internet:** every host and port that has accepted a session from outside. That means anything
  arriving on a WAN interface, so an ISP's DHCP replies (UDP 68 and 546) can show up here too.
- **New internal paths:** the first time a device tried another host and port on your network, blocked or not. Lists
  the newest 200.
- **Top uploaders:** bytes sent to the internet per device and day. A session counts when it closes.

## What raises an alert

| Alert | Severity | Trigger |
|---|---|---|
| Decoy touched | High | Any logged traffic to an address in `DECOY_IPS` |
| Sweep or port scan | High | 15 internal hosts on one port, 20 ports on one host, or 10 internet hosts on SSH, SMB, RDP and similar, within 10 minutes |
| Internet reached inside | High | First allowed inbound session to a host and port |
| First contact | High on admin ports, low on DNS, NTP, ping and high ports, otherwise medium | Device talks to an internal host and port it never has |
| Blocked, now allowed | Same as first contact | First session to get through to an internal host and port that was only ever denied |
| IPS or antivirus hit | Medium or high | FortiGate UTM log involving one of your devices |
| New device | Medium, low if the MAC is randomized | MAC never seen before |
| Device returned | Low | Back after `DORMANT_DAYS` away |
| Denied, session or upload spike | Medium | Above the floor (see Tuning) and the highest for that time of day in 14 days, for devices known for a week |
| New outbound | Low, medium on admin ports | New app, port and country for a device |
| Logs stopped | High | Nothing received for `SILENT_MINUTES` |

A new device's ordinary connections in its first 24 hours don't alert separately. Neither do blocked attempts that are
part of a sweep. The dashboard hides low alerts unless you choose **Everything**.

On an alert, **Approve** marks it as normal, **Investigate** keeps it at the top, and **Mute** stops that type of alert
for that device.

## Limits

- Traffic between two devices on the same VLAN never crosses the FortiGate, so it isn't here.
- Policies must log all sessions, and implicit deny logging must be on, or those sessions are invisible.
- Turning on logging for more policies makes existing traffic look new, so expect extra alerts for a while.
- A session's bytes all count in the hour it closes. A tunnel that stays up for days, such as an access point's, can look
  like an upload spike when it ends.
- The alert list shows 300 at most, the most severe first.
- Without `srcmac` in the logs, a device is tracked by IP and can split when its address changes.
- Blocked broadcast and multicast traffic is ignored: it is constant, and counting it would hide real denials.
- Outbound ports from 10000 up are grouped together, so MongoDB (27017), for example, isn't listed as risky outbound.
- A log line longer than 64 KB is split and skipped.

## Publishing the dashboard

It maps your whole network, so keep it off the Cloudflare Tunnel unless Cloudflare Access or
strict allow rules are in front.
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

Optional `.env` values. `docker compose up -d` applies them, to new alerts only.

| Setting | Default | Meaning |
|---|---|---|
| `SWEEP_HOSTS` | 15 | Internal hosts on one port within 10 minutes |
| `SCAN_PORTS` | 20 | Ports on one internal host within 10 minutes |
| `OUTBOUND_SCAN_HOSTS` | 10 | Internet hosts on one admin port within 10 minutes |
| `FLOOR_DENIES` | 50 | Denied sessions per device and hour before a spike can alert |
| `FLOOR_SESSIONS` | 1000 | The same for allowed sessions |
| `FLOOR_SENT_MB` | 500 | The same for MB sent |
| `DORMANT_DAYS` | 60 | Days away before a returning device alerts |
| `SILENT_MINUTES` | 15 | Minutes without logs before an alert |
| `FORGET_DAYS` | 90 | See below |
| `KEEP_DAYS` | 730 | See below |

## What it forgets

Once a day it clears out what has gone idle, measured from the last log line:

- After `FORGET_DAYS` (90): devices with a randomized MAC or only an IPv6 address, and paths that were only ever denied.
- After `KEEP_DAYS` (730): traffic history, closed and low alerts, and any other idle device or path.

Whatever you approved, named or muted stays, and so do medium and high alerts you haven't reviewed. If something
forgotten comes back, it alerts as new. The database file stops growing rather than shrinking, because SQLite reuses the freed space.

## Tests

`pip install flask waitress pytest && python -m pytest -q tests`. All test data is synthetic.

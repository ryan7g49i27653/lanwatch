"""Synthetic FortiOS syslog, with known incidents planted. No real data."""
import gzip
import os
import random
import sys
import time

DEV = [("aa:10:00:00:00:%02x" % i, f"10.10.{10 if i < 9 else 20}.{20 + i}", n, o) for i, (n, o) in enumerate([
    ("office-imac", "macOS"), ("macmini-ubuntu", "Linux"), ("living-room-tv", "Tizen"), ("kitchen-display", "Fuchsia"),
    ("nas", "Linux"), ("printer", "Embedded"), ("ring-doorbell", "Embedded"), ("thermostat", "Embedded"), ("laptop", "macOS"),
    ("cam-front", "Embedded"), ("cam-back", "Embedded"), ("guest-phone", "iOS")], 1)]
APPS = [("HTTPS", 443, "United States"), ("DNS", 53, "United States"), ("Apple.Push", 5223, "United States"),
        ("Netflix", 443, "United States"), ("NTP", 123, "United States"), ("QUIC", 443, "Ireland")]


def line(ts, seq, src, dst, port, action="close", proto=6, app="", country="Reserved", sub="forward", role=("lan", "wan"),
         sent=1500, rcvd=9000, logid="0000000013"):
    mac, ip, name, os_ = src
    t = time.localtime(ts)
    d = time.strftime("%Y-%m-%d", t), time.strftime("%H:%M:%S", t)
    m = f' srcmac="{mac}" srcname="{name}" osname="{os_}"' if mac else ""
    return (f'{time.strftime("%b %d %H:%M:%S", t)} fw01 date={d[0]} time={d[1]} devname="fw01" devid="FGTTEST" '
            f'eventtime={ts}{seq:09d} tz="{time.strftime("%z", t)}" logid="{logid}" type="traffic" subtype="{sub}" level="notice" '
            f'vd="root" srcip={ip} srcport={random.randint(32768, 60999)} srcintf="internal" srcintfrole="{role[0]}" dstip={dst} '
            f'dstport={port} dstintf="wan1" dstintfrole="{role[1]}" srccountry="Reserved" dstcountry="{country}" sessionid={seq} '
            f'proto={proto} action="{action}" policyid=1 service="HTTPS" app="{app}" duration=60 sentbyte={sent} rcvdbyte={rcvd}{m}\n')


def build(folder, days=45, now=None, per_hour=40, gap=(), plain=3):
    random.seed(7)
    os.makedirs(folder, exist_ok=True)
    now = int(now or time.time())
    mid = time.mktime(time.strptime(time.strftime("%Y%m%d", time.localtime(now)), "%Y%m%d"))
    imac, mini, tv, kitchen, nas, printer, bell, thermo, laptop, cam, _, phone = DEV
    for back in range(days - 1, -1, -1):
        if back in gap:
            continue
        start = int(time.mktime(time.localtime(mid - back * 86400 + 7200)[:3] + (0, 0, 0, 0, 0, -1)))
        rows, seq = [], 0

        def add(ts, *a, **k):
            nonlocal seq
            seq += 1
            if ts <= now:
                rows.append((ts, line(ts, seq, *a, **k)))
        for h in range(24):
            busy = per_hour * (0.4 + 1.2 * (7 <= h <= 22))
            for _ in range(int(busy * random.uniform(.7, 1.3))):
                s = random.choice(DEV)
                app, port, c = random.choice(APPS)
                add(start + h * 3600 + random.randint(0, 3599), s, f"17.{random.randint(0, 250)}.{random.randint(0, 250)}.9", port,
                    proto=17 if port in (53, 123) else 6, app=app, country=c, sent=random.randint(800, 90000), rcvd=random.randint(2000, 3000000))
            for _ in range(random.randint(2, 9)):
                add(start + h * 3600 + random.randint(0, 3599), (None, f"203.0.113.{random.randint(1, 200)}", "", ""), "198.51.100.7",
                    random.choice([22, 23, 445, 8080]), "deny", role=("wan", "undefined"), sub="local", country="United States")
            add(start + h * 3600 + 60, laptop, nas[1], 445, role=("lan", "lan"))
            add(start + h * 3600 + 90, imac, printer[1], 631, role=("lan", "lan"))
            add(start + h * 3600 + 95, tv, "239.255.255.250", 1900, "deny", proto=17, sub="multicast", role=("lan", "undefined"))
            add(start + h * 3600 + 100, laptop, "17.5.5.5", 443, "accept", app="HTTPS", country="United States", logid="0000000020", sent=10**9)
        if back == 30:                                          # learned quietly, belongs in review
            add(start + 40000, printer, nas[1], 22, role=("lan", "lan"))
            add(start + 41000, bell, nas[1], 445, "deny", role=("lan", "lan"))
        if back == 35:                                          # learned quietly, belongs in risky outbound
            add(start + 42000, nas, "185.10.10.20", 22, app="SSH", country="Netherlands")
        if back == 6:                                           # sweep across a 10-minute mark, with one real SMB session
            for i in range(28):
                add(start + 43200 - 14 + i, kitchen, f"10.10.10.{i + 101}", 8080, "deny", role=("lan", "lan"))
            add(start + 43260, kitchen, nas[1], 445, role=("lan", "lan"))
        if back == 4:                                           # blocked in the baseline, now gets through
            add(start + 12000, bell, nas[1], 445, role=("lan", "lan"))
        if back == 5:                                           # camera pivots to the NAS over SMB
            add(start + 11000, cam, nas[1], 445, role=("lan", "lan"))
        if back == 3:                                           # unknown device appears, then sweeps SSH
            rogue = ("d8:3a:dd:00:00:01", "10.10.20.77", "raspberrypi", "Linux")
            add(start + 7000, rogue, "1.1.1.1", 53, proto=17, app="DNS", country="United States")
            for i in range(40):
                add(start + 7200 + i, rogue, f"10.10.10.{i + 1}", 22, "deny", role=("lan", "lan"))
        if back == 2:
            for i in range(400):                                # thermostat hammering a blocked port
                add(start + 9 * 3600 + i * 8, thermo, "192.0.2.50", 8883, "deny", app="MQTT", country="United States")
            add(start + 50000, mini, "185.10.10.10", 443, app="HTTPS", country="Netherlands", sent=2_400_000_000)
        if back == 1:                                           # randomized-MAC phone, decoy touch, open inbound
            add(start + 30000, ("d2:11:22:33:44:55", "10.10.20.90", "iPhone", "iOS"), "17.1.1.1", 443, app="HTTPS", country="United States")
            add(start + 36000, tv, "10.10.10.250", 80, role=("lan", "lan"))
            add(start + 37000, (None, "203.0.113.9", "", ""), mini[1], 8443, "accept", role=("wan", "lan"))
        rows.sort(key=lambda r: r[0])
        name = os.path.join(folder, time.strftime("%Y%m%d", time.localtime(start + 43200)))
        with (gzip.open(name + ".gz", "wt") if back > plain else open(name, "w")) as fh:
            fh.writelines(r[1] for r in rows)


if __name__ == "__main__":
    build(sys.argv[1], gap=(22, 23, 24), per_hour=int(sys.argv[2]) if len(sys.argv) > 2 else 40)

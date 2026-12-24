"""Turns parsed log lines into devices, flows, rollups and events."""
import json
import time
from collections import defaultdict
from statistics import median

from . import config as C
from .parser import event_ts, ip_kind, is_private_mac, local_day, to_int
from .store import get_meta, set_meta

SENSITIVE = {
    21: "FTP", 22: "SSH", 23: "Telnet", 135: "RPC", 139: "NetBIOS", 445: "SMB", 1433: "MSSQL",
    2323: "Telnet", 2375: "Docker API", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5555: "ADB", 5900: "VNC", 5985: "WinRM", 5986: "WinRM", 6379: "Redis", 27017: "MongoDB"}
OUTBOUND_SCAN_PORTS = {22, 23, 445, 2323, 3389, 5555}
INFRA_PORTS = {53, 67, 68, 123, 547}
HIGH_PORT_INTERNAL = 32768   # everything at or above is stored as this one value
HIGH_PORT_EXTERNAL = 10000
WINDOW = 600
PROTO = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}


def port_label(proto, port, scope="internal"):
    name = PROTO.get(proto, f"proto {proto}")
    if proto not in (6, 17):
        return name
    high = HIGH_PORT_EXTERNAL if scope == "external" else HIGH_PORT_INTERNAL
    return f"{name}/{port}" + ("+" if port == high else "")


class Engine:
    def __init__(self, db, learn_until):
        self.db = db
        self.learn_until = learn_until
        self.dev, self.dev_by_id, self.ip_owner = {}, {}, {}
        for r in db.execute("SELECT * FROM devices"):
            d = dict(r)
            self.dev[d["key"]] = self.dev_by_id[d["id"]] = d
            if d["ip"]:
                old = self.ip_owner.get(d["ip"])
                if not old or old[1] < d["last_seen"]:
                    self.ip_owner[d["ip"]] = (d["id"], d["last_seen"])
        self.flow = {}
        for r in db.execute("SELECT id,device_id,scope,dst,proto,port,app,last_seen,allowed FROM flows"):
            self.flow[(r[1], r[2], r[3], r[4], r[5], r[6])] = [r[0], r[7], r[8]]
        self.eval_hour = int(get_meta(db, "eval_hour", 0))
        self.reset_pending()
        self.win, self.win_pruned = defaultdict(dict), 0    # key -> {host or port: last ts}
        self.scanning = defaultdict(dict)   # device_id -> {sweep key: quiet-until ts}
        self.reload_mutes()

    # -- batching ---------------------------------------------------------
    def reset_pending(self):
        self.h = defaultdict(lambda: [0, 0, 0, 0])
        self.fd = defaultdict(lambda: [0, 0, 0, 0])
        self.fdirty, self.ddirty, self.fallowed = {}, set(), set()

    def reload_mutes(self):
        self.mutes = {(r[0], r[1]) for r in self.db.execute("SELECT kind,device_id FROM mutes")}

    def begin(self):
        if not self.db.in_transaction:
            self.db.execute("BEGIN IMMEDIATE")

    def write_pending(self):
        """Write rollups into the open transaction. The caller commits."""
        self.begin()
        self.db.executemany(
            "INSERT INTO hourly VALUES(?,?,?,?,?,?) ON CONFLICT DO UPDATE SET "
            "sessions=sessions+excluded.sessions, denies=denies+excluded.denies, "
            "sent=sent+excluded.sent, rcvd=rcvd+excluded.rcvd",
            [(*k, *v) for k, v in self.h.items()])
        self.db.executemany(
            "INSERT INTO flow_daily VALUES(?,?,?,?,?,?) ON CONFLICT DO UPDATE SET "
            "sessions=sessions+excluded.sessions, denies=denies+excluded.denies, "
            "sent=sent+excluded.sent, rcvd=rcvd+excluded.rcvd",
            [(*k, *v) for k, v in self.fd.items()])
        self.db.executemany(
            "UPDATE flows SET last_seen=max(last_seen,?), sessions=sessions+?, denies=denies+?, "
            "days=(SELECT count(*) FROM flow_daily WHERE flow_id=flows.id) WHERE id=?",
            [(ts, s, d, fid) for fid, (ts, s, d) in self.fdirty.items()])
        self.db.executemany("UPDATE flows SET allowed=1 WHERE id=?", [(i,) for i in self.fallowed])
        self.db.executemany(
            "UPDATE devices SET ip=?, name=?, os=?, vendor=?, intf=?, last_seen=? WHERE id=?",
            [(d["ip"], d["name"], d["os"], d["vendor"], d["intf"], d["last_seen"], d["id"])
             for d in (self.dev_by_id[i] for i in self.ddirty)])
        self.reset_pending()

    # -- retention --------------------------------------------------------
    def prune(self, now):
        """Forget idle devices, paths and old events. Returns how many of each.

        Forgetting can only repeat an alert, never hide one. Anything a person has decided on (approved, named,
        muted) or still has to look at stays. The highest id in each table also stays: SQLite would hand it out
        again, and the new row's alert would be swallowed by the old one's dedupe key.
        """
        keep, forget = now - C.KEEP_DAYS * 86400, now - C.FORGET_DAYS * 86400
        needs_eyes = "(status='investigating' OR (status='open' AND severity>1))"
        self.write_pending()            # opens the transaction
        devs = [r[0] for r in self.db.execute(
            "SELECT id,key,mac,last_seen FROM devices WHERE key!='internet' AND status!='known' AND label IS NULL "
            "AND last_seen<? AND id<(SELECT max(id) FROM devices) AND id NOT IN (SELECT device_id FROM mutes) "
            "AND id NOT IN (SELECT device_id FROM flows WHERE status='known') "
            f"AND id NOT IN (SELECT device_id FROM events WHERE device_id IS NOT NULL AND {needs_eyes})",
            (max(keep, forget),)) if r[3] < (forget if self.throwaway(r[1], r[2]) else keep)]
        ids = json.dumps(devs)
        flows = [r[0] for r in self.db.execute(
            "SELECT id FROM flows WHERE id<(SELECT max(id) FROM flows) AND (device_id IN (SELECT value FROM json_each(?)) "
            "OR (status!='known' AND (last_seen<? OR (last_seen<? AND scope!='inbound' AND sessions=0 AND allowed=0)) "
            f"AND id NOT IN (SELECT flow_id FROM events WHERE flow_id IS NOT NULL AND {needs_eyes})))",
            (ids, keep, forget))]
        fids = json.dumps(flows)
        old = self.db.execute(
            "DELETE FROM events WHERE id<(SELECT max(id) FROM events) AND (device_id IN (SELECT value FROM json_each(?)) "
            f"OR (last_ts<? AND NOT {needs_eyes}))", (ids, keep)).rowcount
        self.db.execute("DELETE FROM flow_daily WHERE flow_id IN (SELECT value FROM json_each(?))", (fids,))
        self.db.execute("DELETE FROM flows WHERE id IN (SELECT value FROM json_each(?))", (fids,))
        self.db.execute("DELETE FROM hourly WHERE device_id IN (SELECT value FROM json_each(?))", (ids,))
        self.db.execute("DELETE FROM devices WHERE id IN (SELECT value FROM json_each(?))", (ids,))
        self.db.execute("COMMIT")
        gone, fgone = set(devs), set(flows)
        for i in gone:
            del self.dev[self.dev_by_id.pop(i)["key"]]
        self.flow = {k: v for k, v in self.flow.items() if v[0] not in fgone}
        # Address ownership is only trusted for a day, so older entries are dead weight.
        self.ip_owner = {ip: o for ip, o in self.ip_owner.items() if o[0] not in gone and o[1] > now - 2 * 86400}
        return len(devs), len(flows), old

    @staticmethod
    def throwaway(key, mac):
        """Identities that change by themselves: randomized MACs, and IPv6 addresses seen without a MAC."""
        return is_private_mac(mac) if mac else key.count(":") > 1

    # -- identity ---------------------------------------------------------
    def device(self, f, ts):
        ip, mac = f["srcip"], f.get("srcmac", "").lower()
        if mac and mac != "00:00:00:00:00:00":
            key = mac
        else:
            own = self.ip_owner.get(ip)
            key = self.dev_by_id[own[0]]["key"] if own and abs(ts - own[1]) < 86400 else "ip:" + ip
            mac = None if key.startswith("ip:") else key
        d = self.dev.get(key)
        fresh = d is None
        if fresh:
            self.begin()
            learned = ts < self.learn_until
            d = dict(key=key, mac=mac, ip=ip, name=f.get("srcname"), os=f.get("osname"),
                     vendor=f.get("srchwvendor") or f.get("devtype"), intf=f.get("srcintf"),
                     first_seen=ts, last_seen=ts, status="learned" if learned else "new")
            d["id"] = self.db.execute(
                "INSERT INTO devices(key,mac,ip,name,os,vendor,intf,first_seen,last_seen,status) "
                "VALUES(:key,:mac,:ip,:name,:os,:vendor,:intf,:first_seen,:last_seen,:status)", d).lastrowid
            self.dev[key] = self.dev_by_id[d["id"]] = d
        prev = d["last_seen"]
        if ts >= prev:
            d["last_seen"] = ts
            if ":" not in ip or not d["ip"]:       # prefer showing the IPv4 address
                d["ip"] = ip
        for col, *names in (("name", "srcname"), ("os", "osname"), ("intf", "srcintf"),
                            ("vendor", "srchwvendor", "devtype")):
            v = next((f[n] for n in names if f.get(n)), None)
            if v:
                d[col] = v
        self.ip_owner[ip] = (d["id"], ts)
        self.ddirty.add(d["id"])
        if fresh:
            priv = bool(d["mac"]) and is_private_mac(d["mac"])
            self.emit("new_device", "low" if priv else "medium", ts, d, None, str(d["id"]),
                      f"New device: {self.label(d)}",
                      {"ip": ip, "mac": d["mac"], "vendor": d["vendor"], "os": d["os"],
                       "interface": d["intf"], "randomized_mac": priv})
        elif ts - prev > C.DORMANT_DAYS * 86400:
            self.emit("returned_device", "low", ts, d, None, f"{d['id']}:{local_day(ts)}",
                      f"{self.label(d)} is back after {(ts - prev) // 86400} days", {"ip": ip})
        return d

    def internet(self):
        d = self.dev.get("internet")
        if not d:
            self.begin()
            d = dict(key="internet", mac=None, ip=None, name="Internet (inbound)", os=None, vendor=None,
                     intf=None, first_seen=0, last_seen=0, status="known")
            d["id"] = self.db.execute(
                "INSERT INTO devices(key,name,first_seen,last_seen,status) VALUES('internet',?,0,0,'known')",
                (d["name"],)).lastrowid
            self.dev["internet"] = self.dev_by_id[d["id"]] = d
        return d

    @staticmethod
    def label(d):
        return d.get("label") or d.get("name") or d.get("ip") or d["key"]

    # -- events -----------------------------------------------------------
    def emit(self, kind, sev, ts, d, flow_id, dedupe, title, detail):
        if ts < self.learn_until or (d and (kind, d["id"]) in self.mutes):
            return
        self.begin()
        self.db.execute(
            "INSERT INTO events(dedupe,ts,last_ts,kind,severity,device_id,flow_id,title,detail,live) "
            "VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(dedupe) DO UPDATE SET hits=hits+1, last_ts=excluded.last_ts",
            (f"{kind}:{dedupe}", ts, ts, kind, C.SEVERITY[sev], d["id"] if d else None, flow_id, title,
             json.dumps({k: v for k, v in detail.items() if v not in (None, "", False)}),
             int(time.time() - ts < 3600)))

    # -- main entry -------------------------------------------------------
    def process(self, f):
        """Handle one parsed line. Returns its timestamp, or None if unusable."""
        ts = event_ts(f)
        if ts is None or ts > time.time() + 86400:
            return None
        if ts >= self.learn_until:
            self.close_hours(ts)
        if f["type"] == "traffic":
            self.traffic(f, ts)
        elif f["type"] == "utm" and f.get("subtype") in ("ips", "virus", "anomaly"):
            self.utm(f, ts)
        return ts

    @staticmethod
    def side(ip, role):
        k = ip_kind(ip)
        if k == "public" and role in ("lan", "dmz"):
            return "private"            # IPv6 global addresses on your own LAN
        return k

    def traffic(self, f, ts):
        src, dst = f.get("srcip", ""), f.get("dstip", "")
        sub = f.get("subtype", "")
        skind = self.side(src, f.get("srcintfrole"))
        dkind = self.side(dst, f.get("dstintfrole"))
        if skind == "private" and f.get("srcintfrole") == "wan":
            skind = "public"            # double NAT or spoofed: arrived from outside either way
        if skind == "bad" or skind == "group" or dkind == "bad":
            return
        local = sub == "local"
        if local and f.get("srcintf", "") in ("root", "unknown-0", "unknown0", ""):
            return                      # the firewall's own outbound traffic
        proto, port = to_int(f.get("proto")), to_int(f.get("dstport"))
        if proto not in (6, 17):
            port = 0
        denied = f.get("action") == "deny"
        # Interim (…20) and session-start (…15) records repeat a session that is
        # logged again at close, so they count for novelty but not for totals.
        interim = f.get("logid", "")[-2:] in ("15", "20") and f.get("action") != "deny"
        sent, rcvd = to_int(f.get("sentbyte")), to_int(f.get("rcvdbyte"))
        n = [0, 0, 0, 0] if interim else [int(not denied), int(denied), sent, rcvd]
        if denied and dkind == "group":
            n = [0, 0, 0, 0]            # constant broadcast chatter would bury real denials

        if skind == "public":
            d = self.internet()
            self.bump(self.h, (ts - ts % 3600, d["id"]), n)
            if not denied and (dkind == "private" or local):
                tgt = "firewall" if local else (f.get("tranip") or dst)
                fid, new = self.touch(d, "inbound", tgt, proto, port, "", f, ts, n)
                if new:
                    self.emit("new_inbound", "high", ts, d, fid, str(fid),
                              f"Internet reached {tgt} on {port_label(proto, port)}",
                              {"source": src, "country": f.get("srccountry"), "policy": f.get("policyid")})
            return

        d = self.device(f, ts)
        self.bump(self.h, (ts - ts % 3600, d["id"]), n)
        if dst in C.DECOY_IPS:
            self.emit("decoy_touch", "high", ts, d, None, f"{d['id']}:{dst}:{port}:{local_day(ts)}",
                      f"{self.label(d)} touched decoy {dst} on {port_label(proto, port)}",
                      {"ip": src, "denied": denied})
        if dkind == "group":
            return
        newborn = ts - d["first_seen"] < 86400

        if dkind == "private":
            self.scan(d, ts, dst, proto, port, "in")
            p = min(port, HIGH_PORT_INTERNAL)
            tgt = dst
            fid, new = self.touch(d, "internal", tgt, proto, p, "", f, ts, n)
            got_in = not denied and self.first_allowed((d["id"], "internal", tgt, proto, p, ""))
            if not (new or got_in) or dst in C.DECOY_IPS:
                return
            # During a sweep only blocked attempts and the sweep's own targets stay quiet.
            if new and self.is_scanning(d, ts) and (denied or self.in_sweep(d, ts, dst, proto, port)):
                return
            hot = SENSITIVE.get(p) if proto == 6 else None
            if newborn and not hot:
                return                  # covered by the new-device event
            infra = proto not in (6, 17) or p in INFRA_PORTS or p == HIGH_PORT_INTERNAL
            if not new and ts >= self.learn_until:      # alerted now, so not for baseline review
                self.begin()
                self.db.execute("UPDATE flows SET status='new' WHERE id=? AND status='learned'", (fid,))
            what = "first contact with" if new else "was blocked before, now reached"
            self.emit("new_internal" if new else "new_access", "high" if hot else "low" if infra else "medium",
                      ts, d, fid, str(fid), f"{self.label(d)} {what} {dst} on {hot or port_label(proto, p)}",
                      {"ip": src, "port": port_label(proto, port), "denied": denied,
                       "policy": f.get("policyid"), "to_interface": f.get("dstintf")})
        else:
            if port in OUTBOUND_SCAN_PORTS and proto == 6:
                self.scan(d, ts, dst, proto, port, "out")
            p = min(port, HIGH_PORT_EXTERNAL)
            app = f.get("app") or f.get("service") or ""
            if p == HIGH_PORT_EXTERNAL and "/" in app:
                app = ""                # service names like udp/50321 are one per port
            country = f.get("dstcountry") or "Unknown"
            fid, new = self.touch(d, "external", country, proto, p, app, f, ts, n)
            if new and not newborn and not self.is_scanning(d, ts):
                hot = SENSITIVE.get(p) if proto == 6 else None
                self.emit("new_external", "medium" if hot else "low", ts, d, fid, str(fid),
                          f"{self.label(d)} new outbound: {app or port_label(proto, p, 'external')} to {country}",
                          {"ip": src, "destination": dst, "port": port_label(proto, port), "denied": denied})

    @staticmethod
    def bump(acc, key, n):
        row = acc[key]
        for i in range(4):
            row[i] += n[i]

    def touch(self, d, scope, dst, proto, port, app, f, ts, n):
        key = (d["id"], scope, dst, proto, port, app)
        fl = self.flow.get(key)
        new = fl is None
        if new:
            self.begin()
            fid = self.db.execute(
                "INSERT INTO flows(device_id,scope,dst,proto,port,app,service,first_seen,last_seen,status) "
                "VALUES(?,?,?,?,?,?,?,?,?,?)",
                (*key, f.get("service"), ts, ts, "learned" if ts < self.learn_until else "new")).lastrowid
            fl = self.flow[key] = [fid, ts, 0]
        fl[1] = max(fl[1], ts)
        self.bump(self.fd, (fl[0], local_day(ts)), n)
        cur = self.fdirty.get(fl[0], (0, 0, 0))
        self.fdirty[fl[0]] = (fl[1], cur[1] + n[0], cur[2] + n[1])
        return fl[0], new

    def first_allowed(self, key):
        """True once per flow, the first time a session on it is not denied."""
        fl = self.flow[key]
        if fl[2]:
            return False
        fl[2] = 1
        self.fallowed.add(fl[0])
        return True

    def is_scanning(self, d, ts):
        return any(until > ts for until in self.scanning.get(d["id"], {}).values())

    def in_sweep(self, d, ts, dst, proto, port):
        """Is this contact part of a sweep or port scan that already raised its own alert?"""
        quiet = self.scanning.get(d["id"], {})
        return any(quiet.get(k, 0) > ts for k in (("p", "in", proto, port), ("h", dst)))

    def crowded(self, key, item, ts, limit):
        """Sliding window: are there `limit` distinct items within WINDOW? Keeps only the latest `limit`,
        so memory is bounded and a line that arrives late cannot clear the count."""
        seen = self.win[key]
        seen[item] = max(ts, seen.get(item, ts))
        if len(seen) > limit:
            del seen[min(seen, key=seen.get)]
        return len(seen) == limit and max(seen.values()) - min(seen.values()) < WINDOW

    def prune_windows(self, ts):
        if abs(ts - self.win_pruned) < WINDOW:
            return
        self.win_pruned = ts
        for k in [k for k, seen in self.win.items() if max(seen.values()) <= ts - WINDOW]:
            del self.win[k]
        for i in list(self.scanning):
            self.scanning[i] = {k: until for k, until in self.scanning[i].items() if until > ts}
            if not self.scanning[i]:
                del self.scanning[i]

    def scan(self, d, ts, dst, proto, port, where):
        if ts < self.learn_until or proto not in (6, 17):
            return
        self.prune_windows(ts)
        i = d["id"]
        key = ("p", where, proto, port)
        limit = C.SWEEP_HOSTS if where == "in" else C.OUTBOUND_SCAN_HOSTS
        if self.crowded((i, *key), dst, ts, limit) and self.scanning[i].get(key, 0) <= ts:
            self.scanning[i][key] = ts + 3600
            place = "internal hosts" if where == "in" else "internet hosts"
            self.emit("host_sweep", "high", ts, d, None, f"{i}:{where}:{proto}:{port}:{ts // 3600}",
                      f"{self.label(d)} swept {limit}+ {place} on {port_label(proto, port)}",
                      {"ip": d["ip"], "window": "10 minutes", "examples": sorted(self.win[(i, *key)])[:5]})
            if where == "in":
                self.fold(d, ts, "proto=? AND port=?", proto, min(port, HIGH_PORT_INTERNAL))
        if where == "in" and port < HIGH_PORT_INTERNAL:
            key = ("h", dst)
            if self.crowded((i, *key), port, ts, C.SCAN_PORTS) and self.scanning[i].get(key, 0) <= ts:
                self.scanning[i][key] = ts + 3600
                self.emit("port_scan", "high", ts, d, None, f"{i}:{dst}:{ts // 3600}",
                          f"{self.label(d)} tried {C.SCAN_PORTS}+ ports on {dst}",
                          {"ip": d["ip"], "window": "10 minutes", "examples": sorted(self.win[(i, *key)])[:10]})
                self.fold(d, ts, "dst=?", dst)

    def fold(self, d, ts, where, *args):
        """The sweep alert replaces the single-host alerts that led up to it, and no others."""
        self.begin()
        self.db.execute("UPDATE events SET status='folded' WHERE kind='new_internal' AND device_id=? "
                        "AND status='open' AND ts>? AND ts<=? AND flow_id IN "
                        f"(SELECT id FROM flows WHERE device_id=? AND scope='internal' AND {where})",
                        (d["id"], ts - WINDOW, ts + WINDOW, d["id"], *args))

    def utm(self, f, ts):
        skind = self.side(f.get("srcip", ""), f.get("srcintfrole"))
        dkind = self.side(f.get("dstip", ""), f.get("dstintfrole"))
        what = f.get("attack") or f.get("virus") or f.get("msg") or "signature match"
        blocked = f.get("action") in ("dropped", "blocked", "reset", "clear_session", "deny")
        if skind == "private":
            d = self.device(f, ts)
            sev = "high" if f.get("severity") in ("critical", "high") or f["subtype"] == "virus" else "medium"
        elif dkind == "private" and not blocked:
            d, sev = self.internet(), "high"
        else:
            return
        self.emit("ips_av", sev, ts, d, None, f"{d['id']}:{what}:{local_day(ts)}",
                  f"{self.label(d)}: {f['subtype'].upper()} hit, {what}",
                  {"source": f.get("srcip"), "destination": f.get("dstip"), "action": f.get("action")})

    # -- rate anomalies ---------------------------------------------------
    def close_hours(self, ts):
        """Once an hour is over (plus 2 min for stragglers), score it."""
        done = (ts - 120) // 3600 * 3600 - 3600
        if done <= self.eval_hour:
            return
        start = max(self.eval_hour + 3600, self.learn_until - self.learn_until % 3600, done - 48 * 3600)
        self.write_pending()
        for hour in range(start, done + 1, 3600):
            self.score_hour(hour)
        self.eval_hour = done
        set_meta(self.db, "eval_hour", done)

    def score_hour(self, hour):
        checks = ((2, "denies", "deny_spike", C.FLOOR_DENIES, "denied sessions"),
                  (1, "sessions", "session_spike", C.FLOOR_SESSIONS, "sessions"),
                  (3, "sent", "upload_spike", C.FLOOR_SENT_MB * 1_000_000, "uploaded"))
        for r in self.db.execute("SELECT device_id,sessions,denies,sent FROM hourly WHERE hour=? AND "
                                 "(denies>=? OR sessions>=? OR sent>=?)",
                                 (hour, *(checks[i][3] for i in range(3)))).fetchall():
            d = self.dev_by_id[r[0]]
            if d["key"] == "internet" or hour - d["first_seen"] < 7 * 86400:
                continue
            past = {p[0]: p for p in self.db.execute(
                "SELECT hour,sessions,denies,sent FROM hourly WHERE device_id=? AND hour>=? AND hour<?",
                (r[0], hour - 14 * 86400 - 3600, hour))}
            slots = [hour - k * 86400 + o for k in range(1, 15) for o in (-3600, 0, 3600)]
            for col, _, kind, floor, noun in checks:
                val = r[col]
                hist = [past[s][col] if s in past else 0 for s in slots]
                med = median(hist)
                mad = median(abs(x - med) for x in hist) * 1.4826
                if val < floor or val <= max(hist) or val < 3 * med or val < med + 6 * mad:
                    continue
                show = (lambda v: f"{v / 1e6:,.0f} MB") if col == 3 else (lambda v: f"{v:,.0f}")
                self.emit(kind, "medium", hour + 3599, d, None, f"{r[0]}:{hour}",
                          f"{self.label(d)}: {show(val)} {noun} in one hour",
                          {"ip": d["ip"], "typical": show(med), "previous_high": show(max(hist)),
                           "compared_with": "same time of day, last 14 days"})

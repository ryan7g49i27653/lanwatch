"""FortiOS key=value syslog parsing. Tolerates any syslog prefix before the pairs."""
import ipaddress
import re
import time
from datetime import datetime, timedelta, timezone
from functools import lru_cache

LOCAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10")]

_KV = re.compile(r'(\w+)=(?:"((?:[^"\\]|\\.)*)"|([^\s,"]*))')


def parse_line(line):
    """Return a dict of fields, or None when this is not a FortiOS log line."""
    f = {k: (q or b) for k, q, b in _KV.findall(line)}
    return f if "type" in f and ("logid" in f or "subtype" in f) else None


def event_ts(f):
    """Epoch seconds. Prefers eventtime (s, ms, us or ns depending on version)."""
    et = f.get("eventtime", "")
    if et.isascii() and et.isdigit() and len(et) >= 10:
        return int(et[:10])
    try:
        dt = datetime.strptime(f["date"] + " " + f["time"], "%Y-%m-%d %H:%M:%S")
    except (KeyError, ValueError):
        return None
    tz = f.get("tz", "")
    if re.fullmatch(r"[+-]\d{4}", tz):
        off = timedelta(hours=int(tz[1:3]), minutes=int(tz[3:5]))
        try:
            dt = dt.replace(tzinfo=timezone(-off if tz[0] == "-" else off))
        except ValueError:              # offset of a day or more
            return None
    try:
        return int(dt.timestamp())
    except (ValueError, OverflowError, OSError):
        return None


@lru_cache(maxsize=50000)
def ip_kind(ip):
    """private | public | group (multicast or broadcast) | bad"""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "bad"
    if a.is_multicast or ip == "255.255.255.255":
        return "group"
    if a.is_unspecified or a.is_loopback:
        return "bad"
    if any(a.version == n.version and a in n for n in LOCAL_NETS):
        # Directed broadcast. Assumes /24-or-smaller LANs, which is the home norm.
        return "group" if a.version == 4 and ip.endswith(".255") else "private"
    return "public"


def is_private_mac(mac):
    """Locally administered bit: randomized phone/laptop MACs and most VMs."""
    try:
        return bool(int(mac[:2], 16) & 2)
    except ValueError:
        return False


@lru_cache(maxsize=4096)
def _offset(hour):
    return time.localtime(hour * 3600).tm_gmtoff


def local_day(ts):
    """Day number in the TZ of the container, so "days seen" matches the calendar."""
    return (ts + _offset(ts // 3600)) // 86400


def to_int(v):
    """Malformed or absurd values count as 0. 14 digits is 100 TB, so a whole batch still sums within 64 bits."""
    return int(v) if v and len(v) <= 14 and v.isascii() and v.isdigit() else 0

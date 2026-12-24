"""Preflight: reports counts only. Prints no IPs, MACs, hostnames or users."""
import gzip
import os
import time
from collections import Counter

from . import config as C
from .collector import day_date, list_days
from .parser import parse_line


def main():
    try:
        days = list_days(C.LOG_DIR)
    except OSError as e:
        raise SystemExit(f"Cannot read the log folder: {e}")
    if not days:
        raise SystemExit("No files named YYYYMMDD or YYYYMMDD.gz found")
    names = list(days)
    span = (day_date(names[-1]) - day_date(names[0])).days + 1
    print(f"Days: {len(names)} files over {span} days, {span - len(names)} missing")
    print(f"On disk: {sum(os.path.getsize(p) for p in days.values()) / 1e6:,.0f} MB")
    day = names[-2] if len(names) > 1 else names[-1]
    path, kinds, ids, have = days[day], Counter(), Counter(), Counter()
    n = ok = 0
    t = time.time()
    try:
        with (gzip.open if path.endswith(".gz") else open)(path, "rt", errors="replace") as fh:
            for line in fh:
                n += 1
                f = parse_line(line)
                if not f:
                    continue
                ok += 1
                kinds[f["type"] + "/" + f.get("subtype", "?")] += 1
                if f["type"] == "traffic":
                    ids[f.get("logid", "")[-2:]] += 1
                    have.update(k for k in ("srcmac", "srcintfrole", "app", "dstcountry", "eventtime", "srcname") if f.get(k))
                    have["denied"] += f.get("action") == "deny"
    except PermissionError as e:
        raise SystemExit(f"{e}. Set LOG_GID in .env to the group that owns the logs")
    sec = max(time.time() - t, 0.001)
    traffic = sum(v for k, v in kinds.items() if k.startswith("traffic")) or 1
    print(f"Sample day {day}: {n:,} lines, {ok / max(n, 1):.1%} recognized")
    for k, v in kinds.most_common(12):
        print(f"  {k:<24}{v:>12,}")
    print("Share of traffic lines with:")
    for k in ("srcmac", "srcintfrole", "app", "dstcountry", "eventtime", "srcname", "denied"):
        print(f"  {k:<24}{have[k] / traffic:>12.1%}")
    print("Traffic log ID endings:", dict(ids.most_common(6)))
    use = min(len(names), C.BACKFILL_DAYS or len(names))
    print(f"Rough first import: {use} days, about {n * use / (n / sec) / 60 * 1.6:,.0f} min")
    if ok / max(n, 1) < 0.9:
        print("WARNING: many lines not recognized. The syslog format may be CSV or CEF, not default.")

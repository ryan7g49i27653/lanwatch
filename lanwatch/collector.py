"""Reads dated FortiGate log files (YYYYMMDD and YYYYMMDD.gz) exactly once."""
import gzip
import json
import os
import re
import signal
import time
import urllib.request
import zlib
from datetime import date, timedelta

from . import config as C
from .engine import Engine
from .parser import local_day, parse_line
from .store import connect, get_meta, init, set_meta

NAME = re.compile(r"^(\d{8})(\.gz)?$")
BATCH_LINES = 20000
running = True


def log(msg):
    print(time.strftime("%Y-%m-%d %H:%M:%S"), msg, flush=True)


def list_days(folder):
    """{day: path}, preferring the plain file while gzip is mid-rotation."""
    out = {}
    for n in os.listdir(folder):
        m = NAME.match(n)
        if m and (m[1] not in out or not m[2]):
            out[m[1]] = os.path.join(folder, n)
    return dict(sorted(out.items()))


def day_date(d):
    return date(int(d[:4]), int(d[4:6]), int(d[6:]))


def read_file(db, eng, day, path, newest):
    """Read new complete lines. Returns the number processed."""
    row = db.execute("SELECT offset,done,error FROM files WHERE name=?", (day,)).fetchone()
    offset, done, known_err = tuple(row) if row else (0, 0, None)
    if done:
        return 0
    zipped, total, err, retry = path.endswith(".gz"), 0, None, False
    if not zipped and os.path.getsize(path) < offset:
        log(f"{day}: file shrank, reading it from the start")
        offset = 0
    with (gzip.open if zipped else open)(path, "rb") as fh:
        eof = False
        while running and not eof:
            count = bad = 0
            last_ts = 0
            try:
                fh.seek(offset)
                while count < BATCH_LINES:
                    raw = fh.readline(65536)
                    if not raw or (not raw.endswith(b"\n") and len(raw) < 65536 and not zipped and newest):
                        eof = True      # nothing more, or a line still being written
                        break
                    offset += len(raw)
                    count += 1
                    f = parse_line(raw.decode("utf-8", "replace"))
                    ts = eng.process(f) if f else None
                    if ts is None:
                        bad += 1
                    else:
                        last_ts = max(last_ts, ts)
            except (EOFError, gzip.BadGzipFile, zlib.error) as e:
                err, eof = f"{type(e).__name__}: {e}", True
                log(f"{day}: damaged file, kept what was readable ({err})")
            except OSError as e:        # disk or network share trouble: carry on from here next pass
                err, eof, retry = f"{type(e).__name__}: {e}", True, True
                if err != known_err:
                    log(f"{day}: read failed, will retry ({err})")
            finished = eof and running and not retry and (zipped or (not newest and time.time() - os.path.getmtime(path) > 120))
            if count or finished or err != known_err:
                eng.write_pending()
                db.execute(
                    "INSERT INTO files VALUES(?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET offset=excluded.offset,"
                    "lines=lines+excluded.lines, done=excluded.done, error=excluded.error",
                    (day, offset, count, int(finished), err))
                known_err = err
                if last_ts:
                    set_meta(db, "last_log_ts", max(last_ts, int(get_meta(db, "last_log_ts", 0))))
                if bad:
                    set_meta(db, "bad_lines", int(get_meta(db, "bad_lines", 0)) + bad)
            if db.in_transaction:
                set_meta(db, "heartbeat", int(time.time()))
                db.execute("COMMIT")
            total += count
    return total


def notify(db):
    if not C.WEBHOOK_URL:
        return
    rows = db.execute("SELECT e.id,e.ts,e.kind,e.severity,e.title,e.detail FROM events e WHERE live=1 AND "
                      "notified=0 AND status='open' AND severity>=? ORDER BY e.ts LIMIT 20",
                      (C.SEVERITY[C.WEBHOOK_MIN],)).fetchall()
    names = {v: k for k, v in C.SEVERITY.items()}
    for r in rows:
        body = json.dumps({"id": r[0], "ts": r[1], "kind": r[2], "severity": names[r[3]],
                           "title": r[4], "detail": json.loads(r[5] or "{}")}).encode()
        req = urllib.request.Request(C.WEBHOOK_URL, body, {"Content-Type": "application/json"})
        if C.WEBHOOK_TOKEN:
            req.add_header("Authorization", "Bearer " + C.WEBHOOK_TOKEN)
        try:
            with urllib.request.urlopen(req, timeout=5):
                pass
        except Exception as e:          # retried on the next pass
            log(f"webhook failed: {e}")
            return
        db.execute("UPDATE events SET notified=1 WHERE id=?", (r[0],))


def housekeeping(db, eng):
    cut = int(time.time()) - C.KEEP_DAYS * 86400
    db.execute("DELETE FROM hourly WHERE hour<?", (cut,))
    db.execute("DELETE FROM flow_daily WHERE day<?", (local_day(cut),))
    # Measured from the last log line, so a long outage does not make everything look idle.
    last_ts = int(get_meta(db, "last_log_ts", 0))
    if last_ts:
        nd, nf, ne = eng.prune(last_ts)
        if nd or nf or ne:
            log(f"Forgot {nd:,} idle devices, {nf:,} idle paths and {ne:,} old events")


def main():
    def stop(*_):
        global running
        running = False
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    db = connect(C.DB_PATH)
    init(db)
    try:
        days = list_days(C.LOG_DIR)
    except OSError as e:
        raise SystemExit(f"Cannot read the log folder: {e}. Check LOG_DIR and LOG_GID in .env")
    if not days:
        raise SystemExit("No files named YYYYMMDD or YYYYMMDD.gz in the log folder")

    if get_meta(db, "learn_until") is None:
        latest = day_date(max(days))
        begin = min(days) if not C.BACKFILL_DAYS else (latest - timedelta(days=C.BACKFILL_DAYS)).strftime("%Y%m%d")
        cut = latest - timedelta(days=C.REPLAY_DAYS)
        set_meta(db, "learn_until", int(time.mktime(cut.timetuple())))
        set_meta(db, "begin_day", begin)
        log(f"First run: learning from {begin} to {cut:%Y%m%d}, then replaying to now with alerts on")
    begin = get_meta(db, "begin_day")
    eng = Engine(db, int(get_meta(db, "learn_until")))

    caught_up, last_new, last_clean = False, time.time(), 0
    while running:
        got = 0
        try:
            days = list_days(C.LOG_DIR)
        except OSError as e:
            log(f"log folder unavailable: {e}")
            days = {}
        present = [d for d in days if d >= begin]
        set_meta(db, "days_present", json.dumps(present))
        eng.reload_mutes()
        for d in present:
            if not running:
                break
            t = time.time()
            try:
                n = read_file(db, eng, d, days[d], d == present[-1])
            except FileNotFoundError:   # rotated between listing and opening
                continue
            except PermissionError as e:
                raise SystemExit(f"{e}. Set LOG_GID in .env to the group that owns the logs")
            got += n
            if n and not caught_up:
                log(f"{d}: {n:,} lines in {time.time() - t:.1f}s")
        now = time.time()
        if got:
            last_new = now
        if running and not caught_up:
            caught_up = True
            log("Caught up. Watching for new lines")
        set_meta(db, "caught_up", int(caught_up))
        set_meta(db, "heartbeat", int(now))
        if now - last_new > C.SILENT_MINUTES * 60:
            last_ts = int(get_meta(db, "last_log_ts", 0))
            # One alert per outage, even across restarts. This runs every few seconds.
            if not db.execute("SELECT 1 FROM events WHERE dedupe=?", (f"source_silent:{last_ts}",)).fetchone():
                eng.emit("source_silent", "high", int(now), None, None, str(last_ts),
                         f"No firewall logs for {C.SILENT_MINUTES}+ minutes",
                         {"last_log": time.strftime("%Y-%m-%d %H:%M", time.localtime(last_ts))})
            if db.in_transaction:
                db.execute("COMMIT")
        notify(db)
        if running and now - last_clean > 86400:
            housekeeping(db, eng)
            last_clean = now
        for _ in range(5):
            if running:
                time.sleep(1)
    db.close()
    log("Stopped cleanly")

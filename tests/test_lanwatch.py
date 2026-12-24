import gzip
import importlib
import os
import sqlite3
import subprocess
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import make_logs  # noqa: E402
from lanwatch import collector, store  # noqa: E402
from lanwatch.engine import Engine  # noqa: E402
from lanwatch.parser import event_ts, ip_kind, is_private_mac, parse_line, to_int  # noqa: E402

DECOY = "10.10.10.250"


def run(root, secs=60, env=None):
    """Run the collector until it catches up, then stop it with SIGTERM."""
    e = {**os.environ, "LOG_DIR_IN": f"{root}/logs", "DB_PATH": f"{root}/data/l.db", "DECOY_IPS": DECOY,
         "PYTHONUNBUFFERED": "1", **(env or {})}
    p = subprocess.Popen([sys.executable, "-m", "lanwatch", "collector"], env=e, stdout=subprocess.PIPE, text=True,
                         cwd=os.path.dirname(os.path.dirname(__file__)))
    for ln in p.stdout:
        if "Caught up" in ln:
            break
    time.sleep(0.3)
    p.terminate()
    assert p.wait(20) == 0


def q(root, sql):
    d = sqlite3.connect(f"{root}/data/l.db")
    try:
        return d.execute(sql).fetchall()
    finally:
        d.close()


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    root = tmp_path_factory.mktemp("w")
    (root / "data").mkdir()
    make_logs.build(str(root / "logs"), gap=(22, 23, 24))
    run(root)
    return root


def raw_totals(root):
    s = d = 0
    for n in os.listdir(f"{root}/logs"):
        with (gzip.open if n.endswith(".gz") else open)(f"{root}/logs/{n}", "rt") as fh:
            for ln in fh:
                f = parse_line(ln)
                if f["logid"].endswith("20") or (f["action"] == "deny" and ip_kind(f["dstip"]) == "group"):
                    continue
                d += f["action"] == "deny"
                s += f["action"] != "deny"
    return s, d


def test_parser_variants():
    f = parse_line('<189>Dec 1 x date=2026-12-01 time=10:00:00 tz="-0500" logid="0000000013" type="traffic" '
                   'subtype="forward" srcip=10.0.0.5 app="Weird \\"name\\" here" msg="a=b c=d" dstport=443')
    assert f["srcip"] == "10.0.0.5" and f["msg"] == "a=b c=d" and f["dstport"] == "443"
    assert event_ts(f) == 1796137200
    assert event_ts({"eventtime": "1796137200123456789"}) == 1796137200
    assert parse_line("Dec 1 kernel: nothing to see") is None


def test_ip_and_mac():
    assert ip_kind("10.1.1.255") == "group" and ip_kind("224.0.0.251") == "group"
    assert ip_kind("192.168.1.9") == "private" and ip_kind("fd00::1") == "private"
    assert ip_kind("203.0.113.9") == "public" and ip_kind("nonsense") == "bad"
    assert is_private_mac("d2:11:22:33:44:55") and not is_private_mac("d8:3a:dd:00:00:01")


def test_totals_match_raw_logs(world):
    assert q(world, "SELECT sum(sessions),sum(denies) FROM hourly")[0] == raw_totals(world)


def test_no_internet_devices(world):
    assert q(world, "SELECT count(*) FROM devices WHERE ip LIKE '203.%'")[0][0] == 0
    assert q(world, "SELECT count(*) FROM devices WHERE key!='internet'")[0][0] == 14


def test_expected_events_only(world):
    got = sorted(r[0] for r in q(world, "SELECT kind FROM events WHERE severity>1 AND status='open'"))
    assert got == sorted(["new_internal", "new_internal", "new_access", "new_device", "host_sweep", "host_sweep", "deny_spike", "upload_spike",
                          "decoy_touch", "new_inbound"])


def test_learned_quietly(world):
    assert q(world, "SELECT status FROM flows WHERE scope='internal' AND port=22 AND "
                    "device_id=(SELECT id FROM devices WHERE name='printer')") == [("learned",)]


def test_restart_append_partial_and_rotation(world):
    before = q(world, "SELECT sum(sessions),sum(denies) FROM hourly")[0]
    run(world)
    assert q(world, "SELECT sum(sessions),sum(denies) FROM hourly")[0] == before
    logs = f"{world}/logs"
    today = max(os.listdir(logs))
    ln = make_logs.line(int(time.time()) - 5, 999999, make_logs.DEV[0], "17.1.1.1", 443, app="HTTPS", country="United States")
    with open(f"{logs}/{today}", "a") as fh:
        fh.write(ln + ln[:80])                      # one whole line, one half-written
    run(world)
    assert q(world, "SELECT sum(sessions) FROM hourly")[0][0] == before[0] + 1
    with open(f"{logs}/{today}", "a") as fh:
        fh.write(ln[80:])
    raw = open(f"{logs}/{today}", "rb").read()      # rotated to .gz before the rest was read
    with gzip.open(f"{logs}/{today}.gz", "wb") as fh:
        fh.write(raw)
    os.remove(f"{logs}/{today}")
    run(world)
    assert q(world, "SELECT sum(sessions) FROM hourly")[0][0] == before[0] + 2


def test_killed_mid_import_is_exact(tmp_path):
    (tmp_path / "data").mkdir()
    make_logs.build(str(tmp_path / "logs"), days=30, per_hour=150)
    e = {**os.environ, "LOG_DIR_IN": f"{tmp_path}/logs", "DB_PATH": f"{tmp_path}/data/l.db"}
    for wait in (0.8, 1.1, 1.4):
        p = subprocess.Popen([sys.executable, "-m", "lanwatch", "collector"], env=e, stdout=subprocess.DEVNULL,
                             cwd=os.path.dirname(os.path.dirname(__file__)))
        time.sleep(wait)
        p.kill()
        p.wait()
    run(tmp_path, env={"DECOY_IPS": ""})
    assert q(tmp_path, "SELECT sum(sessions),sum(denies) FROM hourly")[0] == raw_totals(tmp_path)


def test_damaged_gz_is_survived(tmp_path):
    (tmp_path / "data").mkdir()
    make_logs.build(str(tmp_path / "logs"), days=8)
    gz = sorted(n for n in os.listdir(tmp_path / "logs") if n.endswith(".gz"))[1]
    b = (tmp_path / "logs" / gz).read_bytes()
    (tmp_path / "logs" / gz).write_bytes(b[:len(b) // 2])
    run(tmp_path)
    assert q(tmp_path, "SELECT count(*) FROM files WHERE error IS NOT NULL")[0][0] == 1
    assert q(tmp_path, "SELECT count(*) FROM files WHERE lines>0")[0][0] == 8


@pytest.fixture
def web(world, monkeypatch):
    monkeypatch.setenv("DB_PATH", f"{world}/data/l.db")
    monkeypatch.setenv("WEB_PASSWORD", "correct-horse-battery")
    from lanwatch import config, web as w
    importlib.reload(config)
    monkeypatch.setattr(w, "C", config)
    c = w.app.test_client()
    assert sign_in(c).status_code == 200
    return c


def sign_in(c, username="admin", password="correct-horse-battery", **headers):
    return c.post("/api/login", headers={"X-Lanwatch": "1", **headers}, json={"username": username, "password": password})


def test_auth_and_csrf(web):
    out = web.application.test_client()
    assert out.get("/").location == "/login" and out.get("/login").status_code == 200
    for path in ("/api/summary", "/static/app.js", "/static/login.html", "/static/index.html", "/nope"):
        assert out.get(path).status_code == 401, path
    assert out.post("/api/events/act", headers={"X-Lanwatch": "1"}, json={"ids": [1], "action": "approve"}).status_code == 401
    assert out.get("/api/summary", auth=("admin", "correct-horse-battery")).status_code == 401      # basic auth is gone
    r = web.get("/api/summary")
    assert r.status_code == 200 and r.json["gaps"][0]["days"] == 3
    assert "default-src 'none'" in r.headers["Content-Security-Policy"]
    assert web.post("/api/events/act", json={"ids": [1], "action": "approve"}).status_code == 403
    assert web.post("/api/login", json={"username": "admin", "password": "correct-horse-battery"}).status_code == 403


def test_sign_in_rejects_bad_input(web):
    out = web.application.test_client()
    for user, pw in (("admin", "wrong"), ("wrong", "correct-horse-battery"), ("", ""), ("admin' OR 1=1--", "x"), ("\u00e9\ud800", "\ud800")):
        r = sign_in(out, user, pw)
        assert r.status_code == 401 and "Set-Cookie" not in r.headers
    for user, pw in (("admin", None), ("admin", ["x"]), ({"$ne": 1}, "x"), ("admin", "x" * 257)):
        assert sign_in(out, user, pw).status_code == 400
    assert out.post("/api/login", headers={"X-Lanwatch": "1"}, data="not json").status_code == 400


def test_session_cookie(web, monkeypatch):
    from lanwatch import web as w
    out = web.application.test_client()
    good = sign_in(out).headers["Set-Cookie"]
    assert "HttpOnly" in good and "SameSite=Lax" in good and "Secure" not in good
    assert "Secure" in sign_in(out, Origin="https://dash.example").headers["Set-Cookie"]
    value = good.split("=", 1)[1].split(";")[0]
    expires, sig = value.split(".")

    def status(v):
        c = web.application.test_client()
        c.set_cookie("lanwatch", v)
        return c.get("/api/summary").status_code
    assert status(value) == 200
    for v in ("", ".", "x.y", f"{int(expires) + 1}.{sig}", f"{expires}.{sig[:-1]}", f"{expires}.", f"{expires}.\u00e9", "\u00b2." + sig):
        assert status(v) == 401, v
    real = time.time
    with monkeypatch.context() as m:
        m.setattr(w.time, "time", lambda: real() + 8 * 86400)
        assert status(value) == 401                                 # expired
    with monkeypatch.context() as m:
        m.setattr(w.C, "WEB_PASSWORD", "a-different-password")
        assert status(value) == 401                                 # password changed
    assert web.get("/login").location == "/"
    assert web.post("/api/logout", headers={"X-Lanwatch": "1"}, json={}).status_code == 200
    assert web.get("/api/summary").status_code == 401


def test_actions(web, world):
    h = {"X-Lanwatch": "1"}
    ev = web.get("/api/events?min=low", headers=h).json
    a = next(e for e in ev if e["kind"] == "new_device")
    m = next(e for e in ev if e["kind"] == "deny_spike")
    assert web.post("/api/events/act", headers=h, json={"ids": [a["id"]], "action": "approve"}).status_code == 200
    assert web.post("/api/events/act", headers=h, json={"ids": [m["id"]], "action": "mute"}).status_code == 200
    assert q(world, f"SELECT status FROM devices WHERE id={a['device_id']}") == [("known",)]
    assert q(world, "SELECT kind FROM mutes") == [("deny_spike",)]
    rv = web.get("/api/review", headers=h).json
    assert any(f["port"] == 22 for f in rv)
    assert web.post("/api/review", headers=h, json={"ids": [rv[0]["id"]], "action": "flag"}).status_code == 200
    assert web.post("/api/events/act", headers=h, json={"ids": ["1;drop"], "action": "approve"}).status_code == 400
    for path in ("series", "devices", "mutes", f"devices/{a['device_id']}"):
        assert web.get(f"/api/{path}?range=30d", headers=h).status_code == 200


def test_silence_alert_and_webhook(tmp_path):
    import json
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    got = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            got.append((self.headers["Authorization"], json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            pass
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    (tmp_path / "data").mkdir()
    make_logs.build(str(tmp_path / "logs"), days=5)
    env = {"SILENT_MINUTES": "0", "WEBHOOK_URL": f"http://127.0.0.1:{srv.server_port}/x", "WEBHOOK_TOKEN": "t0k",
           "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"}
    p = subprocess.Popen([sys.executable, "-m", "lanwatch", "collector"], stdout=subprocess.DEVNULL,
                         cwd=os.path.dirname(os.path.dirname(__file__)),
                         env={**os.environ, "LOG_DIR_IN": f"{tmp_path}/logs", "DB_PATH": f"{tmp_path}/data/l.db", **env})
    time.sleep(13)
    p.terminate()
    p.wait(20)
    assert [(a, b["kind"]) for a, b in got] == [("Bearer t0k", "source_silent")]    # once, and no replayed history
    run(tmp_path, env={"SILENT_MINUTES": "0"})                                      # still the same outage
    assert q(tmp_path, "SELECT hits FROM events WHERE kind='source_silent'") == [(1,)]


def test_days_seen_uses_local_days(world):
    assert q(world, "SELECT max(days) FROM flows")[0][0] <= 42


# ---- engine and reader in-process ----
T0 = (int(time.time()) - 3 * 86400) // 600 * 600       # on a 10-minute mark
LAPTOP, NAS = make_logs.DEV[8], make_logs.DEV[4][1]


class Net:
    """An engine whose laptop is old enough for first-contact alerts."""
    def __init__(self, folder, learn=0):
        self.db = store.connect(f"{folder}/e.db")
        store.init(self.db)
        self.eng = Engine(self.db, learn)
        self.hit(T0 - 5 * 86400, "10.10.10.200", 80)
        self.skip = self.db.execute("SELECT coalesce(max(id),0) FROM events").fetchone()[0]

    def hit(self, ts, dst, port, action="close", **k):
        assert self.eng.process(parse_line(make_logs.line(ts, 1, LAPTOP, dst, port, action, role=("lan", "lan"), **k)))

    def restart(self):
        self.eng.write_pending()
        self.db.execute("COMMIT")
        self.eng = Engine(self.db, self.eng.learn_until)

    def alerts(self):
        return [tuple(r) for r in self.db.execute(
            "SELECT kind,severity FROM events WHERE status='open' AND id>? ORDER BY id", (self.skip,))]


@pytest.mark.parametrize("restart", [False, True])
def test_blocked_then_allowed_alerts_once(tmp_path, restart):
    net = Net(tmp_path, learn=T0)
    net.hit(T0 - 86400, NAS, 445, "deny")
    if restart:
        net.restart()
    net.hit(T0 + 100, NAS, 445, "accept", logid="0000000020")      # long session, seen before it closes
    if restart:
        net.restart()
    net.hit(T0 + 200, NAS, 445)
    assert net.alerts() == [("new_access", 3)]
    assert net.db.execute("SELECT status FROM flows WHERE port=445").fetchone()[0] == "new"


def test_allowed_in_baseline_stays_quiet(tmp_path):
    net = Net(tmp_path, learn=T0)
    net.hit(T0 - 86400, NAS, 445)
    net.hit(T0 + 100, NAS, 445, "deny")
    net.hit(T0 + 200, NAS, 445)
    assert net.alerts() == []


def test_sweep_does_not_hide_a_real_session(tmp_path):
    net = Net(tmp_path)
    net.hit(T0, NAS, 3389)                                          # unrelated, just before the sweep
    for i in range(20):
        net.hit(T0 + 10 + i, f"10.10.10.{i + 101}", 22, "deny")
    net.hit(T0 + 60, NAS, 5900, "deny")                             # blocked while sweeping: quiet
    net.hit(T0 + 90, NAS, 445)
    net.hit(T0 + 95, "10.10.10.105", 22)                            # a swept host lets it in
    assert net.alerts() == [("new_internal", 3), ("host_sweep", 3), ("new_internal", 3), ("new_access", 3)]


@pytest.mark.parametrize("start,late", [(-14, None), (10, 14)])
def test_sweep_across_mark_or_with_late_line(tmp_path, start, late):
    net = Net(tmp_path)
    for i in range(28):
        net.hit(T0 - 1 if i == late else T0 + start + i, f"10.10.10.{i + 101}", 8080, "deny")
    assert net.alerts() == [("host_sweep", 3)]


def test_port_scan_across_mark(tmp_path):
    net = Net(tmp_path)
    for i in range(30):
        net.hit(T0 - 15 + i, NAS, 8000 + i, "deny")
    assert net.alerts() == [("port_scan", 3)]


def test_slow_contacts_are_not_a_sweep(tmp_path):
    net = Net(tmp_path)
    for i in range(40):                                             # 14 hosts in any 10 minutes
        net.hit(T0 + i * 43, f"10.10.10.{i + 101}", 8080, "deny")
    assert "host_sweep" not in {k for k, _ in net.alerts()}


def test_old_database_gains_allowed_column(tmp_path):
    db = store.connect(f"{tmp_path}/old.db")
    db.executescript(store.SCHEMA)
    db.execute("ALTER TABLE flows DROP COLUMN allowed")
    db.execute("INSERT INTO flows(device_id,scope,dst,proto,port,app,sessions) VALUES"
               "(1,'internal','a',6,1,'',5),(1,'internal','b',6,1,'',0)")
    store.init(db)
    store.init(db)
    assert [r[0] for r in db.execute("SELECT allowed FROM flows ORDER BY dst")] == [1, 0]


def test_malformed_numbers_do_not_stop_the_collector(tmp_path):
    net = Net(tmp_path)
    for bad in ("9" * 20, "9" * 5000, "\u00b2", "\u0663", "-1", "1e9"):
        net.hit(T0, "17.1.1.1", 443, sent=bad, rcvd=bad)
        net.hit(T0, "17.1.1.1", bad, proto=bad)
    for _ in range(collector.BATCH_LINES):
        net.eng.bump(net.eng.h, (0, 1), [1, 0, to_int("9" * 14), 0])
    net.restart()
    assert to_int("123") == 123
    f = {"date": "2026-12-01", "time": "10:00:00"}
    assert event_ts({**f, "eventtime": "\u00b2" * 10, "tz": "-0500"}) == 1796137200
    assert event_ts({**f, "tz": "+9900"}) is None
    event_ts({"date": "0001-01-01", "time": "00:00:00"})            # any answer, no exception


@pytest.mark.parametrize("suffix", ["", ".gz"])
@pytest.mark.parametrize("fail_at", [1, 41])
def test_read_error_is_retried_without_loss(tmp_path, monkeypatch, suffix, fail_at):
    path = f"{tmp_path}/20261201{suffix}"
    real = gzip.open if suffix else open
    with real(path, "wt") as fh:
        fh.writelines(make_logs.line(T0 + i, i, LAPTOP, "17.1.1.1", 443) for i in range(100))
    os.utime(path, (T0, T0))
    net = Net(tmp_path)

    class Flaky:
        def __init__(self, *a):
            self.fh, self.n = real(*a), 0

        def __enter__(self):
            return self

        def __exit__(self, *a):
            self.fh.close()

        def seek(self, n):
            self.fh.seek(n)

        def readline(self, n):
            self.n += 1
            if self.n == fail_at:
                raise OSError(5, "Input/output error")
            return self.fh.readline(n)

    def read():
        n = collector.read_file(net.db, net.eng, "20261201", path, False)
        return n, *net.db.execute("SELECT lines,done,error IS NOT NULL FROM files").fetchone()
    with monkeypatch.context() as m:
        m.setattr(*((collector.gzip, "open") if suffix else (collector, "open")), Flaky, raising=False)
        assert read() == (fail_at - 1, fail_at - 1, 0, 1)
    assert read() == (101 - fail_at, 100, 1, 0)
    assert read() == (0, 100, 1, 0)


def seen(net, days_ago, mac, port=443, action="close", dst="17.1.1.1", ip="10.10.10.99"):
    ln = make_logs.line(T0 - days_ago * 86400, 1, (mac, ip, "", ""), dst, port, action, role=("lan", "lan"))
    assert net.eng.process(parse_line(ln))
    return net.eng.dev[mac or "ip:" + ip]["id"]


def test_prune_devices(tmp_path):
    net = Net(tmp_path)
    x = net.db.execute
    old_random, named, approved, muted, flagged, path_ok = (seen(net, 100, f"d2:00:00:00:00:0{i}") for i in range(6))
    recent, real = seen(net, 80, "d2:00:00:00:00:10"), seen(net, 100, "d8:00:00:00:00:01")
    v6, ancient = seen(net, 100, "", ip="fd00::9"), seen(net, 800, "d8:00:00:00:00:02")
    last = seen(net, 100, "d2:00:00:00:00:11")
    net.eng.write_pending()
    x("UPDATE devices SET label='Phone' WHERE id=?", (named,))
    x("UPDATE devices SET status='known' WHERE id=?", (approved,))
    x("INSERT INTO mutes VALUES('new_device',?,0)", (muted,))
    x("UPDATE events SET status='investigating' WHERE device_id=?", (flagged,))
    x("UPDATE flows SET status='known' WHERE device_id=?", (path_ok,))
    x("UPDATE events SET status='approved' WHERE device_id IN (?,?)", (ancient, v6))
    x("COMMIT")
    net.eng.internet()
    seen(net, 100, "d2:00:00:00:00:12")                             # now holds the highest id
    net.eng.prune(T0)
    left = {r[0] for r in x("SELECT id FROM devices")}
    assert not left & {old_random, v6, ancient, last}
    assert {named, approved, muted, flagged, path_ok, recent, real, net.eng.dev["internet"]["id"]} <= left
    for table in ("flows", "hourly", "events"):
        assert {r[0] for r in x(f"SELECT device_id FROM {table} WHERE device_id IS NOT NULL")} <= left
    assert x("SELECT count(*) FROM flow_daily WHERE flow_id NOT IN (SELECT id FROM flows)").fetchone()[0] == 0
    # Memory matches the database, and a forgotten device is new again.
    assert set(net.eng.dev_by_id) == left == {d["id"] for d in net.eng.dev.values()}
    assert {v[0] for v in net.eng.flow.values()} == {r[0] for r in x("SELECT id FROM flows")}
    again = seen(net, 0, "d2:00:00:00:00:00")
    assert x("SELECT kind,hits FROM events WHERE device_id=?", (again,)).fetchall()[0][:] == ("new_device", 1)


def test_prune_clears_a_port_scan_but_not_working_paths(tmp_path):
    net = Net(tmp_path, learn=T0 - 150 * 86400)
    seen(net, 160, "d8:00:00:00:00:01", 445, dst=NAS)               # allowed, idle: remembered
    seen(net, 160, "d8:00:00:00:00:01", 22, "deny", dst=NAS)        # only ever denied: forgotten
    for p in range(1000, 3000):
        seen(net, 100, "d8:00:00:00:00:01", p, "deny", dst=NAS)
    seen(net, 10, "d8:00:00:00:00:01", 23, "deny", dst=NAS)
    _, flows, _ = net.eng.prune(T0)
    assert flows == 2001
    assert {r[0] for r in net.db.execute("SELECT port FROM flows WHERE dst=?", (NAS,))} == {445, 23}
    # Forgetting repeats alerts rather than hiding them.
    seen(net, 0, "d8:00:00:00:00:01", 445, dst=NAS)
    seen(net, 0, "d8:00:00:00:00:01", 22, dst=NAS)
    assert [r[0] for r in net.db.execute(
        "SELECT f.port FROM events e JOIN flows f ON f.id=e.flow_id WHERE e.kind='new_internal' AND e.ts=? ", (T0,))] == [22]


def test_prune_never_reuses_an_id(tmp_path):
    net = Net(tmp_path)
    dev = seen(net, 100, "d2:00:00:00:00:01", 22, "deny", dst=NAS)
    net.eng.write_pending()
    net.db.execute("UPDATE events SET status='approved'")
    net.db.execute("COMMIT")
    for _ in range(3):
        net.eng.prune(T0)
    net.restart()
    new = seen(net, 0, "d2:00:00:00:00:02", 22, dst=NAS)
    assert new > dev
    assert sorted(r[0] for r in net.db.execute(
        "SELECT kind FROM events WHERE device_id=? AND status='open' AND hits=1", (new,))) == ["new_device", "new_internal"]


def test_prune_old_events_keeps_unreviewed(tmp_path):
    net = Net(tmp_path)
    x = net.db.execute
    x("DELETE FROM events")
    rows = [("a", 800, 3, "approved"), ("b", 800, 1, "open"), ("c", 800, 2, "folded"), ("d", 800, 2, "open"),
            ("e", 800, 1, "investigating"), ("f", 700, 1, "approved"), ("g", 1, 1, "open")]
    for k, age, sev, status in rows:
        x("INSERT INTO events(dedupe,ts,last_ts,kind,severity,title,status) VALUES(?,?,?,'k',?,'t',?)",
          (k, T0 - age * 86400, T0 - age * 86400, sev, status))
    assert net.eng.prune(T0)[2] == 3
    assert [r[0] for r in x("SELECT dedupe FROM events ORDER BY id")] == ["d", "e", "f", "g"]


def test_housekeeping_ignores_an_outage(tmp_path):
    net = Net(tmp_path)
    dev = seen(net, 200, "d2:00:00:00:00:01")
    seen(net, 200, "d2:00:00:00:00:02")
    net.eng.write_pending()
    store.set_meta(net.db, "last_log_ts", T0 - 199 * 86400)         # nothing logged since
    net.db.execute("COMMIT")
    collector.housekeeping(net.db, net.eng)
    assert dev in net.eng.dev_by_id


def test_security_panels(web, world):
    sec = web.get("/api/security?range=90d").json
    ssh = [f for f in sec["risky"] if f["device"] == "nas"]
    assert [(f["port_label"], f["dst"], f["n"], f["status"]) for f in ssh] == [("SSH", "Netherlands", 1, "learned")]
    assert web.get("/api/security?range=24h").json["risky"] == []
    assert q(world, "SELECT count(*) FROM events WHERE kind='new_external' AND title LIKE 'nas%'") == [(0,)]    # never alerted
    assert [(f["port_label"], f["sessions"]) for f in sec["exposed"]] == [("TCP/8443", 1)]
    # Flagging a learned outbound path turns it into an alert.
    assert web.post("/api/review", headers={"X-Lanwatch": "1"}, json={"ids": [ssh[0]["id"]], "action": "flag"}).status_code == 200
    assert next(f for f in web.get("/api/security?range=90d").json["risky"] if f["id"] == ssh[0]["id"])["status"] == "flagged"


@pytest.mark.parametrize("span", ["24h", "7d", "90d"])
def test_new_paths_list_matches_the_card(web, world, span):
    paths = web.get(f"/api/security?range={span}").json["paths"]
    assert len(paths) == web.get(f"/api/summary?range={span}").json["new_paths"] < 200
    learned = int(q(world, "SELECT v FROM meta WHERE k='learn_until'")[0][0])
    assert all(f["first_seen"] >= learned for f in paths)
    assert [f["first_seen"] for f in paths] == sorted((f["first_seen"] for f in paths), reverse=True)
    if span == "90d":                                       # the planted camera-to-NAS session, and a blocked sweep
        assert [(f["port_label"], f["sessions"], f["denies"]) for f in paths if (f["device"], f["dst"]) == ("cam-front", "10.10.10.25")] == [("TCP/445", 1, 0)]
        assert sum(f["device"] == "raspberrypi" and f["denies"] == 1 and not f["sessions"] for f in paths) == 40


def test_new_devices_are_marked_and_listed_first(tmp_path, web, world, monkeypatch):
    from lanwatch import web as w
    src, db = store.connect(f"{world}/data/l.db"), store.connect(f"{tmp_path}/copy.db")
    src.backup(db)
    src.close()
    monkeypatch.setattr(w.C, "DB_PATH", f"{tmp_path}/copy.db")
    db.execute("UPDATE devices SET status='new' WHERE name='raspberrypi'")
    db.execute("UPDATE devices SET status='known' WHERE name='iPhone'")

    def marks(span):
        return [(d["name"], d["arrival"]) for d in web.get(f"/api/devices?range={span}").json]
    for span in ("7d", "90d"):
        got = marks(span)
        assert got[:2] == [("raspberrypi", "new"), ("iPhone", "approved")]
        assert [m for _, m in got[2:]] == [None] * 12
        assert web.get(f"/api/summary?range={span}").json["new_devices"] == 2
    # Once they are older than the range, only the one still waiting for an answer stays marked.
    now = int(time.time())
    db.execute("UPDATE devices SET first_seen=?, last_seen=? WHERE name IN('raspberrypi','iPhone')", (now - 10 * 86400, now))
    db.close()
    assert marks("7d")[0] == ("raspberrypi", "new") and ("iPhone", None) in marks("7d")
    assert ("iPhone", "approved") in marks("30d")


@pytest.mark.parametrize("span", ["24h", "7d", "90d"])
def test_uploads_count_internet_traffic_only(web, world, span):
    up = web.get(f"/api/security?range={span}").json["uploads"]
    assert up["total"] == sum(d["sent"] for d in up["days"]) >= sum(d["sent"] for d in up["top"])
    assert all(d["sent"] == sum(d["days"]) and len(d["days"]) == len(up["days"]) for d in up["top"])
    if span == "90d":
        assert up["top"][0]["device"] == "macmini-ubuntu" and up["top"][0]["sent"] > 2_400_000_000
        assert up["total"] == q(world, "SELECT sum(x.sent) FROM flow_daily x JOIN flows f ON f.id=x.flow_id WHERE f.scope='external'")[0][0]


@pytest.mark.parametrize("span", ["24h", "30d"])
def test_series_matches_events(web, world, span):
    s = web.get(f"/api/series?range={span}").json
    since = int(time.time()) - {"24h": 1, "30d": 30}[span] * 86400
    n = q(world, f"SELECT count(*) FROM events WHERE status!='folded' AND ts>={since}")[0][0]
    assert sum(a["high"] + a["medium"] + a["low"] for a in s["alerts"]) == n
    assert s["points"] and all(p["active"] <= 14 for p in s["points"])


def test_panels_with_an_empty_database(tmp_path, web, monkeypatch):
    from lanwatch import web as w
    store.init(store.connect(f"{tmp_path}/empty.db"))
    monkeypatch.setattr(w.C, "DB_PATH", f"{tmp_path}/empty.db")
    c = web.application.test_client()
    assert sign_in(c).status_code == 200
    assert c.get("/api/security").json == {"risky": [], "exposed": [], "paths": [], "uploads": {"days": [], "total": 0, "top": []}}
    assert c.get("/api/series").json["points"] == []


def test_page_never_builds_html_from_strings():
    static = os.path.join(os.path.dirname(collector.__file__), "static")
    for name in os.listdir(static):
        text = open(f"{static}/{name}").read()
        for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", " style=", " onclick="):
            assert bad not in text, (name, bad)


def test_blocked_broadcasts_do_not_hide_a_deny_spike(tmp_path):
    net = Net(tmp_path)
    hour = T0 // 3600 * 3600
    net.eng.dev[LAPTOP[0]]["first_seen"] -= 30 * 86400              # spikes need a week of history
    for h in [b * -24 + o for b in range(14, 0, -1) for o in (-1, 0, 1)] + [-1, 0]:     # constant chatter, all day
        for i in range(150):
            net.hit(hour + h * 3600 + i, ("239.255.255.250", "255.255.255.255", "10.10.10.255")[i % 3], 1900, "deny", proto=17)
    for i in range(100):
        net.hit(hour + 200 + i, NAS, 8080, "deny")
    net.hit(hour + 2 * 3600, NAS, 445)
    net.eng.write_pending()
    assert net.db.execute("SELECT sum(denies) FROM hourly").fetchone()[0] == 100
    assert len(net.db.execute("SELECT 1 FROM events WHERE kind='deny_spike'").fetchall()) == 1

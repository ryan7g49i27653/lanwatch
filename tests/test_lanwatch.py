import base64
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
from lanwatch.parser import event_ts, ip_kind, is_private_mac, parse_line  # noqa: E402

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
                if f["logid"].endswith("20"):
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
    assert got == sorted(["new_internal", "new_device", "host_sweep", "deny_spike", "upload_spike",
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
    c.h = {"Authorization": "Basic " + base64.b64encode(b"admin:correct-horse-battery").decode()}
    return c


def test_auth_and_csrf(web):
    assert web.get("/api/summary").status_code == 401
    assert web.get("/static/app.js").status_code == 401
    bad = {"Authorization": "Basic " + base64.b64encode(b"admin:wrong").decode()}
    assert web.get("/api/summary", headers=bad).status_code == 401
    r = web.get("/api/summary", headers=web.h)
    assert r.status_code == 200 and r.json["gaps"][0]["days"] == 3
    assert "default-src 'none'" in r.headers["Content-Security-Policy"]
    assert web.post("/api/events/act", headers=web.h, json={"ids": [1], "action": "approve"}).status_code == 403


def test_actions(web, world):
    h = {**web.h, "X-Lanwatch": "1"}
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


def test_days_seen_uses_local_days(world):
    assert q(world, "SELECT max(days) FROM flows")[0][0] <= 42

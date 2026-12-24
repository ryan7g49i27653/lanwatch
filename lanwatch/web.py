"""Read-mostly dashboard. Everything needs a signed session cookie except /healthz and the sign-in page."""
import hmac
import json
import secrets
import time
from datetime import date, timedelta

from flask import Flask, abort, g, jsonify, redirect, request

from . import config as C
from .collector import day_date
from .engine import SENSITIVE, port_label
from .parser import is_private_mac, local_day
from .store import connect, get_meta, init

RANGES = {"24h": 24, "7d": 168, "30d": 720, "90d": 2160}
SEV = {v: k for k, v in C.SEVERITY.items()}
PUBLIC = {"/login", "/api/login", "/static/login.js", "/static/style.css"}
COOKIE, SESSION_DAYS = "lanwatch", 7
app = Flask(__name__, static_folder="static", static_url_path="/static")
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024


def session_key():
    """Random signing key, kept in the database so sign-ins survive a restart."""
    key = get_meta(db(), "session_key")
    if not key:
        db().execute("INSERT OR IGNORE INTO meta VALUES('session_key',?)", (secrets.token_hex(32),))
        key = get_meta(db(), "session_key")
    return key.encode()


def sign(expires):
    # Covers the credentials too, so changing either one ends every session.
    return hmac.new(session_key(), json.dumps([expires, C.WEB_USER, C.WEB_PASSWORD]).encode(), "sha256").hexdigest()


def signed_in():
    expires, _, sig = request.cookies.get(COOKIE, "").partition(".")
    return bool(sig) and same(sig, sign(expires)) and int(expires) > time.time()


def same(a, b):
    return hmac.compare_digest(a.encode("utf-8", "surrogatepass"), b.encode("utf-8", "surrogatepass"))


@app.before_request
def guard():
    if request.path == "/healthz":
        return None
    # A custom header can't be sent cross-site without a CORS preflight, which is never granted.
    if request.method not in ("GET", "HEAD") and request.headers.get("X-Lanwatch") != "1":
        abort(403)
    if request.path in PUBLIC or signed_in():
        return None
    return redirect("/login") if request.path == "/" else (jsonify(error="Sign in required"), 401)


@app.after_request
def headers(r):
    r.headers["Content-Security-Policy"] = ("default-src 'none'; script-src 'self'; style-src 'self'; "
                                            "connect-src 'self'; img-src 'self' data:; base-uri 'none'; "
                                            "form-action 'none'; frame-ancestors 'none'")
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["Referrer-Policy"] = "no-referrer"
    if not request.path.startswith("/static/"):
        r.headers["Cache-Control"] = "no-store"
    return r


def db():
    if "db" not in g:
        g.db = connect(C.DB_PATH)
    return g.db


@app.teardown_appcontext
def close(_):
    if "db" in g:
        g.pop("db").close()


def rows(q, *a):
    return [dict(r) for r in db().execute(q, a)]


def one(q, *a):
    return db().execute(q, a).fetchone()[0]


def since():
    return int(time.time()) - RANGES.get(request.args.get("range"), 168) * 3600


@app.get("/")
def index():
    return app.send_static_file("index.html")


@app.get("/login")
def login_page():
    return redirect("/") if signed_in() else app.send_static_file("login.html")


@app.post("/api/login")
def login():
    p = payload()
    user, password = p.get("username"), p.get("password")
    if not all(isinstance(v, str) and len(v) <= 256 for v in (user, password)):
        abort(400)
    if not same(user, C.WEB_USER) & same(password, C.WEB_PASSWORD):
        return jsonify(error="Wrong username or password"), 401
    expires = str(int(time.time()) + SESSION_DAYS * 86400)
    r = jsonify(ok=True)
    # The browser's Origin says whether it is on HTTPS, whatever proxies sit in between.
    r.set_cookie(COOKIE, f"{expires}.{sign(expires)}", max_age=SESSION_DAYS * 86400, httponly=True, samesite="Lax",
                 secure=request.headers.get("Origin", "").startswith("https://"))
    return r


@app.post("/api/logout")
def logout():
    r = jsonify(ok=True)
    r.delete_cookie(COOKIE, httponly=True, samesite="Lax")
    return r


@app.get("/healthz")
def healthz():
    return "ok"


def gaps(days):
    out = []
    for a, b in zip(days, days[1:]):
        x, y = day_date(a), day_date(b)
        n = (y - x).days - 1
        if n:
            out.append({"from": str(x + timedelta(days=1)), "to": str(y - timedelta(days=1)), "days": n})
    return out


@app.get("/api/summary")
def summary():
    t = since()
    sev = {SEV[r["severity"]]: r["n"] for r in
           rows("SELECT severity,count(*) n FROM events WHERE status IN('open','investigating') GROUP BY severity")}
    learn = int(get_meta(db(), "learn_until", 0))
    return jsonify(
        open=sev,
        active=one("SELECT count(DISTINCT device_id) FROM hourly WHERE hour>=? AND device_id NOT IN"
                   "(SELECT id FROM devices WHERE key='internet')", t),
        new_devices=one("SELECT count(*) FROM devices WHERE first_seen>=? AND key!='internet'", max(t, learn)),
        new_paths=one("SELECT count(*) FROM flows WHERE scope='internal' AND first_seen>=?", max(t, learn)),
        sessions=one("SELECT coalesce(sum(sessions),0) FROM hourly WHERE hour>=?", t),
        denies=one("SELECT coalesce(sum(denies),0) FROM hourly WHERE hour>=?", t),
        last_log=int(get_meta(db(), "last_log_ts", 0)), heartbeat=int(get_meta(db(), "heartbeat", 0)),
        caught_up=get_meta(db(), "caught_up") == "1", learn_until=learn, silent_minutes=C.SILENT_MINUTES,
        bad_lines=int(get_meta(db(), "bad_lines", 0)), lines=one("SELECT coalesce(sum(lines),0) FROM files"),
        days=one("SELECT count(*) FROM files WHERE lines>0"),
        damaged=rows("SELECT name,error FROM files WHERE error IS NOT NULL"),
        gaps=gaps(json.loads(get_meta(db(), "days_present", "[]"))),
        review=one("SELECT count(*) FROM flows f JOIN devices d ON d.id=f.device_id WHERE " + REVIEW, *HOT),
        decoys=sorted(C.DECOY_IPS))


@app.get("/api/series")
def series():
    t = since()
    fresh = max(t, int(get_meta(db(), "learn_until", 0)))
    hourly = RANGES.get(request.args.get("range"), 168) <= 168
    size = "%Y-%m-%d %H:00" if hourly else "%Y-%m-%d"

    def bucket(col):
        return f"strftime('{size}',{col},'unixepoch','localtime') t"
    return jsonify(
        unit="hour" if hourly else "day",
        points=rows(
            f"SELECT {bucket('h.hour')}, "
            "sum(CASE WHEN d.key='internet' THEN 0 ELSE sessions END) sessions, "
            "sum(CASE WHEN d.key='internet' THEN 0 ELSE denies END) internal_denies, "
            "sum(CASE WHEN d.key='internet' THEN denies ELSE 0 END) internet_denies, "
            "count(DISTINCT CASE WHEN d.key!='internet' THEN d.id END) active "
            "FROM hourly h JOIN devices d ON d.id=h.device_id WHERE hour>=? GROUP BY 1 ORDER BY 1", t),
        # Kept apart from the traffic points, so a bucket without logs still shows as a hole.
        alerts=rows(f"SELECT {bucket('ts')}, sum(severity>=3) high, sum(severity=2) medium, sum(severity=1) low "
                    "FROM events WHERE ts>=? AND status!='folded' GROUP BY 1 ORDER BY 1", t),
        devices=rows(f"SELECT {bucket('first_seen')}, count(*) n FROM devices WHERE first_seen>=? AND key!='internet' "
                     "GROUP BY 1 ORDER BY 1", fresh),
        paths=rows(f"SELECT {bucket('first_seen')}, count(*) n FROM flows WHERE first_seen>=? AND scope='internal' "
                   "GROUP BY 1 ORDER BY 1", fresh))


@app.get("/api/security")
def security():
    t = since()
    risky = rows(
        "SELECT f.id, f.dst, f.proto, f.port, f.app, f.first_seen, f.last_seen, f.status, d.id device_id, "
        "coalesce(d.label,d.name,d.ip,d.key) device, coalesce(sum(x.sessions),0) n, coalesce(sum(x.denies),0) nd, "
        "coalesce(sum(x.sent),0) sent FROM flows f JOIN devices d ON d.id=f.device_id LEFT JOIN flow_daily x ON "
        "x.flow_id=f.id AND x.day>=? WHERE f.scope='external' AND f.proto=6 AND f.last_seen>=? AND "
        f"f.port IN({','.join('?' * len(HOT))}) GROUP BY f.id "
        "ORDER BY f.status='known', n>0 DESC, f.last_seen DESC LIMIT 200", local_day(t), t, *HOT)
    for f in risky:
        f["port_label"] = SENSITIVE[f["port"]]
    exposed = rows("SELECT f.dst, f.proto, f.port, f.sessions, f.first_seen, f.last_seen, f.status FROM flows f "
                   "WHERE f.scope='inbound' ORDER BY f.last_seen DESC LIMIT 200")
    for f in exposed:
        f["port_label"] = SENSITIVE.get(f["port"]) if f["proto"] == 6 else None
        f["port_label"] = f["port_label"] or port_label(f["proto"], f["port"])
    # Same filter as new_paths in the summary, so the list agrees with the card that links to it.
    paths = rows("SELECT f.id, f.dst, f.proto, f.port, f.sessions, f.denies, f.first_seen, f.last_seen, f.status, d.id device_id, "
                 "coalesce(d.label,d.name,d.ip,d.key) device FROM flows f JOIN devices d ON d.id=f.device_id "
                 "WHERE f.scope='internal' AND f.first_seen>=? ORDER BY f.first_seen DESC, f.id DESC LIMIT 200",
                 max(t, int(get_meta(db(), "learn_until", 0))))
    for f in paths:
        f["port_label"] = port_label(f["proto"], f["port"], "internal")
    return jsonify(risky=risky, exposed=exposed, paths=paths, uploads=uploads(t))


def uploads(t, top=8):
    """Bytes sent to the internet per day. Hourly totals would mix in copies between your own devices."""
    first, last = local_day(t), local_day(int(time.time()))
    total, per = [0] * (last - first + 1), {}
    # CROSS JOIN keeps flows on the outside, so flow_daily is read through its key instead of end to end.
    for i, day, sent in db().execute(
            "SELECT f.device_id, x.day, sum(x.sent) FROM flows f CROSS JOIN flow_daily x ON x.flow_id=f.id AND "
            "x.day BETWEEN ? AND ? WHERE f.scope='external' AND f.last_seen>=? GROUP BY 1,2", (first, last, t)):
        per.setdefault(i, [0] * len(total))[day - first] = sent
        total[day - first] += sent
    lead = next((n for n, v in enumerate(total) if v), len(total))      # skip days from before there were any logs
    first, total, per = first + lead, total[lead:], {i: v[lead:] for i, v in per.items()}
    best = sorted((i for i in per if sum(per[i])), key=lambda i: -sum(per[i]))[:top]
    names = {r["id"]: r["device"] for r in rows(
        f"SELECT id, coalesce(label,name,ip,key) device FROM devices WHERE id IN({','.join('?' * len(best))})", *best)}
    return {"days": [{"t": str(date(1970, 1, 1) + timedelta(days=first + n)), "sent": v} for n, v in enumerate(total)],
            "total": sum(total), "top": [{"id": i, "device": names.get(i), "sent": sum(per[i]), "days": per[i]} for i in best]}


@app.get("/api/events")
def events():
    status = request.args.get("status", "open")
    states = {"open": ("open", "investigating"), "closed": ("approved", "ignored")}.get(status)
    if not states:
        abort(400)
    low = C.SEVERITY.get(request.args.get("min", "medium"), 2)
    out = rows("SELECT e.*, coalesce(d.label,d.name,d.ip,d.key) device FROM events e LEFT JOIN devices d "
               "ON d.id=e.device_id WHERE e.status IN(?,?) AND e.severity>=? "
               "ORDER BY e.status='investigating' DESC, e.severity DESC, e.last_ts DESC LIMIT 300", *states, low)
    for e in out:
        e["severity"], e["detail"] = SEV[e["severity"]], json.loads(e["detail"] or "{}")
    return jsonify(out)


def payload():
    p = request.get_json(silent=True)
    if not isinstance(p, dict):
        abort(400)
    return p


@app.post("/api/events/act")
def act():
    p = payload()
    ids, what = p.get("ids"), p.get("action")
    if not isinstance(ids, list) or not ids or len(ids) > 300 or not all(type(i) is int for i in ids):
        abort(400)
    status = {"approve": "approved", "mute": "ignored", "investigate": "investigating", "reopen": "open"}.get(what)
    if not status:
        abort(400)
    d = db()
    d.execute("BEGIN IMMEDIATE")
    for i in ids:
        e = d.execute("SELECT kind,device_id,flow_id FROM events WHERE id=?", (i,)).fetchone()
        if not e:
            continue
        d.execute("UPDATE events SET status=? WHERE id=?", (status, i))
        if what == "approve":
            if e[2]:
                d.execute("UPDATE flows SET status='known' WHERE id=?", (e[2],))
            if e[0] == "new_device":
                d.execute("UPDATE devices SET status='known' WHERE id=?", (e[1],))
        elif what == "mute" and e[1]:
            d.execute("INSERT OR IGNORE INTO mutes VALUES(?,?,?)", (e[0], e[1], int(time.time())))
            d.execute("UPDATE events SET status='ignored' WHERE kind=? AND device_id=? AND status='open'", (e[0], e[1]))
    d.execute("COMMIT")
    return jsonify(ok=True)


@app.get("/api/devices")
def devices():
    # Marks what new_devices counts in the summary, plus anything older that is still waiting for approval.
    fresh = max(since(), int(get_meta(db(), "learn_until", 0)))
    out = rows("SELECT d.*, CASE WHEN d.status='new' THEN 'new' WHEN d.status='known' AND d.first_seen>=? THEN 'approved' "
               "END arrival, coalesce(sum(h.sessions),0) sessions, coalesce(sum(h.denies),0) denies, "
               "coalesce(sum(h.sent),0) sent, coalesce(sum(h.rcvd),0) rcvd, (SELECT count(*) FROM events e WHERE "
               "e.device_id=d.id AND e.severity>1 AND e.status IN('open','investigating')) alerts FROM devices d "
               "LEFT JOIN hourly h ON h.device_id=d.id AND h.hour>=? WHERE d.key!='internet' AND d.last_seen>=? "
               "GROUP BY d.id ORDER BY arrival IS NULL, arrival='approved', alerts DESC, sessions DESC LIMIT 1000",
               fresh, since(), since())
    for d in out:
        d["randomized"] = bool(d["mac"]) and is_private_mac(d["mac"])
    return jsonify(out)


@app.get("/api/devices/<int:i>")
def device(i):
    d = rows("SELECT * FROM devices WHERE id=?", i)
    if not d:
        abort(404)
    t = since()
    flows = rows("SELECT f.*, coalesce(sum(x.sessions),0) n, coalesce(sum(x.denies),0) nd, coalesce(sum(x.sent),0) sent "
                 "FROM flows f LEFT JOIN flow_daily x ON x.flow_id=f.id AND x.day>=? WHERE f.device_id=? AND "
                 "f.last_seen>=? GROUP BY f.id ORDER BY f.scope='internal' DESC, f.first_seen DESC LIMIT 200",
                 local_day(t), i, t)
    for f in flows:
        f["port_label"] = port_label(f["proto"], f["port"], f["scope"])
    return jsonify(device=d[0], flows=flows)


@app.post("/api/devices/<int:i>")
def rename(i):
    label = payload().get("label")
    if not isinstance(label, str) or len(label) > 80:
        abort(400)
    db().execute("UPDATE devices SET label=? WHERE id=?", (label.strip() or None, i))
    return jsonify(ok=True)


# Learned from history, so never alerted on: admin-type ports, or paths seen on three days or fewer.
HOT = tuple(SENSITIVE)
REVIEW = ("f.scope!='external' AND f.status='learned' AND f.proto=6 AND f.sessions>0 AND "
          f"(f.port IN({','.join('?' * len(HOT))}) OR f.days<=3 OR f.scope='inbound')")


@app.get("/api/review")
def review():
    out = rows("SELECT f.*, coalesce(d.label,d.name,d.ip,d.key) device, d.id device_id FROM flows f JOIN devices d "
               "ON d.id=f.device_id WHERE " + REVIEW + " ORDER BY f.scope='inbound' DESC, "
               f"f.port IN({','.join('?' * len(HOT))}) DESC, f.days, f.last_seen DESC LIMIT 200", *HOT, *HOT)
    for f in out:
        f["port_label"] = SENSITIVE.get(f["port"]) or port_label(f["proto"], f["port"])
    return jsonify(out)


@app.post("/api/review")
def review_act():
    p = payload()
    ids, what = p.get("ids"), p.get("action")
    if not isinstance(ids, list) or len(ids) > 300 or not all(type(i) is int for i in ids) or what not in ("approve", "flag"):
        abort(400)
    d, now = db(), int(time.time())
    d.execute("BEGIN IMMEDIATE")
    for i in ids:
        f = d.execute("SELECT f.*, coalesce(d.label,d.name,d.ip,d.key) device FROM flows f JOIN devices d ON "
                      "d.id=f.device_id WHERE f.id=? AND f.status='learned'", (i,)).fetchone()
        if not f:
            continue
        d.execute("UPDATE flows SET status=? WHERE id=?", ("known" if what == "approve" else "flagged", i))
        if what == "flag":
            d.execute("INSERT OR IGNORE INTO events(dedupe,ts,last_ts,kind,severity,device_id,flow_id,title,detail,status) "
                      "VALUES(?,?,?,'flagged',2,?,?,?,?,'investigating')",
                      (f"flagged:{i}", now, now, f["device_id"], i,
                       f"Flagged from history: {f['device']} to {f['dst']} on {port_label(f['proto'], f['port'])}",
                       json.dumps({"days_seen": f["days"], "sessions": f["sessions"]})))
    d.execute("COMMIT")
    return jsonify(ok=True)


@app.get("/api/mutes")
def mutes():
    return jsonify(rows("SELECT m.*, coalesce(d.label,d.name,d.ip,d.key) device FROM mutes m "
                        "JOIN devices d ON d.id=m.device_id ORDER BY m.created DESC"))


@app.post("/api/mutes/remove")
def unmute():
    p = payload()
    db().execute("DELETE FROM mutes WHERE kind=? AND device_id=?", (str(p.get("kind")), p.get("device_id")))
    return jsonify(ok=True)


def main():
    if len(C.WEB_PASSWORD) < 12:
        raise SystemExit("Set WEB_PASSWORD in .env to at least 12 characters")
    d = connect(C.DB_PATH)
    init(d)
    d.close()
    from waitress import serve
    print(f"Dashboard listening on port {C.WEB_PORT}", flush=True)
    serve(app, host="0.0.0.0", port=C.WEB_PORT, threads=4, ident=None)

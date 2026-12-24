import os


def _int(name, default):
    raw = os.environ.get(name, "").strip()
    try:
        return int(raw) if raw else default
    except ValueError:
        raise SystemExit(f"{name} must be a whole number, got {raw!r}")


LOG_DIR = os.environ.get("LOG_DIR_IN", "/logs")
DB_PATH = os.environ.get("DB_PATH", "/data/lanwatch.db")

# History handling. Everything older than REPLAY_DAYS is learned silently.
BACKFILL_DAYS = _int("BACKFILL_DAYS", 120)      # 0 = every file present
REPLAY_DAYS = _int("REPLAY_DAYS", 14)

# Detection thresholds
SWEEP_HOSTS = _int("SWEEP_HOSTS", 15)           # distinct hosts, one port, 10 min
SCAN_PORTS = _int("SCAN_PORTS", 20)             # distinct ports, one host, 10 min
OUTBOUND_SCAN_HOSTS = _int("OUTBOUND_SCAN_HOSTS", 10)
FLOOR_DENIES = _int("FLOOR_DENIES", 50)         # per device per hour
FLOOR_SESSIONS = _int("FLOOR_SESSIONS", 1000)
FLOOR_SENT_MB = _int("FLOOR_SENT_MB", 500)
DORMANT_DAYS = _int("DORMANT_DAYS", 60)
SILENT_MINUTES = _int("SILENT_MINUTES", 15)
KEEP_DAYS = _int("KEEP_DAYS", 730)              # rollups, closed events, idle devices and paths
FORGET_DAYS = _int("FORGET_DAYS", 90)           # idle throwaway devices and never-allowed paths

DECOY_IPS = {x.strip() for x in os.environ.get("DECOY_IPS", "").split(",") if x.strip()}

# Optional alerting
WEBHOOK_URL = os.environ.get("WEBHOOK_URL", "").strip()
WEBHOOK_TOKEN = os.environ.get("WEBHOOK_TOKEN", "").strip()
WEBHOOK_MIN = os.environ.get("WEBHOOK_MIN", "high").strip().lower()

# Web
WEB_USER = os.environ.get("WEB_USER", "admin")
WEB_PASSWORD = os.environ.get("WEB_PASSWORD", "")
WEB_PORT = _int("WEB_PORT", 8088)

SEVERITY = {"low": 1, "medium": 2, "high": 3, "critical": 4}
if WEBHOOK_MIN not in SEVERITY:
    raise SystemExit(f"WEBHOOK_MIN must be one of {', '.join(SEVERITY)}")

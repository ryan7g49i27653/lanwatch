import sys

cmd = sys.argv[1] if len(sys.argv) > 1 else ""
if cmd == "collector":
    from .collector import main
elif cmd == "web":
    from .web import main
elif cmd == "check":
    from .check import main
elif cmd == "health":
    import time
    from .config import DB_PATH
    from .store import connect, get_meta

    def main():
        age = time.time() - int(get_meta(connect(DB_PATH), "heartbeat", 0))
        sys.exit(0 if age < 180 else 1)
else:
    sys.exit("usage: python -m lanwatch collector|web|check|health")
main()

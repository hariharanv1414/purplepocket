"""Event pipeline. Every alert becomes a JSON line in logs/events.jsonl (rotating, readable by a Wazuh agent),
and is optionally forwarded over TCP syslog to a Wazuh server. If the server is down, events are buffered
in logs/outbox.jsonl and sent later. Config lives in config.json."""
import json, logging, logging.handlers, os, socket, sqlite3, threading, time

DB = "scanner_v2.db"
try:
    CFG = json.load(open("config.json"))
except Exception:
    CFG = {}
MITRE = {"rogue_ap": "T1557", "lookalike": "T1557", "spoof": "T1557.002", "arp_spoof": "T1557.002",
         "rogue_dhcp": "T1557.003", "new_device": "T1200", "ble_unknown": "T1200", "kev": "T1190",
         "cve": "T1190", "port_scan": "T1046"}
OUT = "logs/outbox.jsonl"
os.makedirs("logs", exist_ok=True)
_log = logging.getLogger("pp")
_log.setLevel(logging.INFO)
if not _log.handlers:
    _h = logging.handlers.RotatingFileHandler("logs/events.jsonl", maxBytes=2_000_000, backupCount=5)
    _h.setFormatter(logging.Formatter("%(message)s"))
    _log.addHandler(_h)
_lock = threading.Lock()
_down = [0.0]


def _send(line):
    try:
        with socket.create_connection((CFG["syslog_host"], CFG.get("syslog_port", 514)), 1.5) as s:
            s.sendall(("<14>purplepocket: " + line + "\n").encode())
        return True
    except OSError:
        return False


def forward(key, sev, kind, title, detail):
    line = json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "sensor": socket.gethostname(), "severity": sev,
                       "kind": kind, "title": title, "detail": detail, "mitre": MITRE.get(kind), "key": key})
    _log.info(line)
    if CFG.get("syslog_host"):
        if time.time() < _down[0] or not _send(line):
            _down[0] = time.time() + 60
            with _lock, open(OUT, "a") as f:
                f.write(line + "\n")


def emit(key, sev, kind, title, detail):
    """For modules running outside the app's own database transaction. Duplicate keys are ignored."""
    with sqlite3.connect(DB, timeout=30) as c:
        new = c.execute("INSERT OR IGNORE INTO alerts(ts,sev,kind,title,detail,key,seen) VALUES(?,?,?,?,?,?,0)",
                        (time.time(), sev, kind, title, detail, key)).rowcount
    if new:
        forward(key, sev, kind, title, detail)


def pending():
    try:
        return sum(1 for _ in open(OUT))
    except OSError:
        return 0


def _flush():
    while True:
        time.sleep(30)
        if not CFG.get("syslog_host") or not os.path.exists(OUT):
            continue
        with _lock:
            lines, left = open(OUT).read().splitlines(), []
            for i, l in enumerate(lines):
                if not _send(l):
                    left = lines[i:]
                    break
            open(OUT, "w").write("\n".join(left) + ("\n" if left else ""))


def start():
    threading.Thread(target=_flush, daemon=True).start()

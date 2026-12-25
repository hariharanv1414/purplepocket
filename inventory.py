"""Persistent device inventory: first-seen tracking, change detection (hostname, OS, open ports, service versions),
an allowlist, and a documented 0-100 risk score."""
import json, sqlite3, time
import soc

DB = "scanner_v2.db"


def init():
    with sqlite3.connect(DB) as c:
        c.executescript("""CREATE TABLE IF NOT EXISTS snap(ip TEXT PRIMARY KEY, hostname TEXT, os TEXT, ports TEXT);
            CREATE TABLE IF NOT EXISTS history(ts REAL, ip TEXT, kind TEXT, old TEXT, new TEXT);
            CREATE TABLE IF NOT EXISTS allow(mac TEXT PRIMARY KEY, since REAL);""")
        try:
            c.execute("ALTER TABLE devices ADD COLUMN first_seen REAL")
        except sqlite3.OperationalError:
            pass


def scan_changes():
    now, out = time.time(), []
    with sqlite3.connect(DB, timeout=30) as c:
        c.row_factory = sqlite3.Row
        c.execute("UPDATE devices SET first_seen=COALESCE(last_seen,?) WHERE first_seen IS NULL", (now,))
        for d in c.execute("SELECT ip, hostname, os_name FROM devices").fetchall():
            ip = d["ip"]
            ports = {f"{p['port']}/{p['proto']}": (p["version"] or p["service"] or "") for p in c.execute(
                "SELECT port,proto,service,version FROM ports WHERE ip=? AND last_scan=(SELECT MAX(last_scan) FROM ports WHERE ip=?)", (ip, ip))}
            old = c.execute("SELECT hostname, os, ports FROM snap WHERE ip=?", (ip,)).fetchone()
            if old:
                if d["hostname"] and old["hostname"] and d["hostname"] != old["hostname"]:
                    out.append((ip, "hostname", old["hostname"], d["hostname"], "low"))
                if d["os_name"] and old["os"] and d["os_name"] != old["os"]:
                    out.append((ip, "os", old["os"], d["os_name"], "low"))
                op = json.loads(old["ports"] or "{}")
                if op and ports:
                    for p, v in ports.items():
                        if p not in op:
                            out.append((ip, "port", "", p, "med"))
                        elif op[p] != v:
                            out.append((ip, "service", op[p], v, "low"))
            c.execute("INSERT OR REPLACE INTO snap VALUES(?,?,?,?)",
                      (ip, d["hostname"] or (old["hostname"] if old else None), d["os_name"] or (old["os"] if old else None),
                       json.dumps(ports) if ports else (old["ports"] if old else "{}")))
        c.executemany("INSERT INTO history VALUES(?,?,?,?,?)", [(now, ip, k, o, n) for ip, k, o, n, _ in out])
    for ip, k, o, n, sev in out:
        soc.emit(f"chg:{ip}:{k}:{n}", sev, "change", f"{k.capitalize()} changed on {ip}", f"{o or 'none'} → {n}")


def score(d):
    """Risk 0-100. +40 if any CVE is in CISA's exploited list; +30 / +20 / +8 for worst CVSS >= 9 / >= 7 / >= 4;
    up to +15 from EPSS exploit probability; +15 / +7 / +2 per high / medium / low finding (max +30);
    +10 if the device is not on the allowlist. Levels: >= 70 critical, >= 40 high, >= 15 medium, else low."""
    v = d["vulns"]
    s = 40 if any(x.get("kev") for x in v) else 0
    top = max([x["cvss"] for x in v], default=0)
    s += 30 if top >= 9 else 20 if top >= 7 else 8 if top >= 4 else 0
    s += min(15, 30 * max([x.get("epss") or 0 for x in v], default=0))
    s += min(30, sum({"high": 15, "med": 7, "low": 2}[f["sev"]] for f in d["findings"]))
    s += 0 if d.get("allowed") else 10
    s = int(min(100, s))
    return s, ("critical" if s >= 70 else "high" if s >= 40 else "medium" if s >= 15 else "low")

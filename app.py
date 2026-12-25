"""Pi network scanner v2: device fingerprinting, link quality, findings, CVE matching (with offline cache), Wi-Fi.
Run:  sudo venv/bin/python app.py      Needs: sudo apt install nmap avahi-utils
Only scan networks you own or have permission to test.
"""
import concurrent.futures as cf
import ipaddress, json, re, socket, sqlite3, subprocess, threading, time
import xml.etree.ElementTree as ET
from flask import Flask, jsonify, request, render_template, Response, send_file
import soc, ble, ids, intel, health, inventory, redteam

DB = "scanner_v2.db"
PORT_ARGS = ["-F"]  # top 100 ports; use ["--top-ports", "1000"] for deeper scans
app = Flask(__name__)
job = {"running": False, "message": "Idle", "error": None}
job_lock = threading.Lock()
GATEWAY = None

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, kind TEXT, target TEXT, started REAL);
CREATE TABLE IF NOT EXISTS devices(ip TEXT PRIMARY KEY, mac TEXT, vendor TEXT, hostname TEXT, online INTEGER DEFAULT 0,
  last_seen REAL, deep REAL, vuln_checked REAL, vuln_src TEXT, os_name TEXT, os_acc INTEGER, os_type TEXT,
  model TEXT, mdns TEXT, rtt REAL, jitter REAL, loss REAL);
CREATE TABLE IF NOT EXISTS ports(ip TEXT, port INTEGER, proto TEXT, service TEXT, version TEXT, cpe TEXT, extra TEXT,
  first_scan INTEGER, last_scan INTEGER, PRIMARY KEY(ip, port, proto));
CREATE TABLE IF NOT EXISTS vulns(ip TEXT, port INTEGER, vid TEXT, cvss REAL, url TEXT);
CREATE TABLE IF NOT EXISTS findings(ip TEXT, port INTEGER, sev TEXT, title TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS cve_cache(cpe TEXT, vid TEXT, cvss REAL, url TEXT, fetched REAL);
CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, ts REAL, sev TEXT, kind TEXT, title TEXT, detail TEXT, key TEXT UNIQUE, seen INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS wifi_ap(bssid TEXT PRIMARY KEY, ssid TEXT, security TEXT, channel INTEGER, band TEXT, first_seen REAL, last_seen REAL);
CREATE TABLE IF NOT EXISTS wifi_trust(ssid TEXT PRIMARY KEY, since REAL);
"""


def db():
    c = sqlite3.connect(DB, timeout=30)
    c.row_factory = sqlite3.Row
    return c


with db() as _c:
    _c.executescript(SCHEMA)


def set_msg(m):
    job["message"] = m


def sh(cmd, timeout=60):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout


def default_target():
    m = re.search(r"inet (\S+)", sh(["ip", "-4", "-o", "addr", "show", "scope", "global"]))
    return str(ipaddress.ip_interface(m.group(1)).network) if m else "192.168.0.0/24"


def my_ip():
    m = re.search(r"inet (\S+)", sh(["ip", "-4", "-o", "addr", "show", "scope", "global"]))
    return str(ipaddress.ip_interface(m.group(1)).ip) if m else None


_net = {"t": 0, "ok": False}


def internet_up():
    if time.time() - _net["t"] > 60:
        try:
            socket.create_connection(("vulners.com", 443), timeout=3).close()
            _net["ok"] = True
        except OSError:
            _net["ok"] = False
        _net["t"] = time.time()
    return _net["ok"]


def run_nmap(args, timeout):
    r = subprocess.run(["nmap", "-oX", "-", *args], capture_output=True, text=True, timeout=timeout)
    if not r.stdout.strip():
        raise RuntimeError(r.stderr.strip() or "nmap produced no output")
    return ET.fromstring(r.stdout)


def hosts(root):
    for h in root.findall("host"):
        st = h.find("status")
        if st is None or st.get("state") != "up":
            continue
        ip = mac = vendor = None
        for a in h.findall("address"):
            if a.get("addrtype") == "ipv4":
                ip = a.get("addr")
            elif a.get("addrtype") == "mac":
                mac, vendor = a.get("addr"), a.get("vendor")
        hn = h.find("hostnames/hostname")
        if ip:
            yield h, ip, mac, vendor, (hn.get("name") if hn is not None else None)


# ---------- discovery helpers ----------
def ping_stats(ip):
    out = sh(["ping", "-c", "5", "-i", "0.2", "-W", "1", "-q", ip], 20)
    loss = re.search(r"(\d+(?:\.\d+)?)% packet loss", out)
    m = re.search(r"= [\d.]+/([\d.]+)/[\d.]+/([\d.]+) ms", out)
    return ip, (float(m.group(1)) if m else None), (float(m.group(2)) if m else None), (float(loss.group(1)) if loss else 100.0)


def mdns():
    """Bonjour/mDNS announcements: device names, service types, and model identifiers (e.g. MacBookPro18,3)."""
    try:
        out = sh(["avahi-browse", "-a", "-r", "-t", "-p"], 40)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return {}
    unesc = lambda s: re.sub(r"\\(\d{3})", lambda m: chr(int(m.group(1))), s)
    res = {}
    for line in out.splitlines():
        f = line.split(";")
        if len(f) < 10 or f[0] != "=" or f[2] != "IPv4":
            continue
        r = res.setdefault(f[7], {"types": set(), "name": None, "model": None})
        r["types"].add(f[4])
        r["name"] = r["name"] or unesc(f[6]).removesuffix(".local")
        m = re.search(r'"(?:model|md|am)=([^"]+)"', f[9])
        if m and not r["model"]:
            r["model"] = m.group(1)
    return res


def discover(target):
    global GATEWAY
    GATEWAY = (re.search(r"via (\S+)", sh(["ip", "route", "show", "default"])) or [None, None])[1]
    root = run_nmap(["-sn", target], 600)
    found = list(hosts(root))
    set_msg(f"Found {len(found)} devices. Measuring connection quality")
    with cf.ThreadPoolExecutor(16) as ex:
        stats = {s[0]: s for s in ex.map(ping_stats, [f[1] for f in found])}
    set_msg("Listening for device names and models (Bonjour)")
    bj = mdns()
    now = time.time()
    with db() as c:
        c.execute("UPDATE devices SET online=0")
        for _h, ip, mac, vendor, name in found:
            b = bj.get(ip, {})
            _, rtt, jit, loss = stats[ip]
            c.execute("""INSERT INTO devices(ip,mac,vendor,hostname,online,last_seen,model,mdns,rtt,jitter,loss)
                         VALUES(?,?,?,?,1,?,?,?,?,?,?)
                         ON CONFLICT(ip) DO UPDATE SET mac=COALESCE(excluded.mac,mac), vendor=COALESCE(excluded.vendor,vendor),
                           hostname=COALESCE(excluded.hostname,hostname), model=COALESCE(excluded.model,model),
                           mdns=COALESCE(excluded.mdns,mdns), online=1, last_seen=excluded.last_seen,
                           rtt=excluded.rtt, jitter=excluded.jitter, loss=excluded.loss""",
                      (ip, mac, vendor, name or b.get("name"), now, b.get("model"),
                       json.dumps(sorted(b["types"])) if b else None, rtt, jit, loss))


def online_ips():
    with db() as c:
        return [r["ip"] for r in c.execute("SELECT ip FROM devices WHERE online=1")]


# ---------- deep scan ----------
VULN_LINE = re.compile(r"^\s*(\S+)\s+(\d+(?:\.\d+)?)\s+(https?://\S+)", re.M)
RULES = {
    23: ("high", "Telnet is open", "Passwords travel unencrypted. Turn it off and use SSH."),
    21: ("med", "FTP is open", "Plain-text file transfer. Check whether anonymous login works."),
    445: ("med", "File sharing (SMB) is open", "Make sure SMBv1 is off and the device is fully patched."),
    3389: ("med", "Remote Desktop is open", "A common target for password guessing. Limit it or use a VPN."),
    5900: ("high", "VNC screen sharing is open", "Often has a weak or missing password."),
    3306: ("high", "MySQL reachable from the network", "Databases should listen on localhost only."),
    5432: ("high", "PostgreSQL reachable from the network", "Databases should listen on localhost only."),
    6379: ("high", "Redis reachable from the network", "Redis has no password by default."),
    27017: ("high", "MongoDB reachable from the network", "Check that authentication is on."),
    80: ("low", "Web interface without encryption", "Logins over HTTP can be read by anyone on the network."),
    8080: ("low", "Web interface without encryption", "Logins over HTTP can be read by anyone on the network."),
}
EOL = re.compile(r"Windows (XP|Vista|7|2003|2008)|Linux 2\.", re.I)


def make_findings(c, ip, os_name):
    c.execute("DELETE FROM findings WHERE ip=?", (ip,))
    rows = []
    for p in c.execute("SELECT port, service, version FROM ports WHERE ip=? AND last_scan=(SELECT MAX(last_scan) FROM ports WHERE ip=?)", (ip, ip)).fetchall():
        if p["port"] in RULES:
            rows.append((ip, p["port"], *RULES[p["port"]]))
        m = re.search(r"OpenSSH (\d+)\.(\d+)", p["version"] or "")
        if m and (int(m[1]), int(m[2])) < (8, 0):
            rows.append((ip, p["port"], "med", f"Old SSH server (OpenSSH {m[1]}.{m[2]})", "Update the device. Old OpenSSH versions have known weaknesses."))
    if os_name and EOL.search(os_name):
        rows.append((ip, 0, "high", "Operating system may be out of support", f"Detected: {os_name}. No more security updates means known holes stay open."))
    c.executemany("INSERT INTO findings VALUES(?,?,?,?,?)", rows)


def deep_scan(kind, ips, sid):
    scripts = ["http-title", "smb-os-discovery"]
    online = internet_up() if kind == "vulns" else False
    if online:
        scripts.append("vulners")
    set_msg(f"Scanning {len(ips)} devices: ports, software versions, operating systems"
            + (" and live CVE lookup" if online else (" (offline: CVE matches come from cache)" if kind == "vulns" else "")))
    args = ["-sV", "--version-light", "-O", "--osscan-guess", "--max-os-tries", "1",
            "--script", ",".join(scripts), "--script-args", "mincvss=4.0", *PORT_ARGS]
    root = run_nmap(args + ips, 3600)
    now = time.time()
    with db() as c:
        for h, ip, *_ in hosts(root):
            om, oc = h.find("os/osmatch"), h.find("os/osmatch/osclass")
            os_name = om.get("name") if om is not None else None
            acc = int(om.get("accuracy", 0)) if om is not None else None
            otype = oc.get("type") if oc is not None else None
            smb_name = None
            if kind == "vulns":
                c.execute("DELETE FROM vulns WHERE ip=?", (ip,))
            for p in h.findall("ports/port"):
                if p.find("state").get("state") != "open":
                    continue
                port, proto = int(p.get("portid")), p.get("protocol")
                s = p.find("service")
                svc = s.get("name", "") if s is not None else ""
                ver = " ".join(x for x in (s.get("product"), s.get("version")) if x) if s is not None else ""
                ce = s.find("cpe") if s is not None else None
                cpe = ce.text if ce is not None else None
                extra, found = None, []
                for sc in p.findall("script"):
                    out = sc.get("output", "")
                    if sc.get("id") == "vulners":
                        found = [(v, float(x), u) for v, x, u in VULN_LINE.findall(out)]
                    elif sc.get("id") == "http-title":
                        extra = "Page title: " + out.strip()[:80]
                    elif sc.get("id") == "smb-os-discovery":
                        mo, mn = re.search(r"OS: (.+?)(?: \(|\n|$)", out), re.search(r"Computer name: (\S+)", out)
                        if mo:
                            os_name, acc = mo.group(1), 100
                        smb_name = mn.group(1) if mn else None
                c.execute("""INSERT INTO ports(ip,port,proto,service,version,cpe,extra,first_scan,last_scan)
                             VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(ip,port,proto) DO UPDATE SET
                             service=excluded.service, version=excluded.version, cpe=excluded.cpe,
                             extra=excluded.extra, last_scan=excluded.last_scan""",
                          (ip, port, proto, svc, ver, cpe, extra, sid, sid))
                if kind == "vulns" and cpe:
                    if online:
                        c.execute("DELETE FROM cve_cache WHERE cpe=?", (cpe,))
                        c.executemany("INSERT INTO cve_cache VALUES(?,?,?,?,?)", [(cpe, v, x, u, now) for v, x, u in found])
                    else:
                        found = [(r[0], r[1], r[2]) for r in c.execute("SELECT vid,cvss,url FROM cve_cache WHERE cpe=?", (cpe,))]
                for v, x, u in found:
                    c.execute("INSERT INTO vulns VALUES(?,?,?,?,?)", (ip, port, v, x, u))
            c.execute("""UPDATE devices SET os_name=COALESCE(?,os_name), os_acc=COALESCE(?,os_acc),
                         os_type=COALESCE(?,os_type), hostname=COALESCE(hostname,?), deep=? WHERE ip=?""",
                      (os_name, acc, otype, smb_name, now, ip))
            if kind == "vulns":
                c.execute("UPDATE devices SET vuln_checked=?, vuln_src=? WHERE ip=?", (now, "live" if online else "cached", ip))
            make_findings(c, ip, os_name)


def worker(kind, target):
    try:
        with db() as c:
            sid = c.execute("INSERT INTO scans(kind,target,started) VALUES(?,?,?)", (kind, target, time.time())).lastrowid
        if kind == "discover":
            set_msg(f"Looking for devices on {target}")
            discover(target)
        else:
            ips = online_ips()
            if not ips:
                set_msg("No devices known yet, finding them first")
                discover(target)
                ips = online_ips()
            if ips:
                deep_scan(kind, ips, sid)
        set_msg("Last scan finished " + time.strftime("%H:%M:%S"))
    except Exception as e:
        job["error"] = str(e)
        set_msg("Scan failed")
    finally:
        job["running"] = False


# ---------- device guessing ----------
def classify(d):
    pn = {p["port"] for p in d["ports"]}
    types = set(json.loads(d["mdns"] or "[]"))
    t = " ".join(str(d.get(k) or "") for k in ("hostname", "vendor", "model", "os_name")).lower()
    ot = (d.get("os_type") or "").lower()
    if d["ip"] == GATEWAY or "router" in ot or ot == "wap":
        return "router"
    if "raspberry" in t:
        return "computer"
    if 62078 in pn or "phone" in ot or re.search(r"iphone|ipad|android", t):
        return "phone"
    if pn & {9100, 631, 515} or "_ipp._tcp" in types or "printer" in t or "printer" in ot:
        return "printer"
    if 554 in pn or "webcam" in ot or re.search(r"camera|hikvision|dahua", t):
        return "camera"
    if re.search(r"macbook|imac|\bmac\d+,\d+|windows|linux|ubuntu|laptop", t):
        return "computer"
    if "media" in ot or types & {"_googlecast._tcp", "_airplay._tcp", "_raop._tcp"} or re.search(r"roku|tv|sonos|chromecast", t):
        return "media"
    if pn & {22, 445, 3389}:
        return "computer"
    return "unknown"


@app.get("/")
def index():
    return render_template("index.html")


@app.post("/api/scan")
def scan():
    data = request.get_json(force=True, silent=True) or {}
    kind = data.get("kind")
    if kind not in ("discover", "ports", "vulns"):
        return jsonify(error="Unknown scan type"), 400
    try:
        net = ipaddress.ip_network(data.get("target") or default_target(), strict=False)
    except ValueError:
        return jsonify(error="That isn't a valid network range"), 400
    if not net.is_private or net.prefixlen < 22:
        return jsonify(error="Use a private range with at most 1,024 addresses, like 192.168.0.0/24"), 400
    with job_lock:
        if job["running"]:
            return jsonify(error="A scan is already running"), 409
        job.update(running=True, message="Starting", error=None)
    threading.Thread(target=worker, args=(kind, str(net)), daemon=True).start()
    return jsonify(ok=True)


@app.get("/api/state")
def state():
    with db() as c:
        devs = [dict(r) for r in c.execute("SELECT * FROM devices")]
        ports = [dict(r) for r in c.execute("SELECT * FROM ports ORDER BY port")]
        vulns = [dict(r) for r in c.execute("SELECT v.*, (SELECT 1 FROM kev WHERE cve=v.vid) AS kev, "
                                            "(SELECT score FROM epss WHERE cve=v.vid) AS epss FROM vulns v ORDER BY kev DESC, cvss DESC")]
        allowed = {r["mac"] for r in c.execute("SELECT mac FROM allow")}
        finds = [dict(r) for r in c.execute("SELECT * FROM findings")]
        cached = c.execute("SELECT COUNT(*) FROM cve_cache").fetchone()[0]
    base, latest = {}, {}
    for p in ports:
        base[p["ip"]] = min(base.get(p["ip"], p["first_scan"]), p["first_scan"])
        latest[p["ip"]] = max(latest.get(p["ip"], 0), p["last_scan"])
    by = {d["ip"]: d for d in devs}
    for d in devs:
        d["ports"], d["vulns"], d["findings"] = [], [], []
    for p in ports:
        if p["ip"] in by:
            p["status"] = ("gone" if p["last_scan"] < latest[p["ip"]]
                           else "new" if p["first_scan"] > base[p["ip"]] else "open")
            by[p["ip"]]["ports"].append(p)
    for v in vulns:
        if v["ip"] in by:
            by[v["ip"]]["vulns"].append(v)
    for f in finds:
        if f["ip"] in by:
            by[f["ip"]]["findings"].append(f)
    for d in devs:
        d["dtype"] = classify(d)
        d["make"] = d["vendor"] or ("Apple" if re.match(r"(iPhone|iPad|Mac|AppleTV|AudioAccessory)", d["model"] or "") else None)
        d["is_gateway"] = d["ip"] == GATEWAY
    for d in devs:
        d["allowed"] = d["mac"] in allowed
        d["risk"], d["risk_level"] = inventory.score(d)
    devs.sort(key=lambda d: ipaddress.ip_address(d["ip"]))
    with db() as c:
        alerts = [dict(r) for r in c.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 60")]
    for a in alerts:
        a["mitre"] = soc.MITRE.get(a["kind"])
    return jsonify(devices=devs, job=job, target=default_target(), internet=internet_up(), cached=cached,
                   monitor=mon_view(), alerts=alerts, wifi=wifi_counts())


# ===== Alerts =====
def add_alert(c, key, sev, kind, title, detail):
    cur = c.execute("INSERT OR IGNORE INTO alerts(ts,sev,kind,title,detail,key,seen) VALUES(?,?,?,?,?,?,0)",
                    (time.time(), sev, kind, title, detail, key))
    if cur.rowcount:
        soc.forward(key, sev, kind, title, detail)


# ===== Wi-Fi: 2.4 / 5 GHz scan and rogue detection =====
WIFI = {"t": 0, "nets": [], "err": None}
norm = lambda s: re.sub(r"[^a-z0-9]", "", (s or "").lower())


def look_alike(s, t):
    a, b = norm(s), norm(t)
    return s != t and len(a) >= 4 and len(b) >= 4 and (a in b or b in a)


def wifi_scan():
    r = subprocess.run(["nmcli", "-t", "-f", "IN-USE,SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY", "dev", "wifi", "list", "--rescan", "yes"],
                       capture_output=True, text=True, timeout=60)
    if r.returncode:
        raise RuntimeError(r.stderr.strip() or "Wi-Fi scan failed. Is the Wi-Fi radio on?")
    nets = []
    for line in r.stdout.splitlines():
        f = [x.replace("\\:", ":") for x in re.split(r"(?<!\\):", line)]
        if len(f) < 7:
            continue
        use, ssid, bssid, chan, freq, sig, sec = f[:7]
        mhz = int((re.match(r"\d+", freq) or ["0"])[0])
        risk = ("open" if not sec.strip() or sec == "--" else
                "weak" if "WEP" in sec or ("WPA1" in sec and "WPA2" not in sec and "WPA3" not in sec) else "ok")
        nets.append(dict(inuse=use == "*", ssid=ssid, bssid=bssid, channel=int(chan or 0), signal=int(sig or 0),
                         band="2.4 GHz" if mhz < 3000 else "5 GHz" if mhz < 5900 else "6 GHz",
                         security=sec or "None", risk=risk))
    nets.sort(key=lambda n: -n["signal"])
    return nets


def wifi_check(nets):
    """Flags access points that appear AFTER a network name was trusted (evil twins) and look-alike names."""
    now = time.time()
    with db() as c:
        trust = {r["ssid"]: r["since"] for r in c.execute("SELECT ssid, since FROM wifi_trust")}
        for n in nets:  # the network the Pi is connected to is trusted automatically
            if n["inuse"] and n["ssid"] and n["ssid"] not in trust:
                c.execute("INSERT INTO wifi_trust VALUES(?,?)", (n["ssid"], now))
                trust[n["ssid"]] = now
        for n in nets:
            s = n["ssid"]
            n["flag"], n["trusted"] = None, s in trust
            if not n["bssid"]:
                continue
            row = c.execute("SELECT first_seen FROM wifi_ap WHERE bssid=?", (n["bssid"],)).fetchone()
            first = row["first_seen"] if row else now
            c.execute("""INSERT INTO wifi_ap(bssid,ssid,security,channel,band,first_seen,last_seen) VALUES(?,?,?,?,?,?,?)
                         ON CONFLICT(bssid) DO UPDATE SET ssid=excluded.ssid, security=excluded.security,
                         channel=excluded.channel, band=excluded.band, last_seen=excluded.last_seen""",
                      (n["bssid"], s, n["security"], n["channel"], n["band"], first, now))
            if s in trust and first > trust[s]:
                n["flag"] = "rogue"
                add_alert(c, "rogue:" + n["bssid"], "high", "rogue_ap", f"Possible fake '{s}' Wi-Fi",
                          f"A new {n['band']} access point ({n['bssid']}) started broadcasting your trusted network name"
                          + (" with weak or no encryption" if n["risk"] != "ok" else "")
                          + ". If you didn't add a router, extender or mesh node, someone may be impersonating your network.")
            elif s and s not in trust and any(look_alike(s, t) for t in trust):
                n["flag"] = "alike"
                add_alert(c, "alike:" + n["bssid"], "med", "lookalike", f"Look-alike network '{s}'",
                          f"The name resembles your trusted network. {n['band']}, signal {n['signal']}%, "
                          + ("open" if n["risk"] == "open" else n["security"]) + ".")


def wifi_refresh(force=False):
    if force or time.time() - WIFI["t"] > 45:
        try:
            nets = wifi_scan()
            wifi_check(nets)
            WIFI.update(nets=nets, err=None)
        except FileNotFoundError:
            WIFI["err"] = "nmcli is not installed. Run: sudo apt install network-manager"
        except Exception as e:
            WIFI["err"] = str(e)
        WIFI["t"] = time.time()
    return WIFI


def wifi_counts():
    return {"b24": sum(n["band"] == "2.4 GHz" for n in WIFI["nets"]), "b5": sum(n["band"] == "5 GHz" for n in WIFI["nets"])}


@app.get("/api/wifi")
def wifi():
    w = wifi_refresh()
    with db() as c:
        trusted = [r["ssid"] for r in c.execute("SELECT ssid FROM wifi_trust")]
    return jsonify(networks=w["nets"], error=w["err"], trusted=trusted)


@app.post("/api/wifi/trust")
def wifi_trust():
    d = request.get_json(force=True, silent=True) or {}
    with db() as c:
        if d.get("trusted"):  # trusting again also accepts any access points seen so far
            c.execute("INSERT OR REPLACE INTO wifi_trust VALUES(?,?)", (d.get("ssid"), time.time()))
        else:
            c.execute("DELETE FROM wifi_trust WHERE ssid=?", (d.get("ssid"),))
    wifi_refresh(True)
    return jsonify(ok=True)


@app.post("/api/alerts/ack")
def ack():
    with db() as c:
        c.execute("UPDATE alerts SET seen=1")
    return jsonify(ok=True)


# ===== Background monitor (Start / Stop on the kiosk) =====
mon = {"running": False, "phase": "Ready", "since": None, "cycles": 0, "last": None, "error": None, "wifi_error": None}
stop_evt = threading.Event()
mon_view = lambda: dict(mon)


def new_scan(kind, target):
    with db() as c:
        return c.execute("INSERT INTO scans(kind,target,started) VALUES(?,?,?)", (kind, target, time.time())).lastrowid


def new_device_alert(c, ip, mac, vendor, name=None):
    add_alert(c, f"dev:{mac or ip}", "med", "new_device", "New device joined the network",
              f"{name or vendor or 'Unknown maker'} at {ip}" + (f" ({mac})" if mac else ""))


def alert_findings(ips):
    with db() as c:
        for ip in ips:
            row = c.execute("SELECT COALESCE(hostname,vendor,ip) AS n FROM devices WHERE ip=?", (ip,)).fetchone()
            n = row["n"] if row else ip
            for f in c.execute("SELECT title, detail FROM findings WHERE ip=? AND sev='high'", (ip,)).fetchall():
                add_alert(c, f"find:{ip}:{f['title']}", "high", "finding", f"{n}: {f['title']}", f["detail"])
            for v in c.execute("SELECT vid, cvss FROM vulns WHERE ip=? AND cvss>=9 ORDER BY cvss DESC LIMIT 1", (ip,)).fetchall():
                add_alert(c, f"cve:{ip}:{v['vid']}", "high", "cve", f"{n}: critical vulnerability {v['vid']}",
                          f"Severity score {v['cvss']}. Open the device for details.")


def light_cycle(target):
    root = run_nmap(["-sn", target], 300)
    now, new = time.time(), []
    with db() as c:
        known = {r["ip"]: r["mac"] for r in c.execute("SELECT ip, mac FROM devices")}
        macs = {m for m in known.values() if m}
        c.execute("UPDATE devices SET online=0")
        for _h, ip, mac, vendor, name in hosts(root):
            if ip in known:
                if mac and known[ip] and mac != known[ip]:
                    add_alert(c, f"spoof:{ip}:{mac}", "high", "spoof", f"{ip} is now a different device",
                              f"The hardware address changed from {known[ip]} to {mac}. This can be a new device taking the address, or someone impersonating one.")
                c.execute("UPDATE devices SET online=1, last_seen=?, mac=COALESCE(?,mac), vendor=COALESCE(?,vendor) WHERE ip=?",
                          (now, mac, vendor, ip))
            else:
                c.execute("INSERT INTO devices(ip,mac,vendor,hostname,online,last_seen) VALUES(?,?,?,?,1,?)", (ip, mac, vendor, name, now))
                if mac not in macs:
                    new_device_alert(c, ip, mac, vendor, name)
                    new.append(ip)
    if new:
        mon["phase"] = f"Inspecting {len(new)} new device(s)"
        deep_scan("ports", new, new_scan("monitor", target))
        alert_findings(new)
        mon["phase"] = "Watching"


def monitor_loop():
    try:
        target = default_target()
        ids.start()
        ble.start()
        mon.update(phase="Scanning nearby Wi-Fi (2.4 and 5 GHz)")
        wifi_refresh(True)
        mon["wifi_error"] = WIFI["err"]
        with db() as c:
            before = {r["mac"] or r["ip"] for r in c.execute("SELECT mac, ip FROM devices")}
        mon["phase"] = "Mapping your network"
        discover(target)
        with db() as c:
            rows = c.execute("SELECT ip, mac, vendor, hostname FROM devices WHERE online=1").fetchall()
            if before:  # devices that joined while the Pi was off
                for r in rows:
                    if (r["mac"] or r["ip"]) not in before:
                        new_device_alert(c, r["ip"], r["mac"], r["vendor"], r["hostname"])
        ips = [r["ip"] for r in rows]
        if ips and not stop_evt.is_set():
            mon["phase"] = "Checking systems, software and vulnerabilities"
            deep_scan("vulns", ips, new_scan("monitor", target))
            alert_findings(ips)
        intel.kick()
        mon["phase"] = "Watching"
        while not stop_evt.is_set():
            try:
                wifi_refresh(True)
                mon["wifi_error"] = WIFI["err"]
                light_cycle(target)
                inventory.scan_changes()
                mon["cycles"] += 1
                mon["last"] = time.time()
            except Exception as e:
                mon["error"] = str(e)
            stop_evt.wait(20)
    except Exception as e:
        mon["error"] = str(e)
    finally:
        ids.stop()
        ble.stop()
        mon.update(running=False, phase="Stopped")


@app.post("/api/monitor")
def monitor_ctl():
    act = (request.get_json(force=True, silent=True) or {}).get("action")
    with job_lock:
        if act == "start" and not mon["running"]:
            stop_evt.clear()
            mon.update(running=True, error=None, wifi_error=None, cycles=0, since=time.time(), phase="Starting")
            threading.Thread(target=monitor_loop, daemon=True).start()
        elif act == "stop" and mon["running"]:
            stop_evt.set()
            mon["phase"] = "Stopping after the current step"
    return jsonify(ok=True)


@app.get("/api/soc")
def soc_state():
    with db() as c:
        hist = [dict(r) for r in c.execute("SELECT * FROM history ORDER BY ts DESC LIMIT 30")]
        bl = [dict(r) for r in c.execute("SELECT * FROM ble ORDER BY last_seen DESC LIMIT 60")]
        kev = c.execute("SELECT COUNT(*) FROM (SELECT DISTINCT v.ip, v.vid FROM vulns v JOIN kev k ON k.cve=v.vid)").fetchone()[0]
    return jsonify(health=health.cur, series=list(health.hist), ble=bl, ble_status=ble.st, ids=ids.st, intel=intel.st,
                   kev=kev, history=hist, outbox=soc.pending(), forwarding=bool(soc.CFG.get("syslog_host")))


@app.post("/api/device/allow")
def device_allow():
    d = request.get_json(force=True, silent=True) or {}
    with db() as c:
        if d.get("allow"):
            c.execute("INSERT OR IGNORE INTO allow VALUES(?,?)", (d.get("mac"), time.time()))
        else:
            c.execute("DELETE FROM allow WHERE mac=?", (d.get("mac"),))
    return jsonify(ok=True)


@app.get("/api/export")
def export():
    return Response(state().get_data(), mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=purple-pocket-export.json"})


@app.get("/api/backup")
def backup():
    return send_file(health.backup(), mimetype="application/zip", as_attachment=True, download_name="purple-pocket-backup.zip")


# ===== Purple-team self-tests =====
@app.get("/api/redteam")
def redteam_state():
    cfg = soc.CFG.get("redteam", {}) or {}
    ok, info = redteam.ready(GATEWAY, my_ip())
    with db() as c:
        results = [dict(r) for r in c.execute("SELECT * FROM redtests ORDER BY id DESC LIMIT 30")]
        manual = [dict(r) for r in c.execute("SELECT * FROM manual_tests ORDER BY id DESC LIMIT 10")]
    return jsonify(state=dict(redteam.rt), enabled=bool(cfg.get("enabled")),
                   confirmed=bool(cfg.get("confirmed_own_network")),
                   targets=(info if ok else cfg.get("targets", [])),
                   ready=ok, reason=(None if ok else info),
                   results=results, manual=manual, manual_tests=redteam.MANUAL)


@app.post("/api/redteam/run")
def redteam_run():
    with job_lock:
        if job["running"]:
            return jsonify(error="A scan is already running"), 409
        if redteam.rt["running"]:
            return jsonify(error="A self-test is already running"), 409
        ok, info = redteam.ready(GATEWAY, my_ip())
        if not ok:
            return jsonify(error=info), 400
        redteam.rt.update(running=True, phase="Starting", error=None)
    threading.Thread(target=redteam.run_all, args=(GATEWAY, my_ip()), daemon=True).start()
    return jsonify(ok=True)


@app.post("/api/redteam/manual")
def redteam_manual():
    d = request.get_json(force=True, silent=True) or {}
    if d.get("kind") not in {k for k, _, _ in redteam.MANUAL}:
        return jsonify(error="Unknown manual test"), 400
    redteam.manual_log(d["kind"], d.get("result", "unknown"), d.get("notes") or "")
    return jsonify(ok=True)


if __name__ == "__main__":
    inventory.init()
    intel.init()
    ble.init()
    ble.register(app)
    redteam.init()
    soc.start()
    health.start()
    intel.start()
    app.run(host="0.0.0.0", port=5000, threaded=True)

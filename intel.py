"""Vulnerability intelligence. Downloads CISA's Known Exploited Vulnerabilities list and FIRST EPSS exploitation
probabilities, then correlates them with CVEs already stored for your devices. No device is rescanned.
Runs at boot, then every 12 hours; retries every 15 minutes while offline."""
import json, sqlite3, threading, time, urllib.request
import soc

DB = "scanner_v2.db"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
st = {"updated": None, "err": None, "kev_total": 0}
_busy = threading.Lock()


def _get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "purple-pocket"})
    return json.load(urllib.request.urlopen(req, timeout=30))


def init():
    with sqlite3.connect(DB) as c:
        c.execute("CREATE TABLE IF NOT EXISTS kev(cve TEXT PRIMARY KEY, vendor TEXT, product TEXT, name TEXT, due TEXT, ransom TEXT)")
        c.execute("CREATE TABLE IF NOT EXISTS epss(cve TEXT PRIMARY KEY, score REAL, pct REAL)")
        st["kev_total"] = c.execute("SELECT COUNT(*) FROM kev").fetchone()[0]


def update():
    k = _get(KEV)["vulnerabilities"]
    with sqlite3.connect(DB, timeout=30) as c:
        c.executemany("INSERT OR REPLACE INTO kev VALUES(?,?,?,?,?,?)",
                      [(v["cveID"], v["vendorProject"], v["product"], v["vulnerabilityName"], v["dueDate"],
                        v["knownRansomwareCampaignUse"]) for v in k])
        cves = [r[0] for r in c.execute("SELECT DISTINCT vid FROM vulns WHERE vid LIKE 'CVE-%'")]
    for i in range(0, len(cves), 50):
        d = _get("https://api.first.org/data/v1/epss?cve=" + ",".join(cves[i:i + 50]))["data"]
        with sqlite3.connect(DB, timeout=30) as c:
            c.executemany("INSERT OR REPLACE INTO epss VALUES(?,?,?)", [(x["cve"], float(x["epss"]), float(x["percentile"])) for x in d])
    with sqlite3.connect(DB, timeout=30) as c:
        rows = c.execute("SELECT v.ip, v.vid, k.name FROM vulns v JOIN kev k ON k.cve=v.vid").fetchall()
        st["kev_total"] = c.execute("SELECT COUNT(*) FROM kev").fetchone()[0]
    for ip, vid, name in rows:
        soc.emit(f"kev:{ip}:{vid}", "high", "kev", f"Actively exploited vulnerability {vid}",
                 f"{ip}: {name}. Listed in CISA's Known Exploited Vulnerabilities catalogue, so patch this first.")


def kick():
    def go():
        if _busy.acquire(blocking=False):
            try:
                update()
                st.update(updated=time.time(), err=None)
            except Exception as e:
                st["err"] = str(e)[:100]
            finally:
                _busy.release()
    threading.Thread(target=go, daemon=True).start()


def _loop():
    time.sleep(20)
    while True:
        kick()
        time.sleep(12 * 3600 if st["updated"] else 900)


def start():
    threading.Thread(target=_loop, daemon=True).start()

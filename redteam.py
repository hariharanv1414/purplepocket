"""Purple-team self-tests: safe, OPT-IN checks that your own blue-team detections actually fire.

Every automated test targets only a device YOU list in config.json under "redteam.targets", after you
set "redteam.enabled" and "redteam.confirmed_own_network" to true. Nothing here scans the whole network,
touches the gateway, or attacks any device you haven't explicitly listed. The two tests that would affect
every device on the network (a fake Wi-Fi network, a rogue DHCP server) are deliberately NOT automated --
see MANUAL below -- because they broadcast to everyone on the LAN, not just a chosen target.

Only run these against a device you own or have written permission to test.
"""
import ipaddress, re, sqlite3, subprocess, time
import soc

DB = "scanner_v2.db"
rt = {"running": False, "phase": "Ready", "error": None, "since": None}

# (key, name, instructions) -- guided, not automated. The user runs these by hand and logs the result.
MANUAL = [
    ("rogue_ap", "Fake Wi-Fi (evil twin)",
     "Using a second router, phone hotspot or access point, broadcast a network with the SAME name as one "
     "of your trusted Wi-Fi networks for a minute, at a time it won't disrupt anyone else. Watch the Wireless "
     "screen for a \"possible fake\" flag on your trusted name, then turn the second access point off."),
    ("rogue_dhcp", "Rogue DHCP server",
     "On a spare router, or a PC with internet-connection-sharing turned on, enable its DHCP server briefly "
     "while connected to the same network segment, away from other people's use. Watch for a \"second DHCP "
     "server\" alert, then turn it off straight away -- a stray DHCP server can hand out bad addresses to "
     "every device on the network, not only a test one."),
]


def init():
    with sqlite3.connect(DB) as c:
        c.executescript("""
            CREATE TABLE IF NOT EXISTS redtests(id INTEGER PRIMARY KEY, ts REAL, name TEXT, target TEXT,
              status TEXT, detail TEXT, latency_ms REAL, mitre TEXT);
            CREATE TABLE IF NOT EXISTS manual_tests(id INTEGER PRIMARY KEY, ts REAL, kind TEXT, result TEXT, notes TEXT);
        """)


def _cfg():
    return soc.CFG.get("redteam", {}) or {}


def ready(gateway, my_ip):
    """Safety gate, checked before anything is sent to the network.
    Returns (True, [target IPs]) or (False, "reason")."""
    cfg = _cfg()
    if not cfg.get("enabled"):
        return False, "Red-team self-tests are off. Set redteam.enabled to true in config.json."
    if not cfg.get("confirmed_own_network"):
        return False, ("Set redteam.confirmed_own_network to true in config.json to confirm you own this "
                        "network, or have written permission to test it.")
    targets = [t for t in cfg.get("targets", []) if t]
    if not targets:
        return False, "Add at least one lab device's IP address to redteam.targets in config.json."
    for t in targets:
        try:
            ip = ipaddress.ip_address(t)
        except ValueError:
            return False, f"\"{t}\" in redteam.targets is not a valid IP address."
        if not ip.is_private:
            return False, f"{t} is not a private address. Only a device on your own LAN can be a target."
        if t == gateway:
            return False, "Your router/gateway cannot be used as a test target."
        if my_ip and t == my_ip:
            return False, "The Pi itself cannot be used as a test target."
    return True, targets


def _record(name, target, status, detail, t0, mitre):
    with sqlite3.connect(DB, timeout=30) as c:
        c.execute("INSERT INTO redtests(ts,name,target,status,detail,latency_ms,mitre) VALUES(?,?,?,?,?,?,?)",
                  (time.time(), name, target, status, detail,
                   round((time.time() - t0) * 1000) if status == "pass" else None, mitre))


def _wait_alert(since, timeout, match):
    end = time.time() + timeout
    while time.time() < end:
        with sqlite3.connect(DB, timeout=30) as c:
            c.row_factory = sqlite3.Row
            for r in c.execute("SELECT * FROM alerts WHERE ts>=? ORDER BY ts DESC", (since - 1,)):
                if match(r):
                    return r
        time.sleep(0.5)
    return None


def _iface():
    m = re.search(r"dev (\S+)", subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True).stdout)
    return m.group(1) if m else "eth0"


def test_arp(target):
    """Sends two spoofed ARP announcements for the target's own IP with different, clearly fake hardware
    addresses, then checks whether the network detector (ids.py) raises an arp_spoof alert. Restores the
    target's real hardware address afterwards so it recovers immediately. Requires monitoring (Start) to be
    running, since that is what starts the detector."""
    name, mitre, t0 = "ARP spoofing detection", "T1557.002", time.time()
    import ids
    if not ids.st.get("running"):
        _record(name, target, "skipped", "Monitoring (Start) must be running so the network detector is listening.", t0, mitre)
        return
    try:
        from scapy.all import sendp, Ether, ARP
    except ImportError:
        _record(name, target, "skipped", "scapy is not installed.", t0, mitre)
        return
    iface = _iface()
    with sqlite3.connect(DB) as c:
        c.row_factory = sqlite3.Row
        row = c.execute("SELECT mac FROM devices WHERE ip=?", (target,)).fetchone()
    real_mac = row["mac"] if row else None
    try:
        for fake in ("02:00:00:aa:bb:01", "02:00:00:aa:bb:02"):  # locally-administered, never a real OUI
            sendp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, psrc=target, hwsrc=fake, pdst=target, hwdst="ff:ff:ff:ff:ff:ff"),
                  iface=iface, verbose=False)
            time.sleep(1.5)
        alert = _wait_alert(t0, 8, lambda r: r["kind"] == "arp_spoof" and target in r["detail"])
        if alert:
            _record(name, target, "pass", f"Detected within the alert window: \u201c{alert['title']}\u201d.", t0, mitre)
        else:
            _record(name, target, "fail", "No arp_spoof alert appeared within 8 seconds of the spoofed ARP frames.", t0, mitre)
    except Exception as e:
        _record(name, target, "fail", str(e)[:200], t0, mitre)
    finally:
        if real_mac:  # restore the real mapping so other devices' ARP caches recover immediately
            try:
                sendp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, psrc=target, hwsrc=real_mac, pdst=target, hwdst="ff:ff:ff:ff:ff:ff"),
                      iface=iface, verbose=False)
            except Exception:
                pass


def test_scan(target):
    """Runs one service scan against the target only, and confirms the scanning/inventory pipeline runs
    against it cleanly. This exercises your own scanner, not an intrusion-detection alert: the Pi excludes
    its own traffic from the port-scan detector, by design, so it cannot alert on a scan the Pi itself runs."""
    name, mitre, t0 = "Scanning and inventory pipeline", "T1046", time.time()
    try:
        import app as _app
        root = _app.run_nmap(["-Pn", "-sV", "--version-light", "-F", target], 180)
        if root.findall("host"):
            _record(name, target, "pass", "The lab device responded to a service scan; its ports and software were refreshed in the inventory.", t0, mitre)
        else:
            _record(name, target, "fail", "nmap returned no result for the lab device.", t0, mitre)
    except Exception as e:
        _record(name, target, "fail", str(e)[:200], t0, mitre)


def test_ble():
    """Injects one synthetic Bluetooth advertisement directly into the same code path the ESP32's real data
    takes, and confirms a ble_unknown alert follows. This proves the ingest-to-alert pipeline works; it does
    NOT exercise the ESP32 hardware or radio, which only real nearby devices can test."""
    name, mitre, t0 = "Bluetooth alert pipeline (synthetic)", "T1200", time.time()
    try:
        import ble
        if time.time() - ble.st.get("t0", 0) <= 120:
            _record(name, "synthetic", "skipped",
                    "Monitoring has been running under 2 minutes, so the Bluetooth learning period is still active. Wait a bit and run again.", t0, mitre)
            return
        mac = "02:00:00:aa:bb:99"
        with sqlite3.connect(DB) as c:
            c.execute("DELETE FROM ble WHERE mac=?", (mac,))
        ble.ingest({"mac": mac, "name": "PP-SELFTEST", "type": 0, "rssi": -50})
        alert = _wait_alert(t0, 5, lambda r: r["kind"] == "ble_unknown" and mac in r["detail"])
        if alert:
            _record(name, "synthetic", "pass", "The Bluetooth ingest-to-alert pipeline fired correctly.", t0, mitre)
        else:
            _record(name, "synthetic", "fail", "No ble_unknown alert appeared for the synthetic test device.", t0, mitre)
    except Exception as e:
        _record(name, "synthetic", "fail", str(e)[:200], t0, mitre)


def run_all(gateway, my_ip):
    ok, info = ready(gateway, my_ip)
    if not ok:
        rt.update(running=False, phase="Stopped", error=info)
        return
    targets = info
    try:
        rt.update(running=True, phase="Running", error=None, since=time.time())
        for target in targets:
            rt["phase"] = f"Testing ARP spoofing detection against {target}"
            test_arp(target)
            rt["phase"] = f"Testing scanning against {target}"
            test_scan(target)
        rt["phase"] = "Testing the Bluetooth alert pipeline"
        test_ble()
        rt["phase"] = "Finished"
    except Exception as e:
        rt["error"] = str(e)[:200]
    finally:
        rt["running"] = False


def manual_log(kind, result, notes):
    with sqlite3.connect(DB, timeout=30) as c:
        c.execute("INSERT INTO manual_tests(ts,kind,result,notes) VALUES(?,?,?,?)", (time.time(), kind, result, notes[:500]))

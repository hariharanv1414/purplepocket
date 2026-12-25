"""Bluetooth monitoring. An ESP32 scans for BLE advertisements and sends one JSON line per device over USB serial
(or HTTP POST to /api/ble/ingest). The Pi stores, correlates and alerts.
Phones and many wearables rotate random addresses, so unknown-device alerts only fire for PUBLIC (stable) addresses."""
import json, sqlite3, threading, time
import soc

DB = "scanner_v2.db"
st = {"last": 0, "err": None, "t0": time.time()}
win, _stop, _th, _chk = {}, threading.Event(), [None], [0]


def init():
    with sqlite3.connect(DB) as c:
        c.execute("""CREATE TABLE IF NOT EXISTS ble(mac TEXT PRIMARY KEY, name TEXT, atype INTEGER, rssi INTEGER,
                     mfr TEXT, uuid TEXT, first_seen REAL, last_seen REAL, trusted INTEGER DEFAULT 0)""")


def ingest(o):
    now, mac = time.time(), o.get("mac")
    st["last"] = now
    if not mac:
        return
    win[mac] = now
    for m in [m for m, t in win.items() if now - t > 60]:
        win.pop(m)
    alerts = []
    with sqlite3.connect(DB, timeout=30) as c:
        row = c.execute("SELECT name FROM ble WHERE mac=?", (mac,)).fetchone()
        c.execute("""INSERT INTO ble(mac,name,atype,rssi,mfr,uuid,first_seen,last_seen) VALUES(?,?,?,?,?,?,?,?)
                     ON CONFLICT(mac) DO UPDATE SET name=COALESCE(excluded.name,name), rssi=excluded.rssi,
                     mfr=COALESCE(excluded.mfr,mfr), uuid=COALESCE(excluded.uuid,uuid), last_seen=excluded.last_seen""",
                  (mac, o.get("name"), o.get("type"), o.get("rssi"), o.get("mfr"), o.get("uuid"), now, now))
        if row is None and o.get("type") == 0 and now - st["t0"] > 120:  # 2-minute learning period
            alerts.append((f"ble:{mac}", "med", "ble_unknown", "Unknown Bluetooth device",
                           f"{o.get('name') or 'Unnamed device'} ({mac}) appeared with a fixed address, signal {o.get('rssi')} dBm."))
        elif row and row[0] and o.get("name") and row[0] != o["name"]:
            alerts.append((f"blename:{mac}:{o['name']}", "low", "ble_change", "Bluetooth device changed its name",
                           f"{mac}: {row[0]} → {o['name']}"))
    if len(win) > 150:
        alerts.append((f"bleflood:{int(now // 600)}", "med", "ble_flood", "Bluetooth advertisement flood",
                       f"{len(win)} different addresses in the last minute."))
    for a in alerts:
        soc.emit(*a)


def _watch():
    if time.time() - _chk[0] < 30:
        return
    _chk[0] = time.time()
    with sqlite3.connect(DB) as c:
        rows = c.execute("SELECT mac,name,last_seen FROM ble WHERE trusted=1 AND last_seen<?", (time.time() - 300,)).fetchall()
    for mac, name, ls in rows:
        soc.emit(f"bledown:{mac}:{int(ls)}", "low", "ble_gone", "Trusted Bluetooth device gone",
                 f"{name or mac} has not been seen for 5 minutes.")


def _read():
    import serial
    while not _stop.is_set():
        try:
            with serial.Serial(soc.CFG.get("esp32_port", "/dev/ttyUSB0"), 115200, timeout=2) as s:
                st["err"] = None
                while not _stop.is_set():
                    line = s.readline().decode(errors="ignore").strip()
                    if line.startswith("{"):
                        try:
                            o = json.loads(line)
                        except ValueError:
                            continue
                        st["last"] = time.time()
                        if "mac" in o:
                            ingest(o)
                    _watch()
        except Exception as e:
            st["err"] = "ESP32 not connected" if "No such file" in str(e) else str(e)[:80]
            soc.emit(f"esp:{int(time.time() // 21600)}", "low", "sensor_offline", "ESP32 Bluetooth sensor offline", st["err"])
            _stop.wait(5)


def start():
    if _th[0] and _th[0].is_alive():
        return
    _stop.clear()
    st["t0"] = time.time()
    _th[0] = threading.Thread(target=_read, daemon=True)
    _th[0].start()


def stop():
    _stop.set()


def register(app):
    from flask import request, jsonify

    @app.post("/api/ble/ingest")
    def ble_ingest():
        if soc.CFG.get("ingest_token") and request.headers.get("X-Token") != soc.CFG["ingest_token"]:
            return jsonify(error="bad token"), 403
        d = request.get_json(force=True, silent=True) or []
        for o in (d if isinstance(d, list) else [d]):
            ingest(o)
        return jsonify(ok=True)

    @app.post("/api/ble/trust")
    def ble_trust():
        d = request.get_json(force=True, silent=True) or {}
        with sqlite3.connect(DB) as c:
            c.execute("UPDATE ble SET trusted=? WHERE mac=?", (1 if d.get("trusted") else 0, d.get("mac")))
        return jsonify(ok=True)

"""Raspberry Pi 4 health: CPU, RAM, disk and temperature, sampled every 10 seconds (last 10 minutes kept for charts).
Alerts when the Pi is overheating or running out of memory or storage."""
import collections, io, os, shutil, threading, time, zipfile
import soc

hist, cur, _prev = collections.deque(maxlen=60), {}, [0, 0]


def _cpu():
    a = [int(x) for x in open("/proc/stat").readline().split()[1:]]
    idle, tot = a[3] + a[4], sum(a)
    d, i = tot - _prev[0], idle - _prev[1]
    _prev[:] = [tot, idle]
    return round(100 * (1 - i / d)) if d else 0


def sample():
    m = {k: int(v.split()[0]) for k, v in (l.split(":") for l in open("/proc/meminfo"))}
    ram = round(100 * (1 - m["MemAvailable"] / m["MemTotal"]))
    try:
        temp = round(int(open("/sys/class/thermal/thermal_zone0/temp").read()) / 1000, 1)
    except OSError:
        temp = None
    du = shutil.disk_usage("/")
    cur.update(cpu=_cpu(), ram=ram, temp=temp, disk=round(100 * du.used / du.total), free_gb=round(du.free / 1e9, 1),
               ram_mb=round(m["MemTotal"] / 1024))
    hist.append({"cpu": cur["cpu"], "ram": ram, "temp": temp or 0})
    h = int(time.time() // 3600)
    if temp and temp >= 80:
        soc.emit(f"temp:{h}", "high", "health", "Raspberry Pi is overheating", f"{temp} °C. Check airflow or the case.")
    if ram >= 90:
        soc.emit(f"ram:{h}", "med", "health", "Memory almost full", f"{ram}% of RAM in use.")
    if cur["disk"] >= 90:
        soc.emit(f"disk:{h}", "med", "health", "Storage almost full", f"{cur['disk']}% used, {cur['free_gb']} GB free.")


def _loop():
    while True:
        try:
            sample()
        except Exception:
            pass
        time.sleep(10)


def start():
    threading.Thread(target=_loop, daemon=True).start()


def backup():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for f in ("scanner_v2.db", "config.json"):
            if os.path.exists(f):
                z.write(f)
    buf.seek(0)
    return buf

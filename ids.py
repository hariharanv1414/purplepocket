"""Lightweight intrusion detection with Scapy (far lighter than Suricata on a 2 GB Pi 4).
Sees ARP and DHCP broadcasts on any switch port. Port-scan indicators only cover traffic the Pi can see
(traffic sent to the Pi, or everything if the Pi sits on a mirror/SPAN port)."""
import collections, re, subprocess, threading, time
import soc

st = {"running": False, "err": None, "iface": None}
_stop, _th = threading.Event(), [None]


def _iface():
    m = re.search(r"dev (\S+)", subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True).stdout)
    return m.group(1) if m else "eth0"


def _run(iface):
    try:
        from scapy.all import sniff, ARP, DHCP, IP, TCP, get_if_addr
    except ImportError:
        st.update(err="scapy is not installed", running=False)
        return
    me = get_if_addr(iface)
    arp, servers, syn = {}, set(), collections.defaultdict(dict)

    def h(p):
        now = time.time()
        if p.haslayer(ARP):
            ip, mac = p[ARP].psrc, p[ARP].hwsrc
            if ip and ip != "0.0.0.0":
                if arp.get(ip) not in (None, mac):
                    soc.emit(f"arp:{ip}:{mac}", "high", "arp_spoof", f"ARP conflict for {ip}",
                             f"{ip} was {arp[ip]} and is now claimed by {mac}. Possible ARP poisoning.")
                arp[ip] = mac
        elif p.haslayer(DHCP):
            o = dict(x for x in p[DHCP].options if isinstance(x, tuple))
            srv = o.get("server_id")
            if o.get("message-type") == 2 and srv:
                servers.add(srv)
                if len(servers) > 1:
                    soc.emit(f"dhcp:{srv}", "high", "rogue_dhcp", "Second DHCP server on the network",
                             f"{srv} is answering DHCP requests alongside {', '.join(sorted(servers - {srv}))}.")
        elif p.haslayer(TCP) and p.haslayer(IP) and p[IP].src != me:
            d = syn[(p[IP].src, p[IP].dst)]
            d[p[TCP].dport] = now
            for k in [k for k, t in d.items() if now - t > 10]:
                d.pop(k)
            if len(d) >= 15:
                soc.emit(f"scan:{p[IP].src}:{int(now // 300)}", "med", "port_scan", f"Port scan from {p[IP].src}",
                         f"{len(d)} different ports on {p[IP].dst} within 10 seconds.")

    try:
        while not _stop.is_set():
            sniff(iface=iface, filter="arp or (udp and (port 67 or 68)) or tcp[tcpflags]==2", prn=h, store=0, timeout=5)
    except Exception as e:
        st["err"] = str(e)[:80]
    st["running"] = False


def start():
    if _th[0] and _th[0].is_alive():
        return
    _stop.clear()
    st.update(running=True, err=None, iface=_iface())
    _th[0] = threading.Thread(target=_run, args=(st["iface"],), daemon=True)
    _th[0].start()


def stop():
    _stop.set()
    st["running"] = False

# Purple Pocket

A pocket-sized **purple-team network monitor**: a Raspberry Pi with a 3.5" touchscreen that watches a network continuously, scores how risky every device is, safely attacks its own network to prove the detections work, and forwards everything to a SIEM. It's built for small networks that have no dedicated security monitoring today — a home lab, a small office, a branch site — and it runs unattended, 24/7, as a drop-in sensor rather than a one-off scan you run by hand.

![Touchscreen overview](docs/images/touchscreen-overview.png)

## Why I built it

Small networks are usually a black box: nobody knows what's connected, whether a device is running vulnerable software, or whether a detection rule would actually catch a real attack. Enterprise tooling for this (SIEM agents, IDS, attack-simulation platforms) is built for teams with dedicated staff, not a small office or a home lab. Purple Pocket packs the same three disciplines into one pocket-sized device you just plug in:

- **Blue team** — continuous discovery, fingerprinting, vulnerability matching and risk scoring, with every event forwarded to a SIEM (Wazuh) for 24/7 visibility.
- **Red team** — safe, bounded, opt-in attack simulation (spoofed ARP, a scan, a synthetic Bluetooth injection, plus guided rogue-AP/rogue-DHCP drills) against a device you choose.
- **Purple team** — the point of connecting the two: each simulated attack is checked against the blue-team pipeline to confirm the alert actually fired, so you get evidence your detections work, not just a list of open ports.

This is not a vulnerability scanner you run once. It's a sensor you leave connected.

## Screenshots

All screenshots use sample data.

| Overview | Devices | Alert detail |
|---|---|---|
| ![Overview](docs/images/touchscreen-overview.png) | ![Devices](docs/images/touchscreen-devices.png) | ![Alert detail](docs/images/touchscreen-alert-detail.png) |

| Device detail | System | Desktop view |
|---|---|---|
| ![Device detail](docs/images/touchscreen-device-detail.png) | ![System](docs/images/touchscreen-system.png) | ![Desktop](docs/images/desktop-overview.png) |

## Features

**Blue team**
- **Device inventory:** discovers devices and guesses maker, model, type and operating system from MAC vendor, Bonjour names and nmap fingerprints. Tracks first seen, last seen and changes (name, OS, open ports, service versions).
- **Risk scoring (0-100):** combines exploited-in-the-wild status, CVSS severity, exploit probability, risky settings and allowlist status. The formula is documented in `inventory.py`.
- **Vulnerability intelligence:** matches detected software versions to CVEs and ranks them using CISA's Known Exploited Vulnerabilities list and FIRST EPSS scores. Works offline from cached data.
- **Network detection:** ARP spoofing, a second (rogue) DHCP server, and port-scan indicators, using Scapy.
- **Wi-Fi watch:** scans 2.4 GHz and 5 GHz, flags look-alike network names and new access points that copy a trusted network name.
- **Bluetooth watch:** an ESP32 scans BLE advertisements and the Pi alerts on unknown fixed-address devices, name changes and floods.
- **Alerts with context:** each alert explains why it matters, what to do, and carries a MITRE ATT&CK tag.
- **SIEM-ready logging:** JSON event log, optional syslog forwarding to Wazuh, offline buffering — built so it can sit at a small site and report into a central SIEM 24/7.

**Red team**
- **Purple-team self-tests:** on a lab device you list in `config.json`, runs a spoofed-ARP attack, a scan and a synthetic Bluetooth injection, then checks the blue-team pipeline to confirm your own alerts actually fired — plus guided (manual) rogue Wi-Fi and rogue DHCP drills for the attacks that are too network-wide to automate. Off by default; needs two explicit opt-ins and a named target before it will touch anything.

**Portal**
- **Touchscreen kiosk:** boots straight into a fullscreen dashboard in a Firefox kiosk, with Start/Stop, drill-down panels and paged lists built for a resistive 480x320 screen — no keyboard, no mouse, nothing to configure after setup.

### Status

| Area | Status |
|---|---|
| Discovery, port/OS/service scan, risk score, alerts, touchscreen portal, boot to kiosk | Working, tested on hardware |
| Bluetooth sensor, ARP/DHCP/port-scan detection, Wi-Fi rogue detection, KEV/EPSS enrichment, Wazuh forwarding | Working, tested on hardware |
| Purple-team self-tests (ARP spoof, scan, Bluetooth pipeline + guided manual Wi-Fi/DHCP drills) | Implemented, needs field-testing |

## Hardware

- Raspberry Pi 4 (2 GB)
- 3.5" 480x320 touchscreen (X11 desktop)
- ESP32 dev board (WROOM-32) for Bluetooth, connected by USB
- Ethernet or Wi-Fi to your network

## Architecture

```mermaid
flowchart LR
  ESP[ESP32 BLE sensor] -- USB serial --> BLE
  subgraph PI[Raspberry Pi 4]
    SCAN[Scanner: nmap]
    IDS[Detector: ARP, DHCP, scans]
    WIFI[Wi-Fi watcher: nmcli]
    BLE[Bluetooth ingest]
    INTEL[Threat intel: KEV, EPSS]
    DB[(SQLite)]
    API[Flask API]
  end
  SCAN --> DB
  IDS --> DB
  WIFI --> DB
  BLE --> DB
  INTEL --> DB
  DB --> API --> UI[Touchscreen portal]
  DB --> LOG[events.jsonl and syslog] --> WAZUH[Wazuh]
```

## Quick start

On a Raspberry Pi running Raspberry Pi OS with the desktop:

```bash
git clone https://github.com/<your-username>/purple-pocket.git
cd purple-pocket
bash install.sh      # installs dependencies, the boot service and the kiosk launcher
sudo reboot
```

After the reboot the portal opens fullscreen. Tap **Start** to begin monitoring. You can also open `http://<pi-address>:5000` from any browser on the same network.

**Bluetooth sensor (optional):** flash `esp32_ble_scanner/esp32_ble_scanner.ino` with the Arduino IDE, plug the ESP32 into a Pi USB port, and set `esp32_port` in `config.json` if it is not `/dev/ttyUSB0`.

**Configuration:** copy `config.example.json` to `config.json` and edit it.

| Key | Meaning |
|---|---|
| `syslog_host`, `syslog_port` | Wazuh (or other syslog) server to forward events to. Leave empty to disable. |
| `esp32_port` | Serial device of the ESP32 |
| `ingest_token` | Optional token for sending Bluetooth data over HTTP |
| `redteam` | Purple-team self-tests. `enabled` and `confirmed_own_network` must both be `true`, and `targets` must list a private IP of a lab device you own, to turn this on. Off by default. |

**Small screens:** if your browser window is larger than the screen (Firefox has a minimum width), the portal measures the overhang and adds a margin automatically. Fine-tune it on the System screen.

## Project structure

```
app.py          Flask app, scanning, Wi-Fi watching, monitor loop
soc.py          Event pipeline, MITRE tags, syslog forwarding
inventory.py    Change detection, allowlist, risk score
intel.py        CISA KEV and EPSS enrichment
ids.py          ARP, DHCP and port-scan detection
ble.py          Bluetooth ingest from the ESP32
redteam.py      Purple-team self-tests (opt-in)
health.py       Pi health and backups
templates/      Portal (single HTML file, no external dependencies)
esp32_ble_scanner/   ESP32 firmware
install.sh, kiosk.sh Boot service and kiosk launcher
docs/           Screenshots and LinkedIn text
```

## Security and responsible use

- **Only scan networks you own or have written permission to test.** Scans are lightweight, but unauthorised scanning may be illegal.
- The portal has **no login** and the service runs as root (needed for MAC addresses and OS detection). Keep it on a trusted network and never expose port 5000 to the internet.
- Device make, model and OS are best guesses. Vulnerability matches depend on nmap detecting a software version, so an empty result is not proof a device is safe.
- Data stays on the device unless you enable syslog forwarding. The database, logs and `config.json` are excluded from Git.
- **Purple-team self-tests are off by default.** If you turn them on, set `redteam.targets` to a dedicated lab device you own — never your router/gateway or anyone else's device, both of which are rejected automatically. The ARP test sends real spoofed frames and restores the real MAC afterward; the rogue Wi-Fi and rogue DHCP drills are manual on purpose because they affect the whole network, so run them briefly and away from others' use.

## Roadmap

- **OSINT enrichment on the dashboard:** surface open-source intelligence against discovered devices and the network's public-facing footprint (exposed services, leaked credentials, domain/IP reputation) alongside the existing CVE/KEV/EPSS data, instead of as a separate tool.
- Suricata and packet-capture evidence for alerts
- DNS monitoring and traffic baselines
- Wi-Fi deauthentication and beacon-frame monitoring (needs monitor-mode hardware or ESP32 sniffer firmware)
- Direct NVD lookups and new-CVE alerts
- Notifications by Telegram, Teams and email
- Login and HTTPS for the web interface, signed updates
- Stored history for charts that survive restarts
- Multi-site view, for running more than one sensor across different small-business locations and reporting into one Wazuh instance

## Acknowledgements

Built with [Nmap](https://nmap.org) (and its vulners script), [Scapy](https://scapy.net), [Flask](https://flask.palletsprojects.com), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [FIRST EPSS](https://www.first.org/epss/), [MITRE ATT&CK](https://attack.mitre.org), [Wazuh](https://wazuh.com) and the Arduino-ESP32 BLE library. Each keeps its own license.

## License

MIT, see [LICENSE](LICENSE).

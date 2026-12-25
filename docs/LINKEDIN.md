# LinkedIn text for Purple Pocket

Replace the `<...>` placeholders. Post only after the GitHub repo is public.

## 1. Project entry (Profile → Add section → Projects)

**Project name:** Purple Pocket: Raspberry Pi network security monitor

**Dates:** the month you started to present

**Associated with:** your university or employer, or leave blank

**Link:** your GitHub repo URL

**Description:**

> A pocket-sized purple-team network monitor built on a Raspberry Pi 4 with a 3.5" touchscreen, aimed at small networks that have no dedicated security monitoring today — home labs, small offices, branch sites. It runs continuously, not as a one-off scan.
>
> Blue team: discovers every device, fingerprints maker/model/OS, scores each one for risk, ranks vulnerabilities against CISA's Known Exploited Vulnerabilities list and EPSS, and alerts on new devices, fake Wi-Fi networks, ARP spoofing and rogue DHCP servers. An ESP32 adds Bluetooth monitoring.
>
> Red team: opt-in, bounded attack simulation (spoofed ARP, a scan, a synthetic Bluetooth injection, plus guided rogue-AP/rogue-DHCP drills) against a device you choose — never the gateway or another person's device.
>
> Purple team: each simulated attack is checked against the blue-team detection pipeline, so you get proof the alerts actually fire, not just a list of open ports.
>
> Every alert carries a MITRE ATT&CK tag and forwards to Wazuh for 24/7 SIEM visibility. The dashboard boots straight into a fullscreen touch interface — no keyboard, nothing to configure after setup.
>
> Built with Python, Flask, Nmap, Scapy, SQLite, systemd and an Arduino-C++ ESP32 sensor.

**Skills to tag:** Network Security, Penetration Testing, Python, Flask, Nmap, Scapy, MITRE ATT&CK, Wazuh, SIEM, Raspberry Pi, Embedded Systems, Linux, Vulnerability Management, Cybersecurity

## 2. Launch post

> I built a pocket-sized purple-team network monitor on a Raspberry Pi 🔮
>
> Most small networks — home labs, small offices, branch sites — have no dedicated security monitoring. Enterprise tooling for this assumes a team of analysts. Purple Pocket is a device you just plug in instead: it watches the network 24/7, safely attacks it to test its own alerting, and reports everything to a SIEM.
>
> Blue team:
> • Finds every device and guesses its maker, model and OS
> • Scores each one 0-100, ranking vulnerabilities by CISA's exploited-in-the-wild list and EPSS
> • Alerts on new devices, look-alike Wi-Fi networks, ARP spoofing and rogue DHCP servers
> • Watches Bluetooth with an ESP32
> • Tags every alert with MITRE ATT&CK and forwards to Wazuh
>
> Red team (opt-in, bounded to a device you choose):
> • Spoofed-ARP, scan and Bluetooth-injection self-tests
> • Guided rogue Wi-Fi / rogue DHCP drills
>
> Purple team: each attack is checked against the blue-team pipeline to confirm the alert actually fired — evidence your detections work, not just a scan report.
>
> It all runs on a 3.5" touchscreen kiosk, no keyboard needed. Tested end to end on my own hardware.
>
> Code, screenshots and the build notes: <repo link>
>
> Only point the red-team tests at networks and devices you own or have permission to test.
>
> #cybersecurity #blueteam #redteam #purpleteam #raspberrypi #infosec #python #siem #networksecurity #opensource

## 3. Short version (if you prefer a quick post)

> Built a Raspberry Pi purple-team network monitor with a touchscreen: continuous device discovery and risk scoring, rogue Wi-Fi/ARP/DHCP detection, MITRE ATT&CK tagging and Wazuh forwarding — plus opt-in, bounded attack simulation that checks whether its own alerts actually fire. Aimed at small networks with no dedicated security monitoring. Open source, tested end to end on my own hardware. <repo link> #cybersecurity #raspberrypi #purpleteam

## 4. Follow-up post ideas (one per week)

1. The 480x320 screen problem and how the portal fixed it
2. How the risk score works, and why a CVE on CISA's exploited list outranks a higher CVSS
3. How the purple-team self-tests work: attacking your own network safely and proving the alerts fire
4. What I'd add for a small-business deployment: OSINT enrichment, multi-site reporting into one Wazuh instance

## 5. What to attach

- Use the screenshots in `docs/images/`, which use sample data.
- A photo of the real device is a strong post image. **Before posting, blur or crop** device names, IP addresses and anything identifying on the screen or the desk. Your earlier photos show real hostnames and addresses.
- A 20-30 second screen recording of the boot and the Start button works well. Check it for real names too.

## 6. Tips

- Say what is finished and what is planned. The README's status table does this, so link to it.
- Be open about the tools and assistance you used. People respond well to honesty and it protects you in interviews. Be ready to explain how the risk score and the detections work.
- Reply to comments within the first hour, because that is when LinkedIn decides how far to spread the post.

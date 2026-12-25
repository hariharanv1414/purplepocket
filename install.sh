#!/bin/bash
# Run once from the project folder:  bash install.sh   (as your normal user, not with sudo)
set -e
DIR="$(cd "$(dirname "$0")" && pwd)"
sudo apt install -y nmap avahi-utils curl python3-venv network-manager
[ -d "$DIR/venv" ] || python3 -m venv "$DIR/venv"
"$DIR/venv/bin/pip" install -q flask scapy pyserial
chmod +x "$DIR/kiosk.sh"

# 1. Scanner service: starts at power-on, restarts if it crashes (runs as root for MAC addresses and OS detection)
sudo tee /etc/systemd/system/pi-scanner.service >/dev/null <<EOF
[Unit]
Description=Pi network scanner
After=network-online.target
Wants=network-online.target

[Service]
WorkingDirectory=$DIR
ExecStart=$DIR/venv/bin/python app.py
Restart=always

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now pi-scanner

# 2. Fullscreen portal at login (works for both the Wayland and X11 desktops; flock stops double launches)
CMD="/usr/bin/flock -n /tmp/scanner-kiosk.lock $DIR/kiosk.sh"
mkdir -p "$HOME/.config/autostart" "$HOME/.config/labwc"
cat > "$HOME/.config/autostart/scanner-kiosk.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Network Guard
Exec=$CMD
EOF
grep -qF "scanner-kiosk" "$HOME/.config/labwc/autostart" 2>/dev/null || echo "$CMD &" >> "$HOME/.config/labwc/autostart"

# 3. Boot straight to the desktop and keep the screen awake
sudo raspi-config nonint do_boot_behaviour B4
sudo raspi-config nonint do_blanking 1 || true

echo "Done. Reboot with: sudo reboot"

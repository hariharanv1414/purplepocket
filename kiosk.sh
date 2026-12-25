#!/bin/bash
# Opens the portal fullscreen. Firefox first, Chromium as a fallback. Started at login by install.sh.
until curl -sf http://localhost:5000/ >/dev/null; do sleep 1; done
if command -v firefox >/dev/null; then
  mkdir -p "$HOME/.scanner-kiosk"
  exec firefox --kiosk --no-remote --profile "$HOME/.scanner-kiosk" http://localhost:5000
fi
BROWSER=$(command -v chromium-browser || command -v chromium) || { echo "No supported browser found (install firefox or chromium)" >&2; exit 1; }
exec "$BROWSER" --kiosk --noerrdialogs --disable-infobars --password-store=basic \
  --user-data-dir="$HOME/.scanner-kiosk" http://localhost:5000

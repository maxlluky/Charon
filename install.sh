#!/bin/sh
# Installs Charon system-wide and starts the daemon.
#   sudo ./install.sh            install or update
#   sudo ./install.sh geoip      download the databases for places and operators
#   sudo ./install.sh uninstall  remove (block rules and captures are kept)
set -eu

cd "$(dirname "$0")"

if [ "$(id -u)" -ne 0 ]; then
    echo "Please run with sudo: sudo ./install.sh" >&2
    exit 1
fi

if [ "${1:-}" = uninstall ]; then
    systemctl disable --now charon.service 2>/dev/null || true
    rm -f /usr/local/bin/charon /usr/local/bin/charon-gui \
        /etc/systemd/system/charon.service \
        /usr/local/share/applications/charon.desktop \
        /usr/local/share/doc/charon/README.md
    rm -rf /var/lib/charon/geoip /usr/local/lib/charon-gui /usr/local/lib/charon /usr/local/share/charon
    systemctl daemon-reload
    echo "Charon was removed. The rules in /etc/charon and the captures in /var/lib/charon/captures are kept."
    exit 0
fi

if [ "${1:-}" = geoip ]; then
    # Free databases by DB-IP (https://db-ip.com), CC BY 4.0, updated monthly.
    dir=/var/lib/charon/geoip
    month=$(date +%Y-%m)
    install -d "$dir"
    for kind in city asn; do
        echo "Downloading dbip-$kind-lite ($month) ..."
        new="$dir/.dbip-$kind-lite.mmdb.new"
        curl -fL --progress-bar -o "$new.gz" \
            "https://download.db-ip.com/free/dbip-$kind-lite-$month.mmdb.gz"
        gunzip -f "$new.gz"
        # Renaming keeps a database the running daemon has open intact.
        mv "$new" "$dir/dbip-$kind-lite.mmdb"
    done
    systemctl try-restart charon.service
    echo "Location data set up in $dir. Run the command again to update."
    exit 0
fi

if [ ! -x target/release/charon ]; then
    echo "target/release/charon is missing. Build it first, without sudo: cargo build --release" >&2
    exit 1
fi
if [ ! -x desktop/publish/charon-gui ]; then
    echo "desktop/publish/charon-gui is missing. Build it first, without sudo:" >&2
    echo "  dotnet publish desktop/Charon.Desktop -c Release" >&2
    exit 1
fi

install -Dm755 target/release/charon /usr/local/bin/charon
# Preloaded into OpenSSL programs Charon starts, so they log their TLS secrets.
install -Dm755 target/release/libcharon_keylog.so /usr/local/lib/charon/libcharon_keylog.so
# mitmproxy addon of the workbench: records raw messages, applies rules.
rm -rf /usr/local/share/charon
install -Dm644 dist/workbench.py /usr/local/share/charon/workbench.py
# The window (C#/Avalonia) is a folder of assemblies; the command links to it.
rm -rf /usr/local/lib/charon-gui /usr/local/bin/charon-gui
mkdir -p /usr/local/lib/charon-gui
cp -r desktop/publish/. /usr/local/lib/charon-gui/
ln -s /usr/local/lib/charon-gui/charon-gui /usr/local/bin/charon-gui
install -Dm644 dist/charon.service /etc/systemd/system/charon.service
install -Dm644 dist/charon.desktop /usr/local/share/applications/charon.desktop
install -Dm644 README.md /usr/local/share/doc/charon/README.md

systemctl daemon-reload
systemctl enable charon.service
systemctl restart charon.service

sleep 1
if systemctl is-active --quiet charon.service; then
    echo "Charon is running. Start the window with charon-gui (or Charon in the app menu)."
else
    echo "The service did not start. Error:" >&2
    journalctl -u charon.service -n 30 --no-pager >&2
    exit 1
fi

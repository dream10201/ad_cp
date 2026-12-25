#!/bin/bash
set -euo pipefail

if (( EUID != 0 || $# == 0 )); then
    echo "用法: sudo $0 <NetworkManager 连接 UUID> [...]" >&2
    exit 1
fi
cd "$(dirname "$0")"
umask 077
install -d -m 0700 /etc/adcp-wifi
config=$(mktemp /etc/adcp-wifi/profiles.XXXXXXXX)
trap 'test ! -e "$config" || rm -- "$config"' EXIT
/usr/bin/python3 -B - "$@" > "$config" <<'PY'
import json
import runpy
import sys
import uuid

import dbus

helper = runpy.run_path("adcp-wifi.py")
bus = dbus.SystemBus()
profiles = {}
for argument in sys.argv[1:]:
    key = str(uuid.UUID(argument))
    _, _, settings = helper["lookup"](bus, key)
    if not helper["eligible"](settings):
        sys.exit("需要由 NetworkManager 保存密码的企业 Wi-Fi 连接")
    profiles[key] = settings["connection"]["id"]
json.dump(profiles, sys.stdout)
PY
install -Dm 0644 adcp-wifi.py /usr/local/libexec/adcp-wifi.py
install -m 0644 adcp-wifi.socket adcp-wifi@.service /etc/systemd/system/
install -Dm 0644 50-wifi.conf /etc/containers/systemd/ad-cp-server.container.d/50-wifi.conf
mv "$config" /etc/adcp-wifi/profiles.json
systemctl daemon-reload
systemctl enable --now adcp-wifi.socket

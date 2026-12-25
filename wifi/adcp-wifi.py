#!/usr/bin/python3
import json
import sys

import dbus

NM = "org.freedesktop.NetworkManager"
SETTINGS = NM + ".Settings"
CONNECTION = SETTINGS + ".Connection"
PROPERTIES = "org.freedesktop.DBus.Properties"
TO_DISK = 0x01
NO_REAPPLY = 0x40


def lookup(bus, uuid):
    service = bus.get_object(NM, "/org/freedesktop/NetworkManager/Settings")
    path = dbus.Interface(service, SETTINGS).GetConnectionByUuid(uuid)
    obj = bus.get_object(NM, path)
    props = dbus.Interface(obj, PROPERTIES)
    version = props.Get(CONNECTION, "VersionId")
    conn = dbus.Interface(obj, CONNECTION)
    return conn, version, conn.GetSettings()


def eligible(settings):
    auth = settings.get("802-1x", {})
    security = settings.get("802-11-wireless-security", {})
    return (settings["connection"]["type"] == "802-11-wireless"
            and security.get("key-mgmt") == "wpa-eap"
            and auth.get("identity")
            and auth.get("eap") in (["peap"], ["ttls"], ["pwd"])
            and not auth.get("password-flags")
            and not auth.get("private-key")
            and not auth.get("phase2-private-key"))


def update(request, profiles, bus):
    uuid = request["uuid"]
    if uuid not in profiles:
        return "profile"
    conn, version, settings = lookup(bus, uuid)
    profile = settings["connection"]
    if (profile["uuid"] != uuid or profile["id"] != profiles[uuid]
            or not eligible(settings) or not version):
        return "profile"
    auth = settings["802-1x"]
    user = request["user"].casefold()
    domain = request["domain"].casefold()
    if not user or not domain or any(c in user for c in "@\\"):
        return "identity"
    if auth["identity"].casefold() not in (
        user, f"{user}@{domain}", f"{domain}\\{user}", f"{domain.split('.')[0]}\\{user}"
    ):
        return "identity"
    if "password" in request:
        password = request["password"]
        if not isinstance(password, str) or not password or any(c in password for c in "\0\r\n"):
            return "invalid"
        auth["password"] = dbus.String(password, variant_level=1)
        conn.Update2(settings, TO_DISK | NO_REAPPLY, {"version-id": dbus.UInt64(version)}, timeout=5)
    return "ok"


def main():
    try:
        request = sys.stdin.buffer.readline(4097)
        if len(request) > 4096 or not request.endswith(b"\n"):
            return "invalid"
        with open("/etc/adcp-wifi/profiles.json", encoding="utf-8") as f:
            profiles = json.load(f)
        return update(json.loads(request), profiles, dbus.SystemBus())
    except Exception:
        return "error"


if __name__ == "__main__":
    print(main())

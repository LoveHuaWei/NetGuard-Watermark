#!/bin/sh
# Remove Kylin programs and units only. Credentials, server.conf and machine
# data deliberately survive uninstallation.
set -eu
umask 077
LANG=C.UTF-8
LC_ALL=C.UTF-8
export LANG LC_ALL
unset NG_INSTALL_ROOT NG_INSTALL_DEST NG_INSTALL_UI

if [ "$(id -u)" != 0 ]; then
    printf '%s\n' '[ERROR] root privileges are required' >&2
    exit 10
fi

ROOT_PREFIX=${NG_KYLIN_TEST_INSTALL_ROOT:-}
ROOT_PREFIX=${ROOT_PREFIX%/}
DEST="$ROOT_PREFIX/opt/netguard/client"
UNIT_DIR="$ROOT_PREFIX/etc/systemd/system"
SYSTEMCTL=systemctl
if [ -n "${NG_KYLIN_SYSTEMCTL_STUB:-}" ]; then
    SYSTEMCTL=$NG_KYLIN_SYSTEMCTL_STUB
fi

if ! "$SYSTEMCTL" disable --now netguard-watermark.service netguard-kylin-client.service; then
    exit 13
fi
if ! rm -f "$UNIT_DIR/netguard-watermark.service" "$UNIT_DIR/netguard-kylin-client.service" ||
    ! rm -rf "$DEST"; then
    exit 13
fi

# Never remove /etc/netguard/device.credential, /etc/netguard/server.conf,
# /etc/netguard itself, or /var/lib/netguard.
exit 0

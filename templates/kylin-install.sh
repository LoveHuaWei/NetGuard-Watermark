#!/bin/sh
# NetGuard Kylin audited installation engine. Package payload.sha256 must cover
# NetGuardKylinClient and both systemd unit files beside this script.
set -eu
umask 077
LANG=C.UTF-8
LC_ALL=C.UTF-8
export LANG LC_ALL

# Never inherit the Windows/push-agent install environment.
unset NG_INSTALL_ROOT NG_INSTALL_DEST NG_INSTALL_UI

usage() {
    printf '%s\n' 'Usage: kylin-install.sh [--silent] [--dest /opt/netguard/client] [--server host:port]' >&2
    exit 1
}

SILENT=0
REQUESTED_DEST=/opt/netguard/client
SERVER=
while [ "$#" -gt 0 ]; do
    case "$1" in
        --silent)
            SILENT=1
            shift
            ;;
        --dest)
            [ "$#" -ge 2 ] || usage
            REQUESTED_DEST=$2
            shift 2
            ;;
        --server)
            [ "$#" -ge 2 ] || usage
            SERVER=$2
            shift 2
            ;;
        *)
            usage
            ;;
    esac
done

# The reviewed unit ExecStart paths permit only this production destination.
[ "$REQUESTED_DEST" = /opt/netguard/client ] || usage

if [ -n "$SERVER" ]; then
    case "$SERVER" in
        *:*:*) usage ;;
    esac
    SERVER_HOST=${SERVER%%:*}
    SERVER_PORT=${SERVER#*:}
    [ -n "$SERVER_HOST" ] && [ "$SERVER_HOST" != "$SERVER" ] || usage
    case "$SERVER_HOST" in
        *[[:space:]]*|*/*|*\\*|*[!A-Za-z0-9._-]*) usage ;;
    esac
    [ -n "$SERVER_PORT" ] || usage
    case "$SERVER_PORT" in
        *[!0-9]*) usage ;;
    esac
    [ "${#SERVER_PORT}" -le 5 ] || usage
    SERVER_PORT_NUMBER=$(printf '%s\n' "$SERVER_PORT" | awk '{ print $1 + 0 }')
    [ "$SERVER_PORT_NUMBER" -ge 1 ] && [ "$SERVER_PORT_NUMBER" -le 65535 ] || usage
fi

if [ "$(id -u)" != 0 ]; then
    printf '%s\n' '[ERROR] root privileges are required' >&2
    exit 10
fi

if [ "$SILENT" -ne 1 ]; then
    printf '%s' 'Install NetGuard Kylin client? [y/N] '
    if ! IFS= read -r REPLY; then
        exit 15
    fi
    case "$REPLY" in
        y|Y|yes|YES|Yes) ;;
        *) exit 15 ;;
    esac
fi

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT_PREFIX=${NG_KYLIN_TEST_INSTALL_ROOT:-}
ROOT_PREFIX=${ROOT_PREFIX%/}
DEST="$ROOT_PREFIX/opt/netguard/client"
DEST_PARENT="$ROOT_PREFIX/opt/netguard"
UNIT_DIR="$ROOT_PREFIX/etc/systemd/system"
CONFIG_DIR="$ROOT_PREFIX/etc/netguard"
WATERMARK_UNIT="$UNIT_DIR/netguard-watermark.service"
CLIENT_UNIT="$UNIT_DIR/netguard-kylin-client.service"
SYSTEMCTL=systemctl
if [ -n "${NG_KYLIN_SYSTEMCTL_STUB:-}" ]; then
    SYSTEMCTL=$NG_KYLIN_SYSTEMCTL_STUB
fi

STAGE=
WATERMARK_BACKUP_DIR=
CLIENT_BACKUP_DIR=
DEST_BACKED_UP=0
WATERMARK_BACKED_UP=0
CLIENT_BACKED_UP=0
SERVER_BACKED_UP=0
DEST_INSTALLED=0
WATERMARK_INSTALLED=0
CLIENT_INSTALLED=0
SERVER_INSTALLED=0
SERVER_BACKUP=

cleanup() {
    [ -z "$STAGE" ] || rm -rf "$STAGE" || :
    [ -z "$WATERMARK_BACKUP_DIR" ] || rm -rf "$WATERMARK_BACKUP_DIR" || :
    [ -z "$CLIENT_BACKUP_DIR" ] || rm -rf "$CLIENT_BACKUP_DIR" || :
}
trap cleanup EXIT

rollback() {
    # Reverse placement order. Credential and /var/lib/netguard are never targets.
    if [ "$SERVER_INSTALLED" -eq 1 ]; then
        if [ "$SERVER_BACKED_UP" -eq 1 ]; then
            cp -p "$SERVER_BACKUP" "$CONFIG_DIR/server.conf" || :
        else
            rm -f "$CONFIG_DIR/server.conf" || :
        fi
    fi
    if [ "$CLIENT_INSTALLED" -eq 1 ]; then rm -f "$CLIENT_UNIT" || :; fi
    if [ "$CLIENT_BACKED_UP" -eq 1 ]; then
        mv "$CLIENT_BACKUP_DIR/netguard-kylin-client.service" "$CLIENT_UNIT" || :
    fi
    if [ "$WATERMARK_INSTALLED" -eq 1 ]; then rm -f "$WATERMARK_UNIT" || :; fi
    if [ "$WATERMARK_BACKED_UP" -eq 1 ]; then
        mv "$WATERMARK_BACKUP_DIR/netguard-watermark.service" "$WATERMARK_UNIT" || :
    fi
    if [ "$DEST_INSTALLED" -eq 1 ]; then rm -rf "$DEST" || :; fi
    if [ "$DEST_BACKED_UP" -eq 1 ]; then mv "$STAGE/dest.old" "$DEST" || :; fi
}

if ! mkdir -p "$DEST_PARENT"; then
    exit 12
fi
if ! STAGE=$(mktemp -d "$DEST_PARENT/.kylin-install.XXXXXX"); then
    exit 12
fi

# Copy first, then verify and install only the staged bytes.
if ! cp "$SCRIPT_DIR/NetGuardKylinClient" "$SCRIPT_DIR/netguard-watermark.service" \
    "$SCRIPT_DIR/netguard-kylin-client.service" "$SCRIPT_DIR/kylin-install.sh" \
    "$SCRIPT_DIR/kylin-uninstall.sh" "$SCRIPT_DIR/payload.sha256" "$STAGE/"; then
    printf '%s\n' '[ERROR] payload or payload.sha256 is missing' >&2
    exit 11
fi
if ! (cd "$STAGE" && sha256sum -c payload.sha256 >/dev/null 2>&1); then
    printf '%s\n' '[ERROR] payload hash verification failed' >&2
    exit 11
fi
if ! mkdir -p "$UNIT_DIR"; then
    exit 12
fi
if [ -n "$SERVER" ] && ! mkdir -p "$CONFIG_DIR"; then
    exit 12
fi

if [ -e "$DEST" ]; then
    if ! mv "$DEST" "$STAGE/dest.old"; then
        rollback
        exit 12
    fi
    DEST_BACKED_UP=1
fi
if [ -e "$WATERMARK_UNIT" ]; then
    if ! WATERMARK_BACKUP_DIR=$(mktemp -d "$UNIT_DIR/.netguard-watermark.backup.XXXXXX") ||
        ! mv "$WATERMARK_UNIT" "$WATERMARK_BACKUP_DIR/netguard-watermark.service"; then
        rollback
        exit 12
    fi
    WATERMARK_BACKED_UP=1
fi
if [ -e "$CLIENT_UNIT" ]; then
    if ! CLIENT_BACKUP_DIR=$(mktemp -d "$UNIT_DIR/.netguard-kylin-client.backup.XXXXXX") ||
        ! mv "$CLIENT_UNIT" "$CLIENT_BACKUP_DIR/netguard-kylin-client.service"; then
        rollback
        exit 12
    fi
    CLIENT_BACKED_UP=1
fi
if [ -n "$SERVER" ] && [ -e "$CONFIG_DIR/server.conf" ]; then
    SERVER_BACKUP="$STAGE/server.conf.old"
    if ! cp -p "$CONFIG_DIR/server.conf" "$SERVER_BACKUP"; then
        rollback
        exit 12
    fi
    SERVER_BACKED_UP=1
fi

if ! mkdir -p "$DEST"; then
    rollback
    exit 12
fi
DEST_INSTALLED=1
if ! install -m 0755 "$STAGE/NetGuardKylinClient" "$DEST/NetGuardKylinClient"; then
    rollback
    exit 12
fi
if ! install -m 0644 "$STAGE/netguard-watermark.service" "$WATERMARK_UNIT"; then
    rollback
    exit 12
fi
WATERMARK_INSTALLED=1
if ! install -m 0644 "$STAGE/netguard-kylin-client.service" "$CLIENT_UNIT"; then
    rollback
    exit 12
fi
CLIENT_INSTALLED=1
if [ -n "$SERVER" ]; then
    printf '%s\n' "$SERVER" > "$STAGE/server.conf.new"
    if ! install -m 0644 "$STAGE/server.conf.new" "$CONFIG_DIR/server.conf"; then
        rollback
        exit 12
    fi
    SERVER_INSTALLED=1
fi

if ! "$SYSTEMCTL" daemon-reload ||
    ! "$SYSTEMCTL" enable --now netguard-watermark.service netguard-kylin-client.service; then
    rollback
    exit 13
fi

# The gate reads only the final line of a newly-created capture in this staging
# directory. Existing journal/log content can never satisfy it.
SELF_CHECK_OUTPUT="$STAGE/self-check.out"
if ! "$DEST/NetGuardKylinClient" --self-check > "$SELF_CHECK_OUTPUT" 2>&1; then
    rollback
    exit 14
fi
if ! SELF_CHECK_LAST=$(tail -n 1 "$SELF_CHECK_OUTPUT"); then
    rollback
    exit 14
fi
case "$SELF_CHECK_LAST" in
    \{*\}) ;;
    *)
        rollback
        exit 14
        ;;
esac
for FIELD in '"OS":' '"arch":' '"displayServer":' '"wdaEffective":' \
    '"supported":true' '"degraded":' '"reason":' '"x11Libraries":' \
    '"evidenceKey":' '"credential":' '"daemon":'; do
    if ! printf '%s\n' "$SELF_CHECK_LAST" | grep -F "$FIELD" >/dev/null 2>&1; then
        rollback
        exit 14
    fi
done

printf '%s\n' '[RESULT] SUCCESS rc=0'
exit 0

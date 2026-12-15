#!/bin/sh
# NetGuard Kylin single-file push wrapper. Payload tar.gz starts after the
# __NG_PAYLOAD__ marker line. Order: cut payload -> extract tar -> verify
# manifest (payload.sha256 lives INSIDE the tar) -> run install.sh, pass rc.
set -eu
unset NG_INSTALL_ROOT NG_INSTALL_DEST NG_INSTALL_UI
MARKER_LINE=__NG_PAYLOAD__
OFFSET=$(awk -v m="$MARKER_LINE" 'BEGIN{off=0} {off+=length($0)+1; if ($0==m){print off+1; exit}}' "$0")
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
tail -c "+$OFFSET" "$0" > "$WORK/payload.tar.gz"
tar -xzf "$WORK/payload.tar.gz" -C "$WORK"
( cd "$WORK" && sha256sum -c payload.sha256 >/dev/null 2>&1 || { echo "payload sha256 mismatch"; exit 11; } )
sh "$WORK/kylin-install.sh" --silent "$@"
rc=$?
exit $rc
__NG_PAYLOAD__

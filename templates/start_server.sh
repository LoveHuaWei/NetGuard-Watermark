#!/bin/sh
# NetGuard service host on Linux with Mono (Ubuntu/Debian/Kylin candidate)
# Usage: sh start_server.sh
set -e
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$SCRIPT_DIR"
export LANG=C.UTF-8
export LC_ALL=C.UTF-8
umask 077
if ! command -v mono >/dev/null 2>&1; then
  echo "[ERROR] Mono runtime not found. Install mono-runtime/mono-complete from approved offline packages."
  exit 1
fi
if [ ! -f WatermarkServer.exe ]; then
  echo "[ERROR] WatermarkServer.exe is missing in $SCRIPT_DIR"
  exit 1
fi
echo "[NetGuard] Web console: http://<server-ip>:8888  TCP: 8889  dir=$SCRIPT_DIR"
echo "[NetGuard] Allow inbound TCP 8888 and 8889; the service account must be able to write here."
exec mono WatermarkServer.exe

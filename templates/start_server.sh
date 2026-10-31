#!/bin/sh
# NetGuard 服务端 Linux/Mono 启动脚本 (Ubuntu/Debian)
# 用法: sh start_server.sh   或   systemd ExecStart=/opt/netguard/server/start_server.sh
set -e
cd "$(dirname "$0")"
export LANG=C.UTF-8
if ! command -v mono >/dev/null 2>&1; then
  echo "[ERROR] mono not found. 请先离线安装 Mono runtime (mono-runtime / mono-complete)."
  exit 1
fi
echo "[NetGuard] Web console: http://<server-ip>:8888  TCP: 8889  dir=$(pwd)"
echo "[NetGuard] 提示: 防火墙需放行 8888/tcp 与 8889/tcp; 数据目录需对该用户可写."
exec mono WatermarkServer.exe

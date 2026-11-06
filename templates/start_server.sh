#!/bin/sh
# NetGuard 服务端 Linux 启动器 (银河麒麟 V10 / Ubuntu 等通用)
# 用法: sh start_server.sh   (或 chmod +x 后 ./start_server.sh)
#
# 优先使用 .NET 8 自包含原生程序 NetGuardServer (v2.29+, 零依赖, 专为
# 麒麟 V10 ARM64 纯离线内网准备 —— 目标机无需安装任何运行时);
# 若目录里只有 WatermarkServer.exe 则回退 Mono 方式 (x86_64 场景)。
#
# 可选环境变量 (一般保持默认即可):
#   NG_LOG_DIR    服务端日志目录 (默认 <本目录>/logs, 按天一文件, 自动保留 90 天)
#   NG_DATA_ROOT  数据根目录: 策略/终端表/审计 jsonl/截图证据
#                 (默认 <本目录>; 如需放独立数据卷可设为 /var/lib/netguard 等)
set -e
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$SCRIPT_DIR"
export LANG=C.UTF-8
export LC_ALL=C.UTF-8
umask 077

echo "[NetGuard] data root : ${NG_DATA_ROOT:-$SCRIPT_DIR}"
echo "[NetGuard] log dir   : ${NG_LOG_DIR:-$SCRIPT_DIR/logs}"
echo "[NetGuard] Web console: http://<server-ip>:8888  TCP: 8889"

if [ -f ./NetGuardServer ]; then
    chmod +x ./NetGuardServer 2>/dev/null || true
    echo "[NetGuard] runtime   : native .NET 8 self-contained (linux-arm64)"
    echo "[NetGuard] 放行防火墙(麒麟服务器版默认 firewalld):"
    echo "        firewall-cmd --permanent --add-port=8888/tcp --add-port=8889/tcp && firewall-cmd --reload"
    exec ./NetGuardServer
fi

if ! command -v mono >/dev/null 2>&1; then
  echo "[ERROR] No native NetGuardServer binary and no mono runtime."
  echo "        麒麟 V10: 使用 linux-arm64 自包含包(推荐, 无需 mono);"
  echo "        x86_64: 安装 mono-complete 后运行 WatermarkServer.exe."
  exit 1
fi
if [ ! -f WatermarkServer.exe ]; then
  echo "[ERROR] WatermarkServer.exe is missing in $SCRIPT_DIR"
  exit 1
fi
echo "[NetGuard] runtime   : mono $(mono --version 2>/dev/null | head -n 1)"
echo "[NetGuard] 放行防火墙(麒麟服务器版默认 firewalld):"
echo "        firewall-cmd --permanent --add-port=8888/tcp --add-port=8889/tcp && firewall-cmd --reload"
exec mono WatermarkServer.exe

#!/usr/bin/env bash
# Read-only deployment check for the NetGuard HTTP console, policy endpoint,
# and TCP listener. Does not register a synthetic client or change server data.
set -euo pipefail

repo_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
expected_build="v$(tr -d '\r\n' < "$repo_dir/version.txt")"
base_url=${1:-${NETGUARD_BASE_URL:-http://127.0.0.1:8888}}
base_url=${base_url%/}
tcp_host=${NETGUARD_TCP_HOST:-127.0.0.1}
tcp_port=${NETGUARD_TCP_PORT:-8889}

version=$(curl --fail --silent --show-error --connect-timeout 3 --max-time 8 \
  "$base_url/api/version")
printf '%s' "$version" | grep -Fq '"success":true'
printf '%s' "$version" | grep -Fq "\"build\":\"$expected_build\""
printf 'PASS HTTP version: %s\n' "$expected_build"

policy=$(curl --fail --silent --show-error --connect-timeout 3 --max-time 8 \
  "$base_url/api/policy")
printf '%s\n' "$policy" | grep -q '^template='
printf 'PASS public client policy endpoint\n'

login=$(curl --fail --silent --show-error --connect-timeout 3 --max-time 8 \
  "$base_url/login.html")
printf '%s' "$login" | grep -qi '<title>NetGuard'
printf 'PASS administrator login page\n'

timeout 4 bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$tcp_host" "$tcp_port"
printf 'PASS TCP listener: %s:%s\n' "$tcp_host" "$tcp_port"

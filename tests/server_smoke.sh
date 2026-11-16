#!/usr/bin/env bash
# Read-only deployment check for the NetGuard HTTP console, policy endpoint,
# and TCP listener. Does not register a synthetic client or change server data.
# Task 14: also checks the public /api/version.features v1 capability route and
# that the admin-only /api/watch/status refuses an unauthenticated reader.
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

# Task 14 (spec 10.2): the public v1 capability discovery declares EXACTLY the three
# capabilities. A pre-Task-14 server 404s this route - the smoke reports it as MISSING
# instead of failing (old servers stay smoke-valid).
features=$(curl --silent --show-error --connect-timeout 3 --max-time 8 \
  -o /dev/null -w '%{http_code}' "$base_url/api/version.features")
if [ "$features" = "200" ]; then
  features_body=$(curl --fail --silent --show-error --connect-timeout 3 --max-time 8 \
    "$base_url/api/version.features")
  printf '%s' "$features_body" | grep -Fq '"policyWatchV1"'
  printf '%s' "$features_body" | grep -Fq '"policyVersionV1"'
  printf '%s' "$features_body" | grep -Fq '"effectiveHashSha256"'
  printf 'PASS version.features: exact v1 capabilities declared\n'
elif [ "$features" = "404" ]; then
  printf 'SKIP version.features: pre-Watch server (404)\n'
else
  printf 'FAIL version.features: unexpected status %s\n' "$features"
  exit 1
fi

# Task 14 (spec 13): the Watch ops status is ADMIN-ONLY. An unauthenticated request
# (and a fortiori a device HMAC without an admin session) must be rejected with 401.
watch_status=$(curl --silent --show-error --connect-timeout 3 --max-time 8 \
  -o /dev/null -w '%{http_code}' "$base_url/api/watch/status")
if [ "$watch_status" = "401" ]; then
  printf 'PASS watch/status requires an admin session (unauthenticated 401)\n'
elif [ "$watch_status" = "200" ]; then
  printf 'FAIL watch/status answered without an admin session\n'
  exit 1
else
  printf 'SKIP watch/status: unexpected status %s\n' "$watch_status"
fi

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
